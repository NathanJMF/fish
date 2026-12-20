import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { KeeperConsumerClient } from '@fish/keeper-bridge';
import {
  AGENT_POINTER_CAPABILITY,
  OWNER_PROTOCOL_HEADER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_PROTOCOL_MINOR,
  OWNER_WS_SUBPROTOCOL,
  parseOwnerWsServerMessage,
  type OwnerWsServerMessage,
  type WsServerAgentPointer,
} from '@fish/protocol';
import { WebSocket } from 'ws';
import {
  createFishRuntime,
  loadFishConfig,
  type CertificateVerifyProcRequest,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type OnBeforeRequestListenerDetails,
  type OnBeforeRequestResponse,
  type OnResponseStartedListenerDetails,
  type ResolvedHost,
  type SessionFactory,
  type SessionLike,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
  type WindowOpenHandlerDetails,
  type WindowOpenHandlerResponse,
} from '../index.js';

// ============================================================================
// Minimal Headless Electron Mock Harness for Pointer Telemetry Integration Tests
// ============================================================================

class MockDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
  readonly commands: Array<{
    method: string;
    params: Record<string, unknown>;
    sessionId?: string;
  }> = [];
  commandHandler?: (
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ) => unknown;

  attach(): void {
    this.attached = true;
  }
  detach(): void {
    this.attached = false;
  }
  isAttached(): boolean {
    return this.attached;
  }

  async sendCommand<T = Record<string, unknown>>(
    method: string,
    commandParams: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    this.commands.push({ method, params: commandParams, sessionId });
    if (this.commandHandler) {
      return (await this.commandHandler(method, commandParams, sessionId)) as T;
    }
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]).toString('base64'),
      } as T;
    }
    return {} as T;
  }
}

class MockSession extends EventEmitter implements SessionLike {
  readonly webRequest = {
    onBeforeRequest: (
      _filter: unknown,
      _listener:
        | ((
            details: OnBeforeRequestListenerDetails,
            callback: (response: OnBeforeRequestResponse) => void,
          ) => void)
        | null,
    ) => undefined,
    onResponseStarted: (
      _filter: unknown,
      _listener: ((details: OnResponseStartedListenerDetails) => void) | null,
    ) => undefined,
  };
  setCertificateVerifyProc(
    _proc:
      | ((req: CertificateVerifyProcRequest, cb: (result: number) => void) => void)
      | null,
  ): void {}
  async resolveHost(): Promise<ResolvedHost> {
    return { endpoints: [] };
  }
  async closeAllConnections(): Promise<void> {}
  async clearAuthCache(): Promise<void> {}
  async clearStorageData(): Promise<void> {}
  setPermissionRequestHandler(): void {}
  setPermissionCheckHandler(): void {}
}

class MockWebContents extends EventEmitter implements WebContentsLike {
  readonly id: number;
  readonly mainFrame: WebFrameMainLike;
  readonly session: MockSession;
  readonly debugger = new MockDebugger();
  destroyed = false;
  url = 'https://app.example.com/login';
  title = 'Login Portal';

  constructor(id: number, session: MockSession) {
    super();
    this.id = id;
    this.session = session;
    this.mainFrame = { url: this.url, top: null };
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }
  getURL(): string {
    return this.url;
  }
  getTitle(): string {
    return this.title;
  }
  async loadURL(url: string): Promise<void> {
    this.url = url;
    (this.mainFrame as { url: string }).url = url;
  }
  stop(): void {}
  focus(): void {}
  close(): void {
    this.destroyed = true;
    this.emit('destroyed');
  }
  startPainting(): void {}
  stopPainting(): void {}
  isPainting(): boolean {
    return false;
  }
  setFrameRate(): void {}
  setWindowOpenHandler(
    _handler: (details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse,
  ): void {}
  async insertCSS(): Promise<string> {
    return 'css-key';
  }
}

class MockHeadlessWindow extends EventEmitter implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  width: number;
  height: number;
  destroyed = false;

  constructor(id: number, options: HeadlessWindowOptions) {
    super();
    this.width = options.width;
    this.height = options.height;
    this.webContents = new MockWebContents(id, options.webPreferences.session as MockSession);
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }
  getContentSize(): [number, number] {
    return [this.width, this.height];
  }
  setContentSize(width: number, height: number): void {
    this.width = width;
    this.height = height;
  }
  close(): void {
    this.destroyed = true;
    this.webContents.close();
    this.emit('closed');
  }
  destroy(): void {
    this.destroyed = true;
    this.webContents.close();
    this.emit('closed');
  }
}

function configureStandardLoginPageCdp(wc: MockWebContents): void {
  let focusedBackendId: number | null = null;
  wc.debugger.commandHandler = (method, params) => {
    if (method === 'Page.getFrameTree') {
      return {
        frameTree: {
          frame: {
            id: 'main-frame',
            loaderId: 'loader-1',
            url: wc.url,
            securityOrigin: 'https://app.example.com',
          },
        },
      };
    }
    if (method === 'Page.getNavigationHistory') {
      return {
        currentIndex: 0,
        entries: [{ id: 1, url: wc.url, title: wc.title }],
      };
    }
    if (method === 'Accessibility.getFullAXTree') {
      return {
        nodes: [
          { nodeId: 'r', role: { value: 'RootWebArea' }, childIds: ['u', 'p', 's', 'b'] },
          {
            nodeId: 'u',
            role: { value: 'textbox' },
            name: { value: 'Username' },
            backendDOMNodeId: 10,
            properties: focusedBackendId === 10 ? [{ name: 'focused', value: { value: true } }] : [],
          },
          {
            nodeId: 'p',
            role: { value: 'textbox' },
            name: { value: 'Super Secret Password Label' },
            backendDOMNodeId: 11,
            properties: [
              { name: 'protected', value: { value: true } },
              ...(focusedBackendId === 11 ? [{ name: 'focused', value: { value: true } }] : []),
            ],
          },
          {
            nodeId: 's',
            role: { value: 'combobox' },
            name: { value: 'Environment' },
            backendDOMNodeId: 12,
          },
          {
            nodeId: 'b',
            role: { value: 'button' },
            name: { value: 'Sign In' },
            backendDOMNodeId: 13,
          },
        ],
      };
    }
    if (method === 'DOM.focus') {
      focusedBackendId = typeof params['backendNodeId'] === 'number' ? params['backendNodeId'] : null;
      return {};
    }
    if (method === 'DOM.describeNode') {
      const id = params['backendNodeId'];
      if (id === 11) {
        return {
          node: {
            nodeId: 110,
            backendNodeId: 11,
            nodeType: 1,
            localName: 'input',
            attributes: ['type', 'password', 'id', 'pw-input'],
            frameId: 'main-frame',
          },
        };
      }
      if (id === 13) {
        return {
          node: {
            nodeId: 130,
            backendNodeId: 13,
            nodeType: 1,
            localName: 'button',
            attributes: ['type', 'submit'],
            frameId: 'main-frame',
          },
        };
      }
      return { node: { nodeType: 1, localName: 'div', attributes: [] } };
    }
    if (method === 'DOM.getDocument') {
      return {
        root: {
          nodeType: 9,
          nodeName: '#document',
          children: [
            {
              nodeType: 1,
              localName: 'form',
              attributes: ['action', '/login'],
              children: [
                { nodeType: 1, localName: 'input', backendNodeId: 11, attributes: ['type', 'password'] },
                { nodeType: 1, localName: 'button', backendNodeId: 13, attributes: ['type', 'submit'] },
              ],
            },
          ],
        },
      };
    }
    if (method === 'DOM.getBoxModel') {
      const id = params['backendNodeId'];
      if (id === 10) return { model: { border: [100, 120, 340, 120, 340, 152, 100, 152] } };
      if (id === 11) return { model: { border: [100, 180, 340, 180, 340, 212, 100, 212] } };
      if (id === 12) return { model: { border: [100, 240, 340, 240, 340, 272, 100, 272] } };
      if (id === 13) return { model: { border: [100, 300, 240, 300, 240, 340, 100, 340] } };
      return {};
    }
    if (method === 'DOM.getContentQuads') {
      const id = params['backendNodeId'];
      if (id === 13) return { quads: [[100, 300, 240, 300, 240, 340, 100, 340]] };
      if (id === 11) return { quads: [[100, 180, 340, 180, 340, 212, 100, 212]] };
      return { quads: [] };
    }
    if (method === 'DOM.resolveNode') {
      return { object: { objectId: 'obj-1' } };
    }
    return {};
  };
}

function sendOwnerHttps(options: {
  port: number;
  method: string;
  path: string;
  token: string;
}): Promise<{ status: number; json: unknown }> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        rejectUnauthorized: false,
        headers: {
          [OWNER_PROTOCOL_HEADER]: String(OWNER_PROTOCOL_MAJOR),
          Authorization: `Bearer ${options.token}`,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode ?? 0, json: text ? JSON.parse(text) : null });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

interface ConnectedTestOwnerWs {
  ws: WebSocket;
  messages: OwnerWsServerMessage[];
  rawTexts: string[];
  pointers: WsServerAgentPointer[];
  waitFor(predicate: (msg: OwnerWsServerMessage) => boolean, timeoutMs?: number): Promise<OwnerWsServerMessage>;
  close(): Promise<void>;
}

async function connectOwnerWs(
  wsUrl: string,
  token: string,
  clientId: string,
): Promise<ConnectedTestOwnerWs> {
  const ws = new WebSocket(wsUrl, OWNER_WS_SUBPROTOCOL, {
    rejectUnauthorized: false,
    headers: { Authorization: `Bearer ${token}` },
  });

  const messages: OwnerWsServerMessage[] = [];
  const rawTexts: string[] = [];
  const pointers: WsServerAgentPointer[] = [];
  const waiters: Array<{
    predicate: (msg: OwnerWsServerMessage) => boolean;
    resolve: (msg: OwnerWsServerMessage) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    const text = typeof data === 'string' ? data : data.toString('utf8');
    rawTexts.push(text);
    const parsed = parseOwnerWsServerMessage(JSON.parse(text));
    if (!parsed.known) return;
    const msg = parsed.message;
    messages.push(msg);
    if (msg.type === 'agent.pointer') {
      pointers.push(msg);
    }
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const w = waiters[i]!;
      if (w.predicate(msg)) {
        clearTimeout(w.timer);
        waiters.splice(i, 1);
        w.resolve(msg);
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });

  const waitFor = (
    predicate: (msg: OwnerWsServerMessage) => boolean,
    timeoutMs = 3_000,
  ): Promise<OwnerWsServerMessage> => {
    const existing = messages.find(predicate);
    if (existing) {
      return Promise.resolve(existing);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.findIndex((w) => w.resolve === resolve);
        if (idx !== -1) waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for WS message (${timeoutMs}ms)`));
      }, timeoutMs);
      waiters.push({ predicate, resolve, reject, timer });
    });
  };

  ws.send(
    JSON.stringify({
      type: 'hello',
      clientId,
      clientName: `Test-${clientId}`,
      clientVersion: '0.3.3',
      protocolMajor: OWNER_PROTOCOL_MAJOR,
      protocolMinor: OWNER_PROTOCOL_MINOR,
    }),
  );
  await waitFor((m) => m.type === 'welcome');

  return {
    ws,
    messages,
    rawTexts,
    pointers,
    waitFor,
    close: async () => {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        await new Promise<void>((resolve) => {
          ws.once('close', () => resolve());
          ws.close();
        });
      }
    },
  };
}

describe('Fish Runtime v0.3.1 — Live Agent Cursor & Click Telemetry (pointer.v1)', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  function createHarness(options?: {
    clockMs?: () => number;
    pointerContinuousMinIntervalMs?: number;
    pointerCacheTtlMs?: number;
  }) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-pointer-test-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const windows: MockHeadlessWindow[] = [];
    let nextWcId = 1;
    const sessionFactory: SessionFactory = {
      fromPartition: () => new MockSession(),
    };
    const createHeadlessWindow = (opts: HeadlessWindowOptions): HeadlessBrowserWindowLike => {
      const win = new MockHeadlessWindow(nextWcId++, opts);
      configureStandardLoginPageCdp(win.webContents);
      windows.push(win);
      return win;
    };

    const secretValue = 'S3cr3t-R0uter-P@ssw0rd-99!';
    const keeperClient = new KeeperConsumerClient();
    keeperClient.setCredentials('fish', '0123456789abcdef0123456789abcdef');
    vi.spyOn(keeperClient, 'redeem').mockImplementation(async (req) => ({
      origin: req.origin,
      vaultId: '11111111-2222-4333-8444-555555555555',
      entryId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      field: 'password',
      value: Buffer.from(secretValue, 'utf8'),
    }));

    const config = {
      ...loadFishConfig({
        homeDir: tmpDir,
        env: {},
        sensitiveFsOptions: { skipWindowsAcl: true },
      }),
      agentPort: 0,
      ownerPort: 0,
    };

    const runtime = createFishRuntime({
      config,
      sessionFactory,
      createHeadlessWindow,
      keeperClient,
      persistRuntimeFiles: false,
      sensitiveFsOptions: { skipWindowsAcl: true },
      metricsIntervalMs: 0,
      pointerContinuousMinIntervalMs: options?.pointerContinuousMinIntervalMs ?? 40,
      pointerCacheTtlMs: options?.pointerCacheTtlMs ?? 5_000,
      now: options?.clockMs,
    });
    cleanups.push(() => runtime.stop());

    return { runtime, windows, secretValue };
  }

  it('advertises v1.2 + pointer.v1, streams zero-leak agent.pointer events on clicks/type/fill/select/scroll/fill_secret strictly to subscribed viewers', async () => {
    let nowMs = 1_734_480_000_000;
    const { runtime, windows, secretValue } = createHarness({
      clockMs: () => {
        nowMs += 50;
        return nowMs;
      },
    });

    const started = await runtime.start();
    const ownerToken = started.localOwnerToken!;

    // 1. Verify /api/v1/owner/info advertises protocol v1.2, pointer.v1, and fishVersion 0.3.3
    const infoRes = await sendOwnerHttps({
      port: started.ownerAddress.port,
      method: 'GET',
      path: '/api/v1/owner/info',
      token: ownerToken,
    });
    expect(infoRes.status).toBe(200);
    expect(infoRes.json).toMatchObject({
      fishVersion: '0.3.3',
      protocolMajor: 1,
      protocolMinor: 2,
    });
    expect((infoRes.json as { capabilities: string[] }).capabilities).toContain(
      AGENT_POINTER_CAPABILITY,
    );

    // 2. Connect two Owner WS clients: clientSub subscribes to session, clientUnsub does NOT
    const clientSub = await connectOwnerWs(started.ownerAddress.wsUrl, ownerToken, 'owner-sub');
    cleanups.push(() => clientSub.close());
    const clientUnsub = await connectOwnerWs(started.ownerAddress.wsUrl, ownerToken, 'owner-unsub');
    cleanups.push(() => clientUnsub.close());

    const welcomeMsg = clientSub.messages.find((m) => m.type === 'welcome');
    expect(welcomeMsg && welcomeMsg.type === 'welcome' ? welcomeMsg.protocolMinor : 0).toBe(2);
    expect(welcomeMsg && welcomeMsg.type === 'welcome' ? welcomeMsg.capabilities : []).toContain(
      'pointer.v1',
    );

    // 3. Open an agent session and subscribe clientSub
    const agentCtx = {
      tokenId: 'tok-agent-1',
      agentId: 'agent-1',
      isRemoteLan: false,
      isAdmin: true,
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: false },
    };
    const opened = await runtime.agentBackend.invokeTool(
      'browser_open',
      { url: 'https://app.example.com/login', viewport: { width: 1280, height: 720 } },
      agentCtx,
    );
    const sessionId = opened.session.sessionId;
    const activeTabId = opened.session.activeTabId!;

    clientSub.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'watch' } }),
    );
    await new Promise((r) => setTimeout(r, 40));

    // 4. Snapshot and drive agent actions
    const snap = await runtime.agentBackend.invokeTool(
      'browser_snapshot',
      { sessionId, interactiveOnly: false, maxChars: 32_000, includeIframes: true },
      agentCtx,
    );

    await runtime.agentBackend.invokeTool(
      'browser_click',
      { sessionId, ref: '@e4', epoch: snap.ariaEpoch, button: 'left', clickCount: 1 },
      agentCtx,
    );
    await runtime.agentBackend.invokeTool(
      'browser_click',
      { sessionId, ref: '@e4', epoch: snap.ariaEpoch, button: 'left', clickCount: 2 },
      agentCtx,
    );
    await runtime.agentBackend.invokeTool(
      'browser_type',
      { sessionId, ref: '@e1', text: 'do-not-leak-username', epoch: snap.ariaEpoch, clear: false, submit: false },
      agentCtx,
    );
    await runtime.agentBackend.invokeTool(
      'browser_type',
      { sessionId, ref: '@e1', text: 'do-not-leak-replaced', epoch: snap.ariaEpoch, clear: true, submit: false },
      agentCtx,
    );
    await runtime.agentBackend.invokeTool(
      'browser_select',
      { sessionId, ref: '@e3', values: ['do-not-leak-prod-env'], epoch: snap.ariaEpoch },
      agentCtx,
    );
    await runtime.agentBackend.invokeTool(
      'browser_scroll',
      { sessionId, direction: 'down', amount: 400 },
      agentCtx,
    );

    // 5. Execute browser_fill_secret with submitRef -> emits fill_secret + click AFTER privacy.mask clears
    const secretRef = `kpref_${crypto.randomBytes(32).toString('hex')}`;
    const fillRes = await runtime.agentBackend.invokeTool(
      'browser_fill_secret',
      {
        sessionId,
        ref: '@e2',
        secretRef,
        epoch: snap.ariaEpoch,
        clear: true,
        submitRef: '@e4',
        expectedField: 'password',
      },
      agentCtx,
    );
    expect(fillRes.filled).toBe(true);
    expect(fillRes.submitted).toBe(true);

    // Wait for all 8 pointer events to arrive at clientSub
    await clientSub.waitFor(() => clientSub.pointers.length >= 8);
    await new Promise((r) => setTimeout(r, 30));

    // Unsubscribed client received ZERO pointer events!
    expect(clientUnsub.pointers).toHaveLength(0);

    expect(clientSub.pointers.map((p) => p.action)).toEqual([
      'click',
      'dblclick',
      'type',
      'fill',
      'select',
      'scroll',
      'fill_secret',
      'click',
    ]);

    // Verify fill_secret + submitRef coordinates & viewport scaling fields
    const fillSecretPtr = clientSub.pointers[6]!;
    expect(fillSecretPtr).toMatchObject({
      type: 'agent.pointer',
      sessionId,
      tabId: activeTabId,
      action: 'fill_secret',
      x: 220,
      y: 196,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 100, y: 180, width: 240, height: 32 },
    });
    const submitPtr = clientSub.pointers[7]!;
    expect(submitPtr).toMatchObject({
      type: 'agent.pointer',
      sessionId,
      tabId: activeTabId,
      action: 'click',
      x: 170,
      y: 320,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 100, y: 300, width: 140, height: 40 },
    });

    // Verify privacy.mask(active=false) arrived BEFORE fill_secret pointer
    const maskOffIdx = clientSub.messages.findIndex(
      (m) => m.type === 'privacy.mask' && m.active === false,
    );
    const fillPtrIdx = clientSub.messages.findIndex(
      (m) => m.type === 'agent.pointer' && m.action === 'fill_secret',
    );
    expect(maskOffIdx).toBeGreaterThan(-1);
    expect(fillPtrIdx).toBeGreaterThan(maskOffIdx);

    // STRICT ZERO-LEAK INVARIANT across EVERY serialized agent.pointer WS frame!
    const pointerRawTexts = clientSub.rawTexts.filter((t) => t.includes('"agent.pointer"'));
    expect(pointerRawTexts).toHaveLength(8);
    for (const raw of pointerRawTexts) {
      expect(raw).not.toContain(secretValue);
      expect(raw).not.toContain(secretRef);
      expect(raw).not.toContain('do-not-leak');
      expect(raw).not.toContain('Super Secret Password Label');
      expect(raw).not.toContain('Username');
      expect(raw).not.toContain('Environment');
      expect(raw).not.toContain('Sign In');
      const obj = JSON.parse(raw) as Record<string, unknown>;
      for (const key of Object.keys(obj)) {
        expect([
          'type',
          'sessionId',
          'tabId',
          'x',
          'y',
          'viewportWidth',
          'viewportHeight',
          'action',
          'box',
          'ts',
        ]).toContain(key);
      }
    }

    // Zero target-page cursor DOM injection (no Runtime.evaluate anywhere!)
    expect(windows[0]!.webContents.debugger.commands.some((c) => c.method === 'Runtime.evaluate')).toBe(false);
  });

  it('throttles continuous bursts keep-latest, delivers discrete immediately canceling stale flushes, suppresses during human_control, and replays 5s TTL cache cleanly', async () => {
    let nowMs = 1_734_481_000_000;
    const { runtime } = createHarness({
      clockMs: () => nowMs,
      pointerContinuousMinIntervalMs: 60,
      pointerCacheTtlMs: 5_000,
    });

    const started = await runtime.start();
    const ownerToken = started.localOwnerToken!;

    const clientA = await connectOwnerWs(started.ownerAddress.wsUrl, ownerToken, 'owner-a');
    cleanups.push(() => clientA.close());
    const clientB = await connectOwnerWs(started.ownerAddress.wsUrl, ownerToken, 'owner-b');
    cleanups.push(() => clientB.close());

    const agentCtx = {
      tokenId: 'tok-agent-1',
      agentId: 'agent-1',
      isRemoteLan: false,
      isAdmin: true,
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: false },
    };
    const opened = await runtime.agentBackend.invokeTool(
      'browser_open',
      { url: 'https://app.example.com/login', viewport: { width: 1280, height: 720 } },
      agentCtx,
    );
    const sessionId = opened.session.sessionId;
    const tabId = opened.session.activeTabId!;

    clientA.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'thumb' } }),
    );
    await new Promise((r) => setTimeout(r, 30));

    // 1. Rapid burst of 5 continuous 'move' events within 10ms -> sends #1 immediately + coalesces #2..#5 into #5
    for (let i = 1; i <= 5; i += 1) {
      nowMs += 2;
      runtime.wsHub.broadcastAgentPointer({
        sessionId,
        tabId,
        action: 'move',
        x: i * 100,
        y: 100,
        viewportWidth: 1280,
        viewportHeight: 720,
        ts: nowMs,
      });
    }
    await clientA.waitFor(() => clientA.pointers.length >= 2);
    await new Promise((r) => setTimeout(r, 90));
    expect(clientA.pointers.map((p) => p.x)).toEqual([100, 500]);

    // 2. Burst of continuous 'move' followed immediately by discrete 'click' -> discrete cancels stale 'move'!
    clientA.pointers.length = 0;
    nowMs += 100;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId,
      action: 'move',
      x: 200,
      y: 200,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    nowMs += 5;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId,
      action: 'move',
      x: 250,
      y: 200,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    nowMs += 5;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId,
      action: 'click',
      x: 300,
      y: 250,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    await clientA.waitFor(() => clientA.pointers.length >= 2);
    await new Promise((r) => setTimeout(r, 90));
    // Must be [move@200, click@300] — NEVER stale move@250 after click@300!
    expect(clientA.pointers.map((p) => `${p.action}@${p.x}`)).toEqual(['move@200', 'click@300']);

    // 3. Newly subscribing clientB within 5s TTL immediately receives cached click@300!
    nowMs += 1_000;
    clientB.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'watch' } }),
    );
    await clientB.waitFor((m) => m.type === 'agent.pointer');
    expect(clientB.pointers).toHaveLength(1);
    expect(clientB.pointers[0]).toMatchObject({ action: 'click', x: 300, y: 250 });

    // Upgrading clientA from 'thumb' -> 'watch' does NOT duplicate cached click ripple!
    const countBeforeUpgrade = clientA.pointers.length;
    clientA.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'watch' } }),
    );
    await new Promise((r) => setTimeout(r, 40));
    expect(clientA.pointers.length).toBe(countBeforeUpgrade);

    // 4. Advance clock past 5s TTL -> unsub + resub on clientB gets ZERO stale ghost!
    clientB.pointers.length = 0;
    clientB.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'none' } }),
    );
    await new Promise((r) => setTimeout(r, 30));
    nowMs += 6_000;
    clientB.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'watch' } }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(clientB.pointers).toHaveLength(0);

    // 5. Tab switch clears cached pointer immediately
    nowMs += 100;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId,
      action: 'click',
      x: 420,
      y: 310,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    await Promise.all([
      clientA.waitFor((m) => m.type === 'agent.pointer' && m.x === 420),
      clientB.waitFor((m) => m.type === 'agent.pointer' && m.x === 420),
    ]);

    await runtime.agentBackend.invokeTool(
      'browser_tab_new',
      { sessionId, url: 'https://app.example.com/other', activate: true },
      agentCtx,
    );
    clientB.pointers.length = 0;
    clientB.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'none' } }),
    );
    await new Promise((r) => setTimeout(r, 20));
    clientB.ws.send(
      JSON.stringify({ type: 'stream.subscribe', subscriptions: { [sessionId]: 'watch' } }),
    );
    await new Promise((r) => setTimeout(r, 40));
    expect(clientB.pointers).toHaveLength(0);

    // 6. Human takeover clears cache, blocks broadcastAgentPointer, and human input NEVER echoes agent.pointer
    const activeTabAfterNew = runtime.sessionManager.getSession(sessionId)!.activeTabId;
    clientA.pointers.length = 0;
    clientB.pointers.length = 0;
    const takeoverId = crypto.randomBytes(16).toString('hex');
    clientA.ws.send(
      JSON.stringify({ type: 'takeover.acquire', sessionId, takeoverId }),
    );
    const acquired = await clientA.waitFor((m) => m.type === 'takeover.acquired');
    expect(acquired.type).toBe('takeover.acquired');
    if (acquired.type === 'takeover.acquired') {
      // Send real human mouse events over takeover WS
      clientA.ws.send(
        JSON.stringify({
          type: 'input.mouse',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          action: 'mousePressed',
          x: 500,
          y: 350,
          button: 'left',
          clickCount: 1,
          modifiers: 0,
        }),
      );
      // Direct hub broadcast attempt during human_control MUST be dropped
      runtime.wsHub.broadcastAgentPointer({
        sessionId,
        tabId: activeTabAfterNew,
        action: 'click',
        x: 600,
        y: 300,
        viewportWidth: 1280,
        viewportHeight: 720,
        ts: nowMs + 10,
      });
      await new Promise((r) => setTimeout(r, 50));
      expect(clientA.pointers).toHaveLength(0);
      expect(clientB.pointers).toHaveLength(0);

      // Release takeover
      clientA.ws.send(
        JSON.stringify({
          type: 'takeover.release',
          sessionId,
          leaseId: acquired.leaseId,
        }),
      );
      await clientA.waitFor((m) => m.type === 'takeover.released');
    }

    // 7. privacy.mask(active=true) cancels pending continuous flush & suppresses pointers while masked
    clientA.pointers.length = 0;
    nowMs += 100;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId: activeTabAfterNew,
      action: 'move',
      x: 111,
      y: 111,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    nowMs += 5;
    runtime.wsHub.broadcastAgentPointer({
      sessionId,
      tabId: activeTabAfterNew,
      action: 'move',
      x: 222,
      y: 222,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: nowMs,
    });
    await runtime.screencastManager.setKeeperFillActive(sessionId, true);
    await new Promise((r) => setTimeout(r, 90));
    // Only move@111 (before privacy.mask) arrived; trailing move@222 was cancelled!
    expect(clientA.pointers.map((p) => p.x)).toEqual([111]);
    await runtime.screencastManager.setKeeperFillActive(sessionId, false);
  });
});
