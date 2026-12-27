import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AD_CANARY_URLS, FishAdblockEngine, MALWARE_CANARY_URL } from '@fish/adblock';
import { KeeperConsumerClient } from '@fish/keeper-bridge';
import {
  OWNER_PROTOCOL_HEADER,
  OWNER_WS_SUBPROTOCOL,
  type OwnerWsServerMessage,
} from '@fish/protocol';
import { WebSocket } from 'ws';
import {
  LanTlsPinStore,
  OwnerTakeoverManager,
  ScreencastManager,
  SessionManager,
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
// Multi-Tab Headless Electron Mock Harness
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

  emitCdpEvent(
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): void {
    this.emit('message', { preventDefault() {} }, method, params, sessionId);
  }
}

class MockSession extends EventEmitter implements SessionLike {
  readonly partition: string;
  onBeforeRequestListener:
    | ((
        details: OnBeforeRequestListenerDetails,
        callback: (response: OnBeforeRequestResponse) => void,
      ) => void)
    | null = null;
  onResponseStartedListener: ((details: OnResponseStartedListenerDetails) => void) | null = null;
  certVerifyProc:
    | ((req: CertificateVerifyProcRequest, cb: (result: number) => void) => void)
    | null = null;
  resolvedHosts = new Map<string, string[]>();

  readonly webRequest = {
    onBeforeRequest: (
      _filter: unknown,
      listener:
        | ((
            details: OnBeforeRequestListenerDetails,
            callback: (response: OnBeforeRequestResponse) => void,
          ) => void)
        | null,
    ) => {
      this.onBeforeRequestListener = listener;
    },
    onResponseStarted: (
      _filter: unknown,
      listener: ((details: OnResponseStartedListenerDetails) => void) | null,
    ) => {
      this.onResponseStartedListener = listener;
    },
  };

  constructor(partition: string) {
    super();
    this.partition = partition;
  }

  setCertificateVerifyProc(
    proc:
      | ((req: CertificateVerifyProcRequest, cb: (result: number) => void) => void)
      | null,
  ): void {
    this.certVerifyProc = proc;
  }

  async resolveHost(host: string): Promise<ResolvedHost> {
    const ips = this.resolvedHosts.get(host) ?? [];
    return { endpoints: ips.map((address) => ({ address })) };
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
  url = 'about:blank';
  title = '';
  painting = false;
  frameRate = 1;
  invalidateCount = 0;
  history: string[] = ['about:blank'];
  historyIdx = 0;
  readonly loadedUrls: string[] = [];
  windowOpenHandler: ((details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse) | null =
    null;
  navigationHistory = {
    canGoBack: () => this.historyIdx > 0,
    canGoForward: () => this.historyIdx < this.history.length - 1,
    goBack: () => {
      if (this.historyIdx > 0) {
        this.historyIdx -= 1;
        this.url = this.history[this.historyIdx]!;
      }
    },
    goForward: () => {
      if (this.historyIdx < this.history.length - 1) {
        this.historyIdx += 1;
        this.url = this.history[this.historyIdx]!;
      }
    },
  };

  constructor(id: number, session: MockSession) {
    super();
    this.id = id;
    this.session = session;
    this.mainFrame = { url: this.url, top: null };

    // Default AXTree + frame tree responses for snapshot & secret fill tests
    this.debugger.commandHandler = (method, params) => {
      if (method === 'Page.getFrameTree') {
        return {
          frameTree: {
            frame: {
              id: `frame_${this.id}`,
              loaderId: `loader_${this.id}`,
              url: this.url,
              name: this.title || `Tab ${this.id}`,
              securityOrigin: (() => {
                try {
                  return new URL(this.url).origin;
                } catch {
                  return 'null';
                }
              })(),
            },
          },
        };
      }
      if (method === 'Accessibility.getFullAXTree') {
        return {
          nodes: [
            {
              nodeId: 'root',
              role: { value: 'RootWebArea' },
              name: { value: this.title || `Tab ${this.id}` },
              childIds: ['btn1', 'pwd1'],
            },
            {
              nodeId: 'btn1',
              role: { value: 'button' },
              name: { value: `Action-${this.id}` },
              backendDOMNodeId: 100,
            },
            {
              nodeId: 'pwd1',
              role: { value: 'textbox' },
              name: { value: 'Password' },
              properties: [{ name: 'isPassword', value: { value: true } }],
              backendDOMNodeId: 42,
            },
          ],
        };
      }
      if (method === 'DOM.getDocument') {
        return {
          root: {
            nodeId: 1,
            backendNodeId: 1,
            localName: 'html',
            children: [
              {
                nodeId: 2,
                backendNodeId: 42,
                localName: 'input',
                attributes: ['type', 'password', 'id', 'pwd'],
              },
            ],
          },
        };
      }
      if (method === 'DOM.describeNode') {
        const backendNodeId = params.backendNodeId as number;
        if (backendNodeId === 42) {
          return {
            node: {
              nodeId: 2,
              backendNodeId: 42,
              nodeType: 1,
              frameId: `frame_${this.id}`,
              localName: 'input',
              nodeName: 'INPUT',
              attributes: ['type', 'password', 'id', 'pwd'],
            },
          };
        }
        return {
          node: {
            nodeId: 3,
            backendNodeId,
            nodeType: 1,
            frameId: `frame_${this.id}`,
            localName: 'button',
            nodeName: 'BUTTON',
            attributes: [],
          },
        };
      }
      if (method === 'DOM.resolveNode') {
        return { object: { objectId: `obj_${params.backendNodeId}` } };
      }
      if (method === 'Runtime.callFunctionOn') {
        const fnDecl = String(params.functionDeclaration ?? '');
        if (fnDecl.includes('formAction') || fnDecl.includes('getAttribute')) {
          return {
            result: {
              value: {
                tag: 'input',
                inputType: 'password',
                isContentEditable: false,
                formAction: null,
                origin: (() => {
                  try {
                    return new URL(this.url).origin;
                  } catch {
                    return 'null';
                  }
                })(),
              },
            },
          };
        }
        return { result: { value: { ok: true } } };
      }
      if (method === 'DOM.getContentQuads') {
        return { quads: [[10, 10, 110, 10, 110, 40, 10, 40]] };
      }
      if (method === 'DOM.getBoxModel') {
        return { model: { border: [10, 10, 110, 10, 110, 40, 10, 40] } };
      }
      if (method === 'Page.navigate') {
        const target = String(params.url ?? 'about:blank');
        return this.loadURL(target).then(() => ({ frameId: `frame_${this.id}` }));
      }
      if (method === 'Page.captureScreenshot') {
        return {
          data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]).toString('base64'),
        };
      }
      return {};
    };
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
    if (this.session.onBeforeRequestListener && url !== 'about:blank') {
      let cancelled = false;
      this.session.onBeforeRequestListener(
        {
          id: Math.floor(Math.random() * 100000),
          url,
          method: 'GET',
          webContentsId: this.id,
          resourceType: 'mainFrame',
          timestamp: Date.now(),
        },
        (resp) => {
          if (resp.cancel) {
            cancelled = true;
          }
        },
      );
      if (cancelled) {
        throw new Error(`ERR_BLOCKED_BY_CLIENT (-20) loading '${url}'`);
      }
    }
    this.url = url;
    this.title = url === 'about:blank' ? '' : `Page ${url}`;
    this.loadedUrls.push(url);
    if (url !== 'about:blank') {
      this.history = this.history.slice(0, this.historyIdx + 1);
      this.history.push(url);
      this.historyIdx = this.history.length - 1;
    }
    this.emit('did-navigate', { preventDefault() {} }, url);
  }

  reload(): void {
    this.loadedUrls.push(`reload:${this.url}`);
  }
  goBack(): void {
    this.navigationHistory.goBack();
  }
  goForward(): void {
    this.navigationHistory.goForward();
  }
  canGoBack(): boolean {
    return this.navigationHistory.canGoBack();
  }
  canGoForward(): boolean {
    return this.navigationHistory.canGoForward();
  }
  stop(): void {}
  focus(): void {}
  close(): void {
    if (!this.destroyed) {
      this.destroyed = true;
      this.emit('destroyed');
    }
  }
  startPainting(): void {
    this.painting = true;
  }
  stopPainting(): void {
    this.painting = false;
  }
  isPainting(): boolean {
    return this.painting;
  }
  setFrameRate(fps: number): void {
    this.frameRate = fps;
  }
  getFrameRate(): number {
    return this.frameRate;
  }
  invalidate(): void {
    this.invalidateCount += 1;
  }
  setWindowOpenHandler(
    handler: (details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse,
  ): void {
    this.windowOpenHandler = handler;
  }
  setWebRTCIPHandlingPolicy(): void {}
}

class MockHeadlessWindow implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  width: number;
  height: number;
  destroyed = false;

  constructor(wc: MockWebContents, options: HeadlessWindowOptions) {
    this.webContents = wc;
    this.width = options.width;
    this.height = options.height;
  }

  setContentSize(width: number, height: number): void {
    this.width = width;
    this.height = height;
  }

  getContentSize(): [number, number] {
    return [this.width, this.height];
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }

  destroy(): void {
    this.destroyed = true;
    this.webContents.destroyed = true;
  }

  close(): void {
    this.destroy();
  }
}

function createHarness() {
  let nextWcId = 1;
  const sessions = new Map<string, MockSession>();
  const windows: MockHeadlessWindow[] = [];

  const sessionFactory: SessionFactory = {
    fromPartition(partition: string): SessionLike {
      let s = sessions.get(partition);
      if (!s) {
        s = new MockSession(partition);
        sessions.set(partition, s);
      }
      return s;
    },
  };

  const createHeadlessWindow = (options: HeadlessWindowOptions): HeadlessBrowserWindowLike => {
    const mockSes = options.webPreferences.session as MockSession;
    const wc = new MockWebContents(nextWcId++, mockSes);
    const win = new MockHeadlessWindow(wc, options);
    windows.push(win);
    return win;
  };

  return { sessionFactory, createHeadlessWindow, sessions, windows };
}

function createSelfSignedPem(commonName: string): { pem: string; sha256: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const derLen = (n: number): Buffer => {
    if (n < 0x80) return Buffer.from([n]);
    const b: number[] = [];
    let rem = n;
    while (rem > 0) {
      b.unshift(rem & 0xff);
      rem >>= 8;
    }
    return Buffer.from([0x80 | b.length, ...b]);
  };
  const wrap = (tag: number, content: Buffer): Buffer =>
    Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
  const seq = (items: Buffer[]) => wrap(0x30, Buffer.concat(items));
  const set = (items: Buffer[]) => wrap(0x31, Buffer.concat(items));
  const int = (bytes: Buffer) => {
    let b = bytes;
    while (b.length > 1 && b[0] === 0 && (b[1]! & 0x80) === 0) b = b.subarray(1);
    if ((b[0]! & 0x80) !== 0) b = Buffer.concat([Buffer.from([0]), b]);
    return wrap(0x02, b);
  };
  const oid = (s: string) => {
    const p = s.split('.').map(Number);
    const out = [p[0]! * 40 + p[1]!];
    for (let i = 2; i < p.length; i += 1) {
      let v = p[i]!;
      const enc = [v & 0x7f];
      v >>>= 7;
      while (v > 0) {
        enc.unshift((v & 0x7f) | 0x80);
        v >>>= 7;
      }
      out.push(...enc);
    }
    return wrap(0x06, Buffer.from(out));
  };
  const utc = (d: Date) => {
    const pad = (n: number) => String(n).padStart(2, '0');
    return wrap(
      0x17,
      Buffer.from(
        `${pad(d.getUTCFullYear() % 100)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`,
        'ascii',
      ),
    );
  };
  const alg = seq([oid('1.2.840.10045.4.3.2')]);
  const name = seq([set([seq([oid('2.5.4.3'), wrap(0x0c, Buffer.from(commonName, 'utf8'))])])]);
  const now = new Date();
  const tbs = seq([
    wrap(0xa0, int(Buffer.from([2]))),
    int(crypto.randomBytes(8)),
    alg,
    name,
    seq([utc(new Date(now.getTime() - 60_000)), utc(new Date(now.getTime() + 86_400_000))]),
    name,
    spki,
  ]);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const der = seq([tbs, alg, wrap(0x03, Buffer.concat([Buffer.from([0]), sig]))]);
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
  const sha256 = new crypto.X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase();
  return { pem, sha256 };
}

async function sendOwnerHttps(opts: {
  port: number;
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  token: string;
  body?: unknown;
}): Promise<{ status: number; json: unknown }> {
  const payload = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
  return await new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        minVersion: 'TLSv1.3',
        rejectUnauthorized: false,
        headers: {
          [OWNER_PROTOCOL_HEADER]: '1',
          Authorization: `Bearer ${opts.token}`,
          ...(payload !== undefined
            ? {
                'Content-Type': 'application/json',
                'Content-Length': String(Buffer.byteLength(payload)),
              }
            : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode ?? 0, json: raw ? JSON.parse(raw) : {} });
        });
      },
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

describe('Fish Runtime v0.3.0 Multi-Tab Support', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.useRealTimers();
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTmpDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-mt-'));
    tempDirs.push(dir);
    return dir;
  }

  it('supports multi-tab open/switch/close, neighbor activation, last-tab replacement at MAX_TOTAL_TABS, window.close(), and resizeSession across all tabs', async () => {
    const harness = createHarness();
    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      maxTabsPerSession: 4,
      maxTotalTabs: 4,
    });

    const managed = await sm.openSession({ url: 'https://example.com/1' });
    expect(managed.tabs).toHaveLength(1);
    const tab1 = managed.tabs[0]!;
    expect(managed.activeTabId).toBe(tab1.tabId);

    // Open tab 2 (activated), tab 3 (background), tab 4 (activated) -> hits MAX_TOTAL_TABS=4
    const res2 = await sm.openTab(managed.sessionId, { url: 'https://example.com/2', activate: true });
    const res3 = await sm.openTab(managed.sessionId, { url: 'https://example.com/3', activate: false });
    const res4 = await sm.openTab(managed.sessionId, { url: 'https://example.com/4', activate: true });
    expect(managed.tabs).toHaveLength(4);
    expect(managed.activeTabId).toBe(res4.tab.tabId);
    expect(res3.activeTabId).toBe(res2.tab.tabId);

    // Tab 5 MUST be rejected with tab_limit_reached
    await expect(
      sm.openTab(managed.sessionId, { url: 'https://example.com/5' }),
    ).rejects.toMatchObject({
      name: 'SessionPoolLimitError',
      details: { reason: 'tab_limit_reached' },
    });

    // resizeSession resizes ALL 4 tabs
    await sm.resizeSession(managed.sessionId, { width: 1024, height: 768 });
    for (const t of managed.tabs) {
      expect(t.window.getContentSize()).toEqual([1024, 768]);
    }

    // Activate middle tab 2, then close it -> activates neighbor at Math.min(1, 2) = index 1 (tab 3)!
    await sm.activateTab(managed.sessionId, res2.tab.tabId);
    expect(managed.activeTabId).toBe(res2.tab.tabId);
    const afterClose2 = await sm.closeTab(managed.sessionId, res2.tab.tabId);
    expect(afterClose2.closedTabId).toBe(res2.tab.tabId);
    expect(afterClose2.activeTabId).toBe(res3.tab.tabId);
    expect(afterClose2.tabs).toHaveLength(3);

    // Page-initiated window.close() (`destroyed` event on tab 4) cleanly closes tab 4
    const tab4Obj = managed.tabs.find((t) => t.tabId === res4.tab.tabId)!;
    (tab4Obj.window.webContents as MockWebContents).emit('destroyed');
    await new Promise((r) => setTimeout(r, 20));
    expect(managed.tabs.map((t) => t.tabId)).toEqual([tab1.tabId, res3.tab.tabId]);

    // Close tab 1 (background), then fill up another session to reach MAX_TOTAL_TABS=4
    await sm.closeTab(managed.sessionId, tab1.tabId);
    expect(managed.tabs).toHaveLength(1);
    const other = await sm.openSession({ url: 'https://example.com/other' });
    await sm.openTab(other.sessionId, { url: 'https://example.com/o2' });
    await sm.openTab(other.sessionId, { url: 'https://example.com/o3' });
    expect(sm.getTotalTabCount()).toBe(4); // AT MAX_TOTAL_TABS CAP!

    // Closing the LAST remaining tab in `managed` MUST still succeed (exempt from MAX_TOTAL_TABS!)
    // and replace it with a fresh about:blank tab!
    const lastTabId = managed.tabs[0]!.tabId;
    const afterLastClose = await sm.closeTab(managed.sessionId, lastTabId);
    expect(afterLastClose.closedTabId).toBe(lastTabId);
    expect(afterLastClose.activeTabId).not.toBe(lastTabId);
    expect(afterLastClose.tabs).toHaveLength(1);
    expect(afterLastClose.tabs[0]!.url).toBe('about:blank');

    await sm.closeAllSessions();
    sm.dispose();
  });

  it('opens popups as in-session tabs sharing partition & secretTainted, respects background-tab disposition, and enforces adblock on popups and browser_tab_new', async () => {
    const tmpDir = makeTmpDir();
    const harness = createHarness();
    const adblockEngine = new FishAdblockEngine({
      policy: { enabled: true, bypassDomains: [], allowMalwareDomains: [], autoRefresh: false },
      useCache: false,
    });
    const config = {
      ...loadFishConfig({ homeDir: tmpDir, env: {}, sensitiveFsOptions: { skipWindowsAcl: true } }),
      agentPort: 0,
      ownerPort: 0,
    };
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      adblockEngine,
      persistRuntimeFiles: false,
      metricsIntervalMs: 0,
    });

    try {
      const managed = await runtime.sessionManager.openSession({
        url: 'https://example.com/home',
        ownerOnly: false,
      });
      const tab1 = managed.tabs[0]!;
      tab1.tabRedactor.markTainted();

      const wc1 = tab1.window.webContents as MockWebContents;

      // 1. Ad popup is blocked by @fish/adblock evaluatePopup
      expect(
        wc1.windowOpenHandler!({
          url: AD_CANARY_URLS[0]!,
          frameName: '_blank',
          features: '',
          disposition: 'new-window',
        }),
      ).toEqual({ action: 'deny' });
      await new Promise((r) => setTimeout(r, 20));
      expect(managed.tabs).toHaveLength(1);

      // 2. Background popup opens in-session WITHOUT changing activeTabId, sharing partition & secretTainted!
      wc1.windowOpenHandler!({
        url: 'https://example.com/bg-popup',
        frameName: '_blank',
        features: '',
        disposition: 'background-tab',
      });
      await new Promise((r) => setTimeout(r, 20));
      expect(managed.tabs).toHaveLength(2);
      expect(managed.activeTabId).toBe(tab1.tabId);
      const bgTab = managed.tabs[1]!;
      expect((bgTab.window.webContents.session as MockSession).partition).toBe(managed.partition);
      expect(bgTab.tabRedactor.isSessionTainted()).toBe(true);

      // 3. Foreground popup activates the new tab
      wc1.windowOpenHandler!({
        url: 'https://example.com/fg-popup',
        frameName: '_blank',
        features: '',
        disposition: 'foreground-tab',
      });
      await new Promise((r) => setTimeout(r, 20));
      expect(managed.tabs).toHaveLength(3);
      expect(managed.activeTabId).toBe(managed.tabs[2]!.tabId);

      // 4. browser_tab_new to a malware URL tears down nascent tab and maps ERR_BLOCKED_BY_CLIENT -> adblock_malware_blocked!
      await expect(
        runtime.agentBackend.invokeTool(
          'browser_tab_new',
          { sessionId: managed.sessionId, url: MALWARE_CANARY_URL },
          {
            agentId: 'test',
            tokenId: 'tok',
            scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
            isRemoteLan: false,
            isAdmin: true,
          },
        ),
      ).rejects.toMatchObject({ code: 'adblock_malware_blocked', httpStatus: 403 });
      expect(managed.tabs).toHaveLength(3);
    } finally {
      await runtime.stop();
    }
  });

  it('enforces monotonic ariaEpoch across A -> B -> A switches and keeps active refs valid on background tab did-navigate', async () => {
    const tmpDir = makeTmpDir();
    const harness = createHarness();
    const config = {
      ...loadFishConfig({ homeDir: tmpDir, env: {}, sensitiveFsOptions: { skipWindowsAcl: true } }),
      agentPort: 0,
      ownerPort: 0,
    };
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      persistRuntimeFiles: false,
      metricsIntervalMs: 0,
    });
    const ctx = {
      agentId: 'agent',
      tokenId: 'tok',
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
      isRemoteLan: false,
      isAdmin: true,
    };

    try {
      const opened = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://example.com/a' },
        ctx,
      );
      const sessionId = opened.session.sessionId;
      const tabAId = opened.session.activeTabId!;

      // Snapshot Tab A
      const snapA = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        { sessionId, interactiveOnly: true, maxChars: 16000, includeIframes: false },
        ctx,
      );

      // Open Tab B in background -> does NOT invalidate Tab A's epoch!
      const tabBRes = await runtime.agentBackend.invokeTool(
        'browser_tab_new',
        { sessionId, url: 'https://example.com/b', activate: false },
        ctx,
      );
      const tabBId = tabBRes.tab.tabId;
      expect(tabBRes.activeTabId).toBe(tabAId);

      // Background Tab B navigates -> MUST NOT invalidate Tab A's epoch or refs!
      const managed = runtime.sessionManager.getSession(sessionId)!;
      const tabBWc = managed.tabs.find((t) => t.tabId === tabBId)!.window.webContents as MockWebContents;
      await tabBWc.loadURL('https://example.com/b-updated');
      expect(managed.ariaEpoch).toBe(snapA.ariaEpoch);

      // Click @e1 on Tab A STILL succeeds!
      const clickOk = await runtime.agentBackend.invokeTool(
        'browser_click',
        { sessionId, ref: '@e1', button: 'left', clickCount: 1 },
        ctx,
      );
      expect(clickOk.ariaEpoch).toBe(snapA.ariaEpoch);

      // Switch A -> B -> A; stale @e1 from Tab A MUST fail with stale_ref even when epoch is omitted!
      const swB = await runtime.agentBackend.invokeTool(
        'browser_tab_switch',
        { sessionId, tabId: tabBId },
        ctx,
      );
      expect(swB.ariaEpoch).toBeGreaterThan(snapA.ariaEpoch);

      const swA = await runtime.agentBackend.invokeTool(
        'browser_tab_switch',
        { sessionId, tabId: tabAId },
        ctx,
      );
      expect(swA.ariaEpoch).toBeGreaterThan(swB.ariaEpoch);

      await expect(
        runtime.agentBackend.invokeTool(
          'browser_click',
          { sessionId, ref: '@e1', button: 'left', clickCount: 1 },
          ctx,
        ),
      ).rejects.toMatchObject({ code: 'stale_ref' });
    } finally {
      await runtime.stop();
    }
  });

  it('executes browser_fill_secret cleanly with single-acquire non-preemptible lock and blocks concurrent tab switches with keeper_fill_active', async () => {
    const tmpDir = makeTmpDir();
    const harness = createHarness();

    let releaseRedeem!: () => void;
    const redeemStarted = new Promise<void>((resolve) => {
      releaseRedeem = resolve;
    });
    let allowRedeemFinish!: () => void;
    const waitRedeemFinish = new Promise<void>((resolve) => {
      allowRedeemFinish = resolve;
    });

    const keeperClient = new KeeperConsumerClient();
    keeperClient.setCredentials('fish', 'consumer-secret-test');
    vi.spyOn(keeperClient, 'redeem').mockImplementation(async () => {
      releaseRedeem();
      await waitRedeemFinish;
      return {
        origin: 'https://login.example.com',
        vaultId: 'vault_test',
        entryId: 'entry_test',
        field: 'password',
        value: Buffer.from('SuperSecretMultiTabPwd!99', 'utf8'),
      };
    });

    const config = {
      ...loadFishConfig({ homeDir: tmpDir, env: {}, sensitiveFsOptions: { skipWindowsAcl: true } }),
      agentPort: 0,
      ownerPort: 0,
    };
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      keeperClient,
      persistRuntimeFiles: false,
      metricsIntervalMs: 0,
    });
    const ctx = {
      agentId: 'agent',
      tokenId: 'tok',
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
      isRemoteLan: false,
      isAdmin: true,
    };

    try {
      const opened = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://login.example.com/login' },
        ctx,
      );
      const sessionId = opened.session.sessionId;
      const tab1Id = opened.session.activeTabId!;

      const tab2Res = await runtime.agentBackend.invokeTool(
        'browser_tab_new',
        { sessionId, url: 'https://login.example.com/settings', activate: false },
        ctx,
      );
      const tab2Id = tab2Res.tab.tabId;

      const snap = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        { sessionId, interactiveOnly: true, maxChars: 16000, includeIframes: false },
        ctx,
      );

      // Start non-preemptible browser_fill_secret on Tab 1 (@e2 is password input backendNodeId=42)
      const fillPromise = runtime.agentBackend.invokeTool(
        'browser_fill_secret',
        {
          sessionId,
          ref: '@e2',
          secretRef: `kpref_${'a'.repeat(64)}`,
          epoch: snap.ariaEpoch,
          clear: true,
          expectedField: 'password',
        },
        ctx,
      );

      await redeemStarted;

      // While keeper_fill is active, concurrent browser_tab_switch and browser_tab_close MUST reject with keeper_fill_active!
      await expect(
        runtime.agentBackend.invokeTool('browser_tab_switch', { sessionId, tabId: tab2Id }, ctx),
      ).rejects.toMatchObject({ code: 'keeper_fill_active' });
      await expect(
        runtime.agentBackend.invokeTool('browser_tab_close', { sessionId, tabId: tab2Id }, ctx),
      ).rejects.toMatchObject({ code: 'keeper_fill_active' });

      allowRedeemFinish();
      const fillResult = await fillPromise;
      expect(fillResult.filled).toBe(true);
      expect(fillResult.secretTainted).toBe(true);

      // Verify per-tab taintedNodeIds isolation: node 42 is tainted in Tab 1 ONLY, while sessionTainted is true on Tab 2!
      const managed = runtime.sessionManager.getSession(sessionId)!;
      const tab1 = managed.tabs.find((t) => t.tabId === tab1Id)!;
      const tab2 = managed.tabs.find((t) => t.tabId === tab2Id)!;
      expect(tab1.tabRedactor.isTaintedNode(42)).toBe(true);
      expect(tab2.tabRedactor.isTaintedNode(42)).toBe(false);
      expect(tab2.tabRedactor.isSessionTainted()).toBe(true);
    } finally {
      await runtime.stop();
    }
  });

  it('rebinds ScreencastManager.switchActiveTarget safely (cancels pendingAckTimer, calls invalidate, guards captureImmediateFrame generation)', async () => {
    vi.useFakeTimers();
    const harness = createHarness();
    const ses = harness.sessionFactory.fromPartition('fish-sc', { cache: false }) as MockSession;
    const wc1 = new MockWebContents(101, ses);
    const wc2 = new MockWebContents(102, ses);
    wc1.debugger.attach();
    wc2.debugger.attach();

    const frames: Array<{ sessionId: string; immediate: boolean }> = [];
    const sc = new ScreencastManager({
      onFrame: (p) => frames.push({ sessionId: p.sessionId, immediate: p.immediateCapture }),
    });

    let resolveSlowCapture!: (val: { data: string }) => void;
    wc1.debugger.commandHandler = (method) => {
      if (method === 'Page.captureScreenshot') {
        return new Promise((resolve) => {
          resolveSlowCapture = resolve;
        });
      }
      return {};
    };

    const cdp1 = {
      send: <T = Record<string, unknown>>(m: string, p?: Record<string, unknown>) =>
        wc1.debugger.sendCommand<T>(m, p),
      on: (ev: string, fn: (p: Record<string, unknown>) => void) => {
        wc1.debugger.on(`cdp:${ev}`, fn);
      },
      off: (ev: string, fn: (p: Record<string, unknown>) => void) => {
        wc1.debugger.off(`cdp:${ev}`, fn);
      },
    };
    const cdp2 = {
      send: <T = Record<string, unknown>>(m: string, p?: Record<string, unknown>) =>
        wc2.debugger.sendCommand<T>(m, p),
      on: (ev: string, fn: (p: Record<string, unknown>) => void) => {
        wc2.debugger.on(`cdp:${ev}`, fn);
      },
      off: (ev: string, fn: (p: Record<string, unknown>) => void) => {
        wc2.debugger.off(`cdp:${ev}`, fn);
      },
    };

    sc.registerSession('sess_sc', cdp1, { webContents: wc1, initialTier: 'takeover' });
    await vi.advanceTimersByTimeAsync(0);

    // Emit frame on cdp1 -> arms pendingAckTimer for frameSessionId=77
    wc1.debugger.emit('cdp:Page.screencastFrame', {
      data: Buffer.from([0xff, 0xd8, 0x01]).toString('base64'),
      sessionId: 77,
    });

    // Start slow captureImmediateFrame on wc1 before switching
    const staleCapturePromise = sc.captureImmediateFrame('sess_sc');

    // Switch active target to wc2
    await sc.switchActiveTarget('sess_sc', cdp2, wc2);

    // Advance timers past old ackDelayMs -> old frameSessionId=77 ACK MUST NEVER hit cdp2!
    await vi.advanceTimersByTimeAsync(200);
    expect(
      wc2.debugger.commands.some(
        (c) => c.method === 'Page.screencastFrameAck' && c.params.sessionId === 77,
      ),
    ).toBe(false);

    // Old wc1 was idled, new wc2 started painting + invalidate() called!
    expect(wc1.isPainting()).toBe(false);
    expect(wc1.getFrameRate()).toBe(1);
    expect(wc2.isPainting()).toBe(true);
    expect(wc2.invalidateCount).toBeGreaterThanOrEqual(1);

    // Resolve the stale captureImmediateFrame from wc1 -> MUST be discarded (returns null) and MUST NOT idle wc2!
    resolveSlowCapture({ data: Buffer.from([0xff, 0xd8, 0x02]).toString('base64') });
    expect(await staleCapturePromise).toBeNull();
    expect(wc2.isPainting()).toBe(true);

    sc.dispose();
  });

  it('supports Owner WS tab.new/tab.switch/tab.close in strict FIFO order with input.navigate, Owner HTTP tab/navigate routes, and TLS tabId purge', async () => {
    const tmpDir = makeTmpDir();
    const harness = createHarness();
    const config = {
      ...loadFishConfig({ homeDir: tmpDir, env: {}, sensitiveFsOptions: { skipWindowsAcl: true } }),
      agentPort: 0,
      ownerPort: 0,
    };
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      persistRuntimeFiles: false,
      metricsIntervalMs: 0,
    });
    const started = await runtime.start();
    const ownerPort = started.ownerAddress.port;
    const ownerToken = started.localOwnerToken!;

    try {
      // 1. Verify /api/v1/owner/info advertises tabs.v1, pointer.v1, and version 0.3.4
      const infoRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'GET',
        path: '/api/v1/owner/info',
        token: ownerToken,
      });
      expect(infoRes.status).toBe(200);
      expect((infoRes.json as { capabilities: string[]; fishVersion: string }).capabilities).toContain(
        'tabs.v1',
      );
      expect((infoRes.json as { capabilities: string[]; fishVersion: string }).capabilities).toContain(
        'pointer.v1',
      );
      expect((infoRes.json as { fishVersion: string }).fishVersion).toBe('0.3.4');

      // 2. Create session via Owner HTTP
      const createRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: '/api/v1/owner/sessions',
        token: ownerToken,
        body: { url: 'https://example.com/start' },
      });
      expect(createRes.status).toBe(201);
      const sessionId = (createRes.json as { session: { sessionId: string } }).session.sessionId;

      // 3. Owner HTTP GET/POST/activate/navigate/DELETE tab routes (including while paused!)
      const pauseRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: `/api/v1/owner/sessions/${sessionId}/pause`,
        token: ownerToken,
        body: { reason: 'owner check' },
      });
      expect(pauseRes.status).toBe(200);

      const postTabRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: `/api/v1/owner/sessions/${sessionId}/tabs`,
        token: ownerToken,
        body: { url: 'https://example.com/tab2', activate: true },
      });
      expect(postTabRes.status).toBe(201);
      const tab2Id = (postTabRes.json as { tab: { tabId: string } }).tab.tabId;

      const listTabsRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'GET',
        path: `/api/v1/owner/sessions/${sessionId}/tabs`,
        token: ownerToken,
      });
      expect(listTabsRes.status).toBe(200);
      expect((listTabsRes.json as { tabs: unknown[] }).tabs).toHaveLength(2);

      const navRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: `/api/v1/owner/sessions/${sessionId}/navigate`,
        token: ownerToken,
        body: { action: 'goto', url: 'https://example.com/tab2-nav' },
      });
      expect(navRes.status).toBe(200);
      expect((navRes.json as { session: { url: string } }).session.url).toBe(
        'https://example.com/tab2-nav',
      );

      // Test TLS approval tabId propagation + tab-close TLS purge
      const managed = runtime.sessionManager.getSession(sessionId)!;
      const tab2Obj = managed.tabs.find((t) => t.tabId === tab2Id)!;
      const ses = managed.session as MockSession;
      ses.resolvedHosts.set('192.168.50.10', ['192.168.50.10']);
      const selfSigned = createSelfSignedPem('192.168.50.10');
      const tlsResolvedSpy = vi.spyOn(runtime.wsHub, 'broadcastTlsResolved');
      const origPurgeCheck = () => runtime.pinStore.listPendingApprovals();

      await new Promise<void>((resolve) => {
        (tab2Obj.window.webContents as MockWebContents).emit(
          'certificate-error',
          { preventDefault() {} },
          'https://192.168.50.10/admin',
          'ERR_CERT_AUTHORITY_INVALID',
          { data: selfSigned.pem },
          () => resolve(),
          true,
        );
      });
      const pendingBeforeClose = origPurgeCheck();
      expect(pendingBeforeClose).toHaveLength(1);
      expect(pendingBeforeClose[0]!.tabId).toBe(tab2Id);

      // Duplicate certificate-error on the same tab/origin/cert does NOT create a second approval
      await new Promise<void>((resolve) => {
        (tab2Obj.window.webContents as MockWebContents).emit(
          'certificate-error',
          { preventDefault() {} },
          'https://192.168.50.10/admin',
          'ERR_CERT_AUTHORITY_INVALID',
          { data: selfSigned.pem },
          () => resolve(),
          true,
        );
      });
      expect(origPurgeCheck()).toHaveLength(1);

      // Closing tab2 purges its pending TLS approval cleanly and broadcasts tls.resolved { approved: false }
      const delTabRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'DELETE',
        path: `/api/v1/owner/sessions/${sessionId}/tabs/${tab2Id}`,
        token: ownerToken,
      });
      expect(delTabRes.status).toBe(200);
      expect(runtime.pinStore.listPendingApprovals()).toHaveLength(0);
      expect(tlsResolvedSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          approvalId: pendingBeforeClose[0]!.approvalId,
          sessionId,
          approved: false,
        }),
      );
      tlsResolvedSpy.mockRestore();

      // Resume before WS takeover
      await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: `/api/v1/owner/sessions/${sessionId}/resume`,
        token: ownerToken,
      });

      // 4. Connect Owner WebSocket, acquire takeover, send `tab.new` followed immediately by `input.navigate`
      const ws = new WebSocket(`wss://127.0.0.1:${ownerPort}/ws/v1/owner`, OWNER_WS_SUBPROTOCOL, {
        headers: { Authorization: `Bearer ${ownerToken}` },
        rejectUnauthorized: false,
      });
      const received: OwnerWsServerMessage[] = [];
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      ws.on('message', (data, isBinary) => {
        if (!isBinary) {
          received.push(JSON.parse(data.toString('utf8')) as OwnerWsServerMessage);
        }
      });

      const waitForMsg = async <T extends OwnerWsServerMessage['type']>(
        type: T,
        predicate?: (m: Extract<OwnerWsServerMessage, { type: T }>) => boolean,
      ): Promise<Extract<OwnerWsServerMessage, { type: T }>> => {
        for (let i = 0; i < 60; i += 1) {
          const hit = received.find(
            (m): m is Extract<OwnerWsServerMessage, { type: T }> =>
              m.type === type && (!predicate || predicate(m as Extract<OwnerWsServerMessage, { type: T }>)),
          );
          if (hit) return hit;
          await new Promise((r) => setTimeout(r, 20));
        }
        throw new Error(`Timed out waiting for WS message ${type}`);
      };

      ws.send(
        JSON.stringify({
          type: 'hello',
          clientId: 'cli-ws-mt',
          clientName: 'MultiTab Test',
          clientVersion: '0.3.0',
          protocolMajor: 1,
          protocolMinor: 1,
          capabilities: ['tabs.v1'],
        }),
      );
      const welcome = await waitForMsg('welcome');
      expect(welcome.capabilities).toContain('tabs.v1');

      ws.send(
        JSON.stringify({
          type: 'takeover.acquire',
          sessionId,
          takeoverId: 'takeover-id-multitab-123456',
        }),
      );
      const acquired = await waitForMsg('takeover.acquired');

      // Send a held keydown on Tab 1, then send `tab.new` immediately followed by `input.navigate`!
      const tab1Obj = managed.tabs[0]!;
      ws.send(
        JSON.stringify({
          type: 'input.key',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          action: 'keyDown',
          key: 'Shift',
          code: 'ShiftLeft',
          modifiers: 8,
        }),
      );
      ws.send(
        JSON.stringify({
          type: 'tab.new',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          url: 'about:blank',
          activate: true,
        }),
      );
      ws.send(
        JSON.stringify({
          type: 'input.navigate',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          action: 'goto',
          url: 'https://example.com/fifo-target',
        }),
      );

      // Wait until the new tab navigates to https://example.com/fifo-target
      const updated = await waitForMsg(
        'session.updated',
        (m) => m.session.tabs?.length === 2 && m.session.url === 'https://example.com/fifo-target',
      );
      const newTabId = updated.session.activeTabId!;
      expect(newTabId).not.toBe(tab1Obj.tabId);
      // Old tab stayed at its original URL (strict FIFO: input.navigate ran AFTER tab.new!)
      expect(tab1Obj.window.webContents.getURL()).toBe('https://example.com/start');
      // Shift keyUp was released on Tab 1 during onActiveTabChanged!
      const tab1KeyUps = (tab1Obj.window.webContents as MockWebContents).debugger.commands.filter(
        (c) => c.method === 'Input.dispatchKeyEvent' && c.params.type === 'keyUp',
      );
      expect(tab1KeyUps.length).toBeGreaterThanOrEqual(1);

      // Stale controlEpoch on WS `tab.switch` returns v1.0 error code `forbidden`
      ws.send(
        JSON.stringify({
          type: 'tab.switch',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch + 99,
          tabId: tab1Obj.tabId,
        }),
      );
      const errMsg = await waitForMsg('error', (m) => m.requestType === 'tab.switch');
      expect(errMsg.code).toBe('forbidden');
      expect(errMsg.details).toMatchObject({ reason: 'stale_epoch' });

      // Valid WS `tab.switch` and `tab.close`
      ws.send(
        JSON.stringify({
          type: 'tab.switch',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          tabId: tab1Obj.tabId,
        }),
      );
      await waitForMsg('session.updated', (m) => m.session.activeTabId === tab1Obj.tabId);

      ws.send(
        JSON.stringify({
          type: 'tab.close',
          sessionId,
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          tabId: newTabId,
        }),
      );
      await waitForMsg('session.updated', (m) => m.session.tabs?.length === 1);

      ws.close();
    } finally {
      await runtime.stop();
    }
  });

  it('enforces popup PNA/LAN isolation, invalid-URL slot accounting, needs_human preservation/clearing, TLS verifyProc dedup, and discrete queue cancellation', async () => {
    const tmpDir = makeTmpDir();
    const harness = createHarness();
    const activities: Array<{ kind: string; summary: string; meta?: Record<string, unknown> }> = [];
    const pinStore = new LanTlsPinStore();
    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      pinStore,
      onActivityEvent: (ev) =>
        activities.push({ kind: ev.kind, summary: ev.summary, meta: ev.details }),
    });

    try {
      // 1. Public-origin popup to private/LAN URL blocked synchronously (public_to_private_pna)
      const pubSession = await sm.openSession({
        url: 'https://public.example.com/page',
        allowLanTargets: true,
      });
      const managedPub = sm.getSession(pubSession.sessionId)!;
      const wcPub = managedPub.tabs[0]!.window.webContents as MockWebContents;
      const pnaResult = wcPub.windowOpenHandler!({
        url: 'https://192.168.1.1/cgi-bin/reboot',
        frameName: '_blank',
        features: '',
        disposition: 'foreground-tab',
      });
      expect(pnaResult).toEqual({ action: 'deny' });
      await new Promise((r) => setTimeout(r, 15));
      expect(managedPub.tabs).toHaveLength(1);
      expect(
        activities.some(
          (a) => a.kind === 'security_block' && a.meta?.reason === 'public_to_private_pna',
        ),
      ).toBe(true);

      // 2. Non-LAN session blocks private/LAN popup synchronously without transient tab spawn
      const noLanSession = await sm.openSession({
        url: 'https://public.example.com/start',
        allowLanTargets: false,
      });
      const managedNoLan = sm.getSession(noLanSession.sessionId)!;
      const wcNoLan = managedNoLan.tabs[0]!.window.webContents as MockWebContents;
      const lanDenied = wcNoLan.windowOpenHandler!({
        url: 'http://127.0.0.1:8080/internal',
        frameName: '_blank',
        features: '',
        disposition: 'foreground-tab',
      });
      expect(lanDenied).toEqual({ action: 'deny' });
      await new Promise((r) => setTimeout(r, 15));
      expect(managedNoLan.tabs).toHaveLength(1);
      expect(
        activities.some(
          (a) => a.kind === 'security_block' && a.meta?.reason === 'lan_target_denied',
        ),
      ).toBe(true);

      // 3. openTab with disallowed URL scheme must NOT decrement concurrent pendingTabOpens
      managedPub.pendingTabOpens = 1;
      await expect(
        sm.openTab(pubSession.sessionId, { url: 'javascript:alert(1)' }),
      ).rejects.toThrow(/Disallowed navigation URL scheme/i);
      expect(managedPub.pendingTabOpens).toBe(1);
      managedPub.pendingTabOpens = 0;

      // 4. verifyProc + certificate-error dedup & tabId backfill (no duplicate pending TLS approvals)
      const tab1Id = managedPub.tabs[0]!.tabId;
      const sesPub = managedPub.session as MockSession;
      sesPub.resolvedHosts.set('192.168.50.22', ['192.168.50.22']);
      const selfSigned = createSelfSignedPem('192.168.50.22');
      // Register an uncorrelated pending approval (tabId: undefined) as verifyProc would when uncorrelated
      const firstApproval = pinStore.registerPendingApproval({
        approvalId: 'tls_uncorrelated_001',
        sessionId: pubSession.sessionId,
        origin: 'https://192.168.50.22',
        url: 'https://192.168.50.22/panel',
        resolvedPrivateIp: '192.168.50.22',
        leafSha256: selfSigned.sha256,
        subject: 'CN=192.168.50.22',
        issuer: 'CN=192.168.50.22',
        validFrom: '2026-01-01T00:00:00Z',
        validTo: '2027-01-01T00:00:00Z',
        errorCode: -202,
        errorDescription: 'ERR_CERT_AUTHORITY_INVALID',
        isSelfSigned: true,
        sanList: ['IP:192.168.50.22'],
        requestedAt: new Date().toISOString(),
      });
      await new Promise<void>((resolve) => {
        wcPub.emit(
          'certificate-error',
          { preventDefault() {} },
          'https://192.168.50.22/panel',
          'ERR_CERT_AUTHORITY_INVALID',
          { data: selfSigned.pem },
          () => resolve(),
          true,
        );
      });
      const approvalsAfterCertErr = pinStore.listPendingApprovals();
      expect(approvalsAfterCertErr).toHaveLength(1);
      expect(approvalsAfterCertErr[0]!.approvalId).toBe(firstApproval.approvalId);
      expect(approvalsAfterCertErr[0]!.tabId).toBe(tab1Id);

      // 5. clearInputBuckets settles queued handleTabAction promises with forbidden/lease_not_held
      const takeoverMgr = new OwnerTakeoverManager({ sessionManager: sm });
      const acquired = await takeoverMgr.acquire({
        sessionId: pubSession.sessionId,
        clientId: 'client_1',
        clientName: 'Fishtank',
        takeoverId: 'tk_cancel_test_0123456789',
      });
      // Block discreteQueue with a slow tab.new (simulate by holding tabMutex)
      let releaseMutex!: () => void;
      const mutexBlocker = managedPub.tabMutex.runExclusive(
        () => new Promise<void>((resolve) => { releaseMutex = resolve; }),
      );
      // First tab action starts running and blocks on tabMutex; second stays queued in discreteQueue
      const firstAction = takeoverMgr
        .handleTabAction({
          sessionId: pubSession.sessionId,
          clientId: 'client_1',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          action: { kind: 'new', url: 'about:blank' },
        })
        .catch(() => undefined);
      const secondAction = takeoverMgr.handleTabAction({
        sessionId: pubSession.sessionId,
        clientId: 'client_1',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        action: { kind: 'new', url: 'about:blank' },
      });
      // Release takeover while secondAction is still sitting in discreteQueue
      const releasePromise = takeoverMgr.release({
        sessionId: pubSession.sessionId,
        clientId: 'client_1',
        leaseId: acquired.leaseId,
      });
      // Second queued action MUST reject cleanly (not hang forever!)
      await expect(secondAction).rejects.toThrow(/Takeover ended before queued tab action/i);
      releaseMutex();
      await Promise.all([mutexBlocker, firstAction, releasePromise]);
      takeoverMgr.dispose();
    } finally {
      await sm.closeAllSessions();
    }

    // 6. Agent browser_tab_close clears needsHumanReason even when createStateTrackingLock sets state='working',
    //    and non-closing agent tools preserve needs_human when another tab still has a pending prompt.
    const runtimeHarness = createHarness();
    const config = {
      ...loadFishConfig({ homeDir: tmpDir, env: {}, sensitiveFsOptions: { skipWindowsAcl: true } }),
      agentPort: 0,
      ownerPort: 0,
    };
    const runtime = createFishRuntime({
      config,
      sessionFactory: runtimeHarness.sessionFactory,
      createHeadlessWindow: runtimeHarness.createHeadlessWindow,
      persistRuntimeFiles: false,
      metricsIntervalMs: 0,
    });
    const started = await runtime.start();
    try {
      const ownerToken = started.localOwnerToken!;
      const agentToken = runtime.agentTokenStore.issueToken({
        agentId: 'agent-nh',
        label: 'agent-nh',
        scopes: { allowLanTargets: true },
      }).token;
      const agentPort = started.agentAddress.port;
      const ownerPort = started.ownerAddress.port;

      const sendAgentTool = async (tool: string, body: Record<string, unknown>) => {
        const res = await fetch(`http://127.0.0.1:${agentPort}/api/v1/tools/${tool}`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${agentToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(body),
        });
        return { status: res.status, json: await res.json() };
      };

      const openRes = await sendAgentTool('browser_open', { url: 'https://example.com/t1' });
      expect(openRes.status).toBe(200);
      const sessionId = (openRes.json as { result: { session: { sessionId: string } } }).result
        .session.sessionId;
      const tab2Res = await sendAgentTool('browser_tab_new', {
        sessionId,
        url: 'https://example.com/t2',
      });
      expect(tab2Res.status).toBe(200);
      const tab2Id = (tab2Res.json as { result: { tab: { tabId: string } } }).result.tab.tabId;
      const managed = runtime.sessionManager.getSession(sessionId)!;
      const tab1Id = managed.tabs[0]!.tabId;
      const tab2Obj = managed.tabs.find((t) => t.tabId === tab2Id)!;

      // Trigger tls_pin needs_human on tab2
      const ses = managed.session as MockSession;
      ses.resolvedHosts.set('192.168.50.33', ['192.168.50.33']);
      const cert = createSelfSignedPem('192.168.50.33');
      await new Promise<void>((resolve) => {
        (tab2Obj.window.webContents as MockWebContents).emit(
          'certificate-error',
          { preventDefault() {} },
          'https://192.168.50.33/login',
          'ERR_CERT_AUTHORITY_INVALID',
          { data: cert.pem },
          () => resolve(),
          true,
        );
      });
      expect(managed.state).toBe('needs_human');
      expect(managed.needsHumanReason).toBe('tls_pin');

      // Switching to tab1 preserves needs_human because tab2 still has an unresolved TLS prompt
      const swRes = await sendAgentTool('browser_tab_switch', { sessionId, tabId: tab1Id });
      expect(swRes.status).toBe(200);
      expect(managed.state).toBe('needs_human');
      expect(managed.needsHumanReason).toBe('tls_pin');

      // While session is in needs_human from tab2, opening a 3rd tab to a malware-blocked URL via Owner HTTP
      // must NOT be kept alive by tab2's needs_human state — it must tear down and return an error!
      const blockedTabRes = await sendOwnerHttps({
        port: ownerPort,
        method: 'POST',
        path: `/api/v1/owner/sessions/${sessionId}/tabs`,
        token: ownerToken,
        body: { url: MALWARE_CANARY_URL, activate: true },
      });
      expect(blockedTabRes.status).toBeGreaterThanOrEqual(400);
      expect(managed.tabs).toHaveLength(2);

      // Closing tab2 via Agent browser_tab_close clears BOTH needsHumanReason and needs_human state!
      const closeRes = await sendAgentTool('browser_tab_close', { sessionId, tabId: tab2Id });
      expect(closeRes.status).toBe(200);
      expect(managed.state).toBe('idle');
      expect(managed.needsHumanReason).toBeNull();
      expect(managed.needsHumanMessage).toBeNull();
    } finally {
      await runtime.stop();
    }
  });
});
