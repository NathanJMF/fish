import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  KeeperConsumerClient,
  KeeperConsumerError,
  scrubKeeperStatusMessage,
  tryAutoPairWithKeeper,
  type KeeperAutoPairResult,
} from '@fish/keeper-bridge';
import {
  DEFAULT_KEEPER_AUTO_PAIR_BACKOFF_MS,
  createFishRuntime,
  loadFishConfig,
  type FishRuntimeController,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type ResolvedHost,
  type SessionFactory,
  type SessionLike,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
} from '../index.js';

// ============================================================================
// Deterministic Headless Electron Mock Harness
// ============================================================================

class MockDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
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
    if (this.commandHandler) {
      return (await this.commandHandler(method, commandParams, sessionId)) as T;
    }
    return {} as T;
  }
}

class MockSession extends EventEmitter implements SessionLike {
  readonly webRequest = {
    onBeforeRequest: () => undefined,
    onResponseStarted: () => undefined,
  };
  setCertificateVerifyProc(): void {}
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
  title = 'Example Login';
  painting = false;
  frameRate = 1;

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
  }
  stop(): void {}
  focus(): void {}
  close(): void {
    this.destroyed = true;
    this.emit('destroyed');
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
  setWindowOpenHandler(): void {}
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
    this.webContents.close();
  }
  close(): void {
    this.destroy();
  }
}

function createHarness() {
  let nextId = 1;
  const windows: MockHeadlessWindow[] = [];

  const sessionFactory: SessionFactory = {
    fromPartition: () => new MockSession(),
  };

  const createHeadlessWindow = (options: HeadlessWindowOptions): MockHeadlessWindow => {
    const wc = new MockWebContents(nextId++, options.webPreferences.session as MockSession);
    const win = new MockHeadlessWindow(wc, options);
    windows.push(win);
    return win;
  };

  return { sessionFactory, createHeadlessWindow, windows };
}

function makeTestPipePath(label: string): string {
  const id = `${label}-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\fish-test-${id}`;
  }
  return path.join(os.tmpdir(), `fish-test-${id}.sock`);
}

function makeSecretRef(seed: string): string {
  return `kpref_${crypto.createHash('sha256').update(seed).digest('hex')}`;
}

async function flushMicrotasks(turns = 6): Promise<void> {
  for (let i = 0; i < turns; i += 1) {
    await Promise.resolve();
  }
}

function setupPasswordLoginCdp(wc: MockWebContents, pageUrl = 'https://app.example.com/login') {
  const origin = new URL(pageUrl).origin;
  wc.url = pageUrl;
  const insertedTexts: string[] = [];

  wc.debugger.commandHandler = async (method: string, params: Record<string, unknown>) => {
    switch (method) {
      case 'Page.getFrameTree':
        return {
          frameTree: {
            frame: {
              id: 'frame-main',
              loaderId: 'loader-1',
              url: pageUrl,
              securityOrigin: origin,
            },
          },
        };
      case 'Accessibility.getFullAXTree':
        return {
          nodes: [
            {
              nodeId: 'ax-root',
              role: { type: 'role', value: 'RootWebArea' },
              name: { type: 'computedString', value: 'Example Login' },
              backendDOMNodeId: 1,
              childIds: ['ax-pass'],
            },
            {
              nodeId: 'ax-pass',
              role: { type: 'role', value: 'textbox' },
              name: { type: 'computedString', value: 'Password' },
              backendDOMNodeId: 42,
              properties: [{ name: 'focused', value: { type: 'boolean', value: true } }],
              childIds: [],
            },
          ],
        };
      case 'DOM.describeNode':
        if (params.backendNodeId === 42) {
          return {
            node: {
              nodeId: 100,
              backendNodeId: 42,
              nodeType: 1,
              nodeName: 'INPUT',
              localName: 'input',
              frameId: 'frame-main',
              attributes: ['type', 'password', 'id', 'login-password'],
            },
          };
        }
        return {};
      case 'DOM.getDocument':
        return { root: { nodeId: 1, backendNodeId: 1, nodeType: 9, children: [] } };
      case 'DOM.setAttributeValue':
      case 'DOM.focus':
      case 'Input.dispatchKeyEvent':
        return {};
      case 'CSS.createStyleSheet':
        return { styleSheetId: 'sheet-1' };
      case 'CSS.setStyleSheetText':
        return {};
      case 'Input.insertText':
        insertedTexts.push(String(params.text ?? ''));
        return {};
      default:
        return {};
    }
  };

  return { insertedTexts };
}

async function startMockConsumerPipeServer(options: {
  pipePath: string;
  validSecret: () => string;
  secrets: Map<string, { origin: string; value: string }>;
}): Promise<{ server: net.Server; redeemCalls: number; close: () => Promise<void> }> {
  let redeemCalls = 0;
  const state = {
    get redeemCalls() {
      return redeemCalls;
    },
  };

  const server = net.createServer((socket) => {
    let buf = '';
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      redeemCalls += 1;

      try {
        const req = JSON.parse(line) as Record<string, unknown>;
        if (req.consumer_secret !== options.validSecret()) {
          socket.end(
            `${JSON.stringify({
              ok: false,
              error_code: 'unauthorized',
              message: 'Consumer secret is stale or invalid after Keeper restart',
            })}\n`,
          );
          return;
        }
        const entry = options.secrets.get(String(req.secret_ref ?? ''));
        if (!entry) {
          socket.end(
            `${JSON.stringify({
              ok: false,
              error_code: 'not_found',
              message: 'Secret ref not found',
            })}\n`,
          );
          return;
        }
        socket.end(
          `${JSON.stringify({
            ok: true,
            consumer_id: req.consumer_id,
            origin: entry.origin,
            vault_id: '11111111-1111-4111-8111-111111111111',
            entry_id: '22222222-2222-4222-8222-222222222222',
            field: 'password',
            value_b64: Buffer.from(entry.value, 'utf8').toString('base64'),
          })}\n`,
        );
      } catch {
        socket.end(
          `${JSON.stringify({
            ok: false,
            error_code: 'invalid_request',
            message: 'Malformed request',
          })}\n`,
        );
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.pipePath, () => resolve());
  });

  return {
    server,
    get redeemCalls() {
      return state.redeemCalls;
    },
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (process.platform !== 'win32') {
        try {
          fs.unlinkSync(options.pipePath);
        } catch {
          // Ignore already removed socket file.
        }
      }
    },
  };
}

describe('Keeper Auto-Pair Backoff Retry, Lazy Recovery & Status Scrubbing', () => {
  const runtimesToStop: FishRuntimeController[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    vi.useRealTimers();
    while (runtimesToStop.length > 0) {
      const rt = runtimesToStop.pop()!;
      await rt.stop().catch(() => undefined);
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function createIsolatedRuntime(
    overrides: Partial<Parameters<typeof createFishRuntime>[0]> = {},
  ): { runtime: FishRuntimeController; harness: ReturnType<typeof createHarness> } {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-autopair-test-'));
    tempDirs.push(tmpDir);
    const harness = createHarness();
    const config = loadFishConfig({
      env: {
        FISH_DIR: tmpDir,
        FISH_NODE_ID: 'fish-test-autopair',
        FISH_NODE_NAME: 'Fish Test AutoPair',
      },
    });
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      argv: ['node', 'fish'],
      persistRuntimeFiles: false,
      ...overrides,
    });
    runtimesToStop.push(runtime);
    return { runtime, harness };
  }

  it('backs off deterministically (5s -> 15s -> 30s -> 60s -> 60s cap) on cold-boot ENOENT and stops retrying upon pairing', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-18T12:00:00.000Z'));

    expect(DEFAULT_KEEPER_AUTO_PAIR_BACKOFF_MS).toEqual([5_000, 15_000, 30_000, 60_000]);

    let attemptCount = 0;
    const attemptTimestamps: number[] = [];
    const onPaired = vi.fn();

    const keeperAutoPairFn = vi.fn(async (): Promise<KeeperAutoPairResult> => {
      attemptCount += 1;
      attemptTimestamps.push(Date.now());
      if (attemptCount <= 5) {
        return {
          ok: false,
          code: 'ENOENT',
          reason: 'Keeper broker pipe unavailable (ENOENT)',
        };
      }
      return {
        ok: true,
        consumerId: 'fish',
        consumerSecret: 'ephemeral-ram-secret-12345678',
        scope: 'autonomous_only',
      };
    });

    const { runtime } = createIsolatedRuntime({
      keeperAutoPairFn,
      now: () => Date.now(),
    });

    runtime.startKeeperAutoPairLoop({ onPaired });
    await flushMicrotasks();

    // Attempt 1 (immediate t=0) failed with ENOENT
    expect(attemptCount).toBe(1);
    expect(runtime.keeperClient.getPairStatus()).toMatchObject({
      state: 'unpaired',
      consumerId: null,
      lastCheckedAt: '2026-12-18T12:00:00.000Z',
      errorMessage: 'Keeper broker pipe unavailable (ENOENT)',
    });

    // +4999ms: still no retry; +1ms (t=5s): attempt 2 fires
    await vi.advanceTimersByTimeAsync(4_999);
    expect(attemptCount).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(attemptCount).toBe(2);
    expect(runtime.keeperClient.getPairStatus().lastCheckedAt).toBe('2026-12-18T12:00:05.000Z');

    // +15s (t=20s): attempt 3 fires
    await vi.advanceTimersByTimeAsync(14_999);
    expect(attemptCount).toBe(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(attemptCount).toBe(3);

    // +30s (t=50s): attempt 4 fires
    await vi.advanceTimersByTimeAsync(29_999);
    expect(attemptCount).toBe(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(attemptCount).toBe(4);

    // +60s (t=110s): attempt 5 fires
    await vi.advanceTimersByTimeAsync(59_999);
    expect(attemptCount).toBe(4);
    await vi.advanceTimersByTimeAsync(1);
    expect(attemptCount).toBe(5);
    expect(runtime.keeperClient.getPairStatus().state).toBe('unpaired');

    // +60s cap (t=170s): attempt 6 fires and SUCCEEDS!
    await vi.advanceTimersByTimeAsync(59_999);
    expect(attemptCount).toBe(5);
    await vi.advanceTimersByTimeAsync(1);
    expect(attemptCount).toBe(6);

    expect(onPaired).toHaveBeenCalledTimes(1);
    expect(runtime.keeperClient.getPairStatus()).toMatchObject({
      state: 'paired_ram',
      consumerId: 'fish',
      lastCheckedAt: '2026-12-18T12:02:50.000Z',
      errorMessage: null,
    });

    // Verify exact deltas: 5s, 15s, 30s, 60s, 60s
    const deltas = attemptTimestamps.slice(1).map((ts, i) => ts - attemptTimestamps[i]!);
    expect(deltas).toEqual([5_000, 15_000, 30_000, 60_000, 60_000]);

    // Verify retry timer is fully cleared once paired
    await vi.advanceTimersByTimeAsync(240_000);
    expect(attemptCount).toBe(6);
  });

  it('converges over a real IPC broker pipe that appears after an initial cold-boot ENOENT', async () => {
    const brokerPipePath = makeTestPipePath('cold-broker');
    const onPaired = vi.fn();

    const { runtime } = createIsolatedRuntime({
      keeperAutoPairBackoffMs: [30, 60],
      keeperAutoPairFn: (opts) =>
        tryAutoPairWithKeeper({
          ...opts,
          brokerPipePath,
          timeoutMs: 500,
        }),
    });

    runtime.startKeeperAutoPairLoop({ onPaired });

    // Wait for first real ENOENT failure to be recorded
    await vi.waitFor(() => {
      const st = runtime.keeperClient.getPairStatus();
      expect(st.state).toBe('unpaired');
      expect(st.lastCheckedAt).not.toBeNull();
      expect(st.errorMessage).toMatch(/ENOENT|unavailable/i);
    });

    // Now start a real mock Keeper broker pipe
    const brokerServer = net.createServer((socket) => {
      socket.once('data', (chunk) => {
        const req = JSON.parse(chunk.toString('utf8').trim()) as Record<string, unknown>;
        socket.end(
          `${JSON.stringify({
            consumer_id: req.consumer_id,
            consumer_secret: 'real-ipc-autopair-secret-2026',
            scope: 'autonomous_only',
          })}\n`,
        );
      });
    });

    await new Promise<void>((resolve, reject) => {
      brokerServer.once('error', reject);
      brokerServer.listen(brokerPipePath, () => resolve());
    });

    try {
      await vi.waitFor(
        () => {
          expect(runtime.keeperClient.hasCredentials()).toBe(true);
        },
        { timeout: 3_000 },
      );

      expect(runtime.keeperClient.getPairStatus()).toMatchObject({
        state: 'paired_ram',
        consumerId: 'fish',
        errorMessage: null,
      });
      expect(onPaired).toHaveBeenCalledTimes(1);
    } finally {
      await new Promise<void>((resolve) => brokerServer.close(() => resolve()));
      if (process.platform !== 'win32') {
        try {
          fs.unlinkSync(brokerPipePath);
        } catch {
          // Ignore already removed socket.
        }
      }
    }
  });

  it('coalesces concurrent attemptKeeperAutoPair calls via single-flight guard', async () => {
    let resolveDeferred!: (res: KeeperAutoPairResult) => void;
    const keeperAutoPairFn = vi.fn(
      () =>
        new Promise<KeeperAutoPairResult>((resolve) => {
          resolveDeferred = resolve;
        }),
    );

    const { runtime } = createIsolatedRuntime({ keeperAutoPairFn });

    const ownerAuth = { method: 'bearer' as const, remoteAddress: '127.0.0.1' };
    const p1 = runtime.attemptKeeperAutoPair();
    const p2 = runtime.attemptKeeperAutoPair();
    const p3 = runtime.ownerBackend.autoPairKeeper(ownerAuth);

    await flushMicrotasks();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);

    resolveDeferred({
      ok: true,
      consumerId: 'fish',
      consumerSecret: 'coalesced-secret-abcdef1234',
      scope: 'autonomous_only',
    });

    const [r1, r2, ownerStatus] = await Promise.all([p1, p2, p3]);
    expect(r1).toBe(true);
    expect(r2).toBe(true);
    expect(ownerStatus.state).toBe('paired_ram');
    expect(ownerStatus.errorMessage).toBeNull();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);
  });

  it('clears retry timers on stop(), ignores late in-flight results after stop(), and respects explicit clearKeeper()', async () => {
    vi.useFakeTimers();

    // Part 1: stop() tears down scheduled backoff retry timer
    const failingAutoPair = vi.fn(async (): Promise<KeeperAutoPairResult> => ({
      ok: false,
      code: 'ENOENT',
      reason: 'Keeper broker pipe unavailable (ENOENT)',
    }));
    const { runtime: rt1 } = createIsolatedRuntime({ keeperAutoPairFn: failingAutoPair });
    rt1.startKeeperAutoPairLoop();
    await flushMicrotasks();
    expect(failingAutoPair).toHaveBeenCalledTimes(1);

    await rt1.stop();
    await vi.advanceTimersByTimeAsync(300_000);
    expect(failingAutoPair).toHaveBeenCalledTimes(1);

    // Part 2: late in-flight auto-pair resolving AFTER stop() does not leave credentials in RAM
    let resolveLate!: (res: KeeperAutoPairResult) => void;
    const deferredAutoPair = vi.fn(
      () =>
        new Promise<KeeperAutoPairResult>((resolve) => {
          resolveLate = resolve;
        }),
    );
    const { runtime: rt2 } = createIsolatedRuntime({ keeperAutoPairFn: deferredAutoPair });
    const inFlight = rt2.attemptKeeperAutoPair();
    await rt2.stop();
    resolveLate({
      ok: true,
      consumerId: 'fish',
      consumerSecret: 'late-secret-must-not-stick',
      scope: 'autonomous_only',
    });
    expect(await inFlight).toBe(false);
    expect(rt2.keeperClient.hasCredentials()).toBe(false);

    // Part 3: explicit owner clearKeeper() stops background loop and discards in-flight pair
    let resolveCleared!: (res: KeeperAutoPairResult) => void;
    const clearedAutoPair = vi.fn(
      () =>
        new Promise<KeeperAutoPairResult>((resolve) => {
          resolveCleared = resolve;
        }),
    );
    const { runtime: rt3 } = createIsolatedRuntime({ keeperAutoPairFn: clearedAutoPair });
    rt3.startKeeperAutoPairLoop();
    await flushMicrotasks();
    const clearedStatus = await rt3.ownerBackend.clearKeeper({
      method: 'bearer',
      remoteAddress: '127.0.0.1',
    });
    expect(clearedStatus.state).toBe('unpaired');

    resolveCleared({
      ok: true,
      consumerId: 'fish',
      consumerSecret: 'secret-cancelled-by-clear',
      scope: 'autonomous_only',
    });
    await flushMicrotasks();
    expect(rt3.keeperClient.hasCredentials()).toBe(false);

    await vi.advanceTimersByTimeAsync(120_000);
    expect(clearedAutoPair).toHaveBeenCalledTimes(1);
  });

  it('lazily auto-pairs on-demand inside browser_fill_secret when initially unpaired', async () => {
    const consumerPipePath = makeTestPipePath('lazy-consumer');
    const secretRef = makeSecretRef('lazy-recovery-1');
    const activeSecret = 'fresh-lazy-consumer-secret-01';

    const consumerServer = await startMockConsumerPipeServer({
      pipePath: consumerPipePath,
      validSecret: () => activeSecret,
      secrets: new Map([
        [secretRef, { origin: 'https://app.example.com', value: 'MySuperSecret#99' }],
      ]),
    });

    try {
      const keeperClient = new KeeperConsumerClient({ pipePath: consumerPipePath });
      const keeperAutoPairFn = vi.fn(async (): Promise<KeeperAutoPairResult> => ({
        ok: true,
        consumerId: 'fish',
        consumerSecret: activeSecret,
        scope: 'autonomous_only',
      }));

      const { runtime, harness } = createIsolatedRuntime({
        keeperClient,
        keeperAutoPairFn,
      });

      expect(runtime.keeperClient.hasCredentials()).toBe(false);

      const agentCtx = {
        agentId: 'local-agent',
        tokenId: 'tok_local',
        label: 'local-agent',
        scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
        isAdmin: true,
        isRemoteLan: false,
      };

      const opened = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://app.example.com/login', label: 'lazy-test' },
        agentCtx,
      );
      const wc = harness.windows[0]!.webContents;
      const { insertedTexts } = setupPasswordLoginCdp(wc, 'https://app.example.com/login');

      const snap = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        {
          sessionId: opened.session.sessionId,
          interactiveOnly: true,
          maxChars: 16_000,
          includeIframes: false,
        },
        agentCtx,
      );

      const fillRes = await runtime.agentBackend.invokeTool(
        'browser_fill_secret',
        {
          sessionId: opened.session.sessionId,
          ref: '@e1',
          clear: true,
          secretRef,
          epoch: snap.ariaEpoch,
          expectedField: 'password',
        },
        agentCtx,
      );

      expect(fillRes.filled).toBe(true);
      expect(fillRes.secretTainted).toBe(true);
      expect(insertedTexts).toEqual(['MySuperSecret#99']);
      expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);
      expect(runtime.keeperClient.getPairStatus()).toMatchObject({
        state: 'paired_ram',
        consumerId: 'fish',
        errorMessage: null,
      });
    } finally {
      await consumerServer.close();
    }
  });

  it('recovers transparently from a stale RAM pair (unauthorized after Keeper restart) in browser_fill_secret', async () => {
    const consumerPipePath = makeTestPipePath('stale-consumer');
    const secretRef = makeSecretRef('stale-recovery-1');
    const staleSecret = 'stale-secret-before-keeper-restart';
    const freshSecret = 'fresh-secret-after-keeper-restart!';

    const consumerServer = await startMockConsumerPipeServer({
      pipePath: consumerPipePath,
      validSecret: () => freshSecret,
      secrets: new Map([
        [secretRef, { origin: 'https://app.example.com', value: 'RecoveredPass!2026' }],
      ]),
    });

    try {
      const keeperClient = new KeeperConsumerClient({
        pipePath: consumerPipePath,
        consumerId: 'fish',
        consumerSecret: staleSecret,
      });

      const keeperAutoPairFn = vi.fn(async (): Promise<KeeperAutoPairResult> => ({
        ok: true,
        consumerId: 'fish',
        consumerSecret: freshSecret,
        scope: 'autonomous_only',
      }));

      const { runtime, harness } = createIsolatedRuntime({
        keeperClient,
        keeperAutoPairFn,
      });

      const agentCtx = {
        agentId: 'local-agent',
        tokenId: 'tok_local',
        label: 'local-agent',
        scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
        isAdmin: true,
        isRemoteLan: false,
      };

      const opened = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://app.example.com/login', label: 'stale-test' },
        agentCtx,
      );
      const wc = harness.windows[0]!.webContents;
      const { insertedTexts } = setupPasswordLoginCdp(wc, 'https://app.example.com/login');

      const snap = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        {
          sessionId: opened.session.sessionId,
          interactiveOnly: true,
          maxChars: 16_000,
          includeIframes: false,
        },
        agentCtx,
      );

      const fillRes = await runtime.agentBackend.invokeTool(
        'browser_fill_secret',
        {
          sessionId: opened.session.sessionId,
          ref: '@e1',
          clear: true,
          secretRef,
          epoch: snap.ariaEpoch,
          expectedField: 'password',
        },
        agentCtx,
      );

      expect(fillRes.filled).toBe(true);
      expect(insertedTexts).toEqual(['RecoveredPass!2026']);
      expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);
      expect(consumerServer.redeemCalls).toBe(2);
      expect(runtime.keeperClient.getPairStatus()).toMatchObject({
        state: 'paired_ram',
        consumerId: 'fish',
        errorMessage: null,
      });
    } finally {
      await consumerServer.close();
    }
  });

  it('scrubs secretRef and sensitive tokens from keeperStatus.errorMessage and tool errors on broken pipe failure, and resumes background retries', async () => {
    vi.useFakeTimers();

    const secretRef = makeSecretRef('never-leak-ref-1');
    const leakedToken = 'ftk_' + 'a'.repeat(64);
    const deadPipePath = makeTestPipePath('dead-consumer-pipe');

    const keeperClient = new KeeperConsumerClient({
      pipePath: deadPipePath,
      consumerId: 'fish',
      consumerSecret: 'old-ram-secret-before-crash',
    });

    // Spy redeem to simulate a broken pipe transport error carrying a sensitive token
    vi.spyOn(keeperClient, 'redeem').mockRejectedValue(
      new KeeperConsumerError(
        'pipe_unreachable',
        `Broken pipe while handling ${secretRef} with consumer_secret=old-ram-secret-before-crash`,
      ),
    );

    const keeperAutoPairFn = vi.fn(async (): Promise<KeeperAutoPairResult> => ({
      ok: false,
      code: 'ENOENT',
      reason: `Keeper broker unavailable for ${secretRef} bearer ${leakedToken} consumer_secret=super-secret-xyz`,
    }));

    const { runtime, harness } = createIsolatedRuntime({
      keeperClient,
      keeperAutoPairFn,
      keeperAutoPairBackoffMs: [5_000, 15_000],
    });

    // Mark background loop as active (as in normal daemon mode after initial boot pair)
    runtime.startKeeperAutoPairLoop();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(0);

    const agentCtx = {
      agentId: 'local-agent',
      tokenId: 'tok_local',
      label: 'local-agent',
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
      isAdmin: true,
      isRemoteLan: false,
    };

    const opened = await runtime.agentBackend.invokeTool(
      'browser_open',
      { url: 'https://app.example.com/login', label: 'scrub-test' },
      agentCtx,
    );
    const wc = harness.windows[0]!.webContents;
    setupPasswordLoginCdp(wc, 'https://app.example.com/login');

    const snap = await runtime.agentBackend.invokeTool(
      'browser_snapshot',
      {
        sessionId: opened.session.sessionId,
        interactiveOnly: true,
        maxChars: 16_000,
        includeIframes: false,
      },
      agentCtx,
    );

    let thrownErr: Error | null = null;
    try {
      await runtime.agentBackend.invokeTool(
        'browser_fill_secret',
        {
          sessionId: opened.session.sessionId,
          ref: '@e1',
          clear: true,
          secretRef,
          epoch: snap.ariaEpoch,
          expectedField: 'password',
        },
        agentCtx,
      );
    } catch (err) {
      thrownErr = err as Error;
    }

    expect(thrownErr).not.toBeNull();
    expect(thrownErr!.message).not.toContain(secretRef);
    expect(thrownErr!.message).not.toContain('old-ram-secret-before-crash');

    const status = runtime.keeperClient.getPairStatus();
    expect(status.state).toBe('unpaired');
    expect(status.lastCheckedAt).not.toBeNull();
    expect(status.errorMessage).not.toBeNull();
    expect(status.errorMessage).not.toContain(secretRef);
    expect(status.errorMessage).not.toContain(leakedToken);
    expect(status.errorMessage).not.toContain('super-secret-xyz');
    expect(status.errorMessage).toContain('[REDACTED]');
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);

    // Background backoff retry loop MUST have re-armed automatically since Keeper is still down!
    await vi.advanceTimersByTimeAsync(5_000);
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(2);
  });

  it('scrubKeeperStatusMessage preserves safe diagnostic text while stripping secret tokens and JSON fields', () => {
    const ref = makeSecretRef('unit-scrub');
    expect(scrubKeeperStatusMessage('Keeper broker pipe unavailable (ENOENT)')).toBe(
      'Keeper broker pipe unavailable (ENOENT)',
    );
    const scrubbed = scrubKeeperStatusMessage(
      `Failed on ${ref} with Bearer abc.def.ghi and consumer_secret="my-secret-value"\nnext-line`,
      'my-secret-value',
    );
    expect(scrubbed).not.toContain(ref);
    expect(scrubbed).not.toContain('abc.def.ghi');
    expect(scrubbed).not.toContain('my-secret-value');
    expect(scrubbed).not.toContain('\n');

    const jsonScrubbed = scrubKeeperStatusMessage(
      'Error: {"consumer_secret":"short-val","value_b64":"SGVsbG9Xb3JsZDEyMw=="} consumerSecret=camel-secret-99',
    );
    expect(jsonScrubbed).not.toContain('short-val');
    expect(jsonScrubbed).not.toContain('SGVsbG9Xb3JsZDEyMw==');
    expect(jsonScrubbed).not.toContain('camel-secret-99');
    expect(jsonScrubbed).toContain('[REDACTED]');
  });

  it('chains a post-clearKeeper() autoPairKeeper() onto a new generation after an invalidated in-flight pair settles', async () => {
    const resolvers: Array<(res: KeeperAutoPairResult) => void> = [];
    const keeperAutoPairFn = vi.fn(
      () =>
        new Promise<KeeperAutoPairResult>((resolve) => {
          resolvers.push(resolve);
        }),
    );

    const { runtime } = createIsolatedRuntime({ keeperAutoPairFn });
    const ownerAuth = { method: 'bearer' as const, remoteAddress: '127.0.0.1' };

    // Generation 0 auto-pair starts
    const gen0Promise = runtime.attemptKeeperAutoPair();
    await flushMicrotasks();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);

    // Owner clears credentials mid-flight (bumps generation -> 1)
    const cleared = await runtime.ownerBackend.clearKeeper(ownerAuth);
    expect(cleared.state).toBe('unpaired');

    // Immediately trigger Generation 1 pair while Generation 0 IPC is still pending
    const gen1StatusPromise = runtime.ownerBackend.autoPairKeeper(ownerAuth);
    await flushMicrotasks();
    // Must wait for Generation 0 IPC to finish before issuing Generation 1 IPC (no overlapping broker writes)
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);

    // Resolve Generation 0 with stale credentials -> must be discarded
    resolvers[0]!({
      ok: true,
      consumerId: 'fish',
      consumerSecret: 'gen0-stale-secret-must-discard',
      scope: 'autonomous_only',
    });
    expect(await gen0Promise).toBe(false);

    // Generation 1 IPC now starts cleanly
    await flushMicrotasks();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(2);

    resolvers[1]!({
      ok: true,
      consumerId: 'fish',
      consumerSecret: 'gen1-fresh-secret-succeeds!!',
      scope: 'autonomous_only',
    });

    const gen1Status = await gen1StatusPromise;
    expect(gen1Status.state).toBe('paired_ram');
    expect(gen1Status.consumerId).toBe('fish');
    expect(gen1Status.errorMessage).toBeNull();
    expect(runtime.keeperClient.hasCredentials()).toBe(true);
  });

  it('coalesces two concurrent browser_fill_secret calls hitting a stale RAM pair onto one single-flight re-pair', async () => {
    const consumerPipePath = makeTestPipePath('concurrent-stale');
    const secretRef1 = makeSecretRef('concurrent-stale-1');
    const secretRef2 = makeSecretRef('concurrent-stale-2');
    const staleSecret = 'stale-concurrent-secret-old1';
    const freshSecret = 'fresh-concurrent-secret-new2';

    const consumerServer = await startMockConsumerPipeServer({
      pipePath: consumerPipePath,
      validSecret: () => freshSecret,
      secrets: new Map([
        [secretRef1, { origin: 'https://app.example.com', value: 'SecretOne!2026' }],
        [secretRef2, { origin: 'https://app.example.com', value: 'SecretTwo!2026' }],
      ]),
    });

    try {
      const keeperClient = new KeeperConsumerClient({
        pipePath: consumerPipePath,
        consumerId: 'fish',
        consumerSecret: staleSecret,
      });

      const keeperAutoPairFn = vi.fn(async (): Promise<KeeperAutoPairResult> => {
        // Yield briefly so both failing redeems overlap on the single-flight auto-pair
        await new Promise((r) => setTimeout(r, 25));
        return {
          ok: true,
          consumerId: 'fish',
          consumerSecret: freshSecret,
          scope: 'autonomous_only',
        };
      });

      const { runtime, harness } = createIsolatedRuntime({
        keeperClient,
        keeperAutoPairFn,
      });

      const agentCtx = {
        agentId: 'local-agent',
        tokenId: 'tok_local',
        label: 'local-agent',
        scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
        isAdmin: true,
        isRemoteLan: false,
      };

      const opened1 = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://app.example.com/login', label: 'sess-a' },
        agentCtx,
      );
      const opened2 = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://app.example.com/login', label: 'sess-b' },
        agentCtx,
      );

      const { insertedTexts: texts1 } = setupPasswordLoginCdp(
        harness.windows[0]!.webContents,
        'https://app.example.com/login',
      );
      const { insertedTexts: texts2 } = setupPasswordLoginCdp(
        harness.windows[1]!.webContents,
        'https://app.example.com/login',
      );

      const snap1 = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        {
          sessionId: opened1.session.sessionId,
          interactiveOnly: true,
          maxChars: 16_000,
          includeIframes: false,
        },
        agentCtx,
      );
      const snap2 = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        {
          sessionId: opened2.session.sessionId,
          interactiveOnly: true,
          maxChars: 16_000,
          includeIframes: false,
        },
        agentCtx,
      );

      const [res1, res2] = await Promise.all([
        runtime.agentBackend.invokeTool(
          'browser_fill_secret',
          {
            sessionId: opened1.session.sessionId,
            ref: '@e1',
            clear: true,
            secretRef: secretRef1,
            epoch: snap1.ariaEpoch,
            expectedField: 'password',
          },
          agentCtx,
        ),
        runtime.agentBackend.invokeTool(
          'browser_fill_secret',
          {
            sessionId: opened2.session.sessionId,
            ref: '@e1',
            clear: true,
            secretRef: secretRef2,
            epoch: snap2.ariaEpoch,
            expectedField: 'password',
          },
          agentCtx,
        ),
      ]);

      expect(res1.filled).toBe(true);
      expect(res2.filled).toBe(true);
      expect(texts1).toEqual(['SecretOne!2026']);
      expect(texts2).toEqual(['SecretTwo!2026']);
      expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);
      expect(runtime.keeperClient.getPairStatus().state).toBe('paired_ram');
    } finally {
      await consumerServer.close();
    }
  });

  it('clears stale RAM credentials and re-arms retries if browser_fill_secret coalesces onto an already-in-flight failing autoPairKeeper()', async () => {
    vi.useFakeTimers();

    const secretRef = makeSecretRef('piggyback-fail-1');
    const keeperClient = new KeeperConsumerClient({
      pipePath: makeTestPipePath('piggyback-dead'),
      consumerId: 'fish',
      consumerSecret: 'stale-piggyback-secret-001',
    });

    vi.spyOn(keeperClient, 'redeem').mockRejectedValue(
      new KeeperConsumerError('unauthorized', 'Stale secret after Keeper restart'),
    );

    let resolveInFlightPair!: (res: KeeperAutoPairResult) => void;
    let callNum = 0;
    const keeperAutoPairFn = vi.fn(() => {
      callNum += 1;
      if (callNum === 1) {
        return new Promise<KeeperAutoPairResult>((resolve) => {
          resolveInFlightPair = resolve;
        });
      }
      return Promise.resolve<KeeperAutoPairResult>({
        ok: true,
        consumerId: 'fish',
        consumerSecret: 'recovered-after-retry-002',
        scope: 'autonomous_only',
      });
    });

    const { runtime, harness } = createIsolatedRuntime({
      keeperClient,
      keeperAutoPairFn,
      keeperAutoPairBackoffMs: [5_000, 15_000],
    });

    runtime.startKeeperAutoPairLoop();

    const agentCtx = {
      agentId: 'local-agent',
      tokenId: 'tok_local',
      label: 'local-agent',
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
      isAdmin: true,
      isRemoteLan: false,
    };

    const opened = await runtime.agentBackend.invokeTool(
      'browser_open',
      { url: 'https://app.example.com/login', label: 'piggyback-test' },
      agentCtx,
    );
    setupPasswordLoginCdp(harness.windows[0]!.webContents, 'https://app.example.com/login');

    const snap = await runtime.agentBackend.invokeTool(
      'browser_snapshot',
      {
        sessionId: opened.session.sessionId,
        interactiveOnly: true,
        maxChars: 16_000,
        includeIframes: false,
      },
      agentCtx,
    );

    // Start an owner autoPairKeeper() that is still in-flight when browser_fill_secret fails
    const ownerPairPromise = runtime.ownerBackend.autoPairKeeper({
      method: 'bearer',
      remoteAddress: '127.0.0.1',
    });
    await flushMicrotasks();
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(1);

    const fillPromise = runtime.agentBackend.invokeTool(
      'browser_fill_secret',
      {
        sessionId: opened.session.sessionId,
        ref: '@e1',
        clear: true,
        secretRef,
        epoch: snap.ariaEpoch,
        expectedField: 'password',
      },
      agentCtx,
    );
    // Attach rejection handler immediately so fake-timer microtasks never report an unhandled rejection
    const fillOutcome = fillPromise.then(
      () => ({ rejected: false }),
      (err: unknown) => ({ rejected: true, err }),
    );
    await flushMicrotasks();

    // Fail the in-flight auto-pair
    resolveInFlightPair({
      ok: false,
      code: 'ENOENT',
      reason: 'Keeper broker pipe unavailable (ENOENT)',
    });

    await ownerPairPromise;
    const outcome = await fillOutcome;
    expect(outcome.rejected).toBe(true);

    // Stale credentials MUST have been cleared so state is cleanly 'unpaired'
    expect(runtime.keeperClient.getPairStatus().state).toBe('unpaired');
    expect(runtime.keeperClient.hasCredentials()).toBe(false);

    // Background retry loop MUST have re-armed and recover at +5s!
    await vi.advanceTimersByTimeAsync(5_000);
    expect(keeperAutoPairFn).toHaveBeenCalledTimes(2);
    expect(runtime.keeperClient.getPairStatus().state).toBe('paired_ram');
  });
});
