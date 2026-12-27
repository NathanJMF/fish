import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  decodeBinaryFrame,
  type CdpEventHandler,
  type CdpSessionTransport,
  type Viewport,
} from '@fish/protocol';
import { WebSocket } from 'ws';
import {
  ScreencastManager,
  createFishRuntime,
  loadFishConfig,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type ResolvedHost,
  type ScreencastFramePayload,
  type SessionFactory,
  type SessionLike,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
} from '../index.js';

class MockCdpTransport extends EventEmitter implements CdpSessionTransport {
  readonly commands: Array<{ method: string; params: Record<string, unknown> }> = [];
  commandHandler?: (method: string, params: Record<string, unknown>) => unknown;

  async send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
  ): Promise<T> {
    this.commands.push({ method, params });
    if (this.commandHandler) {
      return (await this.commandHandler(method, params)) as T;
    }
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0xaa, 0xbb, 0xcc, 0xdd]).toString('base64'),
      } as T;
    }
    return {} as T;
  }

  override on(event: string, handler: CdpEventHandler): this {
    super.on(event, handler);
    return this;
  }

  override off(event: string, handler: CdpEventHandler): this {
    super.off(event, handler);
    return this;
  }

  emitCdp(event: string, params: Record<string, unknown>): void {
    super.emit(event, params);
  }
}

class MockDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
  readonly commands: Array<{
    method: string;
    params: Record<string, unknown>;
    sessionId?: string;
  }> = [];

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
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x10, 0x20, 0x30, 0x40]).toString('base64'),
      } as T;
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
  url = 'https://example.com/';
  title = 'Example';
  painting = false;
  frameRate = 1;
  invalidateCount = 0;
  focusCount = 0;
  readonly lifecycleEvents: string[] = [];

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
  focus(): void {
    this.focusCount += 1;
    this.lifecycleEvents.push('focus');
  }
  close(): void {
    this.destroyed = true;
    this.emit('destroyed');
  }
  startPainting(): void {
    this.painting = true;
    this.lifecycleEvents.push('startPainting');
  }
  stopPainting(): void {
    this.painting = false;
    this.lifecycleEvents.push('stopPainting');
  }
  isPainting(): boolean {
    return this.painting;
  }
  setFrameRate(fps: number): void {
    this.frameRate = fps;
    this.lifecycleEvents.push(`setFrameRate:${fps}`);
  }
  getFrameRate(): number {
    return this.frameRate;
  }
  invalidate(): void {
    this.invalidateCount += 1;
    this.lifecycleEvents.push('invalidate');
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

function createRuntimeHarness() {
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

describe('Fish Runtime v0.3.2 — Instant Takeover Frame, Offscreen Focus, Scroll Bucket & Viewport Parity', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('1. reconcileRunningState calls invalidate() before Page.startScreencast and triggers captureImmediateFrame on tier upgrade or lower-tier cache while respecting streamGeneration', async () => {
    const cdp = new MockCdpTransport();
    const wc = new MockWebContents(1, new MockSession());
    const callOrder: string[] = [];

    const origInvalidate = wc.invalidate.bind(wc);
    wc.invalidate = () => {
      callOrder.push('wc.invalidate');
      origInvalidate();
    };

    let holdNextStart: (() => void) | null = null;
    let startEntered: (() => void) | null = null;
    cdp.commandHandler = async (method, params) => {
      callOrder.push(`cdp:${method}`);
      if (method === 'Page.startScreencast' && holdNextStart === null && startEntered !== null) {
        const notify = startEntered;
        startEntered = null;
        await new Promise<void>((resolve) => {
          holdNextStart = resolve;
          notify();
        });
      }
      if (method === 'Page.captureScreenshot') {
        return {
          data: Buffer.from([
            0xff,
            0xd8,
            0xff,
            0xe0,
            Number(params.quality ?? 65),
            0x01,
            0x02,
          ]).toString('base64'),
        };
      }
      return {};
    };

    const emitted: ScreencastFramePayload[] = [];
    const sc = new ScreencastManager({
      onFrame: (p) => emitted.push(p),
    });

    sc.registerSession('sess_upgrade', cdp, {
      webContents: wc,
      initialTier: 'none',
      getViewport: () => ({ width: 1280, height: 800 }),
    });

    // 1a. none -> thumb: invalidate() before startScreencast, then captureImmediateFrame
    await sc.setSessionTier('sess_upgrade', 'thumb');
    await Promise.resolve();
    const invIdx = callOrder.indexOf('wc.invalidate');
    const startIdx = callOrder.indexOf('cdp:Page.startScreencast');
    const shotIdx = callOrder.indexOf('cdp:Page.captureScreenshot');
    expect(invIdx).toBeGreaterThanOrEqual(0);
    expect(startIdx).toBeGreaterThan(invIdx);
    expect(shotIdx).toBeGreaterThan(startIdx);
    expect(sc.getLastCleanFrame('sess_upgrade')?.tier).toBe('thumb');
    expect(emitted.at(-1)?.immediateCapture).toBe(true);
    expect(emitted.at(-1)?.tier).toBe('thumb');

    // 1b. thumb -> takeover upgrade: even with cached thumb frame, triggers invalidate + captureImmediateFrame
    const shotsBeforeUpgrade = cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length;
    const invBeforeUpgrade = wc.invalidateCount;
    await sc.setSessionTier('sess_upgrade', 'takeover');
    await Promise.resolve();
    expect(wc.invalidateCount).toBe(invBeforeUpgrade + 1);
    expect(cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length).toBe(
      shotsBeforeUpgrade + 1,
    );
    expect(sc.getLastCleanFrame('sess_upgrade')?.tier).toBe('takeover');

    // 1c. Downgrade takeover -> watch when lastCleanFrame is already takeover: does NOT trigger captureImmediateFrame
    const shotsBeforeDowngrade = cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length;
    await sc.setSessionTier('sess_upgrade', 'watch');
    await Promise.resolve();
    expect(cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length).toBe(
      shotsBeforeDowngrade,
    );

    // 1d. streamGeneration guard: if watch -> takeover supersedes an in-flight startScreencast,
    // the superseded reconcile MUST NOT fire captureImmediateFrame; only the latest generation does.
    await sc.setSessionTier('sess_upgrade', 'thumb');
    await Promise.resolve();
    const shotsBeforeRace = cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length;

    const watchStartedP = new Promise<void>((resolve) => {
      startEntered = resolve;
    });
    const watchTransitionP = sc.setSessionTier('sess_upgrade', 'watch');
    await watchStartedP;

    // Enqueue newer takeover transition while watch's Page.startScreencast is still in flight
    const takeoverTransitionP = sc.setSessionTier('sess_upgrade', 'takeover');
    // Unblock watch's Page.startScreencast
    holdNextStart!();
    holdNextStart = null;

    await Promise.all([watchTransitionP, takeoverTransitionP]);
    await Promise.resolve();

    // Exactly ONE captureImmediateFrame (for takeover, NOT watch)
    expect(cdp.commands.filter((c) => c.method === 'Page.captureScreenshot').length).toBe(
      shotsBeforeRace + 1,
    );
    expect(sc.getStatus('sess_upgrade')?.activeTier).toBe('takeover');
    expect(sc.getLastCleanFrame('sess_upgrade')?.tier).toBe('takeover');

    sc.dispose();
  });

  it('2. OwnerTakeoverManager.acquire focuses webContents and triggers captureImmediateFrame across fresh, reconnect, and forced takeover paths', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-v032-acq-'));
    const harness = createRuntimeHarness();

    try {
      const runtime = createFishRuntime({
        config: loadFishConfig({
          env: {},
          homeDir: tmpDir,
          sensitiveFsOptions: { skipWindowsAcl: true },
        }),
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        persistRuntimeFiles: false,
        metricsIntervalMs: 0,
        argv: ['electron', 'dist/app.js'],
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      const managed = await runtime.sessionManager.openSession({ sessionId: 'acq_focus_sess' });
      const wc = managed.window.webContents as MockWebContents;
      const captureSpy = vi.spyOn(runtime.screencastManager, 'captureImmediateFrame');

      // 2a. Fresh acquire from idle
      const acq1 = await runtime.takeoverManager.acquire({
        sessionId: 'acq_focus_sess',
        clientId: 'owner-1',
        clientName: 'Owner 1',
        takeoverId: 'takeover_focus_0123456789abcdef',
      });
      expect(wc.focusCount).toBe(1);
      expect(captureSpy).toHaveBeenCalledTimes(1);
      expect(captureSpy).toHaveBeenCalledWith('acq_focus_sess');

      // 2b. Reconnect from grace_disconnected
      runtime.takeoverManager.handleClientDisconnect('owner-1');
      await runtime.takeoverManager.acquire({
        sessionId: 'acq_focus_sess',
        clientId: 'owner-1-reconnected',
        clientName: 'Owner 1',
        takeoverId: 'takeover_focus_0123456789abcdef',
      });
      expect(wc.focusCount).toBe(2);
      expect(captureSpy).toHaveBeenCalledTimes(2);

      // 2c. Forced transfer from active holder
      const acqForce = await runtime.takeoverManager.acquire({
        sessionId: 'acq_focus_sess',
        clientId: 'owner-2',
        clientName: 'Owner 2',
        takeoverId: 'takeover_force_0123456789abcdef',
        force: true,
      });
      expect(acqForce.leaseId).not.toBe(acq1.leaseId);
      expect(wc.focusCount).toBe(3);
      expect(captureSpy).toHaveBeenCalledTimes(3);

      // 2d. Active tab switch during takeover focuses the newly activated tab's webContents
      const openedTab = await runtime.sessionManager.openTab('acq_focus_sess', {
        url: 'https://example.com/tab2',
        activate: true,
      });
      const tab2Wc = managed.tabs.find((t) => t.tabId === openedTab.tab.tabId)!
        .window.webContents as MockWebContents;
      expect(tab2Wc.focusCount).toBe(1);

      // 2e. Guarded when webContents is destroyed (no throw on focus)
      await runtime.takeoverManager.release({
        sessionId: 'acq_focus_sess',
        clientId: 'owner-2',
        leaseId: acqForce.leaseId,
      });
      tab2Wc.destroyed = true;
      await expect(
        runtime.takeoverManager.acquire({
          sessionId: 'acq_focus_sess',
          clientId: 'owner-3',
          clientName: 'Owner 3',
          takeoverId: 'takeover_dest_0123456789abcdef',
        }),
      ).resolves.toMatchObject({ sessionId: 'acq_focus_sess' });
      expect(tab2Wc.focusCount).toBe(1);

      await runtime.stop();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. handleScreencastFrame prefers authoritative getViewport() dimensions consistently with captureImmediateFrame and falls back to metadata only when unavailable/invalid', async () => {
    const cdp = new MockCdpTransport();
    const wc = new MockWebContents(2, new MockSession());
    const emitted: ScreencastFramePayload[] = [];
    let currentViewport: Viewport = { width: 1280, height: 800 };

    const sc = new ScreencastManager({
      onFrame: (p) => emitted.push(p),
    });

    sc.registerSession('sess_vp', cdp, {
      webContents: wc,
      initialTier: 'none',
      getViewport: () => currentViewport,
    });

    await sc.setSessionTier('sess_vp', 'takeover');
    await Promise.resolve();

    const immediatePayload = emitted.at(-1)!;
    expect(immediatePayload.immediateCapture).toBe(true);
    expect(immediatePayload.viewportWidth).toBe(1280);
    expect(immediatePayload.viewportHeight).toBe(800);

    // Classic scrollbar shrinks deviceWidth by 15px (1265x800) -> frame MUST still report authoritative 1280x800!
    const frame1 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02]).toString('base64');
    cdp.emitCdp('Page.screencastFrame', {
      data: frame1,
      sessionId: 10,
      metadata: { deviceWidth: 1265, deviceHeight: 785, pageScaleFactor: 1 },
    });

    const livePayload1 = emitted.at(-1)!;
    expect(livePayload1.immediateCapture).toBe(false);
    expect(livePayload1.viewportWidth).toBe(1280);
    expect(livePayload1.viewportHeight).toBe(800);
    expect(sc.getLastCleanFrame('sess_vp')?.viewportWidth).toBe(1280);
    expect(sc.getLastCleanFrame('sess_vp')?.viewportHeight).toBe(800);

    // HiDPI metadata reports 2560x1600 -> frame MUST still report CSS viewport 1280x800!
    const frame2 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x03, 0x04]).toString('base64');
    cdp.emitCdp('Page.screencastFrame', {
      data: frame2,
      sessionId: 11,
      metadata: { deviceWidth: 2560, deviceHeight: 1600, pageScaleFactor: 2 },
    });

    const livePayload2 = emitted.at(-1)!;
    expect(livePayload2.viewportWidth).toBe(1280);
    expect(livePayload2.viewportHeight).toBe(800);

    // Fallback: when getViewport returns invalid values, fall back to metadata.deviceWidth/Height
    currentViewport = { width: 0, height: Number.NaN };
    const frame3 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x05, 0x06]).toString('base64');
    cdp.emitCdp('Page.screencastFrame', {
      data: frame3,
      sessionId: 12,
      metadata: { deviceWidth: 1024, deviceHeight: 768 },
    });

    const fallbackPayload = emitted.at(-1)!;
    expect(fallbackPayload.viewportWidth).toBe(1024);
    expect(fallbackPayload.viewportHeight).toBe(768);

    sc.dispose();
  });

  it('4. OwnerTakeoverManager separates mouseMoved and mouseWheel continuous buckets and accumulates wheel deltas without pointer jitter dropping scrolls', async () => {
    vi.useFakeTimers();
    let fakeNow = 10_000;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-v032-scroll-'));
    const harness = createRuntimeHarness();

    try {
      const runtime = createFishRuntime({
        config: loadFishConfig({
          env: {},
          homeDir: tmpDir,
          sensitiveFsOptions: { skipWindowsAcl: true },
        }),
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        persistRuntimeFiles: false,
        metricsIntervalMs: 0,
        now: () => fakeNow,
        argv: ['electron', 'dist/app.js'],
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      const managed = await runtime.sessionManager.openSession({ sessionId: 'scroll_bucket_sess' });
      const wc = managed.window.webContents as MockWebContents;

      const acquired = await runtime.takeoverManager.acquire({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        clientName: 'Owner Scroll',
        takeoverId: 'takeover_scroll_0123456789abcd',
      });
      wc.debugger.commands.length = 0;

      // Prime the 8ms continuous pacing window at t=10_000
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mouseMoved', x: 50, y: 50, modifiers: 0 },
      });
      await vi.advanceTimersByTimeAsync(0);
      expect(
        wc.debugger.commands.filter((c) => c.method === 'Input.dispatchMouseEvent'),
      ).toHaveLength(1);
      wc.debugger.commands.length = 0;

      // Within the 8ms window: interleave multiple mouseWheel events and mouseMoved jitter!
      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: {
          kind: 'mouse',
          action: 'mouseWheel',
          x: 200,
          y: 300,
          deltaX: 10,
          deltaY: 120,
          modifiers: 0,
        },
      });

      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mouseMoved', x: 201, y: 302, modifiers: 0 },
      });

      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: {
          kind: 'mouse',
          action: 'mouseWheel',
          x: 202,
          y: 304,
          deltaX: -4,
          deltaY: 80,
          modifiers: 0,
        },
      });

      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mouseMoved', x: 205, y: 310, modifiers: 0 },
      });

      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: {
          kind: 'mouse',
          action: 'mouseWheel',
          x: 206,
          y: 312,
          deltaX: 2,
          deltaY: 50,
          modifiers: 0,
        },
      });

      // Trailing pointer jitter MUST NOT overwrite pendingMouseWheel!
      fakeNow += 1;
      runtime.takeoverManager.handleInput({
        sessionId: 'scroll_bucket_sess',
        clientId: 'owner-scroll',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mouseMoved', x: 210, y: 320, modifiers: 0 },
      });

      // Still inside 8ms window -> nothing flushed yet
      expect(wc.debugger.commands).toHaveLength(0);

      // Advance past the 8ms continuous pacing deadline
      fakeNow += 10;
      await vi.advanceTimersByTimeAsync(10);

      const mouseCmds = wc.debugger.commands.filter((c) => c.method === 'Input.dispatchMouseEvent');
      expect(mouseCmds).toHaveLength(2);
      expect(mouseCmds[0]?.params).toMatchObject({
        type: 'mouseMoved',
        x: 210,
        y: 320,
      });
      expect(mouseCmds[1]?.params).toMatchObject({
        type: 'mouseWheel',
        x: 206,
        y: 312,
        deltaX: 8, // 10 + (-4) + 2
        deltaY: 250, // 120 + 80 + 50
      });

      await runtime.stop();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('5. scheduleAck preserves the existing timer deadline under steady frame bursts and ACKs the latest frameSessionId without starvation', async () => {
    vi.useFakeTimers();
    const cdp = new MockCdpTransport();
    const wc = new MockWebContents(3, new MockSession());
    const sc = new ScreencastManager();

    sc.registerSession('sess_ack', cdp, {
      webContents: wc,
      initialTier: 'none',
      getViewport: () => ({ width: 1280, height: 800 }),
    });

    await sc.setSessionTier('sess_ack', 'takeover'); // ackDelayMs = 33ms
    await Promise.resolve();
    cdp.commands.length = 0;

    // Frame 1 at t=0 arms the 33ms timer
    cdp.emitCdp('Page.screencastFrame', {
      data: Buffer.from([0xff, 0xd8, 0x01]).toString('base64'),
      sessionId: 101,
    });

    // Frame 2 at t=15ms updates pendingAckFrameId WITHOUT restarting the 33ms timer
    await vi.advanceTimersByTimeAsync(15);
    cdp.emitCdp('Page.screencastFrame', {
      data: Buffer.from([0xff, 0xd8, 0x02]).toString('base64'),
      sessionId: 102,
    });

    // Frame 3 at t=30ms updates pendingAckFrameId WITHOUT restarting the 33ms timer
    await vi.advanceTimersByTimeAsync(15);
    cdp.emitCdp('Page.screencastFrame', {
      data: Buffer.from([0xff, 0xd8, 0x03]).toString('base64'),
      sessionId: 103,
    });

    // At t=30ms, timer hasn't fired yet
    expect(cdp.commands.filter((c) => c.method === 'Page.screencastFrameAck')).toHaveLength(0);

    // At t=33ms (3ms later — original deadline!), ACK fires with latest sessionId 103!
    await vi.advanceTimersByTimeAsync(3);
    const firstAcks = cdp.commands.filter((c) => c.method === 'Page.screencastFrameAck');
    expect(firstAcks).toEqual([{ method: 'Page.screencastFrameAck', params: { sessionId: 103 } }]);

    // Sustained burst: 30 frames arriving every 10ms (300ms total < 33ms inter-frame gap)
    // MUST fire multiple ACKs rather than starving until the burst ends!
    cdp.commands.length = 0;
    for (let i = 1; i <= 30; i += 1) {
      cdp.emitCdp('Page.screencastFrame', {
        data: Buffer.from([0xff, 0xd8, i]).toString('base64'),
        sessionId: 200 + i,
      });
      await vi.advanceTimersByTimeAsync(10);
    }
    const burstAcksBeforeEnd = cdp.commands.filter((c) => c.method === 'Page.screencastFrameAck');
    expect(burstAcksBeforeEnd.length).toBeGreaterThanOrEqual(7);

    // Flush final pending ACK
    await vi.advanceTimersByTimeAsync(33);
    const allBurstAcks = cdp.commands.filter((c) => c.method === 'Page.screencastFrameAck');
    expect(allBurstAcks.at(-1)).toEqual({
      method: 'Page.screencastFrameAck',
      params: { sessionId: 230 },
    });

    sc.dispose();
  });

  it('6. OwnerWsHub stream.subscribe uses per-client lastSentFrameId & subscriptionGen (no post-unsubscribe leaks, no missed cached frame under backpressure, no duplicate sends)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-v032-wshub-'));
    const harness = createRuntimeHarness();

    try {
      const runtime = createFishRuntime({
        config: loadFishConfig({
          env: {},
          homeDir: tmpDir,
          sensitiveFsOptions: { skipWindowsAcl: true },
        }),
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        persistRuntimeFiles: false,
        metricsIntervalMs: 0,
        argv: ['electron', 'dist/app.js'],
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      const managed = await runtime.sessionManager.openSession({ sessionId: 'ws_sub_sess' });
      const wc = managed.window.webContents as MockWebContents;

      const makeFakeWs = (bufferedAmount = 0) => {
        const binaryFrames: Uint8Array[] = [];
        const ws = Object.assign(new EventEmitter(), {
          readyState: WebSocket.OPEN as number,
          bufferedAmount,
          send: (data: unknown, opts?: { binary?: boolean }) => {
            if (opts?.binary && data instanceof Uint8Array) {
              binaryFrames.push(data);
            }
          },
          close: () => {
            ws.readyState = WebSocket.CLOSED;
          },
        });
        return { ws, binaryFrames };
      };

      // Client A subscribes to thumb and populates lastCleanFrame (F1)
      const clientA = makeFakeWs(0);
      runtime.wsHub.handleConnection(clientA.ws as unknown as WebSocket, {
        method: 'bearer',
        remoteAddress: '127.0.0.1',
        token: { tokenId: 'tok-a' },
      });
      clientA.ws.emit(
        'message',
        JSON.stringify({
          type: 'hello',
          clientId: 'client-a',
          clientName: 'Client A',
          clientVersion: '0.3.4',
          protocolMajor: 1,
          protocolMinor: 2,
        }),
        false,
      );
      clientA.ws.emit(
        'message',
        JSON.stringify({ type: 'stream.subscribe', subscriptions: { ws_sub_sess: 'thumb' } }),
        false,
      );
      await new Promise((r) => setTimeout(r, 20));
      // Exactly 1 initial immediate frame (no duplicate resend from post-await cache loop!)
      expect(clientA.binaryFrames).toHaveLength(1);

      // Client B connects with saturated socket (> 2 MiB bufferedAmount):
      // Even if a live non-immediate frame F2 arrives during setSessionTier (and is dropped for B
      // by backpressure), B's lastSentFrameId was NOT updated, so post-await cached send still delivers F2!
      const origSetSessionTier = runtime.screencastManager.setSessionTier.bind(
        runtime.screencastManager,
      );
      let releaseSlowTier!: () => void;
      const slowTierSpy = vi
        .spyOn(runtime.screencastManager, 'setSessionTier')
        .mockImplementationOnce(async (sid, tier) => {
          await origSetSessionTier(sid, tier);
          await new Promise<void>((resolve) => {
            releaseSlowTier = resolve;
          });
        });

      const clientB = makeFakeWs(3 * 1024 * 1024); // > 2 MiB saturated
      runtime.wsHub.handleConnection(clientB.ws as unknown as WebSocket, {
        method: 'bearer',
        remoteAddress: '127.0.0.1',
        token: { tokenId: 'tok-b' },
      });
      clientB.ws.emit(
        'message',
        JSON.stringify({
          type: 'hello',
          clientId: 'client-b',
          clientName: 'Client B',
          clientVersion: '0.3.4',
          protocolMajor: 1,
          protocolMinor: 2,
        }),
        false,
      );
      clientB.ws.emit(
        'message',
        JSON.stringify({ type: 'stream.subscribe', subscriptions: { ws_sub_sess: 'thumb' } }),
        false,
      );
      await new Promise((r) => setTimeout(r, 10));

      // Live non-immediate frame arrives while B's setSessionTier is suspended; dropped for B due to bufferedAmount
      const f2Bytes = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0xde, 0xad, 0xbe, 0xef]);
      wc.debugger.emit(
        'message',
        { preventDefault() {} },
        'Page.screencastFrame',
        { data: f2Bytes.toString('base64'), sessionId: 501 },
      );
      expect(clientB.binaryFrames).toHaveLength(0);

      // Resume B's setSessionTier -> post-await loop sees lastSentFrameId !== F2.frameId and delivers F2!
      releaseSlowTier();
      await new Promise((r) => setTimeout(r, 15));
      expect(clientB.binaryFrames).toHaveLength(1);
      const decodedB = decodeBinaryFrame(clientB.binaryFrames[0]!);
      expect(decodedB.immediateCapture).toBe(true);
      expect(Array.from(decodedB.jpegBytes)).toEqual(Array.from(f2Bytes));

      // Client C subscribes then immediately unsubscribes (`none`) while setSessionTier is suspended ->
      // post-await loop sees subscriptionGen mismatch & tier 'none', leaking ZERO frames!
      let releaseCancelTier!: () => void;
      slowTierSpy.mockImplementationOnce(async () => {
        await new Promise<void>((resolve) => {
          releaseCancelTier = resolve;
        });
      });
      const clientC = makeFakeWs(0);
      runtime.wsHub.handleConnection(clientC.ws as unknown as WebSocket, {
        method: 'bearer',
        remoteAddress: '127.0.0.1',
        token: { tokenId: 'tok-c' },
      });
      clientC.ws.emit(
        'message',
        JSON.stringify({
          type: 'hello',
          clientId: 'client-c',
          clientName: 'Client C',
          clientVersion: '0.3.4',
          protocolMajor: 1,
          protocolMinor: 2,
        }),
        false,
      );
      clientC.ws.emit(
        'message',
        JSON.stringify({ type: 'stream.subscribe', subscriptions: { ws_sub_sess: 'thumb' } }),
        false,
      );
      await new Promise((r) => setTimeout(r, 10));
      clientC.ws.emit(
        'message',
        JSON.stringify({ type: 'stream.subscribe', subscriptions: { ws_sub_sess: 'none' } }),
        false,
      );
      releaseCancelTier();
      await new Promise((r) => setTimeout(r, 15));
      expect(clientC.binaryFrames).toHaveLength(0);

      slowTierSpy.mockRestore();
      await runtime.stop();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
