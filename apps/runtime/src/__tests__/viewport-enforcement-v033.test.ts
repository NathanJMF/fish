import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { CdpEventHandler, CdpSessionTransport } from '@fish/protocol';
import {
  ScreencastManager,
  SessionManager,
  buildCandidateBWindowOptions,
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

  async send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
  ): Promise<T> {
    this.commands.push({ method, params });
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
}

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
  ) => unknown | Promise<unknown>;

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
      return (await this.commandHandler(method, commandParams)) as T;
    }
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02, 0x03, 0x04]).toString('base64'),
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
  url = 'about:blank';
  title = '';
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
  invalidate(): void {}
  setWindowOpenHandler(): void {}
  setWebRTCIPHandlingPolicy(): void {}
}

class MockHeadlessWindow implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  readonly options: HeadlessWindowOptions;
  width: number;
  height: number;
  destroyed = false;
  private readonly maxClampWidth?: number;
  private readonly maxClampHeight?: number;

  constructor(
    wc: MockWebContents,
    options: HeadlessWindowOptions,
    clamp?: { maxWidth?: number; maxHeight?: number },
  ) {
    this.webContents = wc;
    this.options = options;
    this.maxClampWidth = clamp?.maxWidth;
    this.maxClampHeight = clamp?.maxHeight;
    this.width = this.applyClampWidth(options.width);
    this.height = this.applyClampHeight(options.height);
  }

  private applyClampWidth(w: number): number {
    return this.maxClampWidth !== undefined ? Math.min(w, this.maxClampWidth) : w;
  }

  private applyClampHeight(h: number): number {
    return this.maxClampHeight !== undefined ? Math.min(h, this.maxClampHeight) : h;
  }

  setContentSize(width: number, height: number): void {
    this.width = this.applyClampWidth(width);
    this.height = this.applyClampHeight(height);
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

function createHarness(opts?: {
  clamp?: { maxWidth?: number; maxHeight?: number };
  onWindowCreated?: (win: MockHeadlessWindow) => void;
}) {
  let nextId = 1;
  const windows: MockHeadlessWindow[] = [];
  const receivedWindowOptions: HeadlessWindowOptions[] = [];
  const sessionFactory: SessionFactory = {
    fromPartition: () => new MockSession(),
  };
  const createHeadlessWindow = (options: HeadlessWindowOptions): MockHeadlessWindow => {
    receivedWindowOptions.push(options);
    const wc = new MockWebContents(nextId++, options.webPreferences.session as MockSession);
    const win = new MockHeadlessWindow(wc, options, opts?.clamp);
    opts?.onWindowCreated?.(win);
    windows.push(win);
    return win;
  };
  return { sessionFactory, createHeadlessWindow, windows, receivedWindowOptions };
}

describe('Fish Runtime v0.3.3 — Exact Viewport Enforcement & Zero Click-Offset Fix', () => {
  it('1. Offscreen BrowserWindow options enforce frame:false, thickFrame:false, and enableLargerThanScreen:true', async () => {
    const harness = createHarness();
    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    const managed = await sm.openSession({
      sessionId: 'vp_opts_sess',
      viewport: { width: 1920, height: 1080 },
    });

    expect(harness.receivedWindowOptions).toHaveLength(1);
    const passed = harness.receivedWindowOptions[0]!;
    expect(passed).toMatchObject({
      show: false,
      width: 1920,
      height: 1080,
      useContentSize: true,
      frame: false,
      thickFrame: false,
      enableLargerThanScreen: true,
      webPreferences: {
        offscreen: true,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        webSecurity: true,
        allowRunningInsecureContent: false,
        devTools: false,
        backgroundThrottling: false,
      },
    });

    const electronOpts = buildCandidateBWindowOptions(passed);
    expect(electronOpts).toMatchObject({
      show: false,
      width: 1920,
      height: 1080,
      useContentSize: true,
      frame: false,
      thickFrame: false,
      enableLargerThanScreen: true,
      webPreferences: {
        offscreen: true,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        webSecurity: true,
        allowRunningInsecureContent: false,
        devTools: false,
        backgroundThrottling: false,
      },
    });

    await sm.closeSession(managed.sessionId);
  });

  it('2. Emulation.setDeviceMetricsOverride is enforced on initial tab, new tabs, last-tab replacement, and resizeSession across all tabs', async () => {
    const harness = createHarness();
    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    const managed = await sm.openSession({
      sessionId: 'vp_cdp_sess',
      viewport: { width: 1280, height: 800 },
    });

    const tab1Win = harness.windows[0]!;
    expect(
      tab1Win.webContents.debugger.commands.filter(
        (c) => c.method === 'Emulation.setDeviceMetricsOverride',
      ),
    ).toEqual([
      {
        method: 'Emulation.setDeviceMetricsOverride',
        params: {
          width: 1280,
          height: 800,
          deviceScaleFactor: 1,
          mobile: false,
        },
        sessionId: undefined,
      },
    ]);

    // Open a second tab -> also applies Emulation.setDeviceMetricsOverride
    const tab2Res = await sm.openTab(managed.sessionId, {
      url: 'https://example.com/second',
      activate: false,
    });
    const tab2Win = harness.windows[1]!;
    expect(
      tab2Win.webContents.debugger.commands.filter(
        (c) => c.method === 'Emulation.setDeviceMetricsOverride',
      ),
    ).toEqual([
      {
        method: 'Emulation.setDeviceMetricsOverride',
        params: {
          width: 1280,
          height: 800,
          deviceScaleFactor: 1,
          mobile: false,
        },
        sessionId: undefined,
      },
    ]);

    // Resize session to 1440x900 -> enforces override on ALL tabs
    const resized = await sm.resizeSession(managed.sessionId, { width: 1440, height: 900 });
    expect(resized).toEqual({ width: 1440, height: 900 });
    expect(sm.getSessionViewport(managed.sessionId)).toEqual({ width: 1440, height: 900 });

    for (const win of [tab1Win, tab2Win]) {
      expect(win.getContentSize()).toEqual([1440, 900]);
      const overrides = win.webContents.debugger.commands.filter(
        (c) => c.method === 'Emulation.setDeviceMetricsOverride',
      );
      expect(overrides.at(-1)?.params).toEqual({
        width: 1440,
        height: 900,
        deviceScaleFactor: 1,
        mobile: false,
      });
    }

    // Close tab2 then close last remaining tab1 -> replacement tab gets current 1440x900 override
    await sm.closeTab(managed.sessionId, tab2Res.tab.tabId);
    const tab1Id = managed.tabs[0]!.tabId;
    await sm.closeTab(managed.sessionId, tab1Id);
    const replacementWin = harness.windows[2]!;
    expect(
      replacementWin.webContents.debugger.commands.filter(
        (c) => c.method === 'Emulation.setDeviceMetricsOverride',
      ),
    ).toEqual([
      {
        method: 'Emulation.setDeviceMetricsOverride',
        params: {
          width: 1440,
          height: 900,
          deviceScaleFactor: 1,
          mobile: false,
        },
        sessionId: undefined,
      },
    ]);

    await sm.closeSession(managed.sessionId);
  });

  it('3. Falls back to win.getContentSize() when Emulation.setDeviceMetricsOverride fails and guards against stale resize races', async () => {
    // Simulate a Win32 WorkingArea clamp to 1280x752 when CDP Emulation override fails
    const harness = createHarness({
      clamp: { maxWidth: 1280, maxHeight: 752 },
      onWindowCreated: (win) => {
        win.webContents.debugger.commandHandler = async (method) => {
          if (method === 'Emulation.setDeviceMetricsOverride') {
            throw new Error('Emulation domain unavailable');
          }
          return {};
        };
      },
    });

    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    // Initial tab creation requests 1280x800, CDP fails, getContentSize returns [1280, 752] -> synced!
    const managed = await sm.openSession({
      sessionId: 'vp_fallback_sess',
      viewport: { width: 1280, height: 800 },
    });
    expect(managed.viewport).toEqual({ width: 1280, height: 752 });
    expect(sm.getSessionViewport(managed.sessionId)).toEqual({ width: 1280, height: 752 });

    // Resizing to 1440x900 with failing CDP override also syncs to clamped [1280, 752]
    const clampedResize = await sm.resizeSession(managed.sessionId, { width: 1440, height: 900 });
    expect(clampedResize).toEqual({ width: 1280, height: 752 });
    expect(managed.viewport).toEqual({ width: 1280, height: 752 });

    // Race guard: if resize #1 (1440x900, slow failure) is superseded by resize #2 (1024x700, succeeds),
    // resize #1's late failure MUST NOT overwrite managed.viewport with a stale clamped size!
    let rejectSlowFirst!: (err: Error) => void;
    let firstOverrideCalls = 0;
    const win = harness.windows[0]!;
    win.webContents.debugger.commandHandler = (method) => {
      if (method === 'Emulation.setDeviceMetricsOverride') {
        firstOverrideCalls += 1;
        if (firstOverrideCalls === 1) {
          return new Promise((_, reject) => {
            rejectSlowFirst = reject;
          });
        }
        return Promise.resolve({});
      }
      return Promise.resolve({});
    };

    const slowResizeP = sm.resizeSession(managed.sessionId, { width: 1440, height: 900 });
    const fastResizeP = sm.resizeSession(managed.sessionId, { width: 1024, height: 700 });
    await fastResizeP;
    expect(managed.viewport).toEqual({ width: 1024, height: 700 });

    rejectSlowFirst(new Error('late stale failure'));
    await slowResizeP;
    expect(managed.viewport).toEqual({ width: 1024, height: 700 });

    await sm.closeSession(managed.sessionId);
  });

  it('4. Background tab CDP override failure does not override a succeeding active tab viewport during resizeSession', async () => {
    const harness = createHarness({ clamp: { maxWidth: 1280, maxHeight: 752 } });
    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    const managed = await sm.openSession({
      sessionId: 'vp_bg_fail_sess',
      viewport: { width: 1280, height: 800 },
    });
    await sm.openTab(managed.sessionId, { url: 'https://example.com/bg', activate: false });

    const bgWin = harness.windows[1]!;
    bgWin.webContents.debugger.commandHandler = async (method) => {
      if (method === 'Emulation.setDeviceMetricsOverride') {
        throw new Error('background tab detached');
      }
      return {};
    };

    const resized = await sm.resizeSession(managed.sessionId, { width: 1440, height: 900 });
    expect(resized).toEqual({ width: 1440, height: 900 });
    expect(managed.viewport).toEqual({ width: 1440, height: 900 });

    await sm.closeSession(managed.sessionId);
  });

  it('5. captureImmediateFrame calls Page.captureScreenshot with fromSurface:true and omits clip', async () => {
    const cdp = new MockCdpTransport();
    const wc = new MockWebContents(10, new MockSession());
    const emitted: ScreencastFramePayload[] = [];
    const sc = new ScreencastManager({
      onFrame: (payload) => emitted.push(payload),
    });

    sc.registerSession('sess_noclip', cdp, {
      webContents: wc,
      initialTier: 'none',
      getViewport: () => ({ width: 1280, height: 800 }),
    });

    // Idle captureImmediateFrame
    const idleFrame = await sc.captureImmediateFrame('sess_noclip');
    expect(idleFrame).not.toBeNull();
    const idleShot = cdp.commands.find((c) => c.method === 'Page.captureScreenshot')!;
    expect(idleShot.params).toEqual({
      format: 'jpeg',
      quality: 65,
      fromSurface: true,
    });
    expect(idleShot.params).not.toHaveProperty('clip');
    expect(emitted.at(-1)?.viewportWidth).toBe(1280);
    expect(emitted.at(-1)?.viewportHeight).toBe(800);

    // Active takeover tier captureImmediateFrame
    cdp.commands.length = 0;
    await sc.setSessionTier('sess_noclip', 'takeover');
    await Promise.resolve();
    const activeShot = cdp.commands.find((c) => c.method === 'Page.captureScreenshot')!;
    expect(activeShot.params).toEqual({
      format: 'jpeg',
      quality: 65,
      fromSurface: true,
    });
    expect(activeShot.params).not.toHaveProperty('clip');

    sc.dispose();
  });

  it('6. Takeover viewport resize and handback restore await Emulation.setDeviceMetricsOverride cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-v033-takeover-vp-'));
    const harness = createHarness();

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

      const managed = await runtime.sessionManager.openSession({
        sessionId: 'takeover_vp_sess',
        viewport: { width: 1280, height: 800 },
      });
      const win = harness.windows[0]!;

      const acq = await runtime.takeoverManager.acquire({
        sessionId: 'takeover_vp_sess',
        clientId: 'owner-vp',
        clientName: 'Owner VP',
        takeoverId: 'takeover_vp_0123456789abcdef',
      });

      win.webContents.debugger.commands.length = 0;

      // Owner resizes viewport during takeover
      runtime.takeoverManager.handleInput({
        sessionId: 'takeover_vp_sess',
        clientId: 'owner-vp',
        leaseId: acq.leaseId,
        controlEpoch: acq.controlEpoch,
        event: { kind: 'viewport', width: 1440, height: 900 },
      });
      await vi.waitFor(() => {
        expect(managed.viewport).toEqual({ width: 1440, height: 900 });
        expect(
          win.webContents.debugger.commands.find(
            (c) => c.method === 'Emulation.setDeviceMetricsOverride',
          )?.params,
        ).toEqual({
          width: 1440,
          height: 900,
          deviceScaleFactor: 1,
          mobile: false,
        });
      });

      // Release restores pre-takeover 1280x800 via Emulation.setDeviceMetricsOverride BEFORE captureImmediateFrame
      win.webContents.debugger.commands.length = 0;
      await runtime.takeoverManager.release({
        sessionId: 'takeover_vp_sess',
        clientId: 'owner-vp',
        leaseId: acq.leaseId,
      });

      const overrideIdx = win.webContents.debugger.commands.findIndex(
        (c) =>
          c.method === 'Emulation.setDeviceMetricsOverride' &&
          c.params.width === 1280 &&
          c.params.height === 800,
      );
      const shotIdx = win.webContents.debugger.commands.findIndex(
        (c) => c.method === 'Page.captureScreenshot',
      );
      expect(overrideIdx).toBeGreaterThanOrEqual(0);
      expect(shotIdx).toBeGreaterThan(overrideIdx);
      expect(win.webContents.debugger.commands[shotIdx]?.params).toEqual({
        format: 'jpeg',
        quality: 65,
        fromSurface: true,
      });

      await runtime.stop();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('7. Concurrent resizeSession during openTab viewport bootstrap re-syncs the new tab to the latest viewport', async () => {
    let releaseFirstTab2Override!: () => void;
    let firstTab2OverrideEntered!: () => void;
    const firstTab2OverrideEnteredP = new Promise<void>((resolve) => {
      firstTab2OverrideEntered = resolve;
    });
    let tab2OverrideCalls = 0;

    const harness = createHarness({
      onWindowCreated: (win) => {
        if (win.webContents.id === 2) {
          win.webContents.debugger.commandHandler = async (method) => {
            if (method === 'Emulation.setDeviceMetricsOverride') {
              tab2OverrideCalls += 1;
              if (tab2OverrideCalls === 1) {
                firstTab2OverrideEntered();
                await new Promise<void>((resolve) => {
                  releaseFirstTab2Override = resolve;
                });
              }
            }
            return {};
          };
        }
      },
    });

    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    const managed = await sm.openSession({
      sessionId: 'vp_race_opentab_sess',
      viewport: { width: 1280, height: 800 },
    });

    // Start opening tab 2 while viewport is 1280x800; pause inside its initial Emulation.setDeviceMetricsOverride
    const openTabP = sm.openTab(managed.sessionId, {
      url: 'https://example.com/racing-tab',
      activate: true,
    });
    await firstTab2OverrideEnteredP;

    // Concurrent resizeSession fires BEFORE tab 2 is pushed to managed.tabs!
    await sm.resizeSession(managed.sessionId, { width: 1440, height: 900 });

    // Unblock tab 2's initial override -> bootstrap loop MUST detect generation bump and re-sync to 1440x900
    releaseFirstTab2Override();
    await openTabP;

    const tab2Win = harness.windows[1]!;
    expect(managed.viewport).toEqual({ width: 1440, height: 900 });
    expect(tab2Win.getContentSize()).toEqual([1440, 900]);
    const tab2Overrides = tab2Win.webContents.debugger.commands.filter(
      (c) => c.method === 'Emulation.setDeviceMetricsOverride',
    );
    expect(tab2Overrides.length).toBe(2);
    expect(tab2Overrides.at(-1)?.params).toEqual({
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });

    await sm.closeSession(managed.sessionId);
  });

  it('8. Failing CDP override on background openTab({ activate: false }) does not clobber active tab managed.viewport', async () => {
    const harness = createHarness({
      clamp: { maxWidth: 1280, maxHeight: 752 },
      onWindowCreated: (win) => {
        if (win.webContents.id === 2) {
          win.webContents.debugger.commandHandler = async (method) => {
            if (method === 'Emulation.setDeviceMetricsOverride') {
              throw new Error('background tab emulation unavailable');
            }
            return {};
          };
        }
      },
    });

    const sm = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });

    // Active tab 1 succeeds Emulation.setDeviceMetricsOverride at 1280x800
    const managed = await sm.openSession({
      sessionId: 'vp_bg_opentab_sess',
      viewport: { width: 1280, height: 800 },
    });
    expect(managed.viewport).toEqual({ width: 1280, height: 800 });

    // Background tab 2 fails Emulation.setDeviceMetricsOverride and its getContentSize is clamped to 1280x752
    await sm.openTab(managed.sessionId, {
      url: 'https://example.com/bg-clamped',
      activate: false,
    });

    // Active tab's authoritative 1280x800 viewport MUST remain intact!
    expect(managed.viewport).toEqual({ width: 1280, height: 800 });
    expect(sm.getSessionViewport(managed.sessionId)).toEqual({ width: 1280, height: 800 });

    await sm.closeSession(managed.sessionId);
  });
});
