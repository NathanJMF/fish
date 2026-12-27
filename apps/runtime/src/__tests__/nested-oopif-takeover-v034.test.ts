import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { OopifTargetRegistry } from '@fish/browser-engine';
import type { CdpSessionTransport, RedactionRect, RedactorGuard } from '@fish/protocol';
import {
  OwnerTakeoverManager,
  SessionManager,
  createFishRuntime,
  loadFishConfig,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type ResolvedHost,
  type SessionFactory,
  type SessionLike,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
} from '../index.js';

interface RecordedCdpCommand {
  method: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

interface NestedOopifSceneConfig {
  l1SessionId: string;
  l1TargetId: string;
  l1OwnerBackendNodeId: number;
  l1Rect: { x: number; y: number; width: number; height: number };
  l2SessionId: string;
  l2TargetId: string;
  l2OwnerBackendNodeId: number;
  l2Rect: { x: number; y: number; width: number; height: number };
  l2ButtonBackendNodeId: number;
  l2InputBackendNodeId: number;
  l2InputRect: { x: number; y: number; width: number; height: number };
}

function rectToQuad(r: { x: number; y: number; width: number; height: number }): number[] {
  return [r.x, r.y, r.x + r.width, r.y, r.x + r.width, r.y + r.height, r.x, r.y + r.height];
}

function pointInRect(
  x: number,
  y: number,
  r: { x: number; y: number; width: number; height: number },
): boolean {
  return x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height;
}

class MockNestedOopifDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
  readonly commands: RecordedCdpCommand[] = [];
  readonly scene: NestedOopifSceneConfig;
  commandInterceptor?: (
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ) => Promise<Record<string, unknown> | undefined> | Record<string, unknown> | undefined;

  private l1Attached = false;
  private l2Attached = false;

  constructor(scene: NestedOopifSceneConfig) {
    super();
    this.scene = scene;
  }

  attach(): void {
    this.attached = true;
  }

  detach(): void {
    this.attached = false;
  }

  isAttached(): boolean {
    return this.attached;
  }

  emitCdpEvent(method: string, params: Record<string, unknown>, sessionId?: string): void {
    this.emit('message', { preventDefault: () => undefined }, method, params, sessionId);
  }

  async sendCommand<T = Record<string, unknown>>(
    method: string,
    commandParams: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    this.commands.push({ method, params: commandParams, sessionId });

    if (this.commandInterceptor) {
      const intercepted = await this.commandInterceptor(method, commandParams, sessionId);
      if (intercepted !== undefined) {
        return intercepted as T;
      }
    }

    if (method === 'Target.setAutoAttach') {
      if (sessionId === undefined && !this.l1Attached) {
        this.l1Attached = true;
        this.emitCdpEvent(
          'Target.attachedToTarget',
          {
            sessionId: this.scene.l1SessionId,
            targetInfo: {
              targetId: this.scene.l1TargetId,
              type: 'iframe',
              title: 'L1 Frame',
              url: 'https://origin-b.test/l1.html',
            },
          },
          undefined,
        );
      } else if (sessionId === this.scene.l1SessionId && !this.l2Attached) {
        this.l2Attached = true;
        this.emitCdpEvent(
          'Target.attachedToTarget',
          {
            sessionId: this.scene.l2SessionId,
            targetInfo: {
              targetId: this.scene.l2TargetId,
              type: 'iframe',
              title: 'L2 Nested Frame',
              url: 'https://origin-c.test/l2.html',
            },
          },
          this.scene.l1SessionId,
        );
      }
      return {} as T;
    }

    if (method === 'Page.getFrameTree') {
      return {
        frameTree: {
          frame: {
            id: 'root-frame',
            url: 'https://origin-a.test/index.html',
            name: '',
          },
          childFrames: [
            {
              frame: {
                id: this.scene.l1TargetId,
                parentId: 'root-frame',
                url: 'https://origin-b.test/l1.html',
                name: 'l1-frame',
              },
            },
          ],
        },
      } as T;
    }

    if (method === 'Page.getLayoutMetrics') {
      return {
        cssLayoutViewport: { pageX: 0, pageY: 0 },
      } as T;
    }

    if (method === 'DOM.getFrameOwner') {
      const frameId = String(commandParams['frameId'] ?? '');
      if (sessionId === undefined && frameId === this.scene.l1TargetId) {
        return { backendNodeId: this.scene.l1OwnerBackendNodeId } as T;
      }
      if (sessionId === this.scene.l1SessionId && frameId === this.scene.l2TargetId) {
        return { backendNodeId: this.scene.l2OwnerBackendNodeId } as T;
      }
      throw new Error(`Unknown frameId '${frameId}' in session '${sessionId ?? 'root'}'`);
    }

    if (method === 'DOM.getBoxModel') {
      const backendNodeId = Number(commandParams['backendNodeId'] ?? 0);
      if (sessionId === undefined && backendNodeId === this.scene.l1OwnerBackendNodeId) {
        const q = rectToQuad(this.scene.l1Rect);
        return {
          model: {
            content: q,
            border: q,
            width: this.scene.l1Rect.width,
            height: this.scene.l1Rect.height,
          },
        } as T;
      }
      if (sessionId === this.scene.l1SessionId && backendNodeId === this.scene.l2OwnerBackendNodeId) {
        const q = rectToQuad(this.scene.l2Rect);
        return {
          model: {
            content: q,
            border: q,
            width: this.scene.l2Rect.width,
            height: this.scene.l2Rect.height,
          },
        } as T;
      }
      return { model: { content: rectToQuad({ x: 0, y: 0, width: 100, height: 30 }) } } as T;
    }

    if (method === 'DOM.getNodeForLocation') {
      const x = Number(commandParams['x'] ?? 0);
      const y = Number(commandParams['y'] ?? 0);
      if (sessionId === undefined) {
        if (pointInRect(x, y, this.scene.l1Rect)) {
          return { backendNodeId: this.scene.l1OwnerBackendNodeId, frameId: 'root-frame' } as T;
        }
        return { backendNodeId: 1001, frameId: 'root-frame' } as T;
      }
      if (sessionId === this.scene.l1SessionId) {
        if (pointInRect(x, y, this.scene.l2Rect)) {
          return {
            backendNodeId: this.scene.l2OwnerBackendNodeId,
            frameId: this.scene.l1TargetId,
          } as T;
        }
        return { backendNodeId: 2001, frameId: this.scene.l1TargetId } as T;
      }
      if (sessionId === this.scene.l2SessionId) {
        if (pointInRect(x, y, this.scene.l2InputRect)) {
          return {
            backendNodeId: this.scene.l2InputBackendNodeId,
            frameId: this.scene.l2TargetId,
          } as T;
        }
        return {
          backendNodeId: this.scene.l2ButtonBackendNodeId,
          frameId: this.scene.l2TargetId,
        } as T;
      }
    }

    if (method === 'DOM.describeNode') {
      const backendNodeId = Number(commandParams['backendNodeId'] ?? 0);
      if (sessionId === this.scene.l2SessionId && backendNodeId === this.scene.l2InputBackendNodeId) {
        return {
          node: {
            backendNodeId,
            nodeName: 'INPUT',
            localName: 'input',
            attributes: ['type', 'text', 'aria-label', 'Nested Input'],
          },
        } as T;
      }
      if (
        sessionId === this.scene.l2SessionId &&
        backendNodeId === this.scene.l2ButtonBackendNodeId
      ) {
        return {
          node: {
            backendNodeId,
            nodeName: 'BUTTON',
            localName: 'button',
            attributes: ['type', 'button'],
          },
        } as T;
      }
      return {
        node: {
          backendNodeId,
          nodeName: 'DIV',
          localName: 'div',
          attributes: [],
        },
      } as T;
    }

    if (method === 'Accessibility.getFullAXTree') {
      if (sessionId === undefined) {
        return {
          nodes: [
            {
              nodeId: 'root-1',
              role: { type: 'role', value: 'RootWebArea' },
              name: { type: 'computedString', value: 'Host Page' },
              childIds: ['root-btn'],
            },
            {
              nodeId: 'root-btn',
              backendDOMNodeId: 1001,
              role: { type: 'role', value: 'button' },
              name: { type: 'computedString', value: 'Host Action' },
            },
          ],
        } as T;
      }
      if (sessionId === this.scene.l1SessionId) {
        return {
          nodes: [
            {
              nodeId: 'l1-root',
              frameId: this.scene.l1TargetId,
              role: { type: 'role', value: 'RootWebArea' },
              name: { type: 'computedString', value: 'L1 Frame' },
              childIds: ['l1-btn'],
            },
            {
              nodeId: 'l1-btn',
              frameId: this.scene.l1TargetId,
              backendDOMNodeId: 2001,
              role: { type: 'role', value: 'button' },
              name: { type: 'computedString', value: 'L1 Button' },
            },
          ],
        } as T;
      }
      if (sessionId === this.scene.l2SessionId) {
        return {
          nodes: [
            {
              nodeId: 'l2-root',
              frameId: this.scene.l2TargetId,
              role: { type: 'role', value: 'RootWebArea' },
              name: { type: 'computedString', value: 'L2 Nested Frame' },
              childIds: ['l2-btn', 'l2-input'],
            },
            {
              nodeId: 'l2-btn',
              frameId: this.scene.l2TargetId,
              backendDOMNodeId: this.scene.l2ButtonBackendNodeId,
              role: { type: 'role', value: 'button' },
              name: { type: 'computedString', value: 'L2 Verify Button' },
            },
            {
              nodeId: 'l2-input',
              frameId: this.scene.l2TargetId,
              backendDOMNodeId: this.scene.l2InputBackendNodeId,
              role: { type: 'role', value: 'textbox' },
              name: { type: 'computedString', value: 'Nested Input' },
            },
          ],
        } as T;
      }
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
  readonly debugger: MockNestedOopifDebugger;
  destroyed = false;
  url = 'https://origin-a.test/index.html';
  title = 'Host Page';
  reloadCount = 0;
  backCount = 0;
  forwardCount = 0;
  loadedUrls: string[] = [];

  constructor(id: number, session: MockSession, scene: NestedOopifSceneConfig) {
    super();
    this.id = id;
    this.session = session;
    this.debugger = new MockNestedOopifDebugger(scene);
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
    this.loadedUrls.push(url);
  }
  stop(): void {}
  focus(): void {}
  close(): void {
    this.destroyed = true;
    this.emit('destroyed');
  }
  canGoBack(): boolean {
    return true;
  }
  canGoForward(): boolean {
    return true;
  }
  goBack(): void {
    this.backCount += 1;
  }
  goForward(): void {
    this.forwardCount += 1;
  }
  reload(): void {
    this.reloadCount += 1;
  }
  setWindowOpenHandler(): void {}
}

class MockHeadlessWindow implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  width: number;
  height: number;
  destroyed = false;

  constructor(webContents: MockWebContents, width: number, height: number) {
    this.webContents = webContents;
    this.width = width;
    this.height = height;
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

function defaultScene(prefix = 't1'): NestedOopifSceneConfig {
  return {
    l1SessionId: `${prefix}-sid-l1`,
    l1TargetId: `${prefix}-target-l1`,
    l1OwnerBackendNodeId: 110,
    l1Rect: { x: 100, y: 120, width: 600, height: 400 },
    l2SessionId: `${prefix}-sid-l2`,
    l2TargetId: `${prefix}-target-l2`,
    l2OwnerBackendNodeId: 210,
    l2Rect: { x: 50, y: 60, width: 300, height: 200 },
    l2ButtonBackendNodeId: 310,
    l2InputBackendNodeId: 320,
    l2InputRect: { x: 90, y: 70, width: 160, height: 32 },
  };
}

function createHarness(scenes?: NestedOopifSceneConfig[]) {
  let nextWcId = 1;
  let nextSceneIdx = 0;
  const sessions = new Map<string, MockSession>();
  const windows: MockHeadlessWindow[] = [];

  const sessionFactory: SessionFactory = {
    fromPartition(partition: string): SessionLike {
      let s = sessions.get(partition);
      if (!s) {
        s = new MockSession();
        sessions.set(partition, s);
      }
      return s;
    },
  };

  const createHeadlessWindow = (opts: HeadlessWindowOptions): HeadlessBrowserWindowLike => {
    const idx = nextSceneIdx++;
    const scene = scenes?.[idx] ?? defaultScene(`tab${idx + 1}`);
    const wc = new MockWebContents(nextWcId++, opts.webPreferences.session as MockSession, scene);
    const win = new MockHeadlessWindow(wc, opts.width, opts.height);
    windows.push(win);
    return win;
  };

  return { sessionFactory, createHeadlessWindow, windows };
}

async function flushMicrotasks(rounds = 8): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('Timed out waiting for condition');
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

describe('Fish v0.3.4 — Nested OOPIF runtime wiring, takeover routing & input serialization', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.useRealTimers();
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTempConfig() {
    const fishDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-v034-test-'));
    tempDirs.push(fishDir);
    return loadFishConfig({
      env: {},
      homeDir: fishDir,
      sensitiveFsOptions: { skipWindowsAcl: true },
    });
  }

  it('recursively attaches L0 -> L1 -> L2 OOPIFs on tab bootstrap and exposes L2 @f2e* refs in browser_snapshot', async () => {
    const harness = createHarness([defaultScene('t1')]);
    const config = makeTempConfig();
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      persistRuntimeFiles: false,
      sensitiveFsOptions: { skipWindowsAcl: true },
    });

    try {
      const ctx = {
        agentId: 'test-agent',
        tokenId: 'tok-1',
        scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
        isRemoteLan: false,
        isAdmin: true,
      };

      const opened = await runtime.agentBackend.invokeTool(
        'browser_open',
        { url: 'https://origin-a.test/index.html', viewport: { width: 1280, height: 800 } },
        ctx,
      );
      const sessionId = opened.session.sessionId;
      const managed = runtime.sessionManager.getSession(sessionId)!;

      // Recursive auto-attach must have registered both L1 (depth 1) and L2 (depth 2)
      const attachedTargets = managed.activeTabOopifRegistry.getAttachedTargets();
      expect(attachedTargets.map((t) => ({ id: t.cdpSessionId, depth: t.depth }))).toEqual([
        { id: 't1-sid-l1', depth: 1 },
        { id: 't1-sid-l2', depth: 2 },
      ]);

      const dbg = harness.windows[0]!.webContents.debugger;
      const autoAttachSessions = dbg.commands
        .filter((c) => c.method === 'Target.setAutoAttach')
        .map((c) => c.sessionId);
      expect(autoAttachSessions).toContain(undefined);
      expect(autoAttachSessions).toContain('t1-sid-l1');
      expect(autoAttachSessions).toContain('t1-sid-l2');

      // browser_snapshot must surface L2 interactive elements with @f2e* refs
      const snap = await runtime.agentBackend.invokeTool(
        'browser_snapshot',
        { sessionId, interactiveOnly: true, includeIframes: true, maxChars: 16_000 },
        ctx,
      );
      expect(snap.yaml).toContain('L2 Verify Button');
      expect(snap.yaml).toContain('Nested Input');
      expect(snap.yaml).toMatch(/@f2e\d+/);
    } finally {
      await runtime.stop();
    }
  });

  it('routes takeover click, pointer-captured drag-select, wheel scroll, and OSR-safe L2 typing with translated coordinates', async () => {
    const scene = defaultScene('t1');
    const harness = createHarness([scene]);
    const config = makeTempConfig();
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      persistRuntimeFiles: false,
      sensitiveFsOptions: { skipWindowsAcl: true },
    });

    try {
      const managed = await runtime.sessionManager.openSession({
        url: 'https://origin-a.test/index.html',
        viewport: { width: 1280, height: 800 },
      });
      const dbg = harness.windows[0]!.webContents.debugger;
      const acquired = await runtime.takeoverManager.acquire({
        sessionId: managed.sessionId,
        clientId: 'owner-1',
        clientName: 'Owner Client',
        takeoverId: 'tk_nested_oopif_takeover_0001',
      });

      const sendInput = (event: Parameters<OwnerTakeoverManager['handleInput']>[0]['event']) => {
        runtime.takeoverManager.handleInput({
          sessionId: managed.sessionId,
          clientId: 'owner-1',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          event,
        });
      };

      // L2 cumulative origin is (100 + 50, 120 + 60) = (150, 180)
      // 1. Click non-editable L2 button at root (200, 230) -> L2 local (50, 50)
      dbg.commands.length = 0;
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 200, y: 230, button: 'left', clickCount: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 200, y: 230, button: 'left', clickCount: 1, modifiers: 0 });

      await waitForCondition(
        () => dbg.commands.filter((c) => c.method === 'Input.dispatchMouseEvent').length >= 2,
      );
      const clickEvents = dbg.commands.filter((c) => c.method === 'Input.dispatchMouseEvent');
      expect(clickEvents[0]).toMatchObject({
        method: 'Input.dispatchMouseEvent',
        sessionId: 't1-sid-l2',
        params: { type: 'mousePressed', x: 50, y: 50, button: 'left' },
      });
      expect(clickEvents[1]).toMatchObject({
        method: 'Input.dispatchMouseEvent',
        sessionId: 't1-sid-l2',
        params: { type: 'mouseReleased', x: 50, y: 50, button: 'left' },
      });

      // 2. Drag-select starting in L2 at root (210, 240) -> moving outside L2 to root (900, 700)
      // Pointer capture must pin mouseMoved and mouseReleased to t1-sid-l2 with translated coords (750, 520).
      dbg.commands.length = 0;
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 210, y: 240, button: 'left', clickCount: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseMoved', x: 900, y: 700, buttons: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 900, y: 700, button: 'left', clickCount: 1, modifiers: 0 });

      await waitForCondition(
        () =>
          dbg.commands.some(
            (c) =>
              c.method === 'Input.dispatchMouseEvent' &&
              c.params['type'] === 'mouseReleased' &&
              c.sessionId === 't1-sid-l2',
          ),
      );
      const dragEvents = dbg.commands.filter((c) => c.method === 'Input.dispatchMouseEvent');
      expect(dragEvents.map((e) => ({ type: e.params['type'], x: e.params['x'], y: e.params['y'], sid: e.sessionId }))).toEqual([
        { type: 'mousePressed', x: 60, y: 60, sid: 't1-sid-l2' },
        { type: 'mouseMoved', x: 750, y: 520, sid: 't1-sid-l2' },
        { type: 'mouseReleased', x: 750, y: 520, sid: 't1-sid-l2' },
      ]);

      // 3. Wheel scroll over L2 at root (220, 250) -> L2 local (70, 70)
      dbg.commands.length = 0;
      sendInput({ kind: 'mouse', action: 'mouseWheel', x: 220, y: 250, deltaX: 0, deltaY: 180, modifiers: 0 });
      await waitForCondition(
        () =>
          dbg.commands.some(
            (c) =>
              c.method === 'Input.dispatchMouseEvent' &&
              c.params['type'] === 'mouseWheel' &&
              c.sessionId === 't1-sid-l2',
          ),
      );
      const wheelEvent = dbg.commands.find(
        (c) => c.method === 'Input.dispatchMouseEvent' && c.params['type'] === 'mouseWheel',
      );
      expect(wheelEvent).toMatchObject({
        sessionId: 't1-sid-l2',
        params: { type: 'mouseWheel', x: 70, y: 70, deltaX: 0, deltaY: 180 },
      });

      // 4. Click editable <input type="text"> inside L2 at root (250, 260) -> L2 local (100, 80)
      // Must focus via DOM.focus (suppressing raw mousePressed/mouseReleased) and route typing via per-codepoint char
      dbg.commands.length = 0;
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 250, y: 260, button: 'left', clickCount: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 250, y: 260, button: 'left', clickCount: 1, modifiers: 0 });
      sendInput({ kind: 'key', action: 'keyDown', key: 'a', code: 'KeyA', text: 'a', modifiers: 0 });
      sendInput({ kind: 'insertText', text: 'bc' });

      await waitForCondition(
        () =>
          dbg.commands.filter(
            (c) =>
              c.method === 'Input.dispatchKeyEvent' &&
              c.params['type'] === 'char' &&
              c.sessionId === 't1-sid-l2',
          ).length >= 3,
      );

      expect(
        dbg.commands.some(
          (c) =>
            c.method === 'DOM.focus' &&
            c.sessionId === 't1-sid-l2' &&
            c.params['backendNodeId'] === scene.l2InputBackendNodeId,
        ),
      ).toBe(true);
      expect(
        dbg.commands.some(
          (c) => c.method === 'Input.dispatchMouseEvent' && c.sessionId === 't1-sid-l2',
        ),
      ).toBe(false);
      expect(dbg.commands.some((c) => c.method === 'Input.insertText')).toBe(false);
      const typedChars = dbg.commands
        .filter((c) => c.method === 'Input.dispatchKeyEvent' && c.params['type'] === 'char')
        .map((c) => ({ sid: c.sessionId, text: c.params['text'] }));
      expect(typedChars).toEqual([
        { sid: 't1-sid-l2', text: 'a' },
        { sid: 't1-sid-l2', text: 'b' },
        { sid: 't1-sid-l2', text: 'c' },
      ]);
    } finally {
      await runtime.stop();
    }
  });

  it('strictly serializes continuous vs discrete inputs (in-flight mouseMoved, pre-press wheel, pre-release drag move)', async () => {
    const scene = defaultScene('t1');
    const harness = createHarness([scene]);
    let currentTime = 1_000;
    const sessionManager = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      now: () => currentTime,
    });
    const takeoverManager = new OwnerTakeoverManager({
      sessionManager,
      continuousInputIntervalMs: 100,
      now: () => currentTime,
    });

    try {
      const managed = await sessionManager.openSession({
        url: 'https://origin-a.test/index.html',
        viewport: { width: 1280, height: 800 },
      });
      const dbg = harness.windows[0]!.webContents.debugger;
      const acquired = await takeoverManager.acquire({
        sessionId: managed.sessionId,
        clientId: 'owner-serial',
        clientName: 'Owner Serial',
        takeoverId: 'tk_serialization_test_0001',
      });

      const sendInput = (event: Parameters<OwnerTakeoverManager['handleInput']>[0]['event']) => {
        takeoverManager.handleInput({
          sessionId: managed.sessionId,
          clientId: 'owner-serial',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          event,
        });
      };

      // Case A: Slow in-flight mouseMoved MUST finish before mousePressed starts
      let resolveSlowMove!: () => void;
      const slowMoveGate = new Promise<void>((resolve) => {
        resolveSlowMove = resolve;
      });
      const orderLog: string[] = [];

      dbg.commandInterceptor = async (method, params) => {
        if (method === 'Input.dispatchMouseEvent') {
          const type = String(params['type']);
          orderLog.push(`start:${type}:${params['x']},${params['y']}`);
          if (type === 'mouseMoved' && Number(params['x']) === 10) {
            await slowMoveGate;
          }
          orderLog.push(`end:${type}:${params['x']},${params['y']}`);
          return {};
        }
        return undefined;
      };

      // Outside L1/L2 (root coordinates 10, 10) for deterministic order inspection
      sendInput({ kind: 'mouse', action: 'mouseMoved', x: 10, y: 10, modifiers: 0 });
      await waitForCondition(() => orderLog.includes('start:mouseMoved:10,10'));

      // Enqueue mousePressed while mouseMoved is still in flight
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 20, y: 20, button: 'left', clickCount: 1, modifiers: 0 });
      await flushMicrotasks(10);

      // mousePressed must NOT have started while slow mouseMoved is still in flight
      expect(orderLog).toEqual(['start:mouseMoved:10,10']);

      // Complete the in-flight move; now mousePressed must execute strictly after
      resolveSlowMove();
      await waitForCondition(() => orderLog.includes('end:mousePressed:20,20'));
      expect(orderLog).toEqual([
        'start:mouseMoved:10,10',
        'end:mouseMoved:10,10',
        'start:mousePressed:20,20',
        'end:mousePressed:20,20',
      ]);

      // Release held button before Case B
      dbg.commandInterceptor = undefined;
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 20, y: 20, button: 'left', clickCount: 1, modifiers: 0 });
      await waitForCondition(() =>
        dbg.commands.some(
          (c) => c.method === 'Input.dispatchMouseEvent' && c.params['type'] === 'mouseReleased',
        ),
      );

      // Case B: Pending wheel flushes BEFORE mousePressed, and stale pending mouseMoved is discarded
      currentTime += 500; // Allow one immediate continuous flush to start the 100ms throttle window
      sendInput({ kind: 'mouse', action: 'mouseMoved', x: 5, y: 5, modifiers: 0 });
      await waitForCondition(() =>
        dbg.commands.some(
          (c) =>
            c.method === 'Input.dispatchMouseEvent' &&
            c.params['type'] === 'mouseMoved' &&
            c.params['x'] === 5,
        ),
      );

      // Now within the 100ms throttle window (currentTime unchanged):
      // queue a stale mouseMoved + mouseWheel, then immediately mousePressed
      dbg.commands.length = 0;
      sendInput({ kind: 'mouse', action: 'mouseMoved', x: 99, y: 99, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseWheel', x: 200, y: 230, deltaX: 0, deltaY: 120, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 200, y: 230, button: 'left', clickCount: 1, modifiers: 0 });

      await waitForCondition(() =>
        dbg.commands.some(
          (c) => c.method === 'Input.dispatchMouseEvent' && c.params['type'] === 'mousePressed',
        ),
      );
      const caseBEvents = dbg.commands
        .filter((c) => c.method === 'Input.dispatchMouseEvent')
        .map((c) => ({
          type: c.params['type'],
          x: c.params['x'],
          y: c.params['y'],
          deltaY: c.params['deltaY'],
          sid: c.sessionId,
        }));
      expect(caseBEvents).toEqual([
        { type: 'mouseWheel', x: 50, y: 50, deltaY: 120, sid: 't1-sid-l2' },
        { type: 'mousePressed', x: 50, y: 50, deltaY: undefined, sid: 't1-sid-l2' },
      ]);

      // Case C: Pending mouseMoved during drag flushes BEFORE mouseReleased preserving drag endpoint
      dbg.commands.length = 0;
      // Still within the 100ms throttle window so mouseMoved stays in pendingMouseMove
      sendInput({ kind: 'mouse', action: 'mouseMoved', x: 260, y: 290, buttons: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 260, y: 290, button: 'left', clickCount: 1, modifiers: 0 });

      await waitForCondition(() =>
        dbg.commands.some(
          (c) => c.method === 'Input.dispatchMouseEvent' && c.params['type'] === 'mouseReleased',
        ),
      );
      const caseCEvents = dbg.commands
        .filter((c) => c.method === 'Input.dispatchMouseEvent')
        .map((c) => ({
          type: c.params['type'],
          x: c.params['x'],
          y: c.params['y'],
          sid: c.sessionId,
        }));
      expect(caseCEvents).toEqual([
        { type: 'mouseMoved', x: 110, y: 110, sid: 't1-sid-l2' },
        { type: 'mouseReleased', x: 110, y: 110, sid: 't1-sid-l2' },
      ]);
    } finally {
      takeoverManager.dispose();
      await sessionManager.closeAllSessions();
    }
  });

  it('preserves oopifRegistry across onActiveTabChanged and disposes previous dispatcher cleanly', async () => {
    const tab1Scene = defaultScene('tab1');
    const tab2Scene: NestedOopifSceneConfig = {
      l1SessionId: 'tab2-sid-l1',
      l1TargetId: 'tab2-target-l1',
      l1OwnerBackendNodeId: 111,
      l1Rect: { x: 200, y: 100, width: 600, height: 400 },
      l2SessionId: 'tab2-sid-l2',
      l2TargetId: 'tab2-target-l2',
      l2OwnerBackendNodeId: 211,
      l2Rect: { x: 40, y: 50, width: 300, height: 200 },
      l2ButtonBackendNodeId: 311,
      l2InputBackendNodeId: 321,
      l2InputRect: { x: 100, y: 80, width: 140, height: 30 },
    };
    const harness = createHarness([tab1Scene, tab2Scene]);
    const config = makeTempConfig();
    const runtime = createFishRuntime({
      config,
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      persistRuntimeFiles: false,
      sensitiveFsOptions: { skipWindowsAcl: true },
    });

    try {
      const managed = await runtime.sessionManager.openSession({
        url: 'https://origin-a.test/tab1',
        viewport: { width: 1280, height: 800 },
      });
      const tab1 = managed.tabs[0]!;

      // Track live onDetach subscriptions on tab1's registry
      let tab1ActiveListeners = 0;
      const origTab1OnDetach = tab1.oopifRegistry.onDetach.bind(tab1.oopifRegistry);
      tab1.oopifRegistry.onDetach = (listener) => {
        tab1ActiveListeners += 1;
        const unsub = origTab1OnDetach(listener);
        let unsubscribed = false;
        return () => {
          if (!unsubscribed) {
            unsubscribed = true;
            tab1ActiveListeners -= 1;
          }
          unsub();
        };
      };

      const acquired = await runtime.takeoverManager.acquire({
        sessionId: managed.sessionId,
        clientId: 'owner-tabs',
        clientName: 'Owner Tabs',
        takeoverId: 'tk_tab_switch_oopif_0001',
      });
      expect(tab1ActiveListeners).toBe(1);

      // Open & activate tab 2 -> triggers onActiveTabChanged with tab2.oopifRegistry
      await runtime.sessionManager.openTab(managed.sessionId, {
        url: 'https://origin-a.test/tab2',
        activate: true,
      });

      // Previous dispatcher's onDetach subscription on tab1 MUST be unsubscribed
      expect(tab1ActiveListeners).toBe(0);

      // Click inside tab2's L2 OOPIF: origin is (200+40, 100+50) = (240, 150)
      // Clicking root (290, 200) -> tab2 L2 local (50, 50)
      const tab2Dbg = harness.windows[1]!.webContents.debugger;
      tab2Dbg.commands.length = 0;
      runtime.takeoverManager.handleInput({
        sessionId: managed.sessionId,
        clientId: 'owner-tabs',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mousePressed', x: 290, y: 200, button: 'left', clickCount: 1, modifiers: 0 },
      });
      runtime.takeoverManager.handleInput({
        sessionId: managed.sessionId,
        clientId: 'owner-tabs',
        leaseId: acquired.leaseId,
        controlEpoch: acquired.controlEpoch,
        event: { kind: 'mouse', action: 'mouseReleased', x: 290, y: 200, button: 'left', clickCount: 1, modifiers: 0 },
      });

      await waitForCondition(
        () => tab2Dbg.commands.filter((c) => c.method === 'Input.dispatchMouseEvent').length >= 2,
      );
      const tab2Clicks = tab2Dbg.commands.filter((c) => c.method === 'Input.dispatchMouseEvent');
      expect(tab2Clicks[0]).toMatchObject({
        sessionId: 'tab2-sid-l2',
        params: { type: 'mousePressed', x: 50, y: 50 },
      });
      expect(tab2Clicks[1]).toMatchObject({
        sessionId: 'tab2-sid-l2',
        params: { type: 'mouseReleased', x: 50, y: 50 },
      });
    } finally {
      await runtime.stop();
    }
  });

  it('disposes dispatcher and unsubscribes onDetach cleanly across all 6 teardown paths without leaks', async () => {
    const harness = createHarness();
    const sessionManager = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });
    const takeoverManager = new OwnerTakeoverManager({
      sessionManager,
      leaseDurationMs: 60,
      disconnectGraceMs: 60,
    });

    const trackRegistry = (registry: OopifTargetRegistry) => {
      const counter = { active: 0, totalSubscribed: 0, totalUnsubscribed: 0 };
      const orig = registry.onDetach.bind(registry);
      registry.onDetach = (listener) => {
        counter.active += 1;
        counter.totalSubscribed += 1;
        const unsub = orig(listener);
        let done = false;
        return () => {
          if (!done) {
            done = true;
            counter.active -= 1;
            counter.totalUnsubscribed += 1;
          }
          unsub();
        };
      };
      return counter;
    };

    try {
      // Path 1 & 2: force transfer + normal release
      const s1 = await sessionManager.openSession({ url: 'https://origin-a.test/s1' });
      const c1 = trackRegistry(s1.activeTabOopifRegistry);

      await takeoverManager.acquire({
        sessionId: s1.sessionId,
        clientId: 'client-a',
        clientName: 'Client A',
        takeoverId: 'tk_teardown_path_1_aaa',
      });
      expect(c1.active).toBe(1);

      const forced = await takeoverManager.acquire({
        sessionId: s1.sessionId,
        clientId: 'client-b',
        clientName: 'Client B',
        takeoverId: 'tk_teardown_path_1_bbb',
        force: true,
      });
      expect(c1.active).toBe(1);
      expect(c1.totalSubscribed).toBe(2);
      expect(c1.totalUnsubscribed).toBe(1);

      await takeoverManager.release({
        sessionId: s1.sessionId,
        clientId: 'client-b',
        leaseId: forced.leaseId,
      });
      expect(c1.active).toBe(0);
      expect(c1.totalUnsubscribed).toBe(2);

      // Path 3: handleFailClosedExpiry (lease_expired)
      await takeoverManager.acquire({
        sessionId: s1.sessionId,
        clientId: 'client-c',
        clientName: 'Client C',
        takeoverId: 'tk_teardown_path_3_ccc',
      });
      expect(c1.active).toBe(1);
      await waitForCondition(() => takeoverManager.getTakeoverState(s1.sessionId).status === 'idle');
      expect(c1.active).toBe(0);

      // Resume paused session before Path 4
      await sessionManager.resumeSession(s1.sessionId);

      // Path 4: handleSessionClosed
      await takeoverManager.acquire({
        sessionId: s1.sessionId,
        clientId: 'client-d',
        clientName: 'Client D',
        takeoverId: 'tk_teardown_path_4_ddd',
      });
      expect(c1.active).toBe(1);
      takeoverManager.handleSessionClosed(s1.sessionId);
      expect(c1.active).toBe(0);

      // Path 5: onActiveTabChanged
      const s2 = await sessionManager.openSession({ url: 'https://origin-a.test/s2' });
      const c2 = trackRegistry(s2.activeTabOopifRegistry);
      await takeoverManager.acquire({
        sessionId: s2.sessionId,
        clientId: 'client-e',
        clientName: 'Client E',
        takeoverId: 'tk_teardown_path_5_eee',
      });
      expect(c2.active).toBe(1);
      await takeoverManager.onActiveTabChanged(
        s2.sessionId,
        s2.cdp,
        s2.activeTabRedactor,
        s2.activeTabOopifRegistry,
      );
      expect(c2.active).toBe(1);
      expect(c2.totalSubscribed).toBe(2);
      expect(c2.totalUnsubscribed).toBe(1);

      // Path 6: OwnerTakeoverManager.dispose()
      takeoverManager.dispose();
      expect(c2.active).toBe(0);
      expect(c2.totalUnsubscribed).toBe(2);
    } finally {
      takeoverManager.dispose();
      await sessionManager.closeAllSessions();
    }
  });

  it('resets dispatcher focus/capture/select state on input.navigate and invalidates geometry cache on navigate & resize', async () => {
    const scene = defaultScene('t1');
    const harness = createHarness([scene]);
    const sessionManager = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
    });
    const takeoverManager = new OwnerTakeoverManager({ sessionManager });

    try {
      const managed = await sessionManager.openSession({
        url: 'https://origin-a.test/start',
        viewport: { width: 1280, height: 800 },
      });
      const tab = managed.tabs[0]!;
      const wc = harness.windows[0]!.webContents;
      const dbg = wc.debugger;
      const invalidateSpy = vi.spyOn(tab.oopifRegistry, 'invalidateGeometryCache');

      const acquired = await takeoverManager.acquire({
        sessionId: managed.sessionId,
        clientId: 'owner-nav',
        clientName: 'Owner Nav',
        takeoverId: 'tk_navigate_reset_0001',
      });

      const sendInput = (event: Parameters<OwnerTakeoverManager['handleInput']>[0]['event']) => {
        takeoverManager.handleInput({
          sessionId: managed.sessionId,
          clientId: 'owner-nav',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          event,
        });
      };

      // Focus editable input inside L2 OOPIF -> sets focusedCdpSessionId = 't1-sid-l2'
      sendInput({ kind: 'mouse', action: 'mousePressed', x: 250, y: 260, button: 'left', clickCount: 1, modifiers: 0 });
      sendInput({ kind: 'mouse', action: 'mouseReleased', x: 250, y: 260, button: 'left', clickCount: 1, modifiers: 0 });
      await waitForCondition(() =>
        dbg.commands.some((c) => c.method === 'DOM.focus' && c.sessionId === 't1-sid-l2'),
      );

      // Navigate via input.navigate -> must reset dispatcher focus state AND invalidate geometry cache
      invalidateSpy.mockClear();
      dbg.commands.length = 0;
      sendInput({ kind: 'navigate', action: 'reload' });
      await waitForCondition(() => wc.reloadCount === 1);
      expect(invalidateSpy).toHaveBeenCalled();

      // Subsequent key input MUST route to root (sessionId === undefined), NOT stale 't1-sid-l2'
      sendInput({ kind: 'key', action: 'keyDown', key: 'x', code: 'KeyX', text: 'x', modifiers: 0 });
      await waitForCondition(() =>
        dbg.commands.some((c) => c.method === 'Input.dispatchKeyEvent'),
      );
      const postNavKey = dbg.commands.find((c) => c.method === 'Input.dispatchKeyEvent');
      expect(postNavKey?.sessionId).toBeUndefined();

      // Verify resizeSession, did-navigate, and did-navigate-in-page invalidate geometry cache
      invalidateSpy.mockClear();
      await sessionManager.resizeSession(managed.sessionId, { width: 1024, height: 768 });
      expect(invalidateSpy).toHaveBeenCalled();

      invalidateSpy.mockClear();
      wc.emit('did-navigate', { preventDefault: () => undefined }, 'https://origin-a.test/next');
      expect(invalidateSpy).toHaveBeenCalledTimes(1);

      invalidateSpy.mockClear();
      wc.emit(
        'did-navigate-in-page',
        { preventDefault: () => undefined },
        'https://origin-a.test/next#hash',
      );
      expect(invalidateSpy).toHaveBeenCalledTimes(1);
    } finally {
      takeoverManager.dispose();
      await sessionManager.closeAllSessions();
    }
  });

  it('forwards all 3 addTaintedNode args and optional oopifSessions in fallback createTabRedactorScope', async () => {
    const harness = createHarness();
    const recordedAdds: Array<[number, string | undefined, string | undefined]> = [];
    const recordedRedactionCalls: Array<readonly unknown[] | undefined> = [];

    const customParentGuard: RedactorGuard = {
      isSessionTainted: () => false,
      markTainted: () => undefined,
      registerSecret: () => undefined,
      isTaintedNode: () => false,
      addTaintedNode: (id, frameId, cdpSessionId) => {
        recordedAdds.push([id, frameId, cdpSessionId]);
      },
      scrubText: (text) => text,
      assertEvaluateAllowed: () => undefined,
      assertActionAllowed: () => undefined,
      getRedactionRects: (async (
        _cdp: CdpSessionTransport,
        oopifSessions?: readonly unknown[],
      ): Promise<RedactionRect[]> => {
        recordedRedactionCalls.push(oopifSessions);
        return [];
      }) as RedactorGuard['getRedactionRects'],
      zeroize: () => undefined,
    };

    const sessionManager = new SessionManager({
      sessionFactory: harness.sessionFactory,
      createHeadlessWindow: harness.createHeadlessWindow,
      createRedactorGuard: () => customParentGuard,
    });

    try {
      const managed = await sessionManager.openSession({ url: 'https://origin-a.test/' });
      const tab1 = managed.tabs[0]!;
      tab1.tabRedactor.addTaintedNode(77, 'frame-l2', 'tab1-sid-l2');
      expect(tab1.tabRedactor.isTaintedNode(77)).toBe(true);
      expect(recordedAdds).toEqual([[77, 'frame-l2', 'tab1-sid-l2']]);

      const oopifSessions = [{ cdpSessionId: 'tab1-sid-l2', frameId: 'frame-l2' }];
      await (
        tab1.tabRedactor as RedactorGuard & {
          getRedactionRects(
            cdp: CdpSessionTransport,
            oopifSessions?: readonly unknown[],
          ): Promise<RedactionRect[]>;
        }
      ).getRedactionRects(tab1.cdp, oopifSessions);
      expect(recordedRedactionCalls).toEqual([oopifSessions]);
    } finally {
      await sessionManager.closeAllSessions();
    }
  });
});
