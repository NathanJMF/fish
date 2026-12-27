import { describe, expect, it, vi } from 'vitest';
import type { CdpEventHandler, CdpSessionTransport } from '@fish/protocol';
import {
  MAX_OOPIF_DEPTH,
  OopifTargetRegistry,
  readSessionScrollOffset,
} from '../index.js';

interface RecordedCall {
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

class MockCdp implements CdpSessionTransport {
  public readonly calls: RecordedCall[] = [];
  private readonly handlers = new Map<string, Set<CdpEventHandler>>();
  private readonly responders = new Map<
    string,
    (params?: Record<string, unknown>, sessionId?: string) => unknown | Promise<unknown>
  >();

  public onMethod(
    method: string,
    fn: (params?: Record<string, unknown>, sessionId?: string) => unknown | Promise<unknown>,
  ): void {
    this.responders.set(method, fn);
  }

  public async send<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T> {
    this.calls.push({ method, params, sessionId });
    const fn = this.responders.get(method);
    if (fn) {
      return (await fn(params, sessionId)) as T;
    }
    return {} as T;
  }

  public on(event: string, handler: CdpEventHandler): void {
    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
    }
    set.add(handler);
  }

  public off(event: string, handler: CdpEventHandler): void {
    this.handlers.get(event)?.delete(handler);
  }

  public emit(event: string, params: Record<string, unknown>, sessionId?: string): void {
    const set = this.handlers.get(event);
    if (!set) return;
    for (const handler of Array.from(set)) {
      handler(params, sessionId);
    }
  }
}

function quad(x: number, y: number, w: number, h: number): number[] {
  return [x, y, x + w, y, x + w, y + h, x, y + h];
}

describe('OopifTargetRegistry', () => {
  const viewport = { width: 1280, height: 720 };

  it('recursively auto-attaches L0 -> L1 -> L2 -> L3 via senderSessionId (with "" -> undefined and parentSessionId fallback) without flooding DOM.enable', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    cdp.onMethod('Target.setAutoAttach', async (_params, sessionId) => {
      if (sessionId === undefined) {
        // Simulate L1 arriving with empty-string senderSessionId (treated as root)
        cdp.emit(
          'Target.attachedToTarget',
          {
            sessionId: 'sess-l1',
            targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://origin-b.test/', title: 'L1' },
          },
          '',
        );
      } else if (sessionId === 'sess-l1') {
        // Simulate L2 arriving via 2nd callback arg senderSessionId
        cdp.emit(
          'Target.attachedToTarget',
          {
            sessionId: 'sess-l2',
            targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://origin-c.test/', title: 'L2' },
          },
          'sess-l1',
        );
      } else if (sessionId === 'sess-l2') {
        // Simulate L3 arriving via params['parentSessionId'] fallback
        cdp.emit('Target.attachedToTarget', {
          sessionId: 'sess-l3',
          parentSessionId: 'sess-l2',
          targetInfo: { targetId: 't-l3', type: 'iframe', url: 'https://origin-d.test/', title: 'L3' },
        });
      }
      return {};
    });

    await registry.ensureAutoAttach();

    const targets = registry.getAttachedTargets();
    expect(targets.map((t) => ({ id: t.cdpSessionId, parent: t.parentCdpSessionId, depth: t.depth }))).toEqual([
      { id: 'sess-l1', parent: undefined, depth: 1 },
      { id: 'sess-l2', parent: 'sess-l1', depth: 2 },
      { id: 'sess-l3', parent: 'sess-l2', depth: 3 },
    ]);

    const autoAttachSessions = cdp.calls
      .filter((c) => c.method === 'Target.setAutoAttach')
      .map((c) => c.sessionId);
    expect(autoAttachSessions).toEqual([undefined, 'sess-l1', 'sess-l2', 'sess-l3']);
    // Must NOT flood DOM.enable on attach!
    expect(cdp.calls.some((c) => c.method === 'DOM.enable')).toBe(false);

    registry.dispose();
  });

  it('rejects self-cycles, ancestor cycles, orphaned late attaches, and depth > MAX_OOPIF_DEPTH', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    // Self-cycle rejected
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 'self-1',
        targetInfo: { targetId: 't-self', type: 'iframe', url: 'https://a.test/' },
      },
      'self-1',
    );
    expect(registry.isSessionAttached('self-1')).toBe(false);

    // Orphaned late attach rejected (parent not attached)
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 'orphan-1',
        targetInfo: { targetId: 't-orphan', type: 'iframe', url: 'https://a.test/' },
      },
      'nonexistent-parent',
    );
    expect(registry.isSessionAttached('orphan-1')).toBe(false);

    // Build chain up to MAX_OOPIF_DEPTH (10)
    let parent: string | undefined;
    for (let depth = 1; depth <= MAX_OOPIF_DEPTH; depth += 1) {
      const sid = `sess-${depth}`;
      cdp.emit(
        'Target.attachedToTarget',
        {
          sessionId: sid,
          targetInfo: { targetId: `t-${depth}`, type: 'iframe', url: `https://d${depth}.test/` },
        },
        parent,
      );
      expect(registry.isSessionAttached(sid)).toBe(true);
      parent = sid;
    }

    // Depth 11 (> MAX_OOPIF_DEPTH) rejected
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 'sess-11',
        targetInfo: { targetId: 't-11', type: 'iframe', url: 'https://d11.test/' },
      },
      `sess-${MAX_OOPIF_DEPTH}`,
    );
    expect(registry.isSessionAttached('sess-11')).toBe(false);

    // Ancestor cycle attempt (re-attaching sess-1 under its descendant sess-3) rejected
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 'sess-1',
        targetInfo: { targetId: 't-1', type: 'iframe', url: 'https://d1.test/' },
      },
      'sess-3',
    );
    const l1 = registry.getAttachedTargets().find((t) => t.cdpSessionId === 'sess-1');
    expect(l1?.parentCdpSessionId).toBeUndefined();
    expect(l1?.depth).toBe(1);

    registry.dispose();
  });

  it('updates url/title on Target.targetInfoChanged, invalidates geometry cache, and recursively prunes descendants on detach', async () => {
    const cdp = new MockCdp();
    let nowMs = 1_000;
    const registry = new OopifTargetRegistry(cdp, { now: () => nowMs });

    cdp.emit('Target.attachedToTarget', {
      sessionId: 's-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/v1', title: 'Old' },
    });
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2',
        targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://c.test/', title: 'L2' },
      },
      's-l1',
    );
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l3',
        targetInfo: { targetId: 't-l3', type: 'iframe', url: 'https://d.test/', title: 'L3' },
      },
      's-l2',
    );

    let ownerCalls = 0;
    cdp.onMethod('DOM.getFrameOwner', () => {
      ownerCalls += 1;
      return { backendNodeId: 100 };
    });
    cdp.onMethod('DOM.getBoxModel', () => ({
      model: { content: quad(10, 10, 300, 300) },
    }));

    // Prime geometry cache
    await registry.hitTestPoint(5, 5, viewport, { fresh: false });
    expect(ownerCalls).toBe(1);
    await registry.hitTestPoint(5, 5, viewport, { fresh: false });
    expect(ownerCalls).toBe(1); // Cache hit!

    // Target.targetInfoChanged updates url/title and invalidates geometry cache
    cdp.emit('Target.targetInfoChanged', {
      targetInfo: { targetId: 't-l1', url: 'https://b.test/v2', title: 'Updated' },
    });
    const updated = registry.getAttachedTargets().find((t) => t.cdpSessionId === 's-l1');
    expect(updated?.url).toBe('https://b.test/v2');
    expect(updated?.title).toBe('Updated');

    await registry.hitTestPoint(5, 5, viewport, { fresh: false });
    expect(ownerCalls).toBe(2); // Cache was invalidated!

    // Detach listener + recursive prune
    const receivedDetaches: Array<string[]> = [];
    const unsub = registry.onDetach((ids) => {
      receivedDetaches.push(Array.from(ids).sort());
    });

    cdp.emit('Target.detachedFromTarget', { sessionId: 's-l1' });
    expect(receivedDetaches).toEqual([['s-l1', 's-l2', 's-l3']]);
    expect(registry.hasAttachedTargets()).toBe(false);
    expect(registry.isSessionAttached('s-l1')).toBe(false);
    expect(registry.isSessionAttached('s-l2')).toBe(false);
    expect(registry.isSessionAttached('s-l3')).toBe(false);
    expect(registry.isSessionAttached(undefined)).toBe(true);

    // Unsubscribe stops further notifications
    unsub();
    cdp.emit('Target.detachedFromTarget', { sessionId: 'other' });
    expect(receivedDetaches).toHaveLength(1);

    registry.dispose();
  });

  it('retries failed Target.setAutoAttach on subsequent ensureAutoAttach and drains fixpoint cascades', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    let l1Attempts = 0;
    cdp.onMethod('Target.setAutoAttach', async (_params, sessionId) => {
      if (sessionId === undefined) {
        cdp.emit('Target.attachedToTarget', {
          sessionId: 's-l1',
          targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
        });
        return {};
      }
      if (sessionId === 's-l1') {
        l1Attempts += 1;
        if (l1Attempts === 1) {
          throw new Error('transient target busy');
        }
        // Async microtask cascade on retry
        await Promise.resolve();
        cdp.emit(
          'Target.attachedToTarget',
          {
            sessionId: 's-l2',
            targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://c.test/' },
          },
          's-l1',
        );
      }
      return {};
    });

    await registry.ensureAutoAttach();
    expect(l1Attempts).toBe(1);
    expect(registry.isSessionAttached('s-l2')).toBe(false);

    // Second call retries s-l1 (because .catch() removed it from autoAttachedSessions) and drains s-l2!
    await registry.ensureAutoAttach();
    expect(l1Attempts).toBe(2);
    expect(registry.isSessionAttached('s-l2')).toBe(true);

    registry.dispose();
  });

  it('resolves cumulative L1+L2 viewport offsets preferring model.content, trying leafFrameId first, and failing closed when any hop fails', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    cdp.emit('Target.attachedToTarget', {
      sessionId: 's-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2',
        targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://c.test/' },
      },
      's-l1',
    );

    let failL1Owner = false;
    cdp.onMethod('DOM.getFrameOwner', (params, sessionId) => {
      if (sessionId === undefined && params?.['frameId'] === 't-l1') {
        return failL1Owner ? {} : { backendNodeId: 101 };
      }
      if (sessionId === 's-l1' && params?.['frameId'] === 'custom-leaf-frame-id') {
        return { backendNodeId: 202 };
      }
      if (sessionId === 's-l1' && params?.['frameId'] === 't-l2') {
        return { backendNodeId: 203 };
      }
      return {};
    });
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 101) {
        // border is at (100, 50), content is inset by 10px border+padding -> (110, 60)
        return {
          model: {
            border: quad(100, 50, 420, 320),
            content: quad(110, 60, 400, 300),
          },
        };
      }
      if (sessionId === 's-l1' && params?.['backendNodeId'] === 202) {
        return {
          model: {
            content: quad(25, 35, 200, 150),
          },
        };
      }
      return {};
    });

    // Uses leafFrameId first (202 -> +25, +35) + L1 content box (110, 60) = (135, 95)
    const ok = await registry.resolveViewportOffset('s-l2', 'custom-leaf-frame-id');
    expect(ok).toEqual({ found: true, offsetX: 135, offsetY: 95 });

    // Fail-closed: if L1 parent hop fails, L2 MUST return { found: false }!
    failL1Owner = true;
    const failed = await registry.resolveViewportOffset('s-l2', 'custom-leaf-frame-id');
    expect(failed).toEqual({ found: false });

    // Unknown session returns { found: false }
    expect(await registry.resolveViewportOffset('unknown-sess')).toEqual({ found: false });

    registry.dispose();
  });

  it('hitTestPoint fast-paths with zero CDP calls when empty, and handles borders/padding, scroll, partially scrolled visibleClip, affine scale(), overlay non-piercing, pointer-events:none pass-through, and minimal-mock fallback', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    // 1. Fast path: zero attached targets -> zero CDP calls
    const fast = await registry.hitTestPoint(123, 456, viewport);
    expect(fast).toEqual({
      cdpSessionId: undefined,
      localX: 123,
      localY: 456,
      originX: 0,
      originY: 0,
      scaleX: 1,
      scaleY: 1,
      frameWidth: 1280,
      frameHeight: 720,
    });
    expect(cdp.calls).toHaveLength(0);

    // 2. Attach L1 (scale=2, scrolled root pageY=200) -> L2 (scale=0.5, L1 scrolled pageY=50)
    cdp.emit('Target.attachedToTarget', {
      sessionId: 's-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2',
        targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://c.test/' },
      },
      's-l1',
    );

    let rootOverlayCovering = false;
    let requireLazyDomEnable = false;
    let domEnabledOnRoot = false;
    const recordedLocQueries: Array<{ sessionId?: string; x?: unknown; y?: unknown; ignorePointerEventsNone?: unknown }> = [];

    cdp.onMethod('Page.getLayoutMetrics', (_params, sessionId) => {
      if (sessionId === undefined) return { cssLayoutViewport: { pageX: 10, pageY: 200 } };
      if (sessionId === 's-l1') return { cssLayoutViewport: { pageX: 5, pageY: 50 } };
      return { cssLayoutViewport: { pageX: 0, pageY: 0 } };
    });
    cdp.onMethod('DOM.getFrameOwner', (params, sessionId) => {
      if (sessionId === undefined && params?.['frameId'] === 't-l1') return { backendNodeId: 501 };
      if (sessionId === 's-l1' && params?.['frameId'] === 't-l2') return { backendNodeId: 601 };
      return {};
    });
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 501) {
        // L1 raw content box at (100, 50) sized 400x300 in root viewport, scale=2 (untransformed border 200x150 -> border quad 400x300)
        return {
          model: {
            content: quad(100, 50, 400, 300),
            border: quad(100, 50, 400, 300),
            width: 200,
            height: 150,
          },
        };
      }
      if (sessionId === 's-l1' && params?.['backendNodeId'] === 601) {
        // L2 in L1-local space at (20, 10) sized 100x80, scale=0.5 (untransformed border 200x160 -> border quad 100x80)
        return {
          model: {
            content: quad(20, 10, 100, 80),
            border: quad(20, 10, 100, 80),
            width: 200,
            height: 160,
          },
        };
      }
      return {};
    });
    cdp.onMethod('DOM.enable', (_params, sessionId) => {
      if (sessionId === undefined) domEnabledOnRoot = true;
      return {};
    });
    cdp.onMethod('DOM.getNodeForLocation', (params, sessionId) => {
      if (requireLazyDomEnable && sessionId === undefined && !domEnabledOnRoot) {
        throw new Error('DOM agent has not been enabled');
      }
      recordedLocQueries.push({
        sessionId,
        x: params?.['x'],
        y: params?.['y'],
        ignorePointerEventsNone: params?.['ignorePointerEventsNone'],
      });
      if (sessionId === undefined) {
        // Opaque modal returns overlay node 9999; pointer-events:none wrapper lets 501 through!
        return { backendNodeId: rootOverlayCovering ? 9999 : 501 };
      }
      if (sessionId === 's-l1') {
        return { backendNodeId: 601 };
      }
      return {};
    });

    // Click at root (160, 80):
    // L1: localX = (160-100)/2 = 30, localY = (80-50)/2 = 15, origin=(100,50), cumScale=(2,2)
    // L2: localX = (30-20)/0.5 = 20, localY = (15-10)/0.5 = 10, origin=(100+20*2, 50+10*2)=(140,70), cumScale=(1,1)
    requireLazyDomEnable = true;
    const hitL2 = await registry.hitTestPoint(160, 80, viewport, { fresh: true });
    expect(hitL2).toEqual({
      cdpSessionId: 's-l2',
      localX: 20,
      localY: 10,
      originX: 140,
      originY: 70,
      scaleX: 1,
      scaleY: 1,
      frameWidth: 200,
      frameHeight: 160,
    });
    // Verify lazy DOM.enable ran once on root and document-coord (pageX/pageY) was passed
    expect(domEnabledOnRoot).toBe(true);
    expect(recordedLocQueries).toEqual([
      { sessionId: undefined, x: 160 + 10, y: 80 + 200, ignorePointerEventsNone: false },
      { sessionId: 's-l1', x: 30 + 5, y: 15 + 50, ignorePointerEventsNone: false },
    ]);

    // 3. Opaque parent overlay MUST NOT be pierced!
    rootOverlayCovering = true;
    const blockedByOverlay = await registry.hitTestPoint(160, 80, viewport, { fresh: true });
    expect(blockedByOverlay.cdpSessionId).toBeUndefined();
    expect(blockedByOverlay.localX).toBe(160);
    expect(blockedByOverlay.localY).toBe(80);

    registry.dispose();
  });

  it('keeps rawContentRect separate from visibleClip on partially scrolled iframes and falls back to last candidate on minimal mocks', async () => {
    const cdp = new MockCdp();
    const registry = new OopifTargetRegistry(cdp);

    // Partially scrolled L1: top 50px scrolled above viewport (y = -50, height = 200 -> visible y in [0, 150))
    cdp.emit('Target.attachedToTarget', {
      sessionId: 's-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    // L2a inside clipped-off upper portion of L1 (L1-local y = 10..40) -> NOT visible!
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2-hidden',
        targetInfo: { targetId: 't-l2-hidden', type: 'iframe', url: 'https://c1.test/' },
      },
      's-l1',
    );
    // Overlapping sibling L2b & L2c inside visible portion of L1 (L1-local y = 60..140)
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2-first',
        targetInfo: { targetId: 't-l2-first', type: 'iframe', url: 'https://c2.test/' },
      },
      's-l1',
    );
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 's-l2-top',
        targetInfo: { targetId: 't-l2-top', type: 'iframe', url: 'https://c3.test/' },
      },
      's-l1',
    );

    cdp.onMethod('DOM.getFrameOwner', (params, sessionId) => {
      if (sessionId === undefined && params?.['frameId'] === 't-l1') return { backendNodeId: 10 };
      if (sessionId === 's-l1' && params?.['frameId'] === 't-l2-hidden') return { backendNodeId: 20 };
      if (sessionId === 's-l1' && params?.['frameId'] === 't-l2-first') return { backendNodeId: 21 };
      if (sessionId === 's-l1' && params?.['frameId'] === 't-l2-top') return { backendNodeId: 22 };
      return {};
    });
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 10) {
        return { model: { content: quad(100, -50, 300, 200) } };
      }
      if (sessionId === 's-l1' && params?.['backendNodeId'] === 20) {
        return { model: { content: quad(10, 10, 100, 30) } };
      }
      if (sessionId === 's-l1' && params?.['backendNodeId'] === 21) {
        return { model: { content: quad(10, 60, 100, 80) } };
      }
      if (sessionId === 's-l1' && params?.['backendNodeId'] === 22) {
        return { model: { content: quad(10, 60, 100, 80) } };
      }
      return {};
    });
    // Minimal mock: DOM.getNodeForLocation returns empty {} -> fallback to last matching candidate in attachSeq order

    // Root (150, 20): L1 local = (50, 20 - (-50) = 70) -> hits overlapping L2b & L2c -> selects L2c ('s-l2-top')!
    const hit = await registry.hitTestPoint(150, 20, viewport, { fresh: true });
    expect(hit.cdpSessionId).toBe('s-l2-top');
    expect(hit.localX).toBe(40); // 50 - 10
    expect(hit.localY).toBe(10); // 70 - 60
    expect(hit.originX).toBe(110); // 100 + 10
    expect(hit.originY).toBe(10); // -50 + 60

    // Root (150, 5): L1 local = (50, 55) -> inside visible L1, outside L2b/L2c (y>=60) and outside clipped L2a (y<=40)
    const hitL1Only = await registry.hitTestPoint(150, 5, viewport, { fresh: true });
    expect(hitL1Only.cdpSessionId).toBe('s-l1');
    expect(hitL1Only.localX).toBe(50);
    expect(hitL1Only.localY).toBe(55);

    // readSessionScrollOffset defaults safely to (0, 0) on error
    cdp.onMethod('Page.getLayoutMetrics', () => {
      throw new Error('unsupported');
    });
    expect(await readSessionScrollOffset(cdp, 's-l1')).toEqual({ pageX: 0, pageY: 0 });

    registry.dispose();
  });
});
