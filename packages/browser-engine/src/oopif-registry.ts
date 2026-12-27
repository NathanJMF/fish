import type { CdpEventHandler, CdpSessionTransport, Viewport } from '@fish/protocol';

export const MAX_OOPIF_DEPTH = 10;
export const AUTO_ATTACH_DRAIN_TIMEOUT_MS = 500;
export const GEOMETRY_CACHE_TTL_MS = 100;

const ROOT_SESSION_KEY = '';

export interface AttachedOopifTarget {
  cdpSessionId: string;
  targetId: string;
  parentCdpSessionId?: string;
  depth: number;
  attachSeq: number;
  url: string;
  title: string;
}

export interface OopifHitTestResult {
  cdpSessionId?: string;
  localX: number;
  localY: number;
  originX: number;
  originY: number;
  scaleX: number;
  scaleY: number;
  frameWidth: number;
  frameHeight: number;
}

export interface OopifHitTestOptions {
  fresh?: boolean;
}

export type FrameViewportOffsetResult =
  | { found: true; offsetX: number; offsetY: number }
  | { found: false };

export type OopifDetachListener = (detachedSessionIds: ReadonlySet<string>) => void;

export interface OopifTargetRegistryOptions {
  now?: () => number;
}

interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface FrameOwnerGeometry {
  ownerBackendNodeId: number;
  rawContentRect: Rect;
  scaleX: number;
  scaleY: number;
}

interface ChildFrameGeometry extends FrameOwnerGeometry {
  target: AttachedOopifTarget;
}

interface CdpBoxModelResult {
  model?: {
    content?: number[];
    border?: number[];
    width?: number;
    height?: number;
  };
}

interface CdpContentQuadsResult {
  quads?: number[][];
}

interface CdpLayoutMetricsResult {
  cssLayoutViewport?: { pageX?: number; pageY?: number };
  layoutViewport?: { pageX?: number; pageY?: number };
  cssVisualViewport?: { pageX?: number; pageY?: number };
  visualViewport?: { pageX?: number; pageY?: number };
}

interface CdpNodeForLocationResult {
  backendNodeId?: number;
  nodeId?: number;
  frameId?: string;
}

function quadToRect(quad: readonly number[] | undefined): Rect | null {
  if (!quad || quad.length < 8) {
    return null;
  }
  const xs = [quad[0]!, quad[2]!, quad[4]!, quad[6]!];
  const ys = [quad[1]!, quad[3]!, quad[5]!, quad[7]!];
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const width = maxX - minX;
  const height = maxY - minY;
  if (
    !Number.isFinite(minX) ||
    !Number.isFinite(minY) ||
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width <= 0 ||
    height <= 0
  ) {
    return null;
  }
  return { x: minX, y: minY, width, height };
}

function intersectRect(a: Rect, b: Rect): Rect | null {
  const x1 = Math.max(a.x, b.x);
  const y1 = Math.max(a.y, b.y);
  const x2 = Math.min(a.x + a.width, b.x + b.width);
  const y2 = Math.min(a.y + a.height, b.y + b.height);
  const width = x2 - x1;
  const height = y2 - y1;
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return null;
  }
  return { x: x1, y: y1, width, height };
}

function computeScaleFromBoxModel(model: CdpBoxModelResult['model']): {
  scaleX: number;
  scaleY: number;
} {
  const border = model?.border;
  if (!border || border.length < 8) {
    return { scaleX: 1, scaleY: 1 };
  }
  const edgeX = Math.hypot(border[2]! - border[0]!, border[3]! - border[1]!);
  const edgeY = Math.hypot(border[6]! - border[0]!, border[7]! - border[1]!);

  let scaleX = 1;
  if (
    typeof model?.width === 'number' &&
    Number.isFinite(model.width) &&
    model.width > 0 &&
    Number.isFinite(edgeX) &&
    edgeX > 0
  ) {
    scaleX = edgeX / model.width;
  }

  let scaleY = 1;
  if (
    typeof model?.height === 'number' &&
    Number.isFinite(model.height) &&
    model.height > 0 &&
    Number.isFinite(edgeY) &&
    edgeY > 0
  ) {
    scaleY = edgeY / model.height;
  }

  return {
    scaleX: Number.isFinite(scaleX) && scaleX > 0 ? scaleX : 1,
    scaleY: Number.isFinite(scaleY) && scaleY > 0 ? scaleY : 1,
  };
}

function isDomNotEnabledError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /dom\s+agent.*(?:not\s+(?:been\s+)?enabled|hasn['’]t\s+been\s+enabled)|agent.*(?:not\s+(?:been\s+)?enabled|hasn['’]t\s+been\s+enabled)|dom\.enable/i.test(
    msg,
  );
}

/**
 * Calls `DOM.getNodeForLocation` on `cdpSessionId` with lazy `DOM.enable` retry ONLY if
 * Chromium explicitly reports that the DOM agent is not enabled on that target.
 */
export async function queryNodeForLocationSafe(
  cdp: CdpSessionTransport,
  params: {
    x: number;
    y: number;
    includeUserAgentShadowDOM?: boolean;
    ignorePointerEventsNone?: boolean;
  },
  cdpSessionId?: string,
): Promise<{ backendNodeId?: number; nodeId?: number; frameId?: string } | null> {
  try {
    const resp = await cdp.send<CdpNodeForLocationResult>(
      'DOM.getNodeForLocation',
      params,
      cdpSessionId,
    );
    return resp ?? null;
  } catch (err) {
    if (!isDomNotEnabledError(err)) {
      return null;
    }
    try {
      await cdp.send('DOM.enable', {}, cdpSessionId);
      const retry = await cdp.send<CdpNodeForLocationResult>(
        'DOM.getNodeForLocation',
        params,
        cdpSessionId,
      );
      return retry ?? null;
    } catch {
      return null;
    }
  }
}

/**
 * Reads the current document scroll offset `(pageX, pageY)` for a CDP session via
 * `Page.getLayoutMetrics`, defaulting safely to `(0, 0)` when unavailable.
 *
 * Required when converting viewport-local coordinates into document coordinates for
 * `DOM.getNodeForLocation`.
 */
export async function readSessionScrollOffset(
  cdp: CdpSessionTransport,
  cdpSessionId?: string,
): Promise<{ pageX: number; pageY: number }> {
  try {
    const metrics = await cdp.send<CdpLayoutMetricsResult>(
      'Page.getLayoutMetrics',
      {},
      cdpSessionId,
    );
    const rawX =
      metrics?.cssLayoutViewport?.pageX ??
      metrics?.layoutViewport?.pageX ??
      metrics?.cssVisualViewport?.pageX ??
      metrics?.visualViewport?.pageX ??
      0;
    const rawY =
      metrics?.cssLayoutViewport?.pageY ??
      metrics?.layoutViewport?.pageY ??
      metrics?.cssVisualViewport?.pageY ??
      metrics?.visualViewport?.pageY ??
      0;
    return {
      pageX: Number.isFinite(rawX) ? rawX : 0,
      pageY: Number.isFinite(rawY) ? rawY : 0,
    };
  } catch {
    return { pageX: 0, pageY: 0 };
  }
}

/**
 * Single source of truth for recursive cross-origin OOPIF target tracking,
 * cumulative viewport offset resolution, and deepest-frame hit-testing.
 */
export class OopifTargetRegistry {
  private readonly cdp: CdpSessionTransport;
  private readonly now: () => number;

  private readonly targets = new Map<string, AttachedOopifTarget>();
  private readonly autoAttachedSessions = new Set<string>();
  private readonly inFlightAutoAttaches = new Map<string, Promise<void>>();
  private readonly childGeometryCache = new Map<
    string,
    { expiresAt: number; entries: ChildFrameGeometry[] }
  >();
  private readonly detachListeners = new Set<OopifDetachListener>();

  private nextAttachSeq = 1;
  private disposed = false;

  private readonly onAttachedToTarget: CdpEventHandler = (params, senderSessionId) => {
    if (this.disposed) {
      return;
    }
    const sessionId =
      typeof params['sessionId'] === 'string' && params['sessionId'].length > 0
        ? params['sessionId']
        : undefined;
    const targetInfo = params['targetInfo'] as Record<string, unknown> | undefined;
    if (!sessionId || !targetInfo || targetInfo['type'] !== 'iframe') {
      return;
    }

    const parentCdpSessionId =
      (typeof senderSessionId === 'string' && senderSessionId.length > 0
        ? senderSessionId
        : undefined) ??
      (typeof params['parentSessionId'] === 'string' && params['parentSessionId'].length > 0
        ? params['parentSessionId']
        : undefined);

    // Reject self-cycles immediately.
    if (parentCdpSessionId === sessionId) {
      return;
    }

    // Reject orphaned late attaches whose parent session is not attached.
    if (parentCdpSessionId !== undefined && !this.targets.has(parentCdpSessionId)) {
      return;
    }

    // Walk ancestor chain to detect cycles and enforce MAX_OOPIF_DEPTH.
    let depth = 1;
    if (parentCdpSessionId !== undefined) {
      const visited = new Set<string>([sessionId]);
      let cursor: string | undefined = parentCdpSessionId;
      let hops = 0;
      while (cursor !== undefined) {
        if (visited.has(cursor)) {
          return;
        }
        visited.add(cursor);
        const parentTarget = this.targets.get(cursor);
        if (!parentTarget) {
          return;
        }
        hops += 1;
        if (hops >= MAX_OOPIF_DEPTH) {
          return;
        }
        cursor = parentTarget.parentCdpSessionId;
      }
      depth = hops + 1;
    }

    if (depth > MAX_OOPIF_DEPTH) {
      return;
    }

    const targetId =
      typeof targetInfo['targetId'] === 'string' && targetInfo['targetId'].length > 0
        ? targetInfo['targetId']
        : sessionId;
    const url = typeof targetInfo['url'] === 'string' ? targetInfo['url'] : '';
    const title = typeof targetInfo['title'] === 'string' ? targetInfo['title'] : '';
    const existing = this.targets.get(sessionId);
    const attachSeq = existing ? existing.attachSeq : this.nextAttachSeq++;

    const record: AttachedOopifTarget = {
      cdpSessionId: sessionId,
      targetId,
      ...(parentCdpSessionId !== undefined ? { parentCdpSessionId } : {}),
      depth,
      attachSeq,
      url,
      title,
    };
    this.targets.set(sessionId, record);
    this.invalidateGeometryCache();

    // Synchronously trigger recursive auto-attach so nested L2+ OOPIFs attach immediately.
    this.triggerAutoAttach(sessionId);
  };

  private readonly onTargetInfoChanged: CdpEventHandler = (params) => {
    if (this.disposed) {
      return;
    }
    const targetInfo = params['targetInfo'] as Record<string, unknown> | undefined;
    const targetId =
      typeof targetInfo?.['targetId'] === 'string' && targetInfo['targetId'].length > 0
        ? targetInfo['targetId']
        : undefined;
    if (!targetId || !targetInfo) {
      return;
    }

    let updated = false;
    for (const target of this.targets.values()) {
      if (target.targetId === targetId) {
        if (typeof targetInfo['url'] === 'string') {
          target.url = targetInfo['url'];
        }
        if (typeof targetInfo['title'] === 'string') {
          target.title = targetInfo['title'];
        }
        updated = true;
      }
    }
    if (updated) {
      this.invalidateGeometryCache();
    }
  };

  private readonly onDetachedFromTarget: CdpEventHandler = (params) => {
    if (this.disposed) {
      return;
    }
    const sessionId =
      typeof params['sessionId'] === 'string' && params['sessionId'].length > 0
        ? params['sessionId']
        : undefined;
    if (!sessionId) {
      return;
    }

    const detachedIds = new Set<string>([sessionId]);
    let added = true;
    while (added) {
      added = false;
      for (const target of this.targets.values()) {
        if (
          !detachedIds.has(target.cdpSessionId) &&
          target.parentCdpSessionId !== undefined &&
          detachedIds.has(target.parentCdpSessionId)
        ) {
          detachedIds.add(target.cdpSessionId);
          added = true;
        }
      }
    }

    for (const id of detachedIds) {
      this.targets.delete(id);
      this.autoAttachedSessions.delete(id);
      this.inFlightAutoAttaches.delete(id);
    }

    this.invalidateGeometryCache();

    for (const listener of Array.from(this.detachListeners)) {
      try {
        listener(detachedIds);
      } catch {
        // Listener failures must never disrupt target bookkeeping.
      }
    }
  };

  public constructor(cdp: CdpSessionTransport, options?: OopifTargetRegistryOptions) {
    this.cdp = cdp;
    this.now = options?.now ?? (() => Date.now());
    this.cdp.on('Target.attachedToTarget', this.onAttachedToTarget);
    this.cdp.on('Target.targetInfoChanged', this.onTargetInfoChanged);
    this.cdp.on('Target.detachedFromTarget', this.onDetachedFromTarget);
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.cdp.off('Target.attachedToTarget', this.onAttachedToTarget);
    this.cdp.off('Target.targetInfoChanged', this.onTargetInfoChanged);
    this.cdp.off('Target.detachedFromTarget', this.onDetachedFromTarget);
    this.targets.clear();
    this.autoAttachedSessions.clear();
    this.inFlightAutoAttaches.clear();
    this.childGeometryCache.clear();
    this.detachListeners.clear();
  }

  public onDetach(listener: OopifDetachListener): () => void {
    this.detachListeners.add(listener);
    return () => {
      this.detachListeners.delete(listener);
    };
  }

  public hasAttachedTargets(): boolean {
    return this.targets.size > 0;
  }

  public isSessionAttached(cdpSessionId: string | undefined): boolean {
    if (cdpSessionId === undefined) {
      return true;
    }
    return this.targets.has(cdpSessionId);
  }

  public getAttachedTargets(): AttachedOopifTarget[] {
    return Array.from(this.targets.values())
      .sort((a, b) => a.depth - b.depth || a.attachSeq - b.attachSeq)
      .map((t) => ({ ...t }));
  }

  public invalidateGeometryCache(): void {
    this.childGeometryCache.clear();
  }

  /**
   * Triggers flattened `Target.setAutoAttach` on root and all currently attached OOPIFs,
   * draining cascading nested attaches in a fixpoint loop bounded by `timeoutMs`.
   */
  public async ensureAutoAttach(timeoutMs = AUTO_ATTACH_DRAIN_TIMEOUT_MS): Promise<void> {
    if (this.disposed) {
      return;
    }
    this.triggerAutoAttach(undefined);
    for (const target of this.targets.values()) {
      this.triggerAutoAttach(target.cdpSessionId);
    }
    await this.drainInFlightAutoAttaches(timeoutMs);
  }

  /**
   * Resolves the cumulative root-viewport `(offsetX, offsetY)` for an attached OOPIF session
   * by walking its entire ancestor chain up to the root session.
   *
   * Fail-closed: returns `{ found: false }` unless EVERY hop up to root resolves cleanly.
   */
  public async resolveViewportOffset(
    cdpSessionId: string,
    leafFrameId?: string,
  ): Promise<FrameViewportOffsetResult> {
    const chain: AttachedOopifTarget[] = [];
    const visited = new Set<string>();
    let cursor: string | undefined = cdpSessionId;

    while (cursor !== undefined) {
      if (visited.has(cursor) || chain.length >= MAX_OOPIF_DEPTH) {
        return { found: false };
      }
      visited.add(cursor);
      const target = this.targets.get(cursor);
      if (!target) {
        return { found: false };
      }
      chain.push(target);
      cursor = target.parentCdpSessionId;
    }

    if (chain.length === 0) {
      return { found: false };
    }

    // Walk from outermost (L1) down to leaf so CSS scale transforms compose accurately.
    chain.reverse();
    let offsetX = 0;
    let offsetY = 0;
    let cumScaleX = 1;
    let cumScaleY = 1;

    for (let i = 0; i < chain.length; i += 1) {
      const target = chain[i]!;
      const isLeaf = i === chain.length - 1;
      const parentSessionId = target.parentCdpSessionId;

      let geom: FrameOwnerGeometry | null = null;
      if (isLeaf && leafFrameId && leafFrameId !== target.targetId) {
        geom = await this.resolveFrameOwnerGeometry(parentSessionId, leafFrameId);
      }
      if (!geom) {
        geom = await this.resolveFrameOwnerGeometry(parentSessionId, target.targetId);
      }
      if (!geom) {
        return { found: false };
      }

      offsetX += geom.rawContentRect.x * cumScaleX;
      offsetY += geom.rawContentRect.y * cumScaleY;
      cumScaleX *= geom.scaleX;
      cumScaleY *= geom.scaleY;
    }

    return { found: true, offsetX, offsetY };
  }

  /**
   * Recursively hit-tests root-viewport coordinates `(x, y)` down through nested cross-origin
   * OOPIFs, verifying each descent via document-coordinate `DOM.getNodeForLocation` so opaque
   * parent overlays are never pierced while `pointer-events: none` wrappers pass through.
   */
  public async hitTestPoint(
    x: number,
    y: number,
    viewport: Viewport,
    options?: OopifHitTestOptions,
  ): Promise<OopifHitTestResult> {
    const safeViewportWidth = Number.isFinite(viewport.width) && viewport.width > 0 ? viewport.width : 0;
    const safeViewportHeight =
      Number.isFinite(viewport.height) && viewport.height > 0 ? viewport.height : 0;

    // Fast path: zero attached targets and nothing in flight -> zero CDP calls.
    if (this.targets.size === 0 && this.inFlightAutoAttaches.size === 0) {
      return {
        cdpSessionId: undefined,
        localX: x,
        localY: y,
        originX: 0,
        originY: 0,
        scaleX: 1,
        scaleY: 1,
        frameWidth: safeViewportWidth,
        frameHeight: safeViewportHeight,
      };
    }

    if (options?.fresh && this.inFlightAutoAttaches.size > 0) {
      await this.drainInFlightAutoAttaches(250);
    }

    let currentSessionId: string | undefined = undefined;
    let localX = x;
    let localY = y;
    let originX = 0;
    let originY = 0;
    let cumScaleX = 1;
    let cumScaleY = 1;
    let currentClip: Rect = {
      x: 0,
      y: 0,
      width: safeViewportWidth,
      height: safeViewportHeight,
    };
    let frameWidth = safeViewportWidth;
    let frameHeight = safeViewportHeight;

    const visited = new Set<string>();
    const fresh = options?.fresh === true;

    for (let depth = 0; depth < MAX_OOPIF_DEPTH; depth += 1) {
      const childGeometries = await this.getDirectChildGeometries(currentSessionId, fresh);
      if (childGeometries.length === 0) {
        break;
      }

      const candidates: Array<{ geom: ChildFrameGeometry; visibleClip: Rect }> = [];
      for (const geom of childGeometries) {
        if (visited.has(geom.target.cdpSessionId)) {
          continue;
        }
        const visibleClip = intersectRect(geom.rawContentRect, currentClip);
        if (!visibleClip) {
          continue;
        }
        if (
          localX >= visibleClip.x &&
          localX < visibleClip.x + visibleClip.width &&
          localY >= visibleClip.y &&
          localY < visibleClip.y + visibleClip.height
        ) {
          candidates.push({ geom, visibleClip });
        }
      }

      if (candidates.length === 0) {
        break;
      }

      const hitBackendNodeId = await this.queryHitBackendNodeId(
        currentSessionId,
        localX,
        localY,
        frameWidth,
        frameHeight,
      );

      let selected: { geom: ChildFrameGeometry; visibleClip: Rect } | undefined;
      if (hitBackendNodeId !== null) {
        selected = candidates.find((c) => c.geom.ownerBackendNodeId === hitBackendNodeId);
        if (!selected) {
          // Opaque element in the current frame covers the iframe at (localX, localY): do not pierce!
          break;
        }
      } else {
        // Minimal mock transport without DOM.getNodeForLocation: fallback to last candidate in attachSeq order.
        selected = candidates[candidates.length - 1];
      }

      if (!selected) {
        break;
      }

      const { geom, visibleClip } = selected;
      visited.add(geom.target.cdpSessionId);

      const nextLocalX = (localX - geom.rawContentRect.x) / geom.scaleX;
      const nextLocalY = (localY - geom.rawContentRect.y) / geom.scaleY;
      const nextOriginX = originX + geom.rawContentRect.x * cumScaleX;
      const nextOriginY = originY + geom.rawContentRect.y * cumScaleY;
      const nextCumScaleX = cumScaleX * geom.scaleX;
      const nextCumScaleY = cumScaleY * geom.scaleY;
      const nextClip: Rect = {
        x: (visibleClip.x - geom.rawContentRect.x) / geom.scaleX,
        y: (visibleClip.y - geom.rawContentRect.y) / geom.scaleY,
        width: visibleClip.width / geom.scaleX,
        height: visibleClip.height / geom.scaleY,
      };
      const nextFrameWidth = geom.rawContentRect.width / geom.scaleX;
      const nextFrameHeight = geom.rawContentRect.height / geom.scaleY;

      currentSessionId = geom.target.cdpSessionId;
      localX = nextLocalX;
      localY = nextLocalY;
      originX = nextOriginX;
      originY = nextOriginY;
      cumScaleX = nextCumScaleX;
      cumScaleY = nextCumScaleY;
      currentClip = nextClip;
      frameWidth = nextFrameWidth;
      frameHeight = nextFrameHeight;
    }

    return {
      cdpSessionId: currentSessionId,
      localX,
      localY,
      originX,
      originY,
      scaleX: cumScaleX,
      scaleY: cumScaleY,
      frameWidth,
      frameHeight,
    };
  }

  private triggerAutoAttach(cdpSessionId?: string): void {
    if (this.disposed) {
      return;
    }
    const key = cdpSessionId ?? ROOT_SESSION_KEY;
    if (this.autoAttachedSessions.has(key) || this.inFlightAutoAttaches.has(key)) {
      return;
    }
    this.autoAttachedSessions.add(key);

    let sendPromise: Promise<unknown>;
    try {
      sendPromise = this.cdp.send(
        'Target.setAutoAttach',
        {
          autoAttach: true,
          waitForDebuggerOnStart: false,
          flatten: true,
        },
        cdpSessionId,
      );
    } catch {
      this.autoAttachedSessions.delete(key);
      return;
    }

    let tracked: Promise<void>;
    tracked = sendPromise
      .then(() => undefined)
      .catch(() => {
        this.autoAttachedSessions.delete(key);
      })
      .finally(() => {
        if (this.inFlightAutoAttaches.get(key) === tracked) {
          this.inFlightAutoAttaches.delete(key);
        }
      });

    this.inFlightAutoAttaches.set(key, tracked);
  }

  private async drainInFlightAutoAttaches(timeoutMs: number): Promise<void> {
    const deadline = this.now() + Math.max(0, timeoutMs);
    while (this.inFlightAutoAttaches.size > 0) {
      const remainingMs = deadline - this.now();
      if (remainingMs <= 0) {
        break;
      }
      const pending = Array.from(this.inFlightAutoAttaches.values());
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise<'timeout'>((resolve) => {
        timer = setTimeout(() => resolve('timeout'), remainingMs);
      });
      const outcome = await Promise.race([
        Promise.allSettled(pending).then(() => 'settled' as const),
        timeoutPromise,
      ]);
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      if (outcome === 'timeout') {
        break;
      }
    }
  }

  private getDirectChildren(parentSessionId?: string): AttachedOopifTarget[] {
    const out: AttachedOopifTarget[] = [];
    for (const target of this.targets.values()) {
      if (target.parentCdpSessionId === parentSessionId) {
        out.push(target);
      }
    }
    out.sort((a, b) => a.attachSeq - b.attachSeq);
    return out;
  }

  private async getDirectChildGeometries(
    parentSessionId: string | undefined,
    fresh: boolean,
  ): Promise<ChildFrameGeometry[]> {
    const directChildren = this.getDirectChildren(parentSessionId);
    if (directChildren.length === 0) {
      return [];
    }

    const cacheKey = parentSessionId ?? ROOT_SESSION_KEY;
    const nowTs = this.now();
    if (!fresh) {
      const cached = this.childGeometryCache.get(cacheKey);
      if (cached && cached.expiresAt > nowTs) {
        return cached.entries;
      }
    }

    const entries: ChildFrameGeometry[] = [];
    for (const target of directChildren) {
      const geom = await this.resolveFrameOwnerGeometry(parentSessionId, target.targetId);
      if (geom) {
        entries.push({ ...geom, target });
      }
    }

    this.childGeometryCache.set(cacheKey, {
      expiresAt: this.now() + GEOMETRY_CACHE_TTL_MS,
      entries,
    });
    return entries;
  }

  private async resolveFrameOwnerGeometry(
    parentSessionId: string | undefined,
    frameId: string,
  ): Promise<FrameOwnerGeometry | null> {
    let ownerBackendNodeId: number | undefined;
    try {
      const owner = await this.cdp.send<{ backendNodeId?: number }>(
        'DOM.getFrameOwner',
        { frameId },
        parentSessionId,
      );
      ownerBackendNodeId = owner?.backendNodeId;
    } catch {
      return null;
    }

    if (
      typeof ownerBackendNodeId !== 'number' ||
      !Number.isInteger(ownerBackendNodeId) ||
      ownerBackendNodeId <= 0
    ) {
      return null;
    }

    // Prefer DOM.getBoxModel().model.content, then DOM.getContentQuads, then model.border.
    let borderFallbackRect: Rect | null = null;
    let scaleX = 1;
    let scaleY = 1;

    try {
      const boxResp = await this.cdp.send<CdpBoxModelResult>(
        'DOM.getBoxModel',
        { backendNodeId: ownerBackendNodeId },
        parentSessionId,
      );
      const scale = computeScaleFromBoxModel(boxResp?.model);
      scaleX = scale.scaleX;
      scaleY = scale.scaleY;

      const contentRect = quadToRect(boxResp?.model?.content);
      if (contentRect) {
        return {
          ownerBackendNodeId,
          rawContentRect: contentRect,
          scaleX,
          scaleY,
        };
      }
      borderFallbackRect = quadToRect(boxResp?.model?.border);
    } catch {
      // Fallback to DOM.getContentQuads below.
    }

    try {
      const quadsResp = await this.cdp.send<CdpContentQuadsResult>(
        'DOM.getContentQuads',
        { backendNodeId: ownerBackendNodeId },
        parentSessionId,
      );
      const rawContentRect = quadToRect(quadsResp?.quads?.[0]);
      if (rawContentRect) {
        return {
          ownerBackendNodeId,
          rawContentRect,
          scaleX,
          scaleY,
        };
      }
    } catch {
      // Fallback to border box if available.
    }

    if (borderFallbackRect) {
      return {
        ownerBackendNodeId,
        rawContentRect: borderFallbackRect,
        scaleX,
        scaleY,
      };
    }

    return null;
  }

  private async queryHitBackendNodeId(
    sessionId: string | undefined,
    localX: number,
    localY: number,
    frameWidth: number,
    frameHeight: number,
  ): Promise<number | null> {
    const { pageX, pageY } = await readSessionScrollOffset(this.cdp, sessionId);
    const maxX = Math.max(0, Math.floor(frameWidth) - 1);
    const maxY = Math.max(0, Math.floor(frameHeight) - 1);
    const clampedLocalX = Math.min(maxX, Math.max(0, Math.round(localX)));
    const clampedLocalY = Math.min(maxY, Math.max(0, Math.round(localY)));

    const resp = await queryNodeForLocationSafe(
      this.cdp,
      {
        x: Math.round(clampedLocalX + pageX),
        y: Math.round(clampedLocalY + pageY),
        includeUserAgentShadowDOM: false,
        ignorePointerEventsNone: false,
      },
      sessionId,
    );
    const id = resp?.backendNodeId;
    return typeof id === 'number' && Number.isInteger(id) && id > 0 ? id : null;
  }
}
