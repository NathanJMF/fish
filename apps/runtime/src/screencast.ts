import zlib from 'node:zlib';
import type {
  CdpEventHandler,
  CdpSessionTransport,
  SessionId,
  StreamTier,
  Viewport,
} from '@fish/protocol';
import type { WebContentsLike } from './electron-types.js';

export interface ScreencastTierPreset {
  readonly tier: Exclude<StreamTier, 'none'>;
  readonly fps: number;
  readonly quality: number;
  readonly maxWidth: number;
  readonly maxHeight: number;
  readonly everyNthFrame: number;
  readonly ackDelayMs: number;
}

/**
 * Wave 0B-locked Electron 35.7.5 Candidate B (Native Offscreen Rendering) tier presets.
 * When `tier === 'none'`, `Page.stopScreencast` + `wc.stopPainting()` + `wc.setFrameRate(1)`
 * drops idle rAF to 1 Hz on Electron 35.7.5.
 */
export const SCREENCAST_TIER_PRESETS: Readonly<
  Record<Exclude<StreamTier, 'none'>, ScreencastTierPreset>
> = {
  thumb: {
    tier: 'thumb',
    fps: 2,
    quality: 50,
    maxWidth: 480,
    maxHeight: 360,
    everyNthFrame: 1,
    ackDelayMs: 500,
  },
  watch: {
    tier: 'watch',
    fps: 8,
    quality: 65,
    maxWidth: 960,
    maxHeight: 720,
    everyNthFrame: 1,
    ackDelayMs: 125,
  },
  takeover: {
    tier: 'takeover',
    fps: 30,
    quality: 75,
    maxWidth: 1440,
    maxHeight: 1080,
    everyNthFrame: 1,
    ackDelayMs: 33,
  },
};

export const IDLE_OSR_FRAME_RATE = 1;
export const IMMEDIATE_CAPTURE_QUALITY = 65;

export interface ScreencastFrameMetadata {
  offsetTop?: number;
  pageScaleFactor?: number;
  deviceWidth?: number;
  deviceHeight?: number;
  scrollOffsetX?: number;
  scrollOffsetY?: number;
  timestamp?: number;
}

export interface ScreencastFramePayload {
  sessionId: SessionId;
  /** Monotonic per-manager frame identifier for per-client deduplication. */
  frameId?: number;
  /** Binary JPEG bytes (never base64 over WS). */
  frame: Uint8Array;
  mimeType: 'image/jpeg';
  timestamp: number;
  immediateCapture: boolean;
  tier: StreamTier;
  viewportWidth: number;
  viewportHeight: number;
  metadata?: ScreencastFrameMetadata;
}

export interface CachedCleanFrame {
  readonly frameId: number;
  readonly frame: Uint8Array;
  readonly timestamp: number;
  readonly viewportWidth: number;
  readonly viewportHeight: number;
  readonly tier: StreamTier;
}

export interface PrivacyMaskSignal {
  sessionId: SessionId;
  masked: boolean;
  reason?: 'keeper_fill';
}

export interface ScreencastManagerOptions {
  /** Emitted with binary `Uint8Array` JPEG frame bytes for `OwnerWsHub`. */
  onFrame?: (payload: ScreencastFramePayload) => void;
  /** Emitted when a session must show/hide the privacy mask (e.g. during Keeper Fill). */
  onPrivacyMaskChange?: (signal: PrivacyMaskSignal) => void;
  /** Optional clock override for deterministic tests. */
  now?: () => number;
}

export interface ScreencastSessionStatus {
  sessionId: SessionId;
  running: boolean;
  effectiveTier: StreamTier;
  activeTier: StreamTier;
  keeperFillActive: boolean;
  privacyMasked: boolean;
  hasCachedFrame: boolean;
}

interface ManagedScreencast {
  sessionId: SessionId;
  cdp: CdpSessionTransport;
  webContents?: WebContentsLike;
  getViewport?: () => Viewport;
  onFrameEvent: CdpEventHandler;
  effectiveTier: StreamTier;
  activeTier: StreamTier;
  keeperFillActive: boolean;
  running: boolean;
  disposed: boolean;
  streamGeneration: number;
  mutexChain: Promise<void>;
  pendingAckTimer: ReturnType<typeof setTimeout> | null;
  pendingAckFrameId: number | null;
  lastRawBase64: string | null;
  lastRawBase64Len: number;
  lastRawBase64Crc32: number;
  lastCleanFrame: CachedCleanFrame | null;
}

function decodeBase64Unpooled(base64: string): Uint8Array {
  const buf = Buffer.from(base64, 'base64');
  // Avoid referencing Node's shared 8 KiB Buffer slab for small payloads.
  if (buf.byteOffset !== 0 || buf.buffer.byteLength !== buf.byteLength) {
    const out = new Uint8Array(buf.byteLength);
    out.set(buf);
    return out;
  }
  return new Uint8Array(buf.buffer, 0, buf.byteLength);
}

function computeBase64Crc32(base64: string): number {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(base64);
  }
  // Fallback for older runtimes (Node 22+ always provides zlib.crc32).
  let hash = 2166136261;
  for (let i = 0; i < base64.length; i += 1) {
    hash ^= base64.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function tierRank(tier: StreamTier): number {
  switch (tier) {
    case 'none':
      return 0;
    case 'thumb':
      return 1;
    case 'watch':
      return 2;
    case 'takeover':
      return 3;
  }
}

export function maxStreamTier(a: StreamTier, b: StreamTier): StreamTier {
  return tierRank(a) >= tierRank(b) ? a : b;
}

/**
 * 4-tier adaptive binary JPEG screencast controller for Fish headless sessions
 * using Wave 0B Candidate B (Electron 35.7.5 Native Offscreen Rendering).
 *
 * Design & security invariants:
 * - Decouples CDP pacing (`max(tier)` across viewers) from slow WebSocket clients.
 * - Keeps streaming active during remote `human_control` (no `!humanControlActive` gate).
 * - Immediately pauses screencasting, cancels pending ACKs, zeroizes cached frame RAM,
 *   and emits a privacy mask signal during `keeper_fill`.
 * - Serializes tier transitions with a per-session async mutex + `streamGeneration` counter.
 * - Pre-decode base64 deduplication (`len + crc32 + exact`) avoids unnecessary JPEG decode copies.
 * - Maintains a RAM-only `lastCleanFrame` cache (zeroized on `keeper_fill` and session close)
 *   so newly visible static tiles paint instantaneously.
 * - Pulses OSR painting temporarily during idle (`tier === 'none'`) `captureImmediateFrame`
 *   and always restores `stopPainting()` + `setFrameRate(1)` in `finally`.
 */
export class ScreencastManager {
  private readonly sessions = new Map<SessionId, ManagedScreencast>();
  private readonly onFrame?: (payload: ScreencastFramePayload) => void;
  private readonly onPrivacyMaskChange?: (signal: PrivacyMaskSignal) => void;
  private readonly now: () => number;
  private nextFrameId = 0;

  constructor(options: ScreencastManagerOptions = {}) {
    this.onFrame = options.onFrame;
    this.onPrivacyMaskChange = options.onPrivacyMaskChange;
    this.now = options.now ?? (() => Date.now());
  }

  public registerSession(
    sessionId: SessionId,
    cdp: CdpSessionTransport,
    options: {
      webContents?: WebContentsLike;
      initialTier?: StreamTier;
      getViewport?: () => Viewport;
    } = {},
  ): void {
    if (this.sessions.has(sessionId)) {
      this.unregisterSession(sessionId);
    }

    const initialTier: StreamTier = options.initialTier ?? 'none';

    const entry: ManagedScreencast = {
      sessionId,
      cdp,
      webContents: options.webContents,
      getViewport: options.getViewport,
      onFrameEvent: () => undefined,
      effectiveTier: initialTier,
      activeTier: 'none',
      keeperFillActive: false,
      running: false,
      disposed: false,
      streamGeneration: 0,
      mutexChain: Promise.resolve(),
      pendingAckTimer: null,
      pendingAckFrameId: null,
      lastRawBase64: null,
      lastRawBase64Len: -1,
      lastRawBase64Crc32: 0,
      lastCleanFrame: null,
    };

    entry.onFrameEvent = (params) => {
      this.handleScreencastFrame(entry, params);
    };

    cdp.on('Page.screencastFrame', entry.onFrameEvent);
    this.sessions.set(sessionId, entry);

    if (initialTier === 'none') {
      this.applyIdleOsrState(entry);
    } else {
      void this.enqueueReconcile(entry);
    }
  }

  public unregisterSession(sessionId: SessionId): void {
    const entry = this.sessions.get(sessionId);
    if (!entry) {
      return;
    }
    entry.disposed = true;
    entry.streamGeneration += 1;
    this.clearPendingAck(entry);
    this.zeroizeCachedFrame(entry);
    entry.cdp.off('Page.screencastFrame', entry.onFrameEvent);
    if (entry.running) {
      entry.running = false;
      entry.activeTier = 'none';
      void entry.cdp.send('Page.stopScreencast').catch(() => undefined);
    }
    this.applyIdleOsrState(entry);
    this.sessions.delete(sessionId);
  }

  public dispose(): void {
    for (const sessionId of Array.from(this.sessions.keys())) {
      this.unregisterSession(sessionId);
    }
  }

  public getStatus(sessionId: SessionId): ScreencastSessionStatus | undefined {
    const entry = this.sessions.get(sessionId);
    if (!entry) {
      return undefined;
    }
    return {
      sessionId: entry.sessionId,
      running: entry.running,
      effectiveTier: entry.effectiveTier,
      activeTier: entry.activeTier,
      keeperFillActive: entry.keeperFillActive,
      privacyMasked: entry.keeperFillActive,
      hasCachedFrame: entry.lastCleanFrame !== null,
    };
  }

  /**
   * Returns a shallow reference to the RAM-only last clean JPEG frame for `sessionId`
   * (or `null` if none cached, disposed, or `keeper_fill` is active).
   */
  public getLastCleanFrame(sessionId: SessionId): CachedCleanFrame | null {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.disposed || entry.keeperFillActive || !entry.lastCleanFrame) {
      return null;
    }
    return entry.lastCleanFrame;
  }

  /**
   * Updates the aggregate effective tier (`max(tier)` across all connected owners)
   * for `sessionId`, serialized per-session to prevent overlapping CDP start/stop races.
   */
  public async setSessionTier(sessionId: SessionId, tier: StreamTier): Promise<void> {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.disposed) {
      return;
    }
    if (entry.effectiveTier === tier) {
      return;
    }
    entry.effectiveTier = tier;
    await this.enqueueReconcile(entry);
  }

  /**
   * Toggles Keeper Fill privacy protection for `sessionId`.
   * When active: immediately cancels ACKs, zeroizes `lastCleanFrame` RAM, stops
   * screencast + OSR painting, and emits `privacy.mask` (`masked: true`).
   */
  public async setKeeperFillActive(sessionId: SessionId, active: boolean): Promise<void> {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.disposed) {
      return;
    }
    if (entry.keeperFillActive === active) {
      return;
    }
    entry.keeperFillActive = active;

    if (active) {
      this.clearPendingAck(entry);
      this.zeroizeCachedFrame(entry);
      await this.enqueueReconcile(entry);
      this.onPrivacyMaskChange?.({
        sessionId,
        masked: true,
        reason: 'keeper_fill',
      });
    } else {
      this.onPrivacyMaskChange?.({
        sessionId,
        masked: false,
      });
      await this.enqueueReconcile(entry);
    }
  }

  /**
   * Rebinds the screencast stream of `sessionId` to a newly activated tab's CDP transport and
   * WebContents while preserving the session's aggregate `effectiveTier` and `keeperFillActive` state.
   *
   * Increments `entry.streamGeneration` synchronously on enqueue so any earlier queued
   * `reconcileRunningState` cannot start screencasting on the outgoing CDP target.
   */
  public async switchActiveTarget(
    sessionId: SessionId,
    newCdp: CdpSessionTransport,
    newWebContents?: WebContentsLike,
  ): Promise<void> {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.disposed) {
      return;
    }

    const targetGeneration = ++entry.streamGeneration;
    const next = entry.mutexChain
      .then(async () => {
        if (entry.disposed) {
          return;
        }

        // 1. Cancel any pending ACK timer FIRST so an old frameSessionId ACK never reaches newCdp.
        this.clearPendingAck(entry);

        const oldCdp = entry.cdp;
        const oldWc = entry.webContents;

        // 2. Detach listener & stop old screencast + idle old WebContents.
        oldCdp.off('Page.screencastFrame', entry.onFrameEvent);
        if (entry.running) {
          entry.running = false;
          entry.activeTier = 'none';
          await oldCdp.send('Page.stopScreencast').catch(() => undefined);
        } else {
          entry.activeTier = 'none';
        }
        if (oldWc && oldWc !== newWebContents && !oldWc.isDestroyed()) {
          oldWc.stopPainting?.();
          oldWc.setFrameRate?.(IDLE_OSR_FRAME_RATE);
        }

        // 3. Swap target & clear dedup + zeroize cached frame RAM.
        entry.cdp = newCdp;
        entry.webContents = newWebContents;
        this.zeroizeCachedFrame(entry);

        if (entry.disposed) {
          return;
        }

        // 4. Bind Page.screencastFrame listener on new target.
        newCdp.on('Page.screencastFrame', entry.onFrameEvent);

        // If superseded by a newer transition while awaiting stopScreencast, let the newer op proceed.
        if (targetGeneration !== entry.streamGeneration) {
          return;
        }

        if (!this.shouldRun(entry)) {
          this.applyIdleOsrState(entry);
          return;
        }

        const desiredTier = entry.effectiveTier as Exclude<StreamTier, 'none'>;
        const preset = SCREENCAST_TIER_PRESETS[desiredTier];

        if (newWebContents && !newWebContents.isDestroyed()) {
          newWebContents.startPainting?.();
          newWebContents.setFrameRate?.(preset.fps);
          newWebContents.invalidate?.();
        }

        entry.running = true;
        entry.activeTier = desiredTier;

        try {
          await newCdp.send('Page.startScreencast', {
            format: 'jpeg',
            quality: preset.quality,
            maxWidth: preset.maxWidth,
            maxHeight: preset.maxHeight,
            everyNthFrame: preset.everyNthFrame,
          });
        } catch {
          if (targetGeneration === entry.streamGeneration) {
            entry.running = false;
            entry.activeTier = 'none';
            this.applyIdleOsrState(entry);
          }
          return;
        }

        if (entry.disposed || !this.shouldRun(entry)) {
          entry.running = false;
          entry.activeTier = 'none';
          this.clearPendingAck(entry);
          await newCdp.send('Page.stopScreencast').catch(() => undefined);
          this.applyIdleOsrState(entry);
          return;
        }

        if (targetGeneration === entry.streamGeneration) {
          await this.captureImmediateFrame(sessionId);
        }
      })
      .catch(() => undefined);

    entry.mutexChain = next;
    await next;
  }

  /**
   * Captures a single binary JPEG frame immediately (used on handback, initial static paint,
   * tab switch, or explicit refresh). Skipped if `keeperFillActive` or disposed.
   *
   * When the session is idle (`effectiveTier === 'none'`), temporarily pulses Candidate B
   * OSR (`setFrameRate(30)` + `startPainting()`) around `Page.captureScreenshot` with `clip`
   * and restores `stopPainting()` + `setFrameRate(1)` in `finally` only if the target tab
   * and `streamGeneration` have not changed.
   */
  public async captureImmediateFrame(sessionId: SessionId): Promise<Uint8Array | null> {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.disposed || entry.keeperFillActive) {
      return null;
    }

    const genAtStart = entry.streamGeneration;
    const targetCdp = entry.cdp;
    const targetWc = entry.webContents;

    const { width, height } = this.resolveViewportDimensions(entry);
    const wasIdle = entry.effectiveTier === 'none' && !entry.running;

    if (wasIdle && targetWc && !targetWc.isDestroyed()) {
      targetWc.setFrameRate?.(30);
      targetWc.startPainting?.();
    }

    try {
      const result = await targetCdp.send<{ data?: string }>('Page.captureScreenshot', {
        format: 'jpeg',
        quality: IMMEDIATE_CAPTURE_QUALITY,
        clip: {
          x: 0,
          y: 0,
          width,
          height,
          scale: 1,
        },
      });
      if (!result || typeof result.data !== 'string' || result.data.length === 0) {
        return null;
      }
      if (entry.disposed || entry.keeperFillActive || entry.streamGeneration !== genAtStart) {
        return null;
      }

      const frame = decodeBase64Unpooled(result.data);
      const frameId = ++this.nextFrameId;
      const ts = this.now();
      this.storeCachedFrame(entry, frameId, frame, width, height, ts, entry.effectiveTier);
      this.onFrame?.({
        sessionId,
        frameId,
        frame,
        mimeType: 'image/jpeg',
        timestamp: ts,
        immediateCapture: true,
        tier: entry.effectiveTier,
        viewportWidth: width,
        viewportHeight: height,
      });
      return frame;
    } catch {
      return null;
    } finally {
      if (
        wasIdle &&
        !entry.disposed &&
        entry.effectiveTier === 'none' &&
        !entry.running &&
        targetWc &&
        targetWc === entry.webContents &&
        entry.streamGeneration === genAtStart &&
        !targetWc.isDestroyed()
      ) {
        targetWc.stopPainting?.();
        targetWc.setFrameRate?.(IDLE_OSR_FRAME_RATE);
      }
    }
  }

  private shouldRun(entry: ManagedScreencast): boolean {
    return !entry.disposed && !entry.keeperFillActive && entry.effectiveTier !== 'none';
  }

  private applyIdleOsrState(entry: ManagedScreencast): void {
    const wc = entry.webContents;
    if (wc && !wc.isDestroyed()) {
      wc.stopPainting?.();
      wc.setFrameRate?.(IDLE_OSR_FRAME_RATE);
    }
  }

  private zeroizeCachedFrame(entry: ManagedScreencast): void {
    if (entry.lastCleanFrame) {
      entry.lastCleanFrame.frame.fill(0);
      entry.lastCleanFrame = null;
    }
    entry.lastRawBase64 = null;
    entry.lastRawBase64Len = -1;
    entry.lastRawBase64Crc32 = 0;
  }

  private storeCachedFrame(
    entry: ManagedScreencast,
    frameId: number,
    frame: Uint8Array,
    viewportWidth: number,
    viewportHeight: number,
    timestamp: number,
    tier: StreamTier,
  ): void {
    if (entry.lastCleanFrame && entry.lastCleanFrame.frame !== frame) {
      entry.lastCleanFrame.frame.fill(0);
    }
    const copy = new Uint8Array(frame.byteLength);
    copy.set(frame);
    entry.lastCleanFrame = {
      frameId,
      frame: copy,
      viewportWidth,
      viewportHeight,
      timestamp,
      tier,
    };
  }

  private enqueueReconcile(entry: ManagedScreencast): Promise<void> {
    const targetGeneration = ++entry.streamGeneration;
    const next = entry.mutexChain
      .then(async () => {
        await this.reconcileRunningState(entry, targetGeneration);
      })
      .catch(() => undefined);
    entry.mutexChain = next;
    return next;
  }

  private async reconcileRunningState(
    entry: ManagedScreencast,
    generation: number,
  ): Promise<void> {
    if (entry.disposed || generation !== entry.streamGeneration) {
      return;
    }

    const desiredRun = this.shouldRun(entry);
    const desiredTier: StreamTier = desiredRun ? entry.effectiveTier : 'none';

    if (!desiredRun) {
      this.clearPendingAck(entry);
      if (entry.running) {
        entry.running = false;
        entry.activeTier = 'none';
        await entry.cdp.send('Page.stopScreencast').catch(() => undefined);
      } else {
        entry.activeTier = 'none';
      }
      this.applyIdleOsrState(entry);
      return;
    }

    if (entry.running && entry.activeTier === desiredTier) {
      return;
    }

    const prevTier = entry.activeTier;
    const preset = SCREENCAST_TIER_PRESETS[desiredTier as Exclude<StreamTier, 'none'>];

    // If switching between active tiers, stop cleanly first so Chromium applies new resolution/quality.
    if (entry.running) {
      this.clearPendingAck(entry);
      entry.running = false;
      await entry.cdp.send('Page.stopScreencast').catch(() => undefined);
      if (entry.disposed || generation !== entry.streamGeneration || !this.shouldRun(entry)) {
        this.applyIdleOsrState(entry);
        return;
      }
    }

    // Reset pre-decode dedup on tier change so the new resolution/quality frame always delivers.
    entry.lastRawBase64 = null;
    entry.lastRawBase64Len = -1;
    entry.lastRawBase64Crc32 = 0;

    const wc = entry.webContents;
    if (wc && !wc.isDestroyed()) {
      wc.setFrameRate?.(preset.fps);
      wc.startPainting?.();
      wc.invalidate?.();
    }

    entry.running = true;
    entry.activeTier = desiredTier;

    try {
      await entry.cdp.send('Page.startScreencast', {
        format: 'jpeg',
        quality: preset.quality,
        maxWidth: preset.maxWidth,
        maxHeight: preset.maxHeight,
        everyNthFrame: preset.everyNthFrame,
      });
    } catch {
      if (generation === entry.streamGeneration) {
        entry.running = false;
        entry.activeTier = 'none';
        this.applyIdleOsrState(entry);
      }
      return;
    }

    // If a newer transition superseded us while startScreencast was in flight, ensure cleanup.
    if (entry.disposed || !this.shouldRun(entry)) {
      entry.running = false;
      entry.activeTier = 'none';
      this.clearPendingAck(entry);
      await entry.cdp.send('Page.stopScreencast').catch(() => undefined);
      this.applyIdleOsrState(entry);
      return;
    }

    // On tier upgrade (or when no cached frame exists at the desired tier or higher),
    // immediately push a crisp frame so static/idle pages don't stall or stay blurry.
    const isTierUpgrade = tierRank(desiredTier) > tierRank(prevTier);
    const needsHigherResCachedFrame =
      entry.lastCleanFrame === null || tierRank(entry.lastCleanFrame.tier) < tierRank(desiredTier);
    if (generation === entry.streamGeneration && (isTierUpgrade || needsHigherResCachedFrame)) {
      void this.captureImmediateFrame(entry.sessionId).catch(() => undefined);
    }
  }

  private resolveViewportDimensions(
    entry: ManagedScreencast,
    metadata?: ScreencastFrameMetadata,
  ): { width: number; height: number } {
    const authoritativeVp = entry.getViewport?.();
    const hasValidAuthWidth =
      typeof authoritativeVp?.width === 'number' &&
      Number.isFinite(authoritativeVp.width) &&
      authoritativeVp.width > 0;
    const hasValidAuthHeight =
      typeof authoritativeVp?.height === 'number' &&
      Number.isFinite(authoritativeVp.height) &&
      authoritativeVp.height > 0;
    const hasValidMetaWidth =
      typeof metadata?.deviceWidth === 'number' &&
      Number.isFinite(metadata.deviceWidth) &&
      metadata.deviceWidth > 0;
    const hasValidMetaHeight =
      typeof metadata?.deviceHeight === 'number' &&
      Number.isFinite(metadata.deviceHeight) &&
      metadata.deviceHeight > 0;

    const width = Math.max(
      1,
      Math.round(
        hasValidAuthWidth
          ? authoritativeVp.width
          : hasValidMetaWidth
            ? metadata.deviceWidth!
            : 1280,
      ),
    );
    const height = Math.max(
      1,
      Math.round(
        hasValidAuthHeight
          ? authoritativeVp.height
          : hasValidMetaHeight
            ? metadata.deviceHeight!
            : 800,
      ),
    );
    return { width, height };
  }

  private clearPendingAck(entry: ManagedScreencast): void {
    if (entry.pendingAckTimer !== null) {
      clearTimeout(entry.pendingAckTimer);
      entry.pendingAckTimer = null;
    }
    entry.pendingAckFrameId = null;
  }

  private scheduleAck(entry: ManagedScreencast, frameSessionId: number): void {
    // Always advance pendingAckFrameId to the latest frame without resetting an
    // already-armed timer so steady frame bursts cannot starve CDP ACKs.
    entry.pendingAckFrameId = frameSessionId;
    if (entry.pendingAckTimer !== null) {
      return;
    }

    const activeTier = entry.activeTier;
    const ackDelayMs =
      activeTier !== 'none' ? SCREENCAST_TIER_PRESETS[activeTier].ackDelayMs : 500;

    entry.pendingAckTimer = setTimeout(() => {
      entry.pendingAckTimer = null;
      const ackId = entry.pendingAckFrameId;
      entry.pendingAckFrameId = null;
      if (ackId === null || !this.shouldRun(entry)) {
        return;
      }
      void entry.cdp
        .send('Page.screencastFrameAck', { sessionId: ackId })
        .catch(() => undefined);
    }, ackDelayMs);
  }

  private handleScreencastFrame(
    entry: ManagedScreencast,
    params: Record<string, unknown>,
  ): void {
    if (!this.shouldRun(entry) || !entry.running || entry.activeTier === 'none') {
      return;
    }

    const data = params.data;
    const frameSessionId = params.sessionId;
    if (typeof data !== 'string' || typeof frameSessionId !== 'number') {
      return;
    }

    // Always pace CDP ACK regardless of dedup so Chromium never stalls.
    this.scheduleAck(entry, frameSessionId);

    // Pre-decode base64 dedup (length + crc32 + exact match) BEFORE Buffer.from(data, 'base64').
    const dataLen = data.length;
    const dataCrc = computeBase64Crc32(data);
    if (
      dataLen === entry.lastRawBase64Len &&
      dataCrc === entry.lastRawBase64Crc32 &&
      data === entry.lastRawBase64
    ) {
      return;
    }
    entry.lastRawBase64 = data;
    entry.lastRawBase64Len = dataLen;
    entry.lastRawBase64Crc32 = dataCrc;

    const frame = decodeBase64Unpooled(data);
    const metadata =
      params.metadata && typeof params.metadata === 'object'
        ? (params.metadata as ScreencastFrameMetadata)
        : undefined;

    const { width: viewportWidth, height: viewportHeight } = this.resolveViewportDimensions(
      entry,
      metadata,
    );

    const frameId = ++this.nextFrameId;
    const ts = this.now();
    this.storeCachedFrame(entry, frameId, frame, viewportWidth, viewportHeight, ts, entry.activeTier);

    this.onFrame?.({
      sessionId: entry.sessionId,
      frameId,
      frame,
      mimeType: 'image/jpeg',
      timestamp: ts,
      immediateCapture: false,
      tier: entry.activeTier,
      viewportWidth,
      viewportHeight,
      metadata,
    });
  }
}
