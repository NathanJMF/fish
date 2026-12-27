import crypto from 'node:crypto';
import {
  RemoteInputDispatcher,
  SessionLockError,
  type OopifTargetRegistry,
} from '@fish/browser-engine';
import { OwnerPlaneError } from '@fish/control-plane';
import {
  AllowedNavigationUrlSchema,
  type CdpSessionTransport,
  type RedactorGuard,
  type RemoteInputEvent,
  type RemoteMouseEvent,
  type SessionId,
  type TabId,
  type TakeoverRevokedPayload,
  type TakeoverSelectOpenedPayload,
  type TakeoverStatePayload,
  type TakeoverStatus,
  type Viewport,
} from '@fish/protocol';
import type { ScreencastManager } from './screencast.js';
import type { ManagedAgentSession, SessionManager } from './session-manager.js';

export const DEFAULT_TAKEOVER_LEASE_MS = 30_000;
export const DEFAULT_TAKEOVER_GRACE_MS = 45_000;
export const DEFAULT_TAKEOVER_ACQUIRE_TIMEOUT_MS = 5_000;
export const MIN_TAKEOVER_ID_LENGTH = 16;
export const MAX_HUMAN_NOTE_LENGTH = 1_000;
export const CONTINUOUS_INPUT_MIN_INTERVAL_MS = Math.floor(1000 / 120); // 120 Hz
const IN_FLIGHT_CONTINUOUS_AWAIT_MS = 500;

export interface TakeoverAcquireParams {
  sessionId: SessionId;
  clientId: string;
  clientName: string;
  takeoverId: string;
  force?: boolean;
}

export interface TakeoverAcquiredResult {
  sessionId: SessionId;
  leaseId: string;
  controlEpoch: number;
  leaseExpiresAt: string;
  viewport: Viewport;
}

export interface TakeoverReleaseParams {
  sessionId: SessionId;
  clientId: string;
  leaseId: string;
  humanNote?: string;
  keepViewport?: boolean;
  pause?: boolean;
}

export interface TakeoverReleasedResult {
  sessionId: SessionId;
  leaseId: string;
  controlEpoch: number;
}

export interface OwnerTakeoverManagerOptions {
  sessionManager: SessionManager;
  screencastManager?: ScreencastManager;
  leaseDurationMs?: number;
  disconnectGraceMs?: number;
  acquireTimeoutMs?: number;
  continuousInputIntervalMs?: number;
  onClearClipboardIfTainted?: (sessionId: SessionId) => void | Promise<void>;
  onTakeoverState?: (state: TakeoverStatePayload) => void;
  onTakeoverRevoked?: (targetClientId: string | null, payload: TakeoverRevokedPayload) => void;
  onSelectOpened?: (targetClientId: string, payload: TakeoverSelectOpenedPayload) => void;
  now?: () => number;
}

interface DiscreteQueueEntry {
  run: () => Promise<void>;
  onCancel?: (err: Error) => void;
}

interface SessionTakeoverRecord {
  sessionId: SessionId;
  status: TakeoverStatus | 'releasing';
  holderClientId: string | null;
  holderClientName: string | null;
  takeoverId: string | null;
  leaseId: string | null;
  controlEpoch: number;
  leaseExpiresAtMs: number | null;
  leaseTimer: ReturnType<typeof setTimeout> | null;
  graceExpiresAtMs: number | null;
  graceTimer: ReturnType<typeof setTimeout> | null;
  preTakeoverViewport: Viewport | null;
  dispatcher: RemoteInputDispatcher | null;
  // Separate continuous (120 Hz: keep-latest mouseMoved + delta-accumulating mouseWheel)
  // vs discrete (guaranteed-order FIFO) input buckets
  pendingMouseMove: RemoteMouseEvent | null;
  pendingMouseWheel: RemoteMouseEvent | null;
  continuousTimer: ReturnType<typeof setTimeout> | null;
  inFlightContinuous: Promise<void> | null;
  lastContinuousDispatchedMs: number;
  discreteQueue: DiscreteQueueEntry[];
  discreteDraining: boolean;
}

/**
 * Coordinates Owner Plane remote interactive takeover leases, reconnect grace,
 * fail-closed disconnect pause handoff, and dual-bucket CDP remote input routing.
 *
 * Security & race invariants:
 * - Synchronously reserves `status = 'acquiring'` BEFORE awaiting `lock.acquireHumanTakeover({ timeoutMs: 5000 })`,
 *   eliminating concurrent `takeover.acquire` TOCTOU races.
 * - Rejects immediately with `409 keeper_fill_active` during non-preemptible Keeper secret injection.
 * - Supports `force: true` transfer during `active` or `grace_disconnected` without any fail-open gap.
 * - On holder WS disconnect while `active`, enters 45s `grace_disconnected`; matching `takeoverId` reconnect
 *   rotates `leaseId` and cancels grace timer; expiry executes full teardown (`releaseAllHeld`, viewport restore,
 *   clipboard clear, `bumpAriaEpoch`, atomic `lock.releaseHumanTakeover({ pause: true })`) and parks the session
 *   fail-closed in `paused` (`pauseReason: 'takeover_disconnect_grace_expired'`) keeping `browser_ask_human` waiters parked.
 * - Separates continuous (`mouseMoved` keep-latest + `mouseWheel` delta-accumulating, 120 Hz) from discrete
 *   (`mousePressed`/`mouseReleased`/`keyDown`/`keyUp`/`insertText`/`navigate`/`viewport`/`selectChoose`, guaranteed FIFO order) input buckets.
 */
export class OwnerTakeoverManager {
  private readonly sessionManager: SessionManager;
  private readonly screencastManager?: ScreencastManager;
  private readonly leaseDurationMs: number;
  private readonly disconnectGraceMs: number;
  private readonly acquireTimeoutMs: number;
  private readonly continuousInputIntervalMs: number;
  private readonly onClearClipboardIfTainted?: (sessionId: SessionId) => void | Promise<void>;
  private readonly onTakeoverState?: (state: TakeoverStatePayload) => void;
  private readonly onTakeoverRevoked?: (
    targetClientId: string | null,
    payload: TakeoverRevokedPayload,
  ) => void;
  private readonly onSelectOpened?: (
    targetClientId: string,
    payload: TakeoverSelectOpenedPayload,
  ) => void;
  private readonly now: () => number;

  private readonly records = new Map<SessionId, SessionTakeoverRecord>();

  constructor(options: OwnerTakeoverManagerOptions) {
    this.sessionManager = options.sessionManager;
    this.screencastManager = options.screencastManager;
    this.leaseDurationMs = options.leaseDurationMs ?? DEFAULT_TAKEOVER_LEASE_MS;
    this.disconnectGraceMs = options.disconnectGraceMs ?? DEFAULT_TAKEOVER_GRACE_MS;
    this.acquireTimeoutMs = options.acquireTimeoutMs ?? DEFAULT_TAKEOVER_ACQUIRE_TIMEOUT_MS;
    this.continuousInputIntervalMs =
      options.continuousInputIntervalMs ?? CONTINUOUS_INPUT_MIN_INTERVAL_MS;
    this.onClearClipboardIfTainted = options.onClearClipboardIfTainted;
    this.onTakeoverState = options.onTakeoverState;
    this.onTakeoverRevoked = options.onTakeoverRevoked;
    this.onSelectOpened = options.onSelectOpened;
    this.now = options.now ?? (() => Date.now());
  }

  public getTakeoverState(sessionId: SessionId): TakeoverStatePayload {
    const rec = this.records.get(sessionId);
    const managed = this.sessionManager.getSession(sessionId);
    if (!rec) {
      return {
        sessionId,
        status: 'idle',
        holderClientId: null,
        holderClientName: null,
        leaseId: null,
        controlEpoch: managed?.lock.getControlEpoch() ?? 0,
        leaseExpiresAt: null,
        graceExpiresAt: null,
      };
    }
    return this.toStatePayload(rec);
  }

  public getActiveHolderClientId(sessionId: SessionId): string | null {
    const rec = this.records.get(sessionId);
    if (!rec || rec.status !== 'active') {
      return null;
    }
    return rec.holderClientId;
  }

  public async acquire(params: TakeoverAcquireParams): Promise<TakeoverAcquiredResult> {
    if (
      typeof params.takeoverId !== 'string' ||
      params.takeoverId.length < MIN_TAKEOVER_ID_LENGTH ||
      params.takeoverId.length > 128
    ) {
      throw new OwnerPlaneError(
        'invalid_input',
        `takeoverId must be at least ${MIN_TAKEOVER_ID_LENGTH} characters (128-bit entropy)`,
      );
    }

    const managed = this.requireActiveSession(params.sessionId);

    if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
      throw new OwnerPlaneError(
        'keeper_fill_active',
        `Cannot acquire takeover on session '${params.sessionId}' while keeper_fill is active`,
      );
    }

    const rec = this.getOrCreateRecord(params.sessionId);

    // 1. Reconnect during 45s disconnect grace with matching high-entropy takeoverId
    if (rec.status === 'grace_disconnected' && rec.takeoverId === params.takeoverId) {
      this.clearGraceTimer(rec);
      const nextLeaseId = this.generateLeaseId();
      rec.status = 'active';
      rec.holderClientId = params.clientId;
      rec.holderClientName = params.clientName;
      rec.leaseId = nextLeaseId;
      this.armLeaseTimer(rec);
      this.focusActiveWebContents(managed);
      this.broadcastState(rec);
      void this.screencastManager?.captureImmediateFrame(params.sessionId).catch(() => undefined);

      return {
        sessionId: params.sessionId,
        leaseId: nextLeaseId,
        controlEpoch: rec.controlEpoch,
        leaseExpiresAt: new Date(rec.leaseExpiresAtMs!).toISOString(),
        viewport: { ...managed.viewport },
      };
    }

    // 2. Concurrent acquire while another acquire or release teardown is in progress -> reject TOCTOU
    if (rec.status === 'acquiring' || rec.status === 'releasing') {
      throw new OwnerPlaneError(
        'takeover_already_held',
        rec.status === 'releasing'
          ? `Session '${params.sessionId}' takeover release is in progress`
          : `Session '${params.sessionId}' takeover acquisition is already in progress`,
        { retryable: true },
      );
    }

    // 3. Currently held (`active` or `grace_disconnected` by different holder/takeoverId)
    if (rec.status === 'active' || rec.status === 'grace_disconnected') {
      if (params.force !== true) {
        throw new OwnerPlaneError(
          'takeover_already_held',
          `Session '${params.sessionId}' takeover is already held by another owner`,
          {
            details: {
              holderClientId: rec.holderClientId,
              status: rec.status,
            },
          },
        );
      }

      // Forced transfer: cancel timers, release previous held keys/buttons, bump controlEpoch
      // atomically without ANY fail-open window (`releaseHumanTakeover({ pause: true })` -> `acquireHumanTakeover`).
      const prevClientId = rec.holderClientId;
      const prevLeaseId = rec.leaseId;
      const prevDispatcher = rec.dispatcher;
      rec.dispatcher = null;

      this.clearTimers(rec);
      this.clearInputBuckets(rec);
      rec.status = 'acquiring';

      try {
        if (prevDispatcher) {
          try {
            await prevDispatcher.releaseAllHeld();
          } finally {
            prevDispatcher.dispose();
          }
        }
        await managed.lock.releaseHumanTakeover({ pause: true });
        const nextEpoch = await managed.lock.acquireHumanTakeover({
          timeoutMs: this.acquireTimeoutMs,
        });

        const nextLeaseId = this.generateLeaseId();
        rec.status = 'active';
        rec.holderClientId = params.clientId;
        rec.holderClientName = params.clientName;
        rec.takeoverId = params.takeoverId;
        rec.leaseId = nextLeaseId;
        rec.controlEpoch = nextEpoch;
        rec.dispatcher = new RemoteInputDispatcher({
          cdp: managed.cdp,
          redactor: managed.activeTabRedactor,
          oopifRegistry: managed.activeTabOopifRegistry,
        });
        this.armLeaseTimer(rec);

        managed.state = 'human_control';
        managed.pauseReason = null;
        managed.needsHumanReason = null;
        managed.needsHumanMessage = null;
        managed.updatedAt = new Date(this.now()).toISOString();
        this.focusActiveWebContents(managed);

        if (prevLeaseId) {
          this.onTakeoverRevoked?.(prevClientId, {
            sessionId: params.sessionId,
            leaseId: prevLeaseId,
            reason: 'forced_transfer',
            newHolderClientId: params.clientId,
          });
        }
        this.broadcastState(rec);
        this.sessionManager.notifySessionUpdated(params.sessionId);
        this.sessionManager.emitSessionActivity(
          params.sessionId,
          'human_takeover',
          `Owner ${params.clientName} force-transferred takeover of ${params.sessionId}`,
        );
        void this.screencastManager?.captureImmediateFrame(params.sessionId).catch(() => undefined);

        return {
          sessionId: params.sessionId,
          leaseId: nextLeaseId,
          controlEpoch: nextEpoch,
          leaseExpiresAt: new Date(rec.leaseExpiresAtMs!).toISOString(),
          viewport: { ...managed.viewport },
        };
      } catch (err) {
        rec.status = 'idle';
        rec.holderClientId = null;
        rec.holderClientName = null;
        rec.leaseId = null;
        rec.takeoverId = null;
        rec.dispatcher?.dispose();
        rec.dispatcher = null;
        throw this.normalizeLockError(err);
      }
    }

    // 4. Fresh acquisition from `idle`: reserve `acquiring` SYNCHRONOUSLY before any await!
    rec.status = 'acquiring';
    rec.holderClientId = params.clientId;
    rec.holderClientName = params.clientName;
    rec.takeoverId = params.takeoverId;

    let controlEpoch: number;
    try {
      controlEpoch = await managed.lock.acquireHumanTakeover({
        timeoutMs: this.acquireTimeoutMs,
      });
    } catch (err) {
      rec.status = 'idle';
      rec.holderClientId = null;
      rec.holderClientName = null;
      rec.takeoverId = null;
      throw this.normalizeLockError(err);
    }

    // Check if session closed while awaiting lock drain.
    if (!this.sessionManager.getSession(params.sessionId)) {
      rec.status = 'idle';
      rec.holderClientId = null;
      rec.holderClientName = null;
      rec.takeoverId = null;
      throw new OwnerPlaneError('session_closed', `Session '${params.sessionId}' closed during takeover`);
    }

    const leaseId = this.generateLeaseId();
    rec.status = 'active';
    rec.leaseId = leaseId;
    rec.controlEpoch = controlEpoch;
    rec.preTakeoverViewport = { ...managed.viewport };
    rec.dispatcher = new RemoteInputDispatcher({
      cdp: managed.cdp,
      redactor: managed.activeTabRedactor,
      oopifRegistry: managed.activeTabOopifRegistry,
    });
    this.armLeaseTimer(rec);

    managed.state = 'human_control';
    managed.pauseReason = null;
    managed.needsHumanReason = null;
    managed.needsHumanMessage = null;
    managed.updatedAt = new Date(this.now()).toISOString();
    this.focusActiveWebContents(managed);

    this.broadcastState(rec);
    this.sessionManager.notifySessionUpdated(params.sessionId);
    this.sessionManager.emitSessionActivity(
      params.sessionId,
      'human_takeover',
      `Owner ${params.clientName} took control of ${params.sessionId}`,
    );
    void this.screencastManager?.captureImmediateFrame(params.sessionId).catch(() => undefined);

    return {
      sessionId: params.sessionId,
      leaseId,
      controlEpoch,
      leaseExpiresAt: new Date(rec.leaseExpiresAtMs!).toISOString(),
      viewport: { ...managed.viewport },
    };
  }

  public heartbeat(
    sessionId: SessionId,
    clientId: string,
    leaseId: string,
  ): { leaseExpiresAt: string; controlEpoch: number } {
    const rec = this.records.get(sessionId);
    if (
      !rec ||
      rec.status !== 'active' ||
      rec.holderClientId !== clientId ||
      rec.leaseId !== leaseId
    ) {
      throw new OwnerPlaneError(
        'forbidden',
        `Invalid or expired takeover lease for session '${sessionId}'`,
      );
    }
    this.armLeaseTimer(rec);
    return {
      leaseExpiresAt: new Date(rec.leaseExpiresAtMs!).toISOString(),
      controlEpoch: rec.controlEpoch,
    };
  }

  public async release(params: TakeoverReleaseParams): Promise<TakeoverReleasedResult> {
    const rec = this.records.get(params.sessionId);
    if (
      !rec ||
      (rec.status !== 'active' && rec.status !== 'grace_disconnected') ||
      rec.holderClientId !== params.clientId ||
      rec.leaseId !== params.leaseId
    ) {
      throw new OwnerPlaneError(
        'forbidden',
        `Client does not hold active takeover lease '${params.leaseId}' for session '${params.sessionId}'`,
      );
    }

    const managed = this.sessionManager.getSession(params.sessionId);
    const dispatcher = rec.dispatcher;
    const preViewport = rec.preTakeoverViewport;
    const shouldPause = params.pause === true;

    this.clearTimers(rec);
    this.clearInputBuckets(rec);
    rec.status = 'releasing';
    rec.holderClientId = null;
    rec.holderClientName = null;
    rec.takeoverId = null;
    rec.leaseId = null;
    rec.dispatcher = null;
    rec.preTakeoverViewport = null;

    let nextEpoch = rec.controlEpoch;
    let scrubbedNote: string | null = null;
    let releasedManaged = false;

    try {
      if (dispatcher) {
        try {
          await dispatcher.releaseAllHeld();
        } finally {
          dispatcher.dispose();
        }
      }

      if (managed) {
        scrubbedNote =
          params.humanNote !== undefined && params.humanNote.trim().length > 0
            ? managed.redactor.scrubText(params.humanNote.trim()).slice(0, MAX_HUMAN_NOTE_LENGTH)
            : null;

        if (params.keepViewport !== true && preViewport) {
          await this.sessionManager.resizeSession(params.sessionId, preViewport);
        }

        if (managed.redactor.isSessionTainted() && this.onClearClipboardIfTainted) {
          await Promise.resolve(this.onClearClipboardIfTainted(params.sessionId)).catch(
            () => undefined,
          );
        }

        this.sessionManager.bumpAriaEpoch(params.sessionId);

        nextEpoch = await managed.lock.releaseHumanTakeover({ pause: shouldPause });
        rec.controlEpoch = nextEpoch;

        if (shouldPause) {
          managed.state = 'paused';
          managed.pauseReason = 'owner_paused';
          managed.updatedAt = new Date(this.now()).toISOString();
        } else {
          managed.state = 'idle';
          managed.pauseReason = null;
          managed.needsHumanReason = null;
          managed.needsHumanMessage = null;
          managed.updatedAt = new Date(this.now()).toISOString();
        }
        releasedManaged = true;
      }
    } finally {
      rec.status = 'idle';
    }

    if (!releasedManaged) {
      this.broadcastState(rec);
      return {
        sessionId: params.sessionId,
        leaseId: params.leaseId,
        controlEpoch: nextEpoch,
      };
    }

    if (shouldPause) {
      // Deliberately DO NOT resolve browser_ask_human waiters — they stay parked until resume!
      this.broadcastState(rec);
      this.sessionManager.notifySessionUpdated(params.sessionId);
      this.sessionManager.emitSessionActivity(
        params.sessionId,
        'session_paused',
        scrubbedNote
          ? `Owner paused session ${params.sessionId} on takeover release: ${scrubbedNote}`
          : `Owner paused session ${params.sessionId} on takeover release`,
        { reason: 'owner_paused' },
      );
    } else {
      this.sessionManager.resolveHumanWaiters(params.sessionId, true, scrubbedNote);
      this.broadcastState(rec);
      this.sessionManager.notifySessionUpdated(params.sessionId);
      this.sessionManager.emitSessionActivity(
        params.sessionId,
        'human_handback',
        scrubbedNote
          ? `Owner handed control back for ${params.sessionId}: ${scrubbedNote}`
          : `Owner handed control back for ${params.sessionId}`,
      );
    }

    // Emit immediate post-handback frame so grid wall reflects final human state instantaneously.
    await this.screencastManager?.captureImmediateFrame(params.sessionId);

    return {
      sessionId: params.sessionId,
      leaseId: params.leaseId,
      controlEpoch: nextEpoch,
    };
  }

  /**
   * Called by `OwnerWsHub` when an owner WebSocket disconnects.
   * Any session actively held by `clientId` enters 45s `grace_disconnected`.
   */
  public handleClientDisconnect(clientId: string): void {
    for (const rec of this.records.values()) {
      if (rec.status === 'active' && rec.holderClientId === clientId) {
        this.clearLeaseTimer(rec);
        this.clearInputBuckets(rec);
        rec.status = 'grace_disconnected';
        this.armGraceTimer(rec);
        this.broadcastState(rec);
      }
    }
  }

  /**
   * Called when a browser session closes externally.
   */
  public handleSessionClosed(sessionId: SessionId): void {
    const rec = this.records.get(sessionId);
    if (!rec) {
      return;
    }
    const prevHolder = rec.holderClientId;
    const prevLeaseId = rec.leaseId;
    const prevDispatcher = rec.dispatcher;
    rec.dispatcher = null;
    this.clearTimers(rec);
    this.clearInputBuckets(rec);
    prevDispatcher?.dispose();
    this.records.delete(sessionId);

    if (prevLeaseId) {
      this.onTakeoverRevoked?.(prevHolder, {
        sessionId,
        leaseId: prevLeaseId,
        reason: 'session_closed',
      });
    }
  }

  /**
   * Rebinds the active takeover `RemoteInputDispatcher` when the session's active tab changes
   * (working in BOTH `active` AND `grace_disconnected` takeover states).
   */
  public async onActiveTabChanged(
    sessionId: SessionId,
    newCdp: CdpSessionTransport,
    newTabRedactor: RedactorGuard,
    newOopifRegistry?: OopifTargetRegistry,
  ): Promise<void> {
    const rec = this.records.get(sessionId);
    if (!rec || (rec.status !== 'active' && rec.status !== 'grace_disconnected')) {
      return;
    }

    if (rec.continuousTimer !== null) {
      clearTimeout(rec.continuousTimer);
      rec.continuousTimer = null;
    }
    rec.pendingMouseMove = null;
    rec.pendingMouseWheel = null;
    rec.inFlightContinuous = null;

    const prevDispatcher = rec.dispatcher;
    rec.dispatcher = null;
    if (prevDispatcher) {
      try {
        await prevDispatcher.releaseAllHeld().catch(() => undefined);
      } finally {
        prevDispatcher.dispose();
      }
    }

    if (rec.status !== 'active' && rec.status !== 'grace_disconnected') {
      return;
    }
    const resolvedOopifRegistry =
      newOopifRegistry ?? this.sessionManager.getSession(sessionId)?.activeTabOopifRegistry;
    rec.dispatcher = new RemoteInputDispatcher({
      cdp: newCdp,
      redactor: newTabRedactor,
      ...(resolvedOopifRegistry !== undefined ? { oopifRegistry: resolvedOopifRegistry } : {}),
    });
    if (rec.status === 'active') {
      const currentManaged = this.sessionManager.getSession(sessionId);
      if (currentManaged) {
        this.focusActiveWebContents(currentManaged);
      }
    }
  }

  /**
   * Enqueues a validated WS takeover tab mutation (`tab.new`, `tab.switch`, `tab.close`)
   * onto the per-session `discreteQueue` so tab mutations and subsequent inputs (e.g.
   * `tab.new` -> `input.navigate`) execute in strict FIFO order without races.
   */
  public async handleTabAction(params: {
    sessionId: SessionId;
    clientId: string;
    leaseId: string;
    controlEpoch: number;
    action:
      | { kind: 'new'; url?: string; activate?: boolean }
      | { kind: 'switch'; tabId: TabId }
      | { kind: 'close'; tabId: TabId };
  }): Promise<void> {
    const rec = this.records.get(params.sessionId);
    if (
      !rec ||
      rec.status !== 'active' ||
      rec.holderClientId !== params.clientId ||
      rec.leaseId !== params.leaseId
    ) {
      throw new OwnerPlaneError(
        'forbidden',
        `Rejected tab action for session '${params.sessionId}': lease not held`,
        { details: { reason: 'lease_not_held' } },
      );
    }
    if (rec.controlEpoch !== params.controlEpoch) {
      throw new OwnerPlaneError(
        'forbidden',
        `Rejected tab action for session '${params.sessionId}': stale controlEpoch`,
        { details: { reason: 'stale_epoch' } },
      );
    }

    const managed = this.requireActiveSession(params.sessionId);
    if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
      throw new OwnerPlaneError(
        'keeper_fill_active',
        `Cannot mutate tabs on session '${params.sessionId}' while keeper_fill is active`,
        { retryable: true },
      );
    }

    await new Promise<void>((resolve, reject) => {
      this.enqueueDiscrete(
        rec,
        async () => {
          try {
            if (
              rec.status !== 'active' ||
              rec.holderClientId !== params.clientId ||
              rec.leaseId !== params.leaseId
            ) {
              throw new OwnerPlaneError(
                'forbidden',
                `Rejected queued tab action for session '${params.sessionId}': lease no longer held`,
                { details: { reason: 'lease_not_held' } },
              );
            }
            if (rec.controlEpoch !== params.controlEpoch) {
              throw new OwnerPlaneError(
                'forbidden',
                `Rejected queued tab action for session '${params.sessionId}': stale controlEpoch`,
                { details: { reason: 'stale_epoch' } },
              );
            }
            const currentManaged = this.requireActiveSession(params.sessionId);
            if (
              currentManaged.lock.isNonPreemptibleActive() ||
              currentManaged.state === 'keeper_fill'
            ) {
              throw new OwnerPlaneError(
                'keeper_fill_active',
                `Cannot mutate tabs on session '${params.sessionId}' while keeper_fill is active`,
                { retryable: true },
              );
            }

            if (params.action.kind === 'new') {
              await this.sessionManager.openTab(params.sessionId, {
                ...(params.action.url !== undefined ? { url: params.action.url } : {}),
                ...(params.action.activate !== undefined ? { activate: params.action.activate } : {}),
              });
            } else if (params.action.kind === 'switch') {
              await this.sessionManager.activateTab(params.sessionId, params.action.tabId);
            } else {
              await this.sessionManager.closeTab(params.sessionId, params.action.tabId);
            }
            resolve();
          } catch (err) {
            reject(err);
          }
        },
        (cancelErr) => {
          reject(cancelErr);
        },
      );
    });
  }

  /**
   * Routes a validated remote input event into either the separate continuous 120 Hz
   * buckets (`mouseMoved` keep-latest, `mouseWheel` delta-accumulating) or the discrete
   * guaranteed-order FIFO bucket.
   */
  public handleInput(params: {
    sessionId: SessionId;
    clientId: string;
    leaseId: string;
    controlEpoch: number;
    event: RemoteInputEvent;
  }): void {
    const rec = this.records.get(params.sessionId);
    if (
      !rec ||
      rec.status !== 'active' ||
      rec.holderClientId !== params.clientId ||
      rec.leaseId !== params.leaseId
    ) {
      throw new OwnerPlaneError(
        'forbidden',
        `Rejected remote input for session '${params.sessionId}': leaseId mismatch`,
        { details: { reason: 'lease_not_held' } },
      );
    }
    if (rec.controlEpoch !== params.controlEpoch) {
      throw new OwnerPlaneError(
        'forbidden',
        `Rejected remote input for session '${params.sessionId}': controlEpoch mismatch`,
        { details: { reason: 'stale_epoch' } },
      );
    }

    const managed = this.requireActiveSession(params.sessionId);
    if (!rec.dispatcher) {
      throw new OwnerPlaneError('internal_error', 'Takeover dispatcher unavailable');
    }

    const event = params.event;

    // Continuous buckets (120 Hz paced): keep mouseMoved and mouseWheel separate
    // so pointer jitter never overwrites pending scroll wheel deltas.
    if (event.kind === 'mouse' && event.action === 'mouseMoved') {
      rec.pendingMouseMove = event;
      this.scheduleContinuousFlush(rec);
      return;
    }
    if (event.kind === 'mouse' && event.action === 'mouseWheel') {
      const nextDx =
        typeof event.deltaX === 'number' && Number.isFinite(event.deltaX) ? event.deltaX : 0;
      const nextDy =
        typeof event.deltaY === 'number' && Number.isFinite(event.deltaY) ? event.deltaY : 0;
      if (rec.pendingMouseWheel) {
        const prevDx =
          typeof rec.pendingMouseWheel.deltaX === 'number' &&
          Number.isFinite(rec.pendingMouseWheel.deltaX)
            ? rec.pendingMouseWheel.deltaX
            : 0;
        const prevDy =
          typeof rec.pendingMouseWheel.deltaY === 'number' &&
          Number.isFinite(rec.pendingMouseWheel.deltaY)
            ? rec.pendingMouseWheel.deltaY
            : 0;
        rec.pendingMouseWheel = {
          ...event,
          deltaX: prevDx + nextDx,
          deltaY: prevDy + nextDy,
        };
      } else {
        rec.pendingMouseWheel = {
          ...event,
          deltaX: nextDx,
          deltaY: nextDy,
        };
      }
      this.scheduleContinuousFlush(rec);
      return;
    }

    // Synchronously snapshot/clear pending continuous events that must be ordered
    // strictly before discrete press/release actions.
    let prePressWheel: RemoteMouseEvent | null = null;
    let preReleaseMove: RemoteMouseEvent | null = null;
    if (event.kind === 'mouse' && event.action === 'mousePressed') {
      rec.pendingMouseMove = null;
      prePressWheel = rec.pendingMouseWheel;
      rec.pendingMouseWheel = null;
      if (rec.continuousTimer !== null) {
        clearTimeout(rec.continuousTimer);
        rec.continuousTimer = null;
      }
    } else if (event.kind === 'mouse' && event.action === 'mouseReleased') {
      preReleaseMove = rec.pendingMouseMove;
      rec.pendingMouseMove = null;
      if (!rec.pendingMouseWheel && rec.continuousTimer !== null) {
        clearTimeout(rec.continuousTimer);
        rec.continuousTimer = null;
      }
    }

    // Discrete bucket: guaranteed-order FIFO (never dropped by rapid mouse moves!)
    this.enqueueDiscrete(rec, async () => {
      if (rec.status !== 'active' || rec.leaseId !== params.leaseId) {
        return;
      }

      const currentManaged = this.sessionManager.getSession(params.sessionId);
      const dispatcher = rec.dispatcher;
      if (!currentManaged || !dispatcher) {
        return;
      }

      switch (event.kind) {
        case 'mouse': {
          if (prePressWheel) {
            await dispatcher.dispatchMouse(prePressWheel, currentManaged.viewport).catch(() => undefined);
          }
          if (preReleaseMove) {
            await dispatcher.dispatchMouse(preReleaseMove, currentManaged.viewport).catch(() => undefined);
          }
          const result = await dispatcher.dispatchMouse(event, currentManaged.viewport);
          if (result.selectOpened && rec.holderClientId) {
            this.onSelectOpened?.(rec.holderClientId, {
              sessionId: params.sessionId,
              rect: result.selectOpened.rect,
              options: result.selectOpened.options,
              selectedValues: result.selectOpened.selectedValues,
              multiple: result.selectOpened.multiple,
            });
          }
          break;
        }
        case 'key': {
          await dispatcher.dispatchKey(event);
          break;
        }
        case 'insertText': {
          await dispatcher.dispatchInsertText(event.text);
          break;
        }
        case 'selectChoose': {
          const activeBackendId = dispatcher.getActiveSelectBackendNodeId();
          if (activeBackendId !== null) {
            await dispatcher.chooseSelectValues(activeBackendId, event.values);
          }
          break;
        }
        case 'viewport': {
          await this.sessionManager.resizeSession(params.sessionId, {
            width: event.width,
            height: event.height,
          });
          break;
        }
        case 'navigate': {
          const wc = currentManaged.window.webContents;
          if (wc.isDestroyed()) {
            return;
          }
          dispatcher.resetNavigationState();
          currentManaged.activeTabOopifRegistry.invalidateGeometryCache();
          if (event.action === 'back') {
            const canBack = wc.navigationHistory
              ? wc.navigationHistory.canGoBack()
              : !wc.canGoBack || wc.canGoBack();
            if (canBack) {
              if (wc.navigationHistory?.goBack) {
                wc.navigationHistory.goBack();
              } else {
                wc.goBack?.();
              }
            }
          } else if (event.action === 'forward') {
            const canFwd = wc.navigationHistory
              ? wc.navigationHistory.canGoForward()
              : !wc.canGoForward || wc.canGoForward();
            if (canFwd) {
              if (wc.navigationHistory?.goForward) {
                wc.navigationHistory.goForward();
              } else {
                wc.goForward?.();
              }
            }
          } else if (event.action === 'reload') {
            wc.reload?.();
          } else if (event.action === 'goto') {
            const validatedUrl = AllowedNavigationUrlSchema.parse(event.url);
            await wc.loadURL(validatedUrl).catch(() => undefined);
          }
          currentManaged.activeTabOopifRegistry.invalidateGeometryCache();
          break;
        }
      }
    });
  }

  public dispose(): void {
    for (const rec of this.records.values()) {
      this.clearTimers(rec);
      this.clearInputBuckets(rec);
      rec.dispatcher?.dispose();
      rec.dispatcher = null;
    }
    this.records.clear();
  }

  private focusActiveWebContents(managed: ManagedAgentSession): void {
    if (managed.window.isDestroyed()) {
      return;
    }
    const wc = managed.window.webContents;
    if (!wc.isDestroyed()) {
      wc.focus();
    }
  }

  private scheduleContinuousFlush(rec: SessionTakeoverRecord): void {
    if (
      rec.continuousTimer !== null ||
      rec.inFlightContinuous !== null ||
      rec.discreteDraining ||
      rec.discreteQueue.length > 0
    ) {
      return;
    }
    const elapsed = this.now() - rec.lastContinuousDispatchedMs;
    const delay = elapsed < 0 ? 0 : Math.max(0, this.continuousInputIntervalMs - elapsed);

    const flush = (): void => {
      rec.continuousTimer = null;
      if (
        rec.inFlightContinuous !== null ||
        rec.discreteDraining ||
        rec.discreteQueue.length > 0
      ) {
        return;
      }
      const nextMove = rec.pendingMouseMove;
      const nextWheel = rec.pendingMouseWheel;
      rec.pendingMouseMove = null;
      rec.pendingMouseWheel = null;
      const dispatcher = rec.dispatcher;
      const currentManaged = this.sessionManager.getSession(rec.sessionId);
      if ((!nextMove && !nextWheel) || rec.status !== 'active' || !dispatcher || !currentManaged) {
        return;
      }
      rec.lastContinuousDispatchedMs = this.now();
      const viewport = currentManaged.viewport;
      let runPromise!: Promise<void>;
      runPromise = (async () => {
        if (nextMove) {
          await dispatcher.dispatchMouse(nextMove, viewport).catch(() => undefined);
        }
        if (nextWheel && rec.status === 'active' && rec.dispatcher === dispatcher) {
          const latestManaged = this.sessionManager.getSession(rec.sessionId);
          if (latestManaged) {
            await dispatcher.dispatchMouse(nextWheel, latestManaged.viewport).catch(() => undefined);
          }
        }
      })().finally(() => {
        if (rec.inFlightContinuous === runPromise) {
          rec.inFlightContinuous = null;
        }
        if (
          rec.status === 'active' &&
          rec.dispatcher === dispatcher &&
          (rec.pendingMouseMove || rec.pendingMouseWheel)
        ) {
          this.scheduleContinuousFlush(rec);
        }
      });
      rec.inFlightContinuous = runPromise;
    };

    if (delay === 0) {
      flush();
    } else {
      rec.continuousTimer = setTimeout(flush, delay);
    }
  }

  private enqueueDiscrete(
    rec: SessionTakeoverRecord,
    run: () => Promise<void>,
    onCancel?: (err: Error) => void,
  ): void {
    rec.discreteQueue.push({ run, onCancel });
    if (rec.discreteDraining) {
      return;
    }
    rec.discreteDraining = true;
    void (async () => {
      try {
        while (rec.discreteQueue.length > 0) {
          if (rec.inFlightContinuous !== null) {
            const pendingContinuous = rec.inFlightContinuous;
            let timer: ReturnType<typeof setTimeout> | undefined;
            await Promise.race([
              pendingContinuous.catch(() => undefined),
              new Promise<void>((resolve) => {
                timer = setTimeout(resolve, IN_FLIGHT_CONTINUOUS_AWAIT_MS);
                timer.unref?.();
              }),
            ]);
            if (timer !== undefined) {
              clearTimeout(timer);
            }
            if (rec.inFlightContinuous === pendingContinuous) {
              // Unstick if a continuous move/wheel CDP ACK stalled in Chromium OSR.
              rec.inFlightContinuous = null;
            }
          }
          const next = rec.discreteQueue.shift();
          if (!next) continue;
          try {
            await next.run();
          } catch {
            // Isolate individual input dispatch errors so subsequent discrete inputs still execute.
          }
        }
      } finally {
        rec.discreteDraining = false;
        if (rec.status === 'active' && (rec.pendingMouseMove || rec.pendingMouseWheel)) {
          this.scheduleContinuousFlush(rec);
        }
      }
    })();
  }

  private async handleFailClosedExpiry(
    rec: SessionTakeoverRecord,
    reason: 'grace_expired' | 'lease_expired',
  ): Promise<void> {
    if (rec.status !== 'grace_disconnected' && rec.status !== 'active') {
      return;
    }

    const sessionId = rec.sessionId;
    const prevClientId = rec.holderClientId;
    const prevLeaseId = rec.leaseId;
    const dispatcher = rec.dispatcher;
    const preViewport = rec.preTakeoverViewport;

    this.clearTimers(rec);
    this.clearInputBuckets(rec);
    rec.status = 'releasing';
    rec.holderClientId = null;
    rec.holderClientName = null;
    rec.takeoverId = null;
    rec.leaseId = null;
    rec.dispatcher = null;
    rec.preTakeoverViewport = null;

    let pauseReason: string | null = null;
    try {
      if (dispatcher) {
        try {
          await dispatcher.releaseAllHeld();
        } finally {
          dispatcher.dispose();
        }
      }

      const managed = this.sessionManager.getSession(sessionId);
      if (managed) {
        if (preViewport) {
          await this.sessionManager.resizeSession(sessionId, preViewport);
        }

        if (managed.redactor.isSessionTainted() && this.onClearClipboardIfTainted) {
          await Promise.resolve(this.onClearClipboardIfTainted(sessionId)).catch(() => undefined);
        }

        this.sessionManager.bumpAriaEpoch(sessionId);

        // Atomic fail-closed handoff: clears humanControl AND sets paused=true in the SAME synchronous turn!
        const nextEpoch = await managed.lock.releaseHumanTakeover({ pause: true });
        rec.controlEpoch = nextEpoch;

        pauseReason =
          reason === 'grace_expired'
            ? 'takeover_disconnect_grace_expired'
            : 'takeover_lease_expired';
        managed.state = 'paused';
        managed.pauseReason = pauseReason;
        managed.updatedAt = new Date(this.now()).toISOString();
      }
    } finally {
      rec.status = 'idle';
    }

    if (pauseReason !== null) {
      // Deliberately DO NOT resolve browser_ask_human waiters — they stay parked until resume/release!
      this.sessionManager.emitSessionActivity(
        sessionId,
        'session_paused',
        `Session ${sessionId} paused fail-closed (${pauseReason})`,
        { reason: pauseReason },
      );
      this.sessionManager.notifySessionUpdated(sessionId);
    }

    if (prevLeaseId) {
      this.onTakeoverRevoked?.(prevClientId, {
        sessionId,
        leaseId: prevLeaseId,
        reason,
      });
    }
    this.broadcastState(rec);
  }

  private armLeaseTimer(rec: SessionTakeoverRecord): void {
    this.clearLeaseTimer(rec);
    rec.leaseExpiresAtMs = this.now() + this.leaseDurationMs;
    rec.leaseTimer = setTimeout(() => {
      rec.leaseTimer = null;
      void this.handleFailClosedExpiry(rec, 'lease_expired');
    }, this.leaseDurationMs);
  }

  private armGraceTimer(rec: SessionTakeoverRecord): void {
    this.clearGraceTimer(rec);
    rec.graceExpiresAtMs = this.now() + this.disconnectGraceMs;
    rec.graceTimer = setTimeout(() => {
      rec.graceTimer = null;
      void this.handleFailClosedExpiry(rec, 'grace_expired');
    }, this.disconnectGraceMs);
  }

  private clearLeaseTimer(rec: SessionTakeoverRecord): void {
    if (rec.leaseTimer !== null) {
      clearTimeout(rec.leaseTimer);
      rec.leaseTimer = null;
    }
    rec.leaseExpiresAtMs = null;
  }

  private clearGraceTimer(rec: SessionTakeoverRecord): void {
    if (rec.graceTimer !== null) {
      clearTimeout(rec.graceTimer);
      rec.graceTimer = null;
    }
    rec.graceExpiresAtMs = null;
  }

  private clearTimers(rec: SessionTakeoverRecord): void {
    this.clearLeaseTimer(rec);
    this.clearGraceTimer(rec);
  }

  private clearInputBuckets(rec: SessionTakeoverRecord): void {
    rec.pendingMouseMove = null;
    rec.pendingMouseWheel = null;
    rec.inFlightContinuous = null;
    if (rec.continuousTimer !== null) {
      clearTimeout(rec.continuousTimer);
      rec.continuousTimer = null;
    }
    if (rec.discreteQueue.length > 0) {
      const drained = rec.discreteQueue.splice(0, rec.discreteQueue.length);
      const cancelErr = new OwnerPlaneError(
        'forbidden',
        `Takeover ended before queued tab action executed on session '${rec.sessionId}'`,
        { details: { reason: 'lease_not_held' } },
      );
      for (const item of drained) {
        item.onCancel?.(cancelErr);
      }
    }
  }

  private getOrCreateRecord(sessionId: SessionId): SessionTakeoverRecord {
    let rec = this.records.get(sessionId);
    if (!rec) {
      rec = {
        sessionId,
        status: 'idle',
        holderClientId: null,
        holderClientName: null,
        takeoverId: null,
        leaseId: null,
        controlEpoch: this.sessionManager.getSession(sessionId)?.lock.getControlEpoch() ?? 0,
        leaseExpiresAtMs: null,
        leaseTimer: null,
        graceExpiresAtMs: null,
        graceTimer: null,
        preTakeoverViewport: null,
        dispatcher: null,
        pendingMouseMove: null,
        pendingMouseWheel: null,
        continuousTimer: null,
        inFlightContinuous: null,
        lastContinuousDispatchedMs: 0,
        discreteQueue: [],
        discreteDraining: false,
      };
      this.records.set(sessionId, rec);
    }
    return rec;
  }

  private requireActiveSession(sessionId: SessionId): ManagedAgentSession {
    const managed = this.sessionManager.getSession(sessionId);
    if (!managed) {
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }
    return managed;
  }

  private generateLeaseId(): string {
    return `lease_${crypto.randomBytes(16).toString('hex')}`;
  }

  private toStatePayload(rec: SessionTakeoverRecord): TakeoverStatePayload {
    return {
      sessionId: rec.sessionId,
      status: rec.status === 'releasing' ? 'idle' : rec.status,
      holderClientId: rec.holderClientId,
      holderClientName: rec.holderClientName,
      leaseId: rec.leaseId,
      controlEpoch: rec.controlEpoch,
      leaseExpiresAt:
        rec.leaseExpiresAtMs !== null ? new Date(rec.leaseExpiresAtMs).toISOString() : null,
      graceExpiresAt:
        rec.graceExpiresAtMs !== null ? new Date(rec.graceExpiresAtMs).toISOString() : null,
    };
  }

  private broadcastState(rec: SessionTakeoverRecord): void {
    this.onTakeoverState?.(this.toStatePayload(rec));
  }

  private normalizeLockError(err: unknown): OwnerPlaneError {
    if (err instanceof OwnerPlaneError) {
      return err;
    }
    if (err instanceof SessionLockError) {
      if (err.code === 'keeper_fill_active') {
        return new OwnerPlaneError('keeper_fill_active', err.message, { retryable: true });
      }
      if (err.code === 'human_control_active') {
        return new OwnerPlaneError('human_control_active', err.message, { retryable: true });
      }
      return new OwnerPlaneError('internal_error', err.message, { retryable: err.retryable });
    }
    return new OwnerPlaneError('internal_error', err instanceof Error ? err.message : String(err));
  }
}
