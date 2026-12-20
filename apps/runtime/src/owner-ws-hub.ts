import {
  OwnerPlaneError,
  normalizeOwnerBackendError,
  type OwnerAuthContext,
} from '@fish/control-plane';
import {
  AGENT_POINTER_CAPABILITY,
  AgentPointerPayloadSchema,
  BINARY_FRAME_FLAG_IMMEDIATE,
  BINARY_FRAME_FLAG_TAKEOVER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_PROTOCOL_MINOR,
  OwnerWsClientMessageSchema,
  encodeBinaryFrame,
  type ActivityEvent,
  type AgentPointerAction,
  type AgentPointerPayload,
  type LanTlsPin,
  type NodeMetricsPayload,
  type OwnerNodeInfo,
  type OwnerWsClientMessage,
  type OwnerWsServerMessage,
  type PendingAuthSummary,
  type PendingDialogSummary,
  type PendingTlsApproval,
  type RemoteInputEvent,
  type SessionId,
  type SessionSummary,
  type StreamTier,
  type TakeoverFileChooserOpenedPayload,
  type TakeoverRevokedPayload,
  type TakeoverSelectOpenedPayload,
  type TakeoverStatePayload,
} from '@fish/protocol';
import { WebSocket, type RawData } from 'ws';
import type { OwnerTakeoverManager } from './owner-takeover.js';
import {
  maxStreamTier,
  type CachedCleanFrame,
  type ScreencastFramePayload,
  type ScreencastManager,
} from './screencast.js';
import type { SessionManager, TlsResolvedEvent } from './session-manager.js';

export const DEFAULT_HELLO_TIMEOUT_MS = 5_000;
export const DEFAULT_MAX_BUFFERED_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_WEDGED_SOCKET_TIMEOUT_MS = 15_000;
export const DEFAULT_METRICS_INTERVAL_MS = 10_000;
export const DEFAULT_POINTER_CONTINUOUS_MIN_INTERVAL_MS = 33; // ~30 Hz
export const DEFAULT_POINTER_CACHE_TTL_MS = 5_000; // 5s active replay TTL

const CONTINUOUS_POINTER_ACTIONS: ReadonlySet<AgentPointerAction> = new Set([
  'move',
  'hover',
  'scroll',
]);

const TIER_CREDIT_WINDOW: Readonly<Record<Exclude<StreamTier, 'none'>, number>> = {
  thumb: 1,
  watch: 2,
  takeover: 2,
};

const UTF8_ENCODER = new TextEncoder();

export interface OwnerWsHubOptions {
  nodeId: string;
  capabilities?: readonly string[];
  sessionManager: SessionManager;
  screencastManager: ScreencastManager;
  takeoverManager: OwnerTakeoverManager;
  getNodeInfo: () => OwnerNodeInfo;
  getRecentActivity: () => ActivityEvent[];
  getAdblockTotalBlocked?: () => number;
  helloTimeoutMs?: number;
  maxBufferedBytes?: number;
  wedgedSocketTimeoutMs?: number;
  metricsIntervalMs?: number;
  pointerContinuousMinIntervalMs?: number;
  pointerCacheTtlMs?: number;
  now?: () => number;
}

interface ConnectedOwnerClient {
  readonly ws: WebSocket;
  readonly auth: OwnerAuthContext;
  authenticated: boolean;
  clientId: string | null;
  clientName: string | null;
  clientVersion: string | null;
  helloTimer: ReturnType<typeof setTimeout> | null;
  readonly subscriptions: Map<SessionId, StreamTier>;
  readonly subscriptionGen: Map<SessionId, number>;
  readonly lastSentFrameId: Map<SessionId, number>;
  readonly unackedSeqs: Map<SessionId, Set<number>>;
  nextSeq: number;
  saturatedSinceMs: number | null;
}

function rawDataToUtf8(data: RawData): string {
  if (typeof data === 'string') {
    return data;
  }
  if (Buffer.isBuffer(data)) {
    return data.toString('utf8');
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data).toString('utf8');
  }
  return Buffer.from(data).toString('utf8');
}

/**
 * Multi-client Owner Plane WebSocket Hub (`/ws/v1/owner`, `Sec-WebSocket-Protocol: fish-owner.v1`).
 *
 * Protocol & backpressure invariants:
 * - Enforces 5s `hello` timeout (close `4008 hello_timeout`) and `protocolMajor === 1`
 *   (close `4002 protocol_version_mismatch`), then sends full `welcome` snapshot.
 * - Aggregates per-`(clientId, sessionId)` tier subscriptions via `max(tier)` -> `ScreencastManager`,
 *   decoupling CDP frame pacing from slow WebSocket viewers.
 * - Tracks per-`(clientId, sessionId)` cumulative-ACK credit sets (`thumb=1`, `watch=2`, `takeover=2`);
 *   `stream.ack` clears all `s <= seq`; tier change clears `unackedSeqs`; `immediateCapture` bypasses credits.
 * - Drops non-immediate frames when `ws.bufferedAmount > 2 MiB` and closes wedged sockets saturated `> 15s`.
 * - Encodes binary frames (`0x02`) via `encodeBinaryFrame` with cached pre-encoded `sessionId` bytes.
 * - Immediately sends cached `lastCleanFrame` when a client subscribes to a static tile.
 */
export class OwnerWsHub {
  private readonly nodeId: string;
  private readonly capabilities: readonly string[];
  private readonly sessionManager: SessionManager;
  private readonly screencastManager: ScreencastManager;
  private readonly takeoverManager: OwnerTakeoverManager;
  private readonly getNodeInfo: () => OwnerNodeInfo;
  private readonly getRecentActivity: () => ActivityEvent[];
  private readonly getAdblockTotalBlocked?: () => number;
  private readonly helloTimeoutMs: number;
  private readonly maxBufferedBytes: number;
  private readonly wedgedSocketTimeoutMs: number;
  private readonly metricsIntervalMs: number;
  private readonly pointerContinuousMinIntervalMs: number;
  private readonly pointerCacheTtlMs: number;
  private readonly now: () => number;
  private readonly startedAtMs: number;

  private readonly clients = new Set<ConnectedOwnerClient>();
  private readonly clientsById = new Map<string, ConnectedOwnerClient>();
  private readonly preEncodedSessionIds = new Map<SessionId, Uint8Array>();
  private readonly lastAgentPointers = new Map<SessionId, AgentPointerPayload>();
  private readonly lastContinuousPointerSentMs = new Map<SessionId, number>();
  private readonly pendingContinuousPointers = new Map<
    SessionId,
    { event: AgentPointerPayload; timer: ReturnType<typeof setTimeout> }
  >();
  private metricsTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: OwnerWsHubOptions) {
    this.nodeId = options.nodeId;
    this.capabilities = options.capabilities ?? [
      'stream.binary.v1',
      'stream.tiers.v1',
      'takeover.lease.v1',
      'takeover.select.v1',
      'takeover.file_chooser.v1',
      'adblock.v1',
      'tabs.v1',
      AGENT_POINTER_CAPABILITY,
    ];
    this.sessionManager = options.sessionManager;
    this.screencastManager = options.screencastManager;
    this.takeoverManager = options.takeoverManager;
    this.getNodeInfo = options.getNodeInfo;
    this.getRecentActivity = options.getRecentActivity;
    this.getAdblockTotalBlocked = options.getAdblockTotalBlocked;
    this.helloTimeoutMs = options.helloTimeoutMs ?? DEFAULT_HELLO_TIMEOUT_MS;
    this.maxBufferedBytes = options.maxBufferedBytes ?? DEFAULT_MAX_BUFFERED_BYTES;
    this.wedgedSocketTimeoutMs =
      options.wedgedSocketTimeoutMs ?? DEFAULT_WEDGED_SOCKET_TIMEOUT_MS;
    this.metricsIntervalMs = options.metricsIntervalMs ?? DEFAULT_METRICS_INTERVAL_MS;
    this.pointerContinuousMinIntervalMs =
      options.pointerContinuousMinIntervalMs ?? DEFAULT_POINTER_CONTINUOUS_MIN_INTERVAL_MS;
    this.pointerCacheTtlMs = options.pointerCacheTtlMs ?? DEFAULT_POINTER_CACHE_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    this.startedAtMs = this.now();

    if (this.metricsIntervalMs > 0) {
      this.metricsTimer = setInterval(() => {
        this.broadcastNodeMetrics();
      }, this.metricsIntervalMs);
      this.metricsTimer.unref?.();
    }
  }

  public getConnectedClientCount(): number {
    let count = 0;
    for (const c of this.clients) {
      if (c.authenticated) {
        count += 1;
      }
    }
    return count;
  }

  public handleConnection(ws: WebSocket, auth: OwnerAuthContext): void {
    const client: ConnectedOwnerClient = {
      ws,
      auth,
      authenticated: false,
      clientId: null,
      clientName: null,
      clientVersion: null,
      helloTimer: null,
      subscriptions: new Map(),
      subscriptionGen: new Map(),
      lastSentFrameId: new Map(),
      unackedSeqs: new Map(),
      nextSeq: 1,
      saturatedSinceMs: null,
    };

    this.clients.add(client);

    client.helloTimer = setTimeout(() => {
      client.helloTimer = null;
      if (!client.authenticated && ws.readyState === WebSocket.OPEN) {
        ws.close(4008, 'hello_timeout');
      }
    }, this.helloTimeoutMs);

    ws.on('message', (data, isBinary) => {
      if (isBinary) {
        this.sendJson(client, {
          type: 'error',
          code: 'invalid_input',
          message: 'Client-to-server binary frames are not supported',
          retryable: false,
        });
        return;
      }
      void this.handleClientTextMessage(client, rawDataToUtf8(data));
    });

    ws.on('close', () => {
      this.handleClientClosed(client);
    });

    ws.on('error', () => {
      // Close event will handle cleanup.
    });
  }

  /**
   * Delivers a screencast JPEG frame from `ScreencastManager` to all subscribed clients
   * using independent per-`(clientId, sessionId)` cumulative-ACK credits and `bufferedAmount` checks.
   */
  public deliverFrame(payload: ScreencastFramePayload): void {
    const preEncodedSessionId = this.getPreEncodedSessionId(payload.sessionId);

    for (const client of Array.from(this.clients)) {
      if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      const tier = client.subscriptions.get(payload.sessionId);
      if (!tier || tier === 'none') {
        continue;
      }

      this.sendBinaryFrameToClient(client, {
        sessionId: payload.sessionId,
        preEncodedSessionId,
        tier,
        frameId: payload.frameId,
        frame: payload.frame,
        timestampMs: payload.timestamp,
        viewportWidth: payload.viewportWidth,
        viewportHeight: payload.viewportHeight,
        immediateCapture: payload.immediateCapture,
      });
    }
  }

  public broadcastSessionsSnapshot(sessions: SessionSummary[]): void {
    this.broadcastJson({ type: 'sessions.snapshot', sessions });
  }

  public broadcastSessionUpdated(session: SessionSummary): void {
    if (
      session.state === 'human_control' ||
      session.state === 'paused' ||
      session.state === 'closed'
    ) {
      this.clearAgentPointer(session.sessionId);
    }
    this.broadcastJson({ type: 'session.updated', session });
  }

  public broadcastSessionClosed(sessionId: SessionId, reason?: string): void {
    this.preEncodedSessionIds.delete(sessionId);
    this.clearAgentPointer(sessionId);
    for (const client of this.clients) {
      client.subscriptions.delete(sessionId);
      client.subscriptionGen.delete(sessionId);
      client.lastSentFrameId.delete(sessionId);
      client.unackedSeqs.delete(sessionId);
    }
    this.broadcastJson({
      type: 'session.closed',
      sessionId,
      ...(reason ? { reason } : {}),
    });
  }

  public broadcastPrivacyMask(sessionId: SessionId, active: boolean, reason?: string): void {
    if (active) {
      this.clearAgentPointer(sessionId);
    }
    this.broadcastJson({
      type: 'privacy.mask',
      sessionId,
      active,
      ...(reason ? { reason } : {}),
    });
  }

  /**
   * Clears cached live agent pointer telemetry and cancels any pending throttled continuous
   * flush for `sessionId` (called on close, tab change, privacy mask, pause, or takeover).
   */
  public clearAgentPointer(sessionId: SessionId): void {
    const pending = this.pendingContinuousPointers.get(sessionId);
    if (pending) {
      clearTimeout(pending.timer);
      this.pendingContinuousPointers.delete(sessionId);
    }
    this.lastContinuousPointerSentMs.delete(sessionId);
    this.lastAgentPointers.delete(sessionId);
  }

  /**
   * Broadcasts a strictly non-secret `agent.pointer` telemetry event to Owner WS clients
   * subscribed to `payload.sessionId`.
   *
   * - Validates payload against `AgentPointerPayloadSchema` (stripping any extra fields).
   * - Strictly gated on active non-`human_control`, non-`paused`, non-`acquiring`,
   *   non-`privacyMasked`, matching `activeTabId` session state.
   * - Throttles/coalesces continuous actions (`move`, `hover`, `scroll`) with a keep-latest
   *   trailing flush while delivering discrete actions (`click`, `dblclick`, `fill`,
   *   `fill_secret`, `type`, `select`) immediately (canceling superseded continuous flushes).
   */
  public broadcastAgentPointer(rawPayload: AgentPointerPayload): void {
    const parsed = AgentPointerPayloadSchema.safeParse(rawPayload);
    if (!parsed.success) {
      return;
    }
    const payload = parsed.data;
    if (!this.canEmitAgentPointer(payload.sessionId, payload.tabId)) {
      return;
    }

    if (CONTINUOUS_POINTER_ACTIONS.has(payload.action)) {
      const nowMs = this.now();
      const lastSent = this.lastContinuousPointerSentMs.get(payload.sessionId);
      const elapsed = lastSent === undefined ? Infinity : nowMs - lastSent;

      if (elapsed < 0 || elapsed >= this.pointerContinuousMinIntervalMs) {
        const existingPending = this.pendingContinuousPointers.get(payload.sessionId);
        if (existingPending) {
          clearTimeout(existingPending.timer);
          this.pendingContinuousPointers.delete(payload.sessionId);
        }
        this.lastContinuousPointerSentMs.set(payload.sessionId, nowMs);
        this.deliverAgentPointerNow(payload);
        return;
      }

      const existingPending = this.pendingContinuousPointers.get(payload.sessionId);
      if (existingPending) {
        existingPending.event = payload;
        return;
      }

      const delayMs = Math.max(1, this.pointerContinuousMinIntervalMs - elapsed);
      const entry: { event: AgentPointerPayload; timer: ReturnType<typeof setTimeout> } = {
        event: payload,
        timer: setTimeout(() => {
          this.pendingContinuousPointers.delete(payload.sessionId);
          if (!this.canEmitAgentPointer(entry.event.sessionId, entry.event.tabId)) {
            return;
          }
          this.lastContinuousPointerSentMs.set(entry.event.sessionId, this.now());
          this.deliverAgentPointerNow(entry.event);
        }, delayMs),
      };
      entry.timer.unref?.();
      this.pendingContinuousPointers.set(payload.sessionId, entry);
      return;
    }

    // Discrete action: cancel any superseded trailing continuous flush and deliver immediately.
    const existingPending = this.pendingContinuousPointers.get(payload.sessionId);
    if (existingPending) {
      clearTimeout(existingPending.timer);
      this.pendingContinuousPointers.delete(payload.sessionId);
    }
    this.deliverAgentPointerNow(payload);
  }

  public broadcastTlsPending(approval: PendingTlsApproval): void {
    this.broadcastJson({ type: 'tls.pending', approval });
  }

  public broadcastTlsResolved(event: TlsResolvedEvent): void {
    this.broadcastJson({
      type: 'tls.resolved',
      approvalId: event.approvalId,
      sessionId: event.sessionId,
      approved: event.approved,
      pin: event.pin,
    });
  }

  public broadcastDialogOpened(sessionId: SessionId, dialog: PendingDialogSummary): void {
    this.broadcastJson({ type: 'dialog.opened', sessionId, dialog });
  }

  public broadcastDialogClosed(sessionId: SessionId, accepted?: boolean): void {
    this.broadcastJson({
      type: 'dialog.closed',
      sessionId,
      ...(accepted !== undefined ? { accepted } : {}),
    });
  }

  public broadcastAuth401Pending(sessionId: SessionId, auth: PendingAuthSummary): void {
    this.broadcastJson({ type: 'auth401.pending', sessionId, auth });
  }

  public broadcastAuth401Resolved(sessionId: SessionId, cancelled: boolean): void {
    this.broadcastJson({ type: 'auth401.resolved', sessionId, cancelled });
  }

  public broadcastActivityEvent(event: ActivityEvent): void {
    this.broadcastJson({ type: 'activity.event', event });
  }

  public broadcastTakeoverState(state: TakeoverStatePayload): void {
    if (state.status !== 'idle') {
      this.clearAgentPointer(state.sessionId);
    }
    this.broadcastJson({ type: 'takeover.state', ...state });
  }

  public sendTakeoverRevoked(
    targetClientId: string | null,
    payload: TakeoverRevokedPayload,
  ): void {
    const msg: OwnerWsServerMessage = { type: 'takeover.revoked', ...payload };
    if (targetClientId) {
      const target = this.clientsById.get(targetClientId);
      if (target) {
        this.sendJson(target, msg);
        return;
      }
    }
    this.broadcastJson(msg);
  }

  public sendTakeoverSelectOpened(
    targetClientId: string,
    payload: TakeoverSelectOpenedPayload,
  ): void {
    const target = this.clientsById.get(targetClientId);
    if (target) {
      this.sendJson(target, { type: 'takeover.select_opened', ...payload });
    }
  }

  public broadcastTakeoverCursor(sessionId: SessionId, cursor: string): void {
    const holderId = this.takeoverManager.getActiveHolderClientId(sessionId);
    if (!holderId) {
      return;
    }
    const target = this.clientsById.get(holderId);
    if (target) {
      this.sendJson(target, { type: 'takeover.cursor', sessionId, cursor });
    }
  }

  public broadcastTakeoverFileChooserOpened(payload: TakeoverFileChooserOpenedPayload): void {
    const holderId = this.takeoverManager.getActiveHolderClientId(payload.sessionId);
    if (holderId) {
      const target = this.clientsById.get(holderId);
      if (target) {
        this.sendJson(target, { type: 'takeover.file_chooser_opened', ...payload });
        return;
      }
    }
    this.broadcastJson({ type: 'takeover.file_chooser_opened', ...payload });
  }

  public broadcastNodeMetrics(): void {
    if (this.getConnectedClientCount() === 0) {
      return;
    }
    const nowMs = this.now();
    const metrics: NodeMetricsPayload = {
      nodeId: this.nodeId,
      timestamp: new Date(nowMs).toISOString(),
      rssBytes: process.memoryUsage().rss,
      activeSessions: this.sessionManager.getActiveSessionCount(),
      connectedOwners: this.getConnectedClientCount(),
      ...(this.getAdblockTotalBlocked
        ? { adblockTotalBlocked: this.getAdblockTotalBlocked() }
        : {}),
      uptimeSec: Math.max(0, (nowMs - this.startedAtMs) / 1000),
    };
    this.broadcastJson({ type: 'node.metrics', ...metrics });
  }

  public dispose(): void {
    if (this.metricsTimer !== null) {
      clearInterval(this.metricsTimer);
      this.metricsTimer = null;
    }
    for (const pending of this.pendingContinuousPointers.values()) {
      clearTimeout(pending.timer);
    }
    this.pendingContinuousPointers.clear();
    this.lastContinuousPointerSentMs.clear();
    this.lastAgentPointers.clear();
    for (const client of Array.from(this.clients)) {
      if (client.helloTimer !== null) {
        clearTimeout(client.helloTimer);
        client.helloTimer = null;
      }
      if (client.ws.readyState === WebSocket.OPEN) {
        client.ws.close(1001, 'server_shutdown');
      }
    }
    this.clients.clear();
    this.clientsById.clear();
    this.preEncodedSessionIds.clear();
  }

  private async handleClientTextMessage(
    client: ConnectedOwnerClient,
    rawText: string,
  ): Promise<void> {
    let rawJson: unknown;
    try {
      rawJson = JSON.parse(rawText);
    } catch {
      this.sendJson(client, {
        type: 'error',
        code: 'invalid_input',
        message: 'Invalid JSON payload',
        retryable: false,
      });
      return;
    }

    const parsed = OwnerWsClientMessageSchema.safeParse(rawJson);
    if (!parsed.success) {
      this.sendJson(client, {
        type: 'error',
        code: 'invalid_input',
        message: parsed.error.issues
          .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
          .join('; '),
        retryable: false,
      });
      return;
    }

    const msg = parsed.data;

    if (!client.authenticated) {
      if (msg.type !== 'hello') {
        this.sendJson(client, {
          type: 'error',
          code: 'unauthorized',
          message: 'Client must send hello before other messages',
          retryable: false,
          requestType: msg.type,
        });
        return;
      }
      this.handleHello(client, msg);
      return;
    }

    try {
      await this.dispatchAuthenticatedMessage(client, msg);
    } catch (err) {
      const normalized = normalizeOwnerBackendError(err);
      const sessionId =
        'sessionId' in msg && typeof msg.sessionId === 'string' ? msg.sessionId : undefined;
      this.sendJson(client, {
        type: 'error',
        code: normalized.code,
        message: normalized.message,
        retryable: normalized.retryable,
        requestType: msg.type,
        ...(sessionId ? { sessionId } : {}),
        ...(normalized.details ? { details: normalized.details } : {}),
      });
    }
  }

  private handleHello(
    client: ConnectedOwnerClient,
    msg: Extract<OwnerWsClientMessage, { type: 'hello' }>,
  ): void {
    if (client.helloTimer !== null) {
      clearTimeout(client.helloTimer);
      client.helloTimer = null;
    }

    if (msg.protocolMajor !== OWNER_PROTOCOL_MAJOR) {
      client.ws.close(4002, 'protocol_version_mismatch');
      return;
    }

    client.authenticated = true;
    client.clientId = msg.clientId;
    client.clientName = msg.clientName;
    client.clientVersion = msg.clientVersion;

    const existing = this.clientsById.get(msg.clientId);
    if (existing && existing !== client && existing.ws.readyState === WebSocket.OPEN) {
      existing.ws.close(4001, 'replaced_by_new_connection');
    }
    this.clientsById.set(msg.clientId, client);

    const welcome: OwnerWsServerMessage = {
      type: 'welcome',
      protocolMajor: OWNER_PROTOCOL_MAJOR,
      protocolMinor: OWNER_PROTOCOL_MINOR,
      capabilities: [...this.capabilities],
      nodeInfo: this.getNodeInfo(),
      sessions: this.sessionManager.listSessions(false),
      pendingTls: this.sessionManager.getPinStore().listPendingApprovals(),
      tlsPins: this.sessionManager.getPinStore().listPins(),
      recentActivity: this.getRecentActivity(),
    };
    this.sendJson(client, welcome);
  }

  private async dispatchAuthenticatedMessage(
    client: ConnectedOwnerClient,
    msg: OwnerWsClientMessage,
  ): Promise<void> {
    const clientId = client.clientId!;
    const clientName = client.clientName ?? clientId;

    switch (msg.type) {
      case 'hello':
        return;

      case 'ping': {
        this.sendJson(client, {
          type: 'pong',
          ...(msg.ts !== undefined ? { ts: msg.ts } : {}),
          serverTs: this.now(),
        });
        return;
      }

      case 'stream.subscribe': {
        const affectedSessions = new Set<SessionId>();
        const newlyVisibleSessions: Array<{ sessionId: SessionId; subGen: number }> = [];
        const newlySubscribedPointerSessions: SessionId[] = [];
        const cachedPointersBeforeAwait = new Map<SessionId, AgentPointerPayload>();

        for (const [sessionId, nextTier] of Object.entries(msg.subscriptions)) {
          const prevTier = client.subscriptions.get(sessionId) ?? 'none';
          if (nextTier === 'none') {
            client.subscriptions.delete(sessionId);
            client.lastSentFrameId.delete(sessionId);
          } else {
            client.subscriptions.set(sessionId, nextTier);
          }

          if (prevTier !== nextTier) {
            const subGen = (client.subscriptionGen.get(sessionId) ?? 0) + 1;
            client.subscriptionGen.set(sessionId, subGen);
            // Clear cumulative-ACK credits on tier change so new tier paints immediately.
            client.unackedSeqs.delete(sessionId);
            affectedSessions.add(sessionId);
            if (nextTier !== 'none') {
              newlyVisibleSessions.push({ sessionId, subGen });
              if (prevTier === 'none') {
                newlySubscribedPointerSessions.push(sessionId);
                const cachedPointer = this.lastAgentPointers.get(sessionId);
                if (cachedPointer) {
                  cachedPointersBeforeAwait.set(sessionId, cachedPointer);
                }
              }
            }
          }
        }

        // Recompute aggregate max(tier) for every affected session -> ScreencastManager.
        for (const sessionId of affectedSessions) {
          const maxTier = this.computeMaxTierForSession(sessionId);
          await this.screencastManager.setSessionTier(sessionId, maxTier);
        }

        // Immediately paint newly visible static tiles from RAM-only lastCleanFrame cache
        // using per-client subscription generation and lastSentFrameId so concurrent
        // unsubscribes never leak frames and fast/saturated captures never double-send or drop.
        for (const { sessionId, subGen } of newlyVisibleSessions) {
          if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
            break;
          }
          if (client.subscriptionGen.get(sessionId) !== subGen) {
            continue;
          }
          const currentTier = client.subscriptions.get(sessionId);
          if (!currentTier || currentTier === 'none') {
            continue;
          }
          const cached = this.screencastManager.getLastCleanFrame(sessionId);
          if (cached && client.lastSentFrameId.get(sessionId) !== cached.frameId) {
            this.sendCachedFrameToClient(client, sessionId, currentTier, cached);
          }
        }

        // Replay fresh active agent pointer (within 5s TTL) on none -> visible subscription
        // without duplicating live pointers delivered during `await setSessionTier`.
        for (const sessionId of newlySubscribedPointerSessions) {
          if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
            break;
          }
          const currentTier = client.subscriptions.get(sessionId) ?? 'none';
          if (currentTier === 'none') {
            continue;
          }
          const cachedBefore = cachedPointersBeforeAwait.get(sessionId);
          if (!cachedBefore) {
            continue;
          }
          if (this.lastAgentPointers.get(sessionId) !== cachedBefore) {
            continue;
          }
          const nowMs = this.now();
          if (nowMs - cachedBefore.ts > this.pointerCacheTtlMs) {
            this.lastAgentPointers.delete(sessionId);
            continue;
          }
          if (!this.canEmitAgentPointer(sessionId, cachedBefore.tabId)) {
            continue;
          }
          this.sendAgentPointerToClient(
            client,
            JSON.stringify({ type: 'agent.pointer', ...cachedBefore }),
            nowMs,
          );
        }
        return;
      }

      case 'stream.ack': {
        const unacked = client.unackedSeqs.get(msg.sessionId);
        if (!unacked) {
          return;
        }
        for (const seq of Array.from(unacked)) {
          if (seq <= msg.seq) {
            unacked.delete(seq);
          }
        }
        return;
      }

      case 'takeover.acquire': {
        const acquired = await this.takeoverManager.acquire({
          sessionId: msg.sessionId,
          clientId,
          clientName,
          takeoverId: msg.takeoverId,
          force: msg.force,
        });
        this.sendJson(client, {
          type: 'takeover.acquired',
          ...acquired,
        });
        return;
      }

      case 'takeover.heartbeat': {
        this.takeoverManager.heartbeat(msg.sessionId, clientId, msg.leaseId);
        return;
      }

      case 'takeover.release': {
        const released = await this.takeoverManager.release({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          humanNote: msg.humanNote,
          keepViewport: msg.keepViewport,
          pause: msg.pause,
        });
        this.sendJson(client, {
          type: 'takeover.released',
          ...released,
        });
        return;
      }

      case 'takeover.select_choose': {
        this.takeoverManager.handleInput({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          controlEpoch: msg.controlEpoch,
          event: { kind: 'selectChoose', values: msg.values },
        });
        return;
      }

      case 'input.mouse':
      case 'input.key':
      case 'input.insertText':
      case 'input.navigate':
      case 'input.viewport': {
        const inputEvent = this.toRemoteInputEvent(msg);
        this.takeoverManager.handleInput({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          controlEpoch: msg.controlEpoch,
          event: inputEvent,
        });
        return;
      }

      case 'dialog.handle': {
        await this.sessionManager.handleDialog(msg.sessionId, msg.accept, msg.promptText);
        return;
      }

      case 'auth401.respond': {
        this.sessionManager.respondAuth401(msg.sessionId, msg.username, msg.password);
        return;
      }

      case 'auth401.cancel': {
        this.sessionManager.cancelAuth401(msg.sessionId);
        return;
      }

      case 'tab.new': {
        await this.takeoverManager.handleTabAction({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          controlEpoch: msg.controlEpoch,
          action: {
            kind: 'new',
            ...(msg.url !== undefined ? { url: msg.url } : {}),
            ...(msg.activate !== undefined ? { activate: msg.activate } : {}),
          },
        });
        return;
      }

      case 'tab.switch': {
        await this.takeoverManager.handleTabAction({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          controlEpoch: msg.controlEpoch,
          action: { kind: 'switch', tabId: msg.tabId },
        });
        return;
      }

      case 'tab.close': {
        await this.takeoverManager.handleTabAction({
          sessionId: msg.sessionId,
          clientId,
          leaseId: msg.leaseId,
          controlEpoch: msg.controlEpoch,
          action: { kind: 'close', tabId: msg.tabId },
        });
        return;
      }
    }
  }

  private toRemoteInputEvent(
    msg: Extract<
      OwnerWsClientMessage,
      | { type: 'input.mouse' }
      | { type: 'input.key' }
      | { type: 'input.insertText' }
      | { type: 'input.navigate' }
      | { type: 'input.viewport' }
    >,
  ): RemoteInputEvent {
    switch (msg.type) {
      case 'input.mouse':
        return {
          kind: 'mouse',
          action: msg.action,
          x: msg.x,
          y: msg.y,
          button: msg.button,
          buttons: msg.buttons,
          clickCount: msg.clickCount,
          deltaX: msg.deltaX,
          deltaY: msg.deltaY,
          modifiers: msg.modifiers,
        };
      case 'input.key':
        return {
          kind: 'key',
          action: msg.action,
          key: msg.key,
          code: msg.code,
          text: msg.text,
          windowsVirtualKeyCode: msg.windowsVirtualKeyCode,
          location: msg.location,
          isKeypad: msg.isKeypad,
          autoRepeat: msg.autoRepeat,
          modifiers: msg.modifiers,
        };
      case 'input.insertText':
        return { kind: 'insertText', text: msg.text };
      case 'input.navigate':
        return { kind: 'navigate', action: msg.action, url: msg.url };
      case 'input.viewport':
        return {
          kind: 'viewport',
          width: msg.width,
          height: msg.height,
          deviceScaleFactor: msg.deviceScaleFactor,
        };
    }
  }

  private handleClientClosed(client: ConnectedOwnerClient): void {
    if (client.helloTimer !== null) {
      clearTimeout(client.helloTimer);
      client.helloTimer = null;
    }

    const affectedSessions = Array.from(client.subscriptions.keys());
    client.subscriptions.clear();
    client.subscriptionGen.clear();
    client.lastSentFrameId.clear();
    client.unackedSeqs.clear();
    this.clients.delete(client);

    if (client.clientId && this.clientsById.get(client.clientId) === client) {
      this.clientsById.delete(client.clientId);
      this.takeoverManager.handleClientDisconnect(client.clientId);
    }

    for (const sessionId of affectedSessions) {
      const nextTier = this.computeMaxTierForSession(sessionId);
      void this.screencastManager.setSessionTier(sessionId, nextTier);
    }
  }

  private computeMaxTierForSession(sessionId: SessionId): StreamTier {
    let maxTier: StreamTier = 'none';
    for (const client of this.clients) {
      if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      const tier = client.subscriptions.get(sessionId);
      if (tier) {
        maxTier = maxStreamTier(maxTier, tier);
      }
    }
    return maxTier;
  }

  private getPreEncodedSessionId(sessionId: SessionId): Uint8Array {
    let bytes = this.preEncodedSessionIds.get(sessionId);
    if (!bytes) {
      bytes = UTF8_ENCODER.encode(sessionId);
      this.preEncodedSessionIds.set(sessionId, bytes);
    }
    return bytes;
  }

  private sendCachedFrameToClient(
    client: ConnectedOwnerClient,
    sessionId: SessionId,
    tier: Exclude<StreamTier, 'none'>,
    cached: CachedCleanFrame,
  ): void {
    this.sendBinaryFrameToClient(client, {
      sessionId,
      preEncodedSessionId: this.getPreEncodedSessionId(sessionId),
      tier,
      frameId: cached.frameId,
      frame: cached.frame,
      timestampMs: cached.timestamp,
      viewportWidth: cached.viewportWidth,
      viewportHeight: cached.viewportHeight,
      immediateCapture: true,
    });
  }

  private sendBinaryFrameToClient(
    client: ConnectedOwnerClient,
    params: {
      sessionId: SessionId;
      preEncodedSessionId: Uint8Array;
      tier: Exclude<StreamTier, 'none'>;
      frameId?: number;
      frame: Uint8Array;
      timestampMs: number;
      viewportWidth: number;
      viewportHeight: number;
      immediateCapture: boolean;
    },
  ): void {
    if (client.ws.readyState !== WebSocket.OPEN) {
      return;
    }

    const nowMs = this.now();

    // Check socket backpressure saturation (> 2 MiB bufferedAmount).
    if (client.ws.bufferedAmount > this.maxBufferedBytes) {
      if (client.saturatedSinceMs === null) {
        client.saturatedSinceMs = nowMs;
      } else if (nowMs - client.saturatedSinceMs > this.wedgedSocketTimeoutMs) {
        client.ws.close(4009, 'backpressure_timeout');
        return;
      }
      if (!params.immediateCapture) {
        return;
      }
    } else {
      client.saturatedSinceMs = null;
    }

    // Per-(clientId, sessionId) cumulative-ACK credit window (immediateCapture bypasses credits).
    const creditWindow = TIER_CREDIT_WINDOW[params.tier];
    let unacked = client.unackedSeqs.get(params.sessionId);
    if (!unacked) {
      unacked = new Set<number>();
      client.unackedSeqs.set(params.sessionId, unacked);
    }

    if (!params.immediateCapture && unacked.size >= creditWindow) {
      return;
    }

    const seq = client.nextSeq;
    client.nextSeq = seq >= 0xffffffff ? 1 : seq + 1;

    if (!params.immediateCapture) {
      unacked.add(seq);
    }

    const flags =
      (params.immediateCapture ? BINARY_FRAME_FLAG_IMMEDIATE : 0) |
      (params.tier === 'takeover' ? BINARY_FRAME_FLAG_TAKEOVER : 0);

    try {
      const encoded = encodeBinaryFrame({
        sessionId: params.sessionId,
        preEncodedSessionId: params.preEncodedSessionId,
        seq,
        timestampMs: params.timestampMs,
        viewportWidth: params.viewportWidth,
        viewportHeight: params.viewportHeight,
        flags,
        payload: params.frame,
      });
      client.ws.send(encoded, { binary: true });
      if (params.frameId !== undefined) {
        client.lastSentFrameId.set(params.sessionId, params.frameId);
      }
    } catch {
      if (!params.immediateCapture) {
        unacked.delete(seq);
      }
    }
  }

  private canEmitAgentPointer(sessionId: SessionId, tabId: string): boolean {
    const session = this.sessionManager.getSession(sessionId);
    if (!session || session.closed) {
      return false;
    }
    if (
      session.state === 'human_control' ||
      session.state === 'paused' ||
      session.state === 'keeper_fill' ||
      session.state === 'closed'
    ) {
      return false;
    }
    if (
      session.lock.isHumanControl() ||
      session.lock.isPaused() ||
      session.lock.isNonPreemptibleActive()
    ) {
      return false;
    }
    if (this.takeoverManager.getTakeoverState(sessionId).status !== 'idle') {
      return false;
    }
    if (this.screencastManager.getStatus(sessionId)?.privacyMasked === true) {
      return false;
    }
    if (session.activeTabId !== tabId) {
      return false;
    }
    return true;
  }

  private deliverAgentPointerNow(payload: AgentPointerPayload): void {
    this.lastAgentPointers.set(payload.sessionId, payload);
    const serialized = JSON.stringify({ type: 'agent.pointer', ...payload });
    const nowMs = this.now();

    for (const client of Array.from(this.clients)) {
      if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      const tier = client.subscriptions.get(payload.sessionId);
      if (!tier || tier === 'none') {
        continue;
      }
      this.sendAgentPointerToClient(client, serialized, nowMs);
    }
  }

  private sendAgentPointerToClient(
    client: ConnectedOwnerClient,
    serialized: string,
    nowMs: number,
  ): void {
    if (client.ws.readyState !== WebSocket.OPEN) {
      return;
    }
    if (client.ws.bufferedAmount > this.maxBufferedBytes) {
      if (client.saturatedSinceMs === null) {
        client.saturatedSinceMs = nowMs;
      } else if (nowMs - client.saturatedSinceMs > this.wedgedSocketTimeoutMs) {
        client.ws.close(4009, 'backpressure_timeout');
      }
      return;
    }
    client.saturatedSinceMs = null;
    try {
      client.ws.send(serialized);
    } catch {
      // Ignore send errors on closing sockets.
    }
  }

  private sendJson(client: ConnectedOwnerClient, message: OwnerWsServerMessage): void {
    if (client.ws.readyState !== WebSocket.OPEN) {
      return;
    }
    try {
      client.ws.send(JSON.stringify(message));
    } catch {
      // Ignore send errors on closing sockets.
    }
  }

  private broadcastJson(message: OwnerWsServerMessage): void {
    const serialized = JSON.stringify(message);
    for (const client of Array.from(this.clients)) {
      if (!client.authenticated || client.ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      try {
        client.ws.send(serialized);
      } catch {
        // Ignore send errors on closing sockets.
      }
    }
  }
}
