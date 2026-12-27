import type {
  ConsumerRedeemRequest,
  ConsumerRedeemResponse,
  SecretField,
} from './keeper.js';

/**
 * Callback signature for CDP domain events delivered over `CdpSessionTransport`.
 */
export type CdpEventHandler = (
  params: Record<string, unknown>,
  sessionId?: string,
) => void;

/**
 * In-process CDP transport boundary shared by `packages/browser-engine`, `apps/runtime`,
 * and `packages/keeper-bridge` in Fish.
 *
 * - In Electron production, implemented by `webContents.debugger` (`1.3`) with `flatten: true`
 *   sessionId routing (zero TCP debugging ports!).
 * - In unit/integration tests, implemented by an in-memory mock transport.
 */
export interface CdpSessionTransport {
  send<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T>;
  on(event: string, handler: CdpEventHandler): void;
  off(event: string, handler: CdpEventHandler): void;
}

/**
 * Viewport-relative CSS pixel rectangle to be DPI-scaled and masked with an opaque fill
 * (+4px margin) before returning screenshots or emitting screencast frames.
 */
export interface RedactionRect {
  x: number;
  y: number;
  width: number;
  height: number;
  frameId?: string;
  backendNodeId?: number;
}

/**
 * Security-sensitive actions governed by `RedactorGuard` when a session is secret-tainted.
 */
export type GuardedActionKind =
  | 'evaluate'
  | 'clipboard_copy'
  | 'clipboard_cut'
  | 'clipboard_paste'
  | 'save_page'
  | 'print'
  | 'view_source'
  | 'context_menu'
  | 'drag_from_tainted'
  | (string & {});

export interface GuardedAction {
  kind: GuardedActionKind;
  backendNodeId?: number;
  ref?: string;
  isHumanControl?: boolean;
}

/**
 * Session-scoped permanent zero-leak redaction & taint boundary for Fish.
 *
 * Security invariants:
 * - Once `markTainted()` is called (e.g. by `browser_fill_secret`), `isSessionTainted()`
 *   remains `true` for the entire lifetime of the session (and is inherited by managed popups).
 * - `assertEvaluateAllowed()` MUST throw once tainted.
 * - `registerSecret()` registers multi-variant encodings for values `>= 6` bytes (never `username`),
 *   while `isTaintedNode()` enforces length-blind `[REDACTED:keeper]` redaction regardless of length.
 * - `zeroize()` overwrites all held secret byte buffers on session teardown.
 */
export interface RedactorGuard {
  isSessionTainted(): boolean;
  markTainted(): void;
  registerSecret(secretBytes: Uint8Array, field: SecretField): void;
  isTaintedNode(backendNodeId: number): boolean;
  addTaintedNode(backendNodeId: number, frameId?: string, cdpSessionId?: string): void;
  scrubText(text: string): string;
  assertEvaluateAllowed(): void;
  assertActionAllowed(action: GuardedAction | GuardedActionKind): void;
  getRedactionRects(cdp: CdpSessionTransport): Promise<RedactionRect[]>;
  /**
   * Optional per-tab redactor scope factory. Shares session-wide secret tainting and
   * `SecretRedactor` patterns with the parent guard while isolating `taintedNodeIds`
   * and `getRedactionRects` per tab.
   */
  createTabScope?(): RedactorGuard;
  zeroize(): void;
}

export interface WithExclusiveOptions {
  nonPreemptible?: boolean;
}

export interface AcquireHumanTakeoverOptions {
  timeoutMs?: number;
}

export interface ReleaseHumanTakeoverOptions {
  pause?: boolean;
}

/**
 * Consolidated per-session async exclusivity lock, pause hold, and human-takeover epoch coordinator for Fish.
 *
 * Security & race invariants:
 * - Serializes agent tool executions via `withExclusive` (supporting `nonPreemptible: true` during `keeper_fill`).
 * - `acquireHumanTakeover()` cancels preemptible in-flight agent operations via `AbortController`,
 *   clears `paused`, increments the monotonic `controlEpoch`, and blocks new agent mutations until handback.
 * - `releaseHumanTakeover({ pause })` atomically releases `humanControl` and sets `paused` in the same
 *   synchronous turn while incrementing `controlEpoch`, preventing fail-open races on disconnect grace expiry.
 * - `setPaused(paused)` manages fail-closed owner pause holds without holding `humanControl`.
 */
export interface SessionLock {
  withExclusive<T>(
    fn: (signal: AbortSignal, controlEpoch: number) => Promise<T>,
    options?: WithExclusiveOptions,
  ): Promise<T>;
  acquireHumanTakeover(options?: AcquireHumanTakeoverOptions): Promise<number>;
  releaseHumanTakeover(options?: ReleaseHumanTakeoverOptions): Promise<number>;
  setPaused(paused: boolean): Promise<number>;
  isPaused(): boolean;
  isNonPreemptibleActive(): boolean;
  getControlEpoch(): number;
  isHumanControl(): boolean;
}

/**
 * Transport boundary for Keeper v0.3.1's owner-only Consumer Pipe
 * (`\\.\pipe\keeper-consumer-<OwnerSID>` on Windows, `$XDG_RUNTIME_DIR/keeper/consumer.sock` on Linux).
 * Allows `packages/keeper-bridge` to be tested against an in-memory mock pipe.
 */
export interface ConsumerPipeTransport {
  redeemSecretRef(request: ConsumerRedeemRequest): Promise<ConsumerRedeemResponse>;
  ping?(): Promise<{ ok: boolean; keeperVersion?: string }>;
}
