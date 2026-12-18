import type {
  AcquireHumanTakeoverOptions,
  ReleaseHumanTakeoverOptions,
  SessionLock,
  ToolError,
  ToolErrorCode,
  WithExclusiveOptions,
} from '@fish/protocol';

export type SessionLockErrorCode =
  | 'human_control_active'
  | 'session_paused'
  | 'keeper_fill_active'
  | 'timeout';

export type BrowserEngineErrorCode =
  | 'HUMAN_CONTROL'
  | 'SESSION_PAUSED'
  | 'KEEPER_FILL_ACTIVE'
  | 'STALE_REF'
  | 'SECRET_TAINTED_BLOCKED'
  | 'NAVIGATION_BLOCKED'
  | 'SENSITIVE_PATH_BLOCKED'
  | 'ELEMENT_NOT_FOUND'
  | 'INVALID_INPUT'
  | 'TIMEOUT'
  | 'DIALOG_NOT_OPEN'
  | 'INTERNAL_ERROR';

const ENGINE_TO_TOOL_ERROR: Record<
  BrowserEngineErrorCode,
  { toolErrorCode: ToolErrorCode; retryable: boolean }
> = {
  HUMAN_CONTROL: { toolErrorCode: 'human_control_active', retryable: true },
  SESSION_PAUSED: { toolErrorCode: 'session_paused', retryable: true },
  KEEPER_FILL_ACTIVE: { toolErrorCode: 'keeper_fill_active', retryable: true },
  STALE_REF: { toolErrorCode: 'stale_ref', retryable: true },
  SECRET_TAINTED_BLOCKED: { toolErrorCode: 'secret_tainted_blocked', retryable: false },
  NAVIGATION_BLOCKED: { toolErrorCode: 'navigation_blocked', retryable: false },
  SENSITIVE_PATH_BLOCKED: { toolErrorCode: 'scope_denied', retryable: false },
  ELEMENT_NOT_FOUND: { toolErrorCode: 'element_not_found', retryable: false },
  INVALID_INPUT: { toolErrorCode: 'invalid_input', retryable: false },
  TIMEOUT: { toolErrorCode: 'timeout', retryable: true },
  DIALOG_NOT_OPEN: { toolErrorCode: 'invalid_input', retryable: false },
  INTERNAL_ERROR: { toolErrorCode: 'internal_error', retryable: false },
};

const DEFAULT_TAKEOVER_TIMEOUT_MS = 5_000;

/**
 * Structured error thrown by `SessionLockImpl` for lock-state rejections and timeouts.
 */
export class SessionLockError extends Error {
  public readonly code: SessionLockErrorCode;
  public readonly toolErrorCode: ToolErrorCode;
  public readonly retryable: boolean;
  public readonly controlEpoch?: number;
  public readonly details?: Record<string, unknown>;

  public constructor(
    code: SessionLockErrorCode,
    message: string,
    options?: {
      retryable?: boolean;
      controlEpoch?: number;
      details?: Record<string, unknown>;
    },
  ) {
    super(message);
    this.name = 'SessionLockError';
    this.code = code;
    this.toolErrorCode = code;
    this.retryable = options?.retryable ?? true;
    if (options?.controlEpoch !== undefined) {
      this.controlEpoch = options.controlEpoch;
    }
    if (options?.details !== undefined) {
      this.details = options.details;
    }
  }

  public toToolError(): ToolError {
    const details: Record<string, unknown> = {
      ...(this.controlEpoch !== undefined ? { controlEpoch: this.controlEpoch } : {}),
      ...this.details,
    };
    return {
      code: this.toolErrorCode,
      message: this.message,
      retryable: this.retryable,
      ...(Object.keys(details).length > 0 ? { details } : {}),
    };
  }
}

/**
 * Specialized structured error raised when a human has taken over the session
 * (either rejecting a new agent call or aborting an in-flight agent call).
 */
export class HumanControlError extends SessionLockError {
  public override readonly controlEpoch: number;

  public constructor(controlEpoch: number, message?: string) {
    super(
      'human_control_active',
      message ?? `Session is under human control (controlEpoch=${controlEpoch})`,
      {
        retryable: true,
        controlEpoch,
        details: { controlEpoch },
      },
    );
    this.name = 'HumanControlError';
    this.controlEpoch = controlEpoch;
  }
}

/**
 * Structured error thrown by `@fish/browser-engine` operations.
 * Carries both an uppercase engine error code (e.g. `STALE_REF`, `NAVIGATION_BLOCKED`)
 * and a `@fish/protocol`-compliant `ToolError` projection.
 */
export class BrowserEngineError extends Error {
  public readonly code: BrowserEngineErrorCode;
  public readonly toolErrorCode: ToolErrorCode;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  public constructor(
    code: BrowserEngineErrorCode,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'BrowserEngineError';
    this.code = code;
    const mapped = ENGINE_TO_TOOL_ERROR[code];
    this.toolErrorCode = mapped.toolErrorCode;
    this.retryable = mapped.retryable;
    if (details !== undefined) {
      this.details = details;
    }
  }

  public toToolError(): ToolError {
    return {
      code: this.toolErrorCode,
      message: this.message,
      retryable: this.retryable,
      details: {
        engineCode: this.code,
        ...this.details,
      },
    };
  }
}

export interface ControlChangeEvent {
  humanControl: boolean;
  paused: boolean;
  controlEpoch: number;
}

export type ControlChangeListener = (event: ControlChangeEvent) => void;

interface QueueWaiter {
  resolve: () => void;
  reject: (err: Error) => void;
}

function waitForPromiseWithTimeout(promise: Promise<void>, timeoutMs: number): Promise<boolean> {
  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : DEFAULT_TAKEOVER_TIMEOUT_MS;

  return new Promise<boolean>((resolve) => {
    let finished = false;
    const timer = setTimeout(() => {
      if (finished) return;
      finished = true;
      resolve(false);
    }, effectiveTimeout);

    promise.then(
      () => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve(true);
      },
      () => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve(true);
      },
    );
  });
}

/**
 * Consolidated per-session async exclusivity lock, pause hold, and human-takeover
 * epoch coordinator implementing `@fish/protocol`'s `SessionLock`.
 *
 * Guarantees:
 * - Serializes agent mutations in FIFO order via `withExclusive`.
 * - Rejects new agent mutations immediately with `SessionLockError('human_control_active')`
 *   when under human control, or `SessionLockError('session_paused')` when paused.
 * - Supports `nonPreemptible: true` (`keeper_fill`): while active, `acquireHumanTakeover()`
 *   and `setPaused(true)` REJECT immediately with `SessionLockError('keeper_fill_active')`
 *   and NEVER abort the active `keeper_fill`.
 * - `acquireHumanTakeover({ timeoutMs })` aborts preemptible in-flight work via its
 *   `AbortController`, waits up to `timeoutMs` (default 5000ms) for teardown, and atomically
 *   clears `paused = false`, sets `humanControl = true`, and increments `controlEpoch`.
 * - `releaseHumanTakeover({ pause })` atomically clears `humanControl = false` AND sets
 *   `paused = Boolean(pause)` in the same synchronous turn while bumping `controlEpoch`.
 * - `setPaused(paused)` manages fail-closed owner pause holds without holding `humanControl`.
 */
export class SessionLockImpl implements SessionLock {
  private controlEpoch = 0;
  private humanControl = false;
  private paused = false;
  private busy = false;
  private nonPreemptibleActive = false;
  private pendingTransition: 'takeover' | 'pause' | null = null;
  private activeAbortController: AbortController | null = null;
  private activeTaskSettled: Promise<void> | null = null;
  private readonly waiters: QueueWaiter[] = [];
  private readonly listeners = new Set<ControlChangeListener>();

  public getControlEpoch(): number {
    return this.controlEpoch;
  }

  public isHumanControl(): boolean {
    return this.humanControl;
  }

  public isPaused(): boolean {
    return this.paused;
  }

  public isNonPreemptibleActive(): boolean {
    return this.nonPreemptibleActive;
  }

  /**
   * Subscribe to human takeover / handback / pause transitions.
   * Returns an unsubscribe function.
   */
  public onControlChange(listener: ControlChangeListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public async withExclusive<T>(
    fn: (signal: AbortSignal, controlEpoch: number) => Promise<T>,
    options?: WithExclusiveOptions,
  ): Promise<T> {
    this.assertCanEnterExclusive();

    if (this.busy) {
      await new Promise<void>((resolve, reject) => {
        this.waiters.push({ resolve, reject });
      });
    } else {
      this.busy = true;
    }

    // Re-check after waking in case human takeover or pause occurred before our microtask ran.
    try {
      this.assertCanEnterExclusive();
    } catch (err) {
      this.releaseSlot();
      throw err;
    }

    const nonPreemptible = Boolean(options?.nonPreemptible);
    const abortController = new AbortController();
    const entryEpoch = this.controlEpoch;
    this.activeAbortController = abortController;
    this.nonPreemptibleActive = nonPreemptible;

    let markSettled: (() => void) | undefined;
    const settledPromise = new Promise<void>((resolve) => {
      markSettled = resolve;
    });
    this.activeTaskSettled = settledPromise;

    try {
      const result = await fn(abortController.signal, entryEpoch);
      if (abortController.signal.aborted) {
        throw this.extractAbortError(abortController.signal);
      }
      return result;
    } catch (error) {
      if (abortController.signal.aborted) {
        if (error instanceof SessionLockError) {
          throw error;
        }
        throw this.extractAbortError(abortController.signal);
      }
      throw error;
    } finally {
      if (this.activeAbortController === abortController) {
        this.activeAbortController = null;
      }
      if (this.activeTaskSettled === settledPromise) {
        this.activeTaskSettled = null;
      }
      this.nonPreemptibleActive = false;
      markSettled?.();
      this.releaseSlot();
    }
  }

  public async acquireHumanTakeover(options?: AcquireHumanTakeoverOptions): Promise<number> {
    if (this.nonPreemptibleActive) {
      throw new SessionLockError(
        'keeper_fill_active',
        'Cannot acquire human takeover while keeper_fill is active',
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }

    const timeoutMs = options?.timeoutMs ?? DEFAULT_TAKEOVER_TIMEOUT_MS;

    if (this.humanControl) {
      const inflight = this.activeTaskSettled;
      if (inflight) {
        const settled = await waitForPromiseWithTimeout(inflight, timeoutMs);
        if (!settled) {
          throw new SessionLockError(
            'timeout',
            `Timed out after ${timeoutMs}ms waiting for active task teardown`,
            { retryable: true, controlEpoch: this.controlEpoch },
          );
        }
      }
      return this.controlEpoch;
    }

    const nextEpoch = this.controlEpoch + 1;
    const abortReason = new HumanControlError(
      nextEpoch,
      `Agent operation aborted: human took control (controlEpoch=${nextEpoch})`,
    );

    // Reject all queued agent waiters immediately and block new entries while draining.
    this.pendingTransition = 'takeover';
    this.rejectAllWaiters(abortReason);

    const inflight = this.activeTaskSettled;
    if (this.activeAbortController && !this.activeAbortController.signal.aborted) {
      this.activeAbortController.abort(abortReason);
    }

    if (inflight) {
      const settled = await waitForPromiseWithTimeout(inflight, timeoutMs);
      if (!settled) {
        if (this.pendingTransition === 'takeover') {
          this.pendingTransition = null;
        }
        throw new SessionLockError(
          'timeout',
          `Timed out after ${timeoutMs}ms waiting for active agent task to abort before human takeover`,
          { retryable: true, controlEpoch: this.controlEpoch },
        );
      }
    }

    // Re-verify non-preemptible invariant after awaiting settlement.
    if (this.nonPreemptibleActive) {
      if (this.pendingTransition === 'takeover') {
        this.pendingTransition = null;
      }
      throw new SessionLockError(
        'keeper_fill_active',
        'Cannot acquire human takeover while keeper_fill is active',
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }

    // Atomically grant takeover and clear paused in the same synchronous turn.
    this.pendingTransition = null;
    this.paused = false;
    this.humanControl = true;
    this.controlEpoch += 1;

    this.emitControlChange({
      humanControl: true,
      paused: false,
      controlEpoch: this.controlEpoch,
    });

    return this.controlEpoch;
  }

  public async releaseHumanTakeover(options?: ReleaseHumanTakeoverOptions): Promise<number> {
    if (!this.humanControl) {
      return this.controlEpoch;
    }

    // Atomically clear humanControl and apply optional pause hold in the SAME synchronous turn.
    this.humanControl = false;
    this.paused = Boolean(options?.pause);
    this.controlEpoch += 1;

    this.emitControlChange({
      humanControl: false,
      paused: this.paused,
      controlEpoch: this.controlEpoch,
    });

    return this.controlEpoch;
  }

  public async setPaused(paused: boolean): Promise<number> {
    if (this.nonPreemptibleActive) {
      throw new SessionLockError(
        'keeper_fill_active',
        `Cannot ${paused ? 'pause' : 'resume'} session while keeper_fill is active`,
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }

    if (this.humanControl || this.pendingTransition === 'takeover') {
      throw new HumanControlError(
        this.controlEpoch,
        `Cannot ${paused ? 'pause' : 'resume'} session while human control is active (controlEpoch=${this.controlEpoch})`,
      );
    }

    if (!paused) {
      if (!this.paused) {
        return this.controlEpoch;
      }
      this.paused = false;
      this.controlEpoch += 1;
      this.emitControlChange({
        humanControl: false,
        paused: false,
        controlEpoch: this.controlEpoch,
      });
      return this.controlEpoch;
    }

    // paused === true
    if (this.paused) {
      return this.controlEpoch;
    }

    const nextEpoch = this.controlEpoch + 1;
    const abortReason = new SessionLockError(
      'session_paused',
      `Agent operation aborted: session paused by owner (controlEpoch=${nextEpoch})`,
      { retryable: true, controlEpoch: nextEpoch },
    );

    this.pendingTransition = 'pause';
    this.rejectAllWaiters(abortReason);

    const inflight = this.activeTaskSettled;
    if (this.activeAbortController && !this.activeAbortController.signal.aborted) {
      this.activeAbortController.abort(abortReason);
    }

    if (inflight) {
      const settled = await waitForPromiseWithTimeout(inflight, DEFAULT_TAKEOVER_TIMEOUT_MS);
      if (!settled) {
        if (this.pendingTransition === 'pause') {
          this.pendingTransition = null;
        }
        throw new SessionLockError(
          'timeout',
          `Timed out after ${DEFAULT_TAKEOVER_TIMEOUT_MS}ms waiting for active task teardown before pause`,
          { retryable: true, controlEpoch: this.controlEpoch },
        );
      }
    }

    if (this.nonPreemptibleActive) {
      if (this.pendingTransition === 'pause') {
        this.pendingTransition = null;
      }
      throw new SessionLockError(
        'keeper_fill_active',
        'Cannot pause session while keeper_fill is active',
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }

    if (this.humanControl) {
      if (this.pendingTransition === 'pause') {
        this.pendingTransition = null;
      }
      throw new HumanControlError(this.controlEpoch);
    }

    this.pendingTransition = null;
    this.paused = true;
    this.controlEpoch += 1;

    this.emitControlChange({
      humanControl: false,
      paused: true,
      controlEpoch: this.controlEpoch,
    });

    return this.controlEpoch;
  }

  private assertCanEnterExclusive(): void {
    if (this.humanControl || this.pendingTransition === 'takeover') {
      throw new HumanControlError(this.controlEpoch);
    }
    if (this.paused || this.pendingTransition === 'pause') {
      throw new SessionLockError(
        'session_paused',
        `Session is paused by owner (controlEpoch=${this.controlEpoch})`,
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }
  }

  private rejectAllWaiters(reason: Error): void {
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift();
      waiter?.reject(reason);
    }
  }

  private releaseSlot(): void {
    if (this.humanControl || this.paused || this.pendingTransition !== null) {
      this.busy = false;
      return;
    }

    const next = this.waiters.shift();
    if (next) {
      next.resolve();
    } else {
      this.busy = false;
    }
  }

  private extractAbortError(signal: AbortSignal): SessionLockError {
    if (signal.reason instanceof SessionLockError) {
      return signal.reason;
    }
    if (this.paused || this.pendingTransition === 'pause') {
      return new SessionLockError(
        'session_paused',
        `Agent operation aborted: session paused (controlEpoch=${this.controlEpoch})`,
        { retryable: true, controlEpoch: this.controlEpoch },
      );
    }
    return new HumanControlError(
      this.controlEpoch,
      `Agent operation aborted by human takeover (controlEpoch=${this.controlEpoch})`,
    );
  }

  private emitControlChange(event: ControlChangeEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Control-change listeners must not disrupt lock state transitions.
      }
    }
  }
}

export function createSessionLock(): SessionLockImpl {
  return new SessionLockImpl();
}
