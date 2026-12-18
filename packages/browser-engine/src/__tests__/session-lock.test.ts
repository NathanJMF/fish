import { describe, expect, it, vi } from 'vitest';
import {
  HumanControlError,
  SessionLockError,
  SessionLockImpl,
  createSessionLock,
} from '../index.js';

describe('Consolidated SessionLockImpl', () => {
  it('serializes concurrent tasks in FIFO order, aborts preemptible work on takeover, and restores access on release', async () => {
    const lock = createSessionLock();
    expect(lock.getControlEpoch()).toBe(0);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(false);
    expect(lock.isNonPreemptibleActive()).toBe(false);

    // 1. FIFO serialization
    const order: string[] = [];
    const t1 = lock.withExclusive(async () => {
      order.push('t1-start');
      await new Promise((r) => setTimeout(r, 20));
      order.push('t1-end');
      return 'one';
    });
    const t2 = lock.withExclusive(async () => {
      order.push('t2-start');
      order.push('t2-end');
      return 'two';
    });
    const t3 = lock.withExclusive(async () => {
      order.push('t3-start');
      order.push('t3-end');
      return 'three';
    });
    expect(await Promise.all([t1, t2, t3])).toEqual(['one', 'two', 'three']);
    expect(order).toEqual(['t1-start', 't1-end', 't2-start', 't2-end', 't3-start', 't3-end']);

    // 2. Human takeover aborts preemptible in-flight task & rejects queued waiters with human_control_active
    let abortObserved = false;
    let markStarted!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });

    const inflight = lock.withExclusive(async (signal) => {
      markStarted();
      await new Promise<void>((_resolve, reject) => {
        signal.addEventListener(
          'abort',
          () => {
            abortObserved = true;
            reject(signal.reason);
          },
          { once: true },
        );
      });
    });

    await started;
    const queued = lock.withExclusive(async () => 'never-runs');

    const takeoverEpoch = await lock.acquireHumanTakeover();
    expect(takeoverEpoch).toBe(1);
    expect(lock.isHumanControl()).toBe(true);
    expect(lock.isPaused()).toBe(false);
    expect(abortObserved).toBe(true);

    await expect(inflight).rejects.toBeInstanceOf(SessionLockError);
    await expect(inflight).rejects.toBeInstanceOf(HumanControlError);
    await expect(inflight).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });
    await expect(queued).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });

    // 3. New agent calls rejected immediately while human control is active
    await expect(lock.withExclusive(async () => 'blocked')).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });

    // 4. Release bumps controlEpoch and notifies listeners
    const onChange = vi.fn();
    const unsub = lock.onControlChange(onChange);
    const releaseEpoch = await lock.releaseHumanTakeover();
    expect(releaseEpoch).toBe(2);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(false);
    expect(onChange).toHaveBeenCalledWith({
      humanControl: false,
      paused: false,
      controlEpoch: 2,
    });
    unsub();

    const after = await lock.withExclusive(async (_sig, epoch) => epoch);
    expect(after).toBe(2);
  });

  it('protects nonPreemptible (keeper_fill) tasks: rejects acquireHumanTakeover and setPaused(true) with keeper_fill_active and NEVER aborts', async () => {
    const lock = new SessionLockImpl();

    let startedResolve!: () => void;
    let finishFill!: () => void;
    let aborted = false;

    const fillStarted = new Promise<void>((r) => {
      startedResolve = r;
    });
    const allowFinish = new Promise<void>((r) => {
      finishFill = r;
    });

    const fillTask = lock.withExclusive(
      async (signal) => {
        signal.addEventListener('abort', () => {
          aborted = true;
        });
        expect(lock.isNonPreemptibleActive()).toBe(true);
        startedResolve();
        await allowFinish;
        return 'filled';
      },
      { nonPreemptible: true },
    );

    await fillStarted;
    expect(lock.isNonPreemptibleActive()).toBe(true);

    // acquireHumanTakeover MUST reject with keeper_fill_active without aborting!
    await expect(lock.acquireHumanTakeover()).rejects.toMatchObject({
      code: 'keeper_fill_active',
      retryable: true,
    });

    // setPaused(true) AND setPaused(false) MUST reject with keeper_fill_active without aborting!
    await expect(lock.setPaused(true)).rejects.toMatchObject({
      code: 'keeper_fill_active',
      retryable: true,
    });
    await expect(lock.setPaused(false)).rejects.toMatchObject({
      code: 'keeper_fill_active',
      retryable: true,
    });

    expect(aborted).toBe(false);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(false);
    expect(lock.getControlEpoch()).toBe(0);

    finishFill();
    expect(await fillTask).toBe('filled');
    expect(lock.isNonPreemptibleActive()).toBe(false);

    // Once keeper_fill completes, takeover and pause succeed normally
    expect(await lock.setPaused(true)).toBe(1);
    expect(lock.isPaused()).toBe(true);
  });

  it('handles paused mode: rejects agent calls with session_paused, aborts preemptible work on setPaused(true), allows takeover from paused, and supports idempotent setPaused', async () => {
    const lock = new SessionLockImpl();

    // Idempotent setPaused(false) when already not paused does not bump epoch
    expect(await lock.setPaused(false)).toBe(0);
    expect(lock.isPaused()).toBe(false);

    // Pause aborts preemptible in-flight task
    let markStarted!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });
    const inflight = lock.withExclusive(async (signal) => {
      markStarted();
      await new Promise<void>((_res, rej) => {
        signal.addEventListener('abort', () => rej(signal.reason), { once: true });
      });
    });

    await started;
    const pauseEpoch = await lock.setPaused(true);
    expect(pauseEpoch).toBe(1);
    expect(lock.isPaused()).toBe(true);
    await expect(inflight).rejects.toMatchObject({
      code: 'session_paused',
      retryable: true,
    });

    // Idempotent setPaused(true) while already paused does not bump epoch
    expect(await lock.setPaused(true)).toBe(1);

    // Agent calls rejected immediately with session_paused
    await expect(lock.withExclusive(async () => 'nope')).rejects.toMatchObject({
      code: 'session_paused',
      retryable: true,
    });

    // Transition paused -> human_control atomically clears paused
    const takeoverEpoch = await lock.acquireHumanTakeover();
    expect(takeoverEpoch).toBe(2);
    expect(lock.isHumanControl()).toBe(true);
    expect(lock.isPaused()).toBe(false);

    // While human_control is active, setPaused(true/false) MUST reject with human_control_active
    await expect(lock.setPaused(true)).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });
    await expect(lock.setPaused(false)).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });

    // Handback to idle
    const handbackEpoch = await lock.releaseHumanTakeover();
    expect(handbackEpoch).toBe(3);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(false);

    // Pause and resume cleanly
    expect(await lock.setPaused(true)).toBe(4);
    expect(lock.isPaused()).toBe(true);
    expect(await lock.setPaused(false)).toBe(5);
    expect(lock.isPaused()).toBe(false);
    expect(await lock.withExclusive(async (_s, e) => e)).toBe(5);
  });

  it('atomically transitions human_control -> paused on releaseHumanTakeover({ pause: true }) with zero fail-open window', async () => {
    const lock = new SessionLockImpl();
    const observedStates: Array<{ humanControl: boolean; paused: boolean; epoch: number }> = [];
    let racedAttempt: Promise<string> | null = null;

    lock.onControlChange((ev) => {
      observedStates.push({
        humanControl: lock.isHumanControl(),
        paused: lock.isPaused(),
        epoch: ev.controlEpoch,
      });
      // Immediately attempt an agent call synchronously inside the control-change hook!
      // It MUST fail closed with session_paused, NEVER sneaking into an open window!
      if (!ev.humanControl && ev.paused) {
        racedAttempt = lock.withExclusive(async () => 'fail-open');
      }
    });

    expect(await lock.acquireHumanTakeover()).toBe(1);
    expect(lock.isHumanControl()).toBe(true);
    expect(lock.isPaused()).toBe(false);

    const releaseEpoch = await lock.releaseHumanTakeover({ pause: true });
    expect(releaseEpoch).toBe(2);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(true);
    expect(racedAttempt).not.toBeNull();
    await expect(racedAttempt!).rejects.toMatchObject({
      code: 'session_paused',
      retryable: true,
    });

    expect(observedStates).toEqual([
      { humanControl: true, paused: false, epoch: 1 },
      { humanControl: false, paused: true, epoch: 2 },
    ]);

    // Subsequent agent calls remain blocked with session_paused until owner explicitly resumes
    await expect(lock.withExclusive(async () => 'blocked')).rejects.toMatchObject({
      code: 'session_paused',
      retryable: true,
    });

    // Owner resume clears paused and bumps epoch
    expect(await lock.setPaused(false)).toBe(3);
    expect(lock.isPaused()).toBe(false);
    expect(await lock.withExclusive(async () => 'resumed-ok')).toBe('resumed-ok');
  });

  it('rejects acquireHumanTakeover with timeout when a wedged task ignores AbortSignal', async () => {
    const lock = new SessionLockImpl();

    let markStarted!: () => void;
    let releaseWedged!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });
    const wedgedRelease = new Promise<void>((r) => {
      releaseWedged = r;
    });

    const wedged = lock.withExclusive(async () => {
      markStarted();
      // Deliberately ignores AbortSignal
      await wedgedRelease;
      return 'late';
    });

    await started;

    await expect(lock.acquireHumanTakeover({ timeoutMs: 40 })).rejects.toMatchObject({
      code: 'timeout',
      retryable: true,
    });

    // Takeover was NOT granted while wedged task still occupied the lock
    expect(lock.isHumanControl()).toBe(false);

    // Clean up wedged task
    releaseWedged();
    await expect(wedged).rejects.toBeInstanceOf(SessionLockError);

    // Afterwards takeover succeeds cleanly
    expect(await lock.acquireHumanTakeover({ timeoutMs: 500 })).toBe(1);
    expect(lock.isHumanControl()).toBe(true);
  });
});
