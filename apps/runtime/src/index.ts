import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { AdblockRefresher, FishAdblockEngine } from '@fish/adblock';
import {
  BrowserActionDriver,
  BrowserEngineError,
  SessionLockError,
  resolveElementViewportBox,
  type ElementViewportBox,
} from '@fish/browser-engine';
import {
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  AgentTokenStore,
  ControlPlaneToolError,
  OWNER_TOKEN_PREFIX,
  OWNER_TOKEN_REGEX,
  OwnerPlaneError,
  OwnerTokenStore,
  createAgentPlaneServer,
  createOwnerPlaneServer,
  readSensitiveTextFileSync,
  writeSensitiveFileSync,
  type AgentPlaneServer,
  type ControlPlaneBackend,
  type OwnerPlaneBackend,
  type OwnerPlaneServer,
  type SensitiveFsOptions,
  type StartedAgentPlaneAddress,
  type StartedOwnerPlaneAddress,
  type ToolExecutionContext,
} from '@fish/control-plane';
import {
  KeeperConsumerClient,
  KeeperConsumerError,
  SecretInjectionError,
  TaintedSessionError,
  ZeroLeakSecretInjector,
  scrubKeeperStatusMessage,
  tryAutoPairWithKeeper,
  type KeeperAutoPairOptions,
  type KeeperAutoPairResult,
  type SecretRedeemer,
} from '@fish/keeper-bridge';
import {
  AGENT_POINTER_CAPABILITY,
  OWNER_PROTOCOL_MAJOR,
  OWNER_PROTOCOL_MINOR,
  isIpInCidr,
  normalizeAgentPointer,
  parseCidr,
  type ActivityEvent,
  type AgentPointerPayload,
  type BrowserAskHumanResponse,
  type BrowserFillSecretResponse,
  type BrowserNavigateResponse,
  type BrowserTabCloseResponse,
  type BrowserTabNewResponse,
  type BrowserTabSwitchResponse,
  type BrowserTabsResponse,
  type OwnerNodeInfo,
  type SessionId,
  type SessionLock,
  type SessionState,
  type ToolName,
  type ToolRequestMap,
  type ToolResponseMap,
} from '@fish/protocol';
import {
  assertSafeProcessArgv,
  loadFishConfig,
  type LoadedFishConfig,
} from './config.js';
import { DiscoveryAnnouncer } from './discovery-announcer.js';
import type { HeadlessWindowFactory, SessionFactory } from './electron-types.js';
import { ensureOwnerTlsIdentity, type OwnerTlsIdentity } from './owner-tls.js';
import { OwnerTakeoverManager } from './owner-takeover.js';
import { OwnerWsHub } from './owner-ws-hub.js';
import { ScreencastManager } from './screencast.js';
import {
  SessionManager,
  SessionPoolLimitError,
  type HumanWaiterResolution,
  type LastMainFrameBlockReason,
  type ManagedAgentSession,
  type ManagedTab,
  type SessionManagerOptions,
} from './session-manager.js';
import { LanTlsPinStore } from './tls-policy.js';

export * from './config.js';
export * from './electron-types.js';
export * from './owner-tls.js';
export * from './tls-policy.js';
export * from './screencast.js';
export * from './session-manager.js';
export * from './owner-takeover.js';
export * from './owner-ws-hub.js';
export * from './discovery-announcer.js';

export const FISH_RUNTIME_VERSION = '0.3.4';
export const DEFAULT_ADBLOCK_AUTO_REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_KEEPER_AUTO_PAIR_TIMEOUT_MS = 2_000;
export const DEFAULT_KEEPER_AUTO_PAIR_BACKOFF_MS: readonly number[] = [
  5_000,
  15_000,
  30_000,
  60_000,
];
const MAX_ACTIVITY_HISTORY = 500;
const MAIN_FRAME_BLOCK_CORRELATION_WINDOW_MS = 15_000;

function isWildcardHost(rawHost: string): boolean {
  const normalized = rawHost.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return normalized === '0.0.0.0' || normalized === '::';
}

function isLoopbackOwnerHost(rawHost: string): boolean {
  const normalized = rawHost.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return (
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized === 'localhost' ||
    normalized.startsWith('127.')
  );
}

function formatHostForUrl(rawHost: string): string {
  const cleaned = rawHost.trim().replace(/^\[|\]$/g, '');
  return cleaned.includes(':') ? `[${cleaned}]` : cleaned;
}

function collectOwnerPlaneNetworkMetadata(config: LoadedFishConfig): {
  extraSanIps: string[];
  extraSanDns: string[];
  allowedHosts: string[];
  nonInternalIps: string[];
} {
  const ipv4List: string[] = [];
  const ipv6List: string[] = [];

  try {
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
      if (!entries) continue;
      for (const entry of entries) {
        if (entry.internal) continue;
        const addr = entry.address.trim().split('%')[0] ?? '';
        const ipVersion = net.isIP(addr);
        if (ipVersion === 4 && addr !== '0.0.0.0') {
          if (!ipv4List.includes(addr)) {
            ipv4List.push(addr);
          }
        } else if (ipVersion === 6 && addr !== '::') {
          const lower = addr.toLowerCase();
          if (!ipv6List.includes(lower)) {
            ipv6List.push(lower);
          }
        }
      }
    }
  } catch {
    // Best-effort NIC enumeration.
  }

  const nonInternalIps = [...ipv4List, ...ipv6List];
  const extraSanIps = new Set<string>();
  const extraSanDns = new Set<string>();
  const allowedHosts = new Set<string>();

  if (!isLoopbackOwnerHost(config.ownerHost)) {
    for (const ip of nonInternalIps) {
      extraSanIps.add(ip);
      allowedHosts.add(ip);
    }

    const hostName = os.hostname().trim().toLowerCase();
    if (hostName && net.isIP(hostName) === 0 && /^[a-z0-9._-]+$/.test(hostName)) {
      extraSanDns.add(hostName);
      allowedHosts.add(hostName);
    }

    const rawAnnounce = config.discovery?.announceHost?.trim().replace(/^\[|\]$/g, '').toLowerCase();
    if (rawAnnounce && !isWildcardHost(rawAnnounce)) {
      if (net.isIP(rawAnnounce) !== 0) {
        extraSanIps.add(rawAnnounce);
        allowedHosts.add(rawAnnounce);
      } else if (/^[a-z0-9._-]+$/.test(rawAnnounce)) {
        extraSanDns.add(rawAnnounce);
        allowedHosts.add(rawAnnounce);
      }
    }
  }

  return {
    extraSanIps: Array.from(extraSanIps),
    extraSanDns: Array.from(extraSanDns),
    allowedHosts: Array.from(allowedHosts),
    nonInternalIps,
  };
}

export interface FishRuntimeFileMetadata {
  readonly nodeId: string;
  readonly nodeName: string;
  readonly ownerUrl: string;
  readonly certSha256: string;
  readonly pid: number;
  readonly startedAt: string;
}

export interface CreateFishRuntimeOptions {
  config?: LoadedFishConfig;
  sessionFactory: SessionFactory;
  createHeadlessWindow: HeadlessWindowFactory;
  argv?: readonly string[];
  fishVersion?: string;
  adblockEngine?: FishAdblockEngine;
  adblockRefresher?: AdblockRefresher;
  keeperClient?: KeeperConsumerClient;
  secretInjector?: ZeroLeakSecretInjector;
  /** Optional override for Keeper broker auto-pair IPC (primarily for unit/integration tests). */
  keeperAutoPairFn?: (options?: KeeperAutoPairOptions) => Promise<KeeperAutoPairResult>;
  /** Optional override for background Keeper auto-pair retry backoff schedule (default: 5s -> 15s -> 30s -> 60s). */
  keeperAutoPairBackoffMs?: readonly number[];
  /** Optional override for per-attempt Keeper auto-pair IPC timeout (default: 2000ms). */
  keeperAutoPairTimeoutMs?: number;
  agentTokenStore?: AgentTokenStore;
  ownerTokenStore?: OwnerTokenStore;
  ownerTlsIdentity?: OwnerTlsIdentity;
  quarantineRootDir?: string;
  maxTotalSessions?: number;
  maxOwnerWsConnections?: number;
  helloTimeoutMs?: number;
  takeoverLeaseDurationMs?: number;
  takeoverDisconnectGraceMs?: number;
  metricsIntervalMs?: number;
  pointerContinuousMinIntervalMs?: number;
  pointerCacheTtlMs?: number;
  /** Optional override for periodic adblock auto-refresh timer when `config.adblock.autoRefresh === true` (default: 24h). */
  adblockAutoRefreshIntervalMs?: number;
  /** Optional override for writing runtime.json / tokens (e.g. skipWindowsAcl in unit tests). */
  sensitiveFsOptions?: SensitiveFsOptions;
  /** Set `false` in unit tests to skip writing `~/.fish/token`, `owner-token`, `runtime.json`. */
  persistRuntimeFiles?: boolean;
  /** Optional hook to clear OS clipboard on tainted session handover. */
  onClearClipboardIfTainted?: (sessionId: SessionId) => void | Promise<void>;
  createRedactorGuard?: SessionManagerOptions['createRedactorGuard'];
  now?: () => number;
}

export interface StartedFishRuntime {
  readonly agentAddress: StartedAgentPlaneAddress;
  readonly ownerAddress: StartedOwnerPlaneAddress;
  readonly certSha256: string;
  readonly localAgentToken: string;
  readonly localOwnerToken: string | null;
  readonly runtimeJsonPath: string | null;
}

export interface FishRuntimeController {
  readonly config: LoadedFishConfig;
  readonly adblockEngine: FishAdblockEngine;
  readonly adblockRefresher: AdblockRefresher;
  readonly pinStore: LanTlsPinStore;
  readonly screencastManager: ScreencastManager;
  readonly sessionManager: SessionManager;
  readonly takeoverManager: OwnerTakeoverManager;
  readonly wsHub: OwnerWsHub;
  readonly agentTokenStore: AgentTokenStore;
  readonly ownerTokenStore: OwnerTokenStore;
  readonly agentServer: AgentPlaneServer;
  readonly ownerServer: OwnerPlaneServer;
  readonly keeperClient: KeeperConsumerClient;
  readonly ownerTlsIdentity: OwnerTlsIdentity;
  readonly discoveryAnnouncer: DiscoveryAnnouncer | null;
  readonly agentBackend: ControlPlaneBackend;
  readonly ownerBackend: OwnerPlaneBackend;
  start(): Promise<StartedFishRuntime>;
  stop(): Promise<void>;
  getNodeInfo(): OwnerNodeInfo;
  getRecentActivity(options?: { sessionId?: SessionId; limit?: number }): ActivityEvent[];
  attemptKeeperAutoPair(timeoutMs?: number): Promise<boolean>;
  startKeeperAutoPairLoop(options?: { timeoutMs?: number; onPaired?: () => void }): void;
  stopKeeperAutoPairLoop(): void;
}

function bootstrapPersistedToken(params: {
  envOverride?: string;
  filePath: string;
  prefix: string;
  regex: RegExp;
  persist: boolean;
  fsOptions?: SensitiveFsOptions;
}): string {
  if (params.envOverride && params.regex.test(params.envOverride)) {
    return params.envOverride;
  }

  if (params.persist) {
    try {
      const existing = readSensitiveTextFileSync(params.filePath, params.fsOptions).trim();
      if (params.regex.test(existing)) {
        return existing;
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT') {
        const msg = err instanceof Error ? err.message : String(err);
        if (/symlink|reparse|overly permissive|owned by uid/i.test(msg)) {
          throw err;
        }
      }
    }
  }

  const generated = `${params.prefix}${crypto.randomBytes(32).toString('hex')}`;
  if (params.persist) {
    writeSensitiveFileSync(params.filePath, `${generated}\n`, params.fsOptions);
  }
  return generated;
}

function mapToolError(err: unknown): ControlPlaneToolError {
  if (err instanceof ControlPlaneToolError) {
    return err;
  }
  if (err instanceof SessionLockError) {
    return new ControlPlaneToolError(err.toolErrorCode, err.message, {
      retryable: err.retryable,
      details: err.details,
    });
  }
  if (err instanceof TaintedSessionError) {
    return new ControlPlaneToolError('secret_tainted_blocked', err.message);
  }
  if (err instanceof SecretInjectionError) {
    return new ControlPlaneToolError(err.toolErrorCode, err.message, {
      details: { injectionCode: err.code },
    });
  }
  if (err instanceof KeeperConsumerError) {
    return new ControlPlaneToolError('keeper_error', scrubKeeperStatusMessage(err.message), {
      details: { keeperCode: err.code },
    });
  }
  if (err instanceof BrowserEngineError) {
    return new ControlPlaneToolError(err.toolErrorCode, err.message, {
      retryable: err.retryable,
      details: err.details,
    });
  }
  if (err instanceof SessionPoolLimitError) {
    return new ControlPlaneToolError('invalid_input', err.message, {
      httpStatus: 429,
      retryable: true,
      details: err.details,
    });
  }
  if (err instanceof OwnerPlaneError) {
    switch (err.code) {
      case 'session_not_found':
        return new ControlPlaneToolError('session_not_found', err.message, {
          httpStatus: 404,
          details: err.details,
        });
      case 'session_closed':
        return new ControlPlaneToolError('session_closed', err.message, {
          httpStatus: 409,
          details: err.details,
        });
      case 'keeper_fill_active':
        return new ControlPlaneToolError('keeper_fill_active', err.message, {
          httpStatus: 409,
          retryable: true,
          details: err.details,
        });
      case 'human_control_active':
        return new ControlPlaneToolError('human_control_active', err.message, {
          httpStatus: 409,
          retryable: true,
          details: err.details,
        });
      case 'not_found':
        return new ControlPlaneToolError('element_not_found', err.message, {
          httpStatus: 404,
          details: err.details,
        });
      case 'invalid_input':
        return new ControlPlaneToolError('invalid_input', err.message, {
          httpStatus: 400,
          details: err.details,
        });
      case 'rate_limited':
        return new ControlPlaneToolError('invalid_input', err.message, {
          httpStatus: 429,
          retryable: true,
          details: err.details,
        });
      case 'forbidden':
        return new ControlPlaneToolError('scope_denied', err.message, {
          httpStatus: 403,
          details: err.details,
        });
      default:
        return new ControlPlaneToolError('internal_error', err.message, {
          details: err.details,
        });
    }
  }
  const message = err instanceof Error ? err.message : String(err);
  return new ControlPlaneToolError('internal_error', message);
}

function isBlockedByClientError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    /ERR_BLOCKED_BY_CLIENT/i.test(msg) ||
    (err instanceof BrowserEngineError && err.code === 'NAVIGATION_BLOCKED')
  );
}

/**
 * Headless testable composition root for `@fish/runtime` — wires dual Agent + Owner planes,
 * native `@fish/adblock`, consolidated `SessionLockImpl`, Candidate B headless `SessionManager`,
 * 4-tier `ScreencastManager`, `OwnerTakeoverManager`, `OwnerWsHub`, pure-TS ECDSA P-256 Owner TLS,
 * Keeper consumer bridge, and opt-in Layer 3 discovery with zero desktop UI coupling.
 */
export function createFishRuntime(options: CreateFishRuntimeOptions): FishRuntimeController {
  assertSafeProcessArgv(options.argv ?? process.argv);

  const now = options.now ?? (() => Date.now());
  const startedAtMs = now();
  const fishVersion = options.fishVersion ?? FISH_RUNTIME_VERSION;
  const persistRuntimeFiles = options.persistRuntimeFiles !== false;
  const config = options.config ?? loadFishConfig();

  const adblockEngine =
    options.adblockEngine ??
    new FishAdblockEngine({
      policy: config.adblock,
      cacheDir: path.join(config.fishDir, 'adblock-cache'),
      useCache: persistRuntimeFiles,
    });
  const adblockRefresher =
    options.adblockRefresher ??
    new AdblockRefresher(adblockEngine, {
      cacheDir: path.join(config.fishDir, 'adblock-cache'),
    });

  const pinStore = new LanTlsPinStore({ now });
  const keeperClient = options.keeperClient ?? new KeeperConsumerClient();
  const secretInjector = options.secretInjector ?? new ZeroLeakSecretInjector();
  const keeperAutoPairFn = options.keeperAutoPairFn ?? tryAutoPairWithKeeper;
  const rawBackoff = options.keeperAutoPairBackoffMs;
  const keeperAutoPairBackoffMs =
    rawBackoff &&
    rawBackoff.length > 0 &&
    rawBackoff.every((ms) => typeof ms === 'number' && Number.isFinite(ms) && ms > 0)
      ? [...rawBackoff]
      : [...DEFAULT_KEEPER_AUTO_PAIR_BACKOFF_MS];

  let runtimeStopped = false;
  let keeperPairGeneration = 0;
  let keeperCredentialEpoch = 0;
  let inFlightAutoPair: Promise<boolean> | null = null;
  let inFlightAutoPairGeneration = -1;
  let keeperAutoPairLoopActive = false;
  let keeperAutoPairTimer: ReturnType<typeof setTimeout> | null = null;
  let keeperAutoPairBackoffIndex = 0;
  let keeperAutoPairLoopTimeoutMs =
    typeof options.keeperAutoPairTimeoutMs === 'number' &&
    Number.isFinite(options.keeperAutoPairTimeoutMs) &&
    options.keeperAutoPairTimeoutMs > 0
      ? options.keeperAutoPairTimeoutMs
      : DEFAULT_KEEPER_AUTO_PAIR_TIMEOUT_MS;
  let onKeeperPairedCallback: (() => void) | undefined;

  const clearKeeperAutoPairTimer = (): void => {
    if (keeperAutoPairTimer !== null) {
      clearTimeout(keeperAutoPairTimer);
      keeperAutoPairTimer = null;
    }
  };

  const stopKeeperAutoPairLoop = (): void => {
    keeperAutoPairLoopActive = false;
    clearKeeperAutoPairTimer();
    keeperAutoPairBackoffIndex = 0;
  };

  const scheduleNextKeeperAutoPairRetry = (): void => {
    if (
      runtimeStopped ||
      !keeperAutoPairLoopActive ||
      keeperClient.hasCredentials() ||
      keeperAutoPairTimer !== null
    ) {
      return;
    }
    const delayIndex = Math.min(keeperAutoPairBackoffIndex, keeperAutoPairBackoffMs.length - 1);
    const delayMs = keeperAutoPairBackoffMs[delayIndex] ?? 60_000;
    keeperAutoPairBackoffIndex = Math.min(
      keeperAutoPairBackoffIndex + 1,
      keeperAutoPairBackoffMs.length - 1,
    );
    const generationAtSchedule = keeperPairGeneration;
    keeperAutoPairTimer = setTimeout(() => {
      keeperAutoPairTimer = null;
      if (
        runtimeStopped ||
        !keeperAutoPairLoopActive ||
        keeperPairGeneration !== generationAtSchedule ||
        keeperClient.hasCredentials()
      ) {
        return;
      }
      void attemptKeeperAutoPair(keeperAutoPairLoopTimeoutMs).then((paired) => {
        if (
          !paired &&
          !runtimeStopped &&
          keeperAutoPairLoopActive &&
          keeperPairGeneration === generationAtSchedule &&
          !keeperClient.hasCredentials()
        ) {
          scheduleNextKeeperAutoPairRetry();
        }
      });
    }, delayMs);
    keeperAutoPairTimer.unref?.();
  };

  const attemptKeeperAutoPair = (timeoutMs = keeperAutoPairLoopTimeoutMs): Promise<boolean> => {
    if (runtimeStopped) {
      return Promise.resolve(false);
    }
    if (inFlightAutoPair !== null && inFlightAutoPairGeneration === keeperPairGeneration) {
      return inFlightAutoPair;
    }
    const prevInFlight = inFlightAutoPair;
    const generationAtStart = keeperPairGeneration;
    let promise: Promise<boolean> | null = null;
    promise = (async (): Promise<boolean> => {
      // Ensure `inFlightAutoPair = promise` executes before `finally` even if keeperAutoPairFn throws synchronously.
      await Promise.resolve();
      try {
        if (prevInFlight !== null) {
          await prevInFlight.catch(() => false);
          if (runtimeStopped || keeperPairGeneration !== generationAtStart) {
            return false;
          }
        }
        const res = await keeperAutoPairFn({
          consumerId: config.keeperConsumerId,
          exePath: process.execPath,
          timeoutMs,
        });
        if (runtimeStopped || keeperPairGeneration !== generationAtStart) {
          return false;
        }
        const checkedAt = new Date(now()).toISOString();
        if (res.ok) {
          keeperClient.setCredentials(res.consumerId, res.consumerSecret, { checkedAt });
          keeperCredentialEpoch += 1;
          clearKeeperAutoPairTimer();
          keeperAutoPairBackoffIndex = 0;
          if (onKeeperPairedCallback) {
            try {
              onKeeperPairedCallback();
            } catch {
              // Ignore observer callback errors.
            }
          }
          return true;
        }
        const failureMsg = res.reason?.trim() || `Keeper auto-pair failed (${res.code})`;
        keeperClient.recordAutoPairFailure(failureMsg, checkedAt);
        return false;
      } catch (err) {
        if (!runtimeStopped && keeperPairGeneration === generationAtStart) {
          const checkedAt = new Date(now()).toISOString();
          const msg = err instanceof Error ? err.message : String(err);
          keeperClient.recordAutoPairFailure(msg || 'Keeper auto-pair failed', checkedAt);
        }
        return false;
      } finally {
        if (inFlightAutoPair === promise) {
          inFlightAutoPair = null;
          inFlightAutoPairGeneration = -1;
        }
      }
    })();
    inFlightAutoPair = promise;
    inFlightAutoPairGeneration = generationAtStart;
    return promise;
  };

  const startKeeperAutoPairLoop = (loopOpts?: {
    timeoutMs?: number;
    onPaired?: () => void;
  }): void => {
    if (runtimeStopped) {
      return;
    }
    if (
      typeof loopOpts?.timeoutMs === 'number' &&
      Number.isFinite(loopOpts.timeoutMs) &&
      loopOpts.timeoutMs > 0
    ) {
      keeperAutoPairLoopTimeoutMs = loopOpts.timeoutMs;
    }
    if (loopOpts?.onPaired !== undefined) {
      onKeeperPairedCallback = loopOpts.onPaired;
    }
    if (keeperClient.hasCredentials()) {
      keeperAutoPairLoopActive = true;
      clearKeeperAutoPairTimer();
      keeperAutoPairBackoffIndex = 0;
      return;
    }
    const alreadyActive = keeperAutoPairLoopActive;
    keeperAutoPairLoopActive = true;
    const hasCurrentGenInFlight =
      inFlightAutoPair !== null && inFlightAutoPairGeneration === keeperPairGeneration;
    if (alreadyActive && (hasCurrentGenInFlight || keeperAutoPairTimer !== null)) {
      return;
    }
    clearKeeperAutoPairTimer();
    keeperAutoPairBackoffIndex = 0;
    const generationAtStart = keeperPairGeneration;
    void attemptKeeperAutoPair(keeperAutoPairLoopTimeoutMs).then((paired) => {
      if (
        !paired &&
        !runtimeStopped &&
        keeperAutoPairLoopActive &&
        keeperPairGeneration === generationAtStart &&
        !keeperClient.hasCredentials()
      ) {
        scheduleNextKeeperAutoPairRetry();
      }
    });
  };

  const activityHistory: ActivityEvent[] = [];
  const recordActivity = (event: ActivityEvent): void => {
    activityHistory.unshift(event);
    if (activityHistory.length > MAX_ACTIVITY_HISTORY) {
      activityHistory.length = MAX_ACTIVITY_HISTORY;
    }
  };

  const getRecentActivity = (opts?: { sessionId?: SessionId; limit?: number }): ActivityEvent[] => {
    const limit = Math.max(1, Math.min(MAX_ACTIVITY_HISTORY, opts?.limit ?? 200));
    const filtered = opts?.sessionId
      ? activityHistory.filter((evt) => evt.sessionId === opts.sessionId)
      : activityHistory;
    return filtered.slice(0, limit);
  };

  // Bootstrap tokens (strict `ftk_` / `fown_` cross-plane isolation)
  const localAgentToken = bootstrapPersistedToken({
    envOverride: config.localAgentTokenOverride,
    filePath: path.join(config.fishDir, 'token'),
    prefix: AGENT_TOKEN_PREFIX,
    regex: AGENT_TOKEN_REGEX,
    persist: persistRuntimeFiles,
    fsOptions: options.sensitiveFsOptions,
  });

  const agentTokenStore =
    options.agentTokenStore ??
    new AgentTokenStore({
      preSeededLocalToken: localAgentToken,
      localAgentId: 'local-agent',
      localLabel: 'local-agent',
      localScopes: {
        allowKeeperFill: true,
        allowLanTargets: true,
        allowFileUpload: true,
      },
      localIsAdmin: true,
    });

  let localOwnerToken: string | null = null;
  let ownerTokenStore: OwnerTokenStore;
  if (options.ownerTokenStore) {
    ownerTokenStore = options.ownerTokenStore;
  } else if (config.mtlsOnly) {
    ownerTokenStore = new OwnerTokenStore({ mtlsOnly: true });
  } else {
    localOwnerToken = bootstrapPersistedToken({
      envOverride: config.ownerTokenOverride,
      filePath: path.join(config.fishDir, 'owner-token'),
      prefix: OWNER_TOKEN_PREFIX,
      regex: OWNER_TOKEN_REGEX,
      persist: persistRuntimeFiles,
      fsOptions: options.sensitiveFsOptions,
    });
    ownerTokenStore = new OwnerTokenStore({
      mtlsOnly: false,
      preSeededOwnerToken: localOwnerToken,
      preSeededLabel: 'local-owner',
    });
  }

  const ownerNetMeta = collectOwnerPlaneNetworkMetadata(config);

  // Ensure pure-TS ECDSA P-256 Owner Plane TLS identity
  const ownerTlsIdentity =
    options.ownerTlsIdentity ??
    ensureOwnerTlsIdentity({
      fishDir: config.fishDir,
      ownerTlsCertPath: config.ownerTlsCertPath,
      ownerTlsKeyPath: config.ownerTlsKeyPath,
      nodeId: config.nodeId,
      ownerHost: config.ownerHost,
      extraSanIps: ownerNetMeta.extraSanIps,
      extraSanDns: ownerNetMeta.extraSanDns,
      now,
      sensitiveFsOptions: options.sensitiveFsOptions,
    });

  const activeLockContexts = new Map<
    SessionId,
    { signal: AbortSignal; controlEpoch: number } | null
  >();
  let wsHub!: OwnerWsHub;
  let takeoverManager!: OwnerTakeoverManager;
  let sessionManager!: SessionManager;

  const screencastManager = new ScreencastManager({
    now,
    onFrame: (payload) => {
      wsHub.deliverFrame(payload);
    },
    onPrivacyMaskChange: (signal) => {
      wsHub.broadcastPrivacyMask(signal.sessionId, signal.masked, signal.reason);
    },
  });

  const blockedControlPorts: number[] = [];
  if (config.agentPort > 0) blockedControlPorts.push(config.agentPort);
  if (config.ownerPort > 0) blockedControlPorts.push(config.ownerPort);

  sessionManager = new SessionManager({
    sessionFactory: options.sessionFactory,
    createHeadlessWindow: options.createHeadlessWindow,
    pinStore,
    screencastManager,
    adblockEngine,
    blockedControlPorts,
    blockedControlHosts: [config.agentHost, config.ownerHost],
    trustedLanCidrs: config.trustedLanCidrs,
    quarantineRootDir: options.quarantineRootDir ?? path.join(config.fishDir, 'downloads'),
    maxTotalSessions: options.maxTotalSessions,
    argv: options.argv,
    createRedactorGuard: options.createRedactorGuard,
    now,
    onActivityEvent: (event) => {
      recordActivity(event);
      wsHub.broadcastActivityEvent(event);
    },
    onSessionUpdated: (summary) => {
      wsHub.broadcastSessionUpdated(summary);
    },
    onActiveTabChanged: async (sessionId, tab) => {
      wsHub.clearAgentPointer(sessionId);
      await takeoverManager.onActiveTabChanged(
        sessionId,
        tab.cdp,
        tab.tabRedactor,
        tab.oopifRegistry,
      );
    },
    onPendingTlsApproval: (approval) => {
      wsHub.broadcastTlsPending(approval);
    },
    onTlsResolved: (event) => {
      wsHub.broadcastTlsResolved(event);
    },
    onDialogOpened: (sessionId, dialog) => {
      wsHub.broadcastDialogOpened(sessionId, dialog);
    },
    onDialogClosed: (sessionId, accepted) => {
      wsHub.broadcastDialogClosed(sessionId, accepted);
    },
    onAuth401Pending: (sessionId, auth) => {
      wsHub.broadcastAuth401Pending(sessionId, auth);
    },
    onAuth401Resolved: (sessionId, cancelled) => {
      wsHub.broadcastAuth401Resolved(sessionId, cancelled);
    },
    onCursorChanged: (sessionId, cursor) => {
      wsHub.broadcastTakeoverCursor(sessionId, cursor);
    },
    onFileChooserOpened: (payload) => {
      wsHub.broadcastTakeoverFileChooserOpened(payload);
    },
    onSessionClosed: (sessionId) => {
      activeLockContexts.delete(sessionId);
      agentTokenStore.releaseOwnedSession(sessionId);
      takeoverManager.handleSessionClosed(sessionId);
      wsHub.broadcastSessionClosed(sessionId);
    },
  });

  takeoverManager = new OwnerTakeoverManager({
    sessionManager,
    screencastManager,
    leaseDurationMs: options.takeoverLeaseDurationMs,
    disconnectGraceMs: options.takeoverDisconnectGraceMs,
    onClearClipboardIfTainted: options.onClearClipboardIfTainted,
    now,
    onTakeoverState: (state) => {
      wsHub.broadcastTakeoverState(state);
    },
    onTakeoverRevoked: (targetClientId, payload) => {
      wsHub.sendTakeoverRevoked(targetClientId, payload);
    },
    onSelectOpened: (targetClientId, payload) => {
      wsHub.sendTakeoverSelectOpened(targetClientId, payload);
    },
  });

  const runtimeCapabilities = [
    'stream.binary.v1',
    'stream.tiers.v1',
    'takeover.lease.v1',
    'takeover.select.v1',
    'takeover.file_chooser.v1',
    'adblock.v1',
    'tabs.v1',
    AGENT_POINTER_CAPABILITY,
  ];

  const getNodeInfo = (): OwnerNodeInfo => ({
    nodeId: config.nodeId,
    nodeName: config.nodeName,
    fishVersion,
    protocolMajor: OWNER_PROTOCOL_MAJOR,
    protocolMinor: OWNER_PROTOCOL_MINOR,
    capabilities: [...runtimeCapabilities],
    hostname: os.hostname() || 'fish-node',
    platform: process.platform,
    arch: process.arch,
    keeperStatus: keeperClient.getPairStatus(),
    trustedLanCidrs: [...config.trustedLanCidrs],
    adblock: adblockEngine.getStats(),
    uptimeSec: Math.max(0, (now() - startedAtMs) / 1000),
    activeSessions: sessionManager.getActiveSessionCount(),
    maxSessions: sessionManager.getMaxTotalSessions(),
  });

  wsHub = new OwnerWsHub({
    nodeId: config.nodeId,
    capabilities: runtimeCapabilities,
    sessionManager,
    screencastManager,
    takeoverManager,
    getNodeInfo,
    getRecentActivity: () => getRecentActivity({ limit: 200 }),
    getAdblockTotalBlocked: () => adblockEngine.getStats().totalBlocked,
    helloTimeoutMs: options.helloTimeoutMs,
    metricsIntervalMs: options.metricsIntervalMs,
    pointerContinuousMinIntervalMs: options.pointerContinuousMinIntervalMs,
    pointerCacheTtlMs: options.pointerCacheTtlMs,
    now,
  });

  /**
   * Strict Lock Discipline wrapper: ALL `managed.state` transitions (`working`, `keeper_fill`, `idle`)
   * execute strictly INSIDE `managed.lock.withExclusive` (never before acquiring the lock!).
   */
  const createStateTrackingLock = (managed: ManagedAgentSession): SessionLock => ({
    withExclusive: (fn, opts) =>
      managed.lock.withExclusive(async (signal, controlEpoch) => {
        const wasNeedsHuman = managed.state === 'needs_human';
        const targetState: SessionState = opts?.nonPreemptible ? 'keeper_fill' : 'working';
        managed.state = targetState;
        managed.updatedAt = new Date(now()).toISOString();
        sessionManager.notifySessionUpdated(managed.sessionId);
        try {
          return await fn(signal, controlEpoch);
        } finally {
          if (managed.state === targetState) {
            managed.state =
              wasNeedsHuman && managed.needsHumanReason !== null ? 'needs_human' : 'idle';
            managed.updatedAt = new Date(now()).toISOString();
            sessionManager.notifySessionUpdated(managed.sessionId);
          }
        }
      }, opts),
    acquireHumanTakeover: (opts) => managed.lock.acquireHumanTakeover(opts),
    releaseHumanTakeover: (opts) => managed.lock.releaseHumanTakeover(opts),
    setPaused: (paused) => managed.lock.setPaused(paused),
    isPaused: () => managed.lock.isPaused(),
    isNonPreemptibleActive: () => managed.lock.isNonPreemptibleActive(),
    getControlEpoch: () => managed.lock.getControlEpoch(),
    isHumanControl: () => managed.lock.isHumanControl(),
  });

  /**
   * Pass-through `SessionLock` adapter used inside `withSessionExclusive`:
   * `SessionLockImpl.withExclusive` is strictly non-reentrant, so the outer `invokeTool`
   * boundary acquires `createStateTrackingLock(managed).withExclusive(...)` ONCE and
   * populates `activeLockContexts` for `ManagedTab.driver` and `secretInjector.fillSecret`.
   */
  const createPassThroughLock = (managed: ManagedAgentSession): SessionLock => ({
    withExclusive: async (fn) => {
      const ctx = activeLockContexts.get(managed.sessionId);
      if (!ctx) {
        throw new Error(
          `Internal lock invariant violation: active exclusive lock not held for session '${managed.sessionId}'`,
        );
      }
      return await fn(ctx.signal, ctx.controlEpoch);
    },
    acquireHumanTakeover: (opts) => managed.lock.acquireHumanTakeover(opts),
    releaseHumanTakeover: (opts) => managed.lock.releaseHumanTakeover(opts),
    setPaused: (paused) => managed.lock.setPaused(paused),
    isPaused: () => managed.lock.isPaused(),
    isNonPreemptibleActive: () => managed.lock.isNonPreemptibleActive(),
    getControlEpoch: () => managed.lock.getControlEpoch(),
    isHumanControl: () => managed.lock.isHumanControl(),
  });

  const withSessionExclusive = async <T>(
    managed: ManagedAgentSession,
    fn: (signal: AbortSignal, controlEpoch: number) => Promise<T>,
    opts?: { nonPreemptible?: boolean },
  ): Promise<T> =>
    await createStateTrackingLock(managed).withExclusive(async (signal, controlEpoch) => {
      activeLockContexts.set(managed.sessionId, { signal, controlEpoch });
      try {
        return await fn(signal, controlEpoch);
      } finally {
        activeLockContexts.set(managed.sessionId, null);
      }
    }, opts);

  const getOrCreateTabDriver = (
    managed: ManagedAgentSession,
    tab: ManagedTab,
  ): BrowserActionDriver => {
    if (!tab.driver) {
      tab.driver = new BrowserActionDriver({
        sessionId: managed.sessionId,
        tabId: tab.tabId,
        cdp: tab.cdp,
        redactor: tab.tabRedactor,
        lock: createPassThroughLock(managed),
        snapshotEngine: tab.snapshotEngine,
        initialState: managed.state,
        getViewport: () => ({ ...managed.viewport }),
        now,
        onPointer: (event) => {
          if (
            managed.closed ||
            managed.state === 'human_control' ||
            managed.state === 'paused' ||
            managed.lock.isHumanControl() ||
            managed.lock.isPaused()
          ) {
            return;
          }
          wsHub.broadcastAgentPointer(event);
        },
      });
    }
    return tab.driver;
  };

  const requireAgentAccessibleSession = (sessionId: SessionId): ManagedAgentSession => {
    const managed = sessionManager.getSession(sessionId);
    if (!managed) {
      throw new ControlPlaneToolError('session_not_found', `Session '${sessionId}' not found`);
    }
    if (managed.ownerOnly) {
      throw new ControlPlaneToolError(
        'scope_denied',
        `Session '${sessionId}' is owner-only and inaccessible on the Agent Plane`,
        { httpStatus: 403 },
      );
    }
    return managed;
  };

  const agentBackend: ControlPlaneBackend = {
    async listSessions(_ctx: ToolExecutionContext, includeClosed = false) {
      return sessionManager.listSessions(includeClosed).filter((s) => s.ownerOnly !== true);
    },

    isOwnerOnlySession(sessionId: SessionId): boolean {
      return sessionManager.isOwnerOnlySession(sessionId);
    },

    getSessionSummary(sessionId: SessionId) {
      return sessionManager.getSessionSummary(sessionId);
    },

    async invokeTool<K extends ToolName>(
      toolName: K,
      input: ToolRequestMap[K],
      ctx: ToolExecutionContext,
    ): Promise<ToolResponseMap[K]> {
      try {
        switch (toolName) {
          case 'browser_open': {
            const req = input as ToolRequestMap['browser_open'];
            const managed = await sessionManager.openSession({
              url: req.url,
              label: req.label,
              viewport: req.viewport,
              allowLanTargets: ctx.scopes.allowLanTargets,
              ownerOnly: false,
            });
            getOrCreateTabDriver(managed, sessionManager.getActiveTab(managed));
            return {
              session: sessionManager.toSummary(managed),
            } as ToolResponseMap[K];
          }

          case 'browser_close': {
            const req = input as ToolRequestMap['browser_close'];
            requireAgentAccessibleSession(req.sessionId);
            await sessionManager.closeSession(req.sessionId);
            return {
              sessionId: req.sessionId,
              closed: true,
            } as ToolResponseMap[K];
          }

          case 'browser_list': {
            const req = input as ToolRequestMap['browser_list'];
            return {
              sessions: sessionManager
                .listSessions(req.includeClosed)
                .filter((s) => s.ownerOnly !== true),
            } as ToolResponseMap[K];
          }

          case 'browser_tabs': {
            const req = input as ToolRequestMap['browser_tabs'];
            requireAgentAccessibleSession(req.sessionId);
            const listed = sessionManager.listTabs(req.sessionId);
            const response: BrowserTabsResponse = {
              sessionId: req.sessionId,
              activeTabId: listed.activeTabId,
              tabs: listed.tabs,
            };
            return response as ToolResponseMap[K];
          }

          case 'browser_tab_new': {
            const req = input as ToolRequestMap['browser_tab_new'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
              throw new ControlPlaneToolError(
                'keeper_fill_active',
                `Session '${req.sessionId}' is executing keeper_fill`,
                { httpStatus: 409, retryable: true },
              );
            }
            return (await withSessionExclusive(managed, async (_signal, controlEpoch) => {
              try {
                const opened = await sessionManager.openTab(req.sessionId, {
                  ...(req.url !== undefined ? { url: req.url } : {}),
                  ...(req.activate !== undefined ? { activate: req.activate } : {}),
                });
                const response: BrowserTabNewResponse = {
                  sessionId: req.sessionId,
                  tab: opened.tab,
                  activeTabId: opened.activeTabId,
                  tabs: opened.tabs,
                  ariaEpoch: managed.ariaEpoch,
                  controlEpoch,
                };
                return response;
              } catch (err) {
                const lastBlock =
                  typeof err === 'object' && err !== null && 'lastMainFrameBlockReason' in err
                    ? (err as { lastMainFrameBlockReason?: LastMainFrameBlockReason })
                        .lastMainFrameBlockReason
                    : undefined;
                if (
                  lastBlock &&
                  now() - lastBlock.timestamp <= MAIN_FRAME_BLOCK_CORRELATION_WINDOW_MS &&
                  isBlockedByClientError(err)
                ) {
                  const targetUrl = req.url ?? 'about:blank';
                  if (lastBlock.reason === 'adblock_malware') {
                    throw new ControlPlaneToolError(
                      'adblock_malware_blocked',
                      `Navigation to ${managed.redactor.scrubText(targetUrl)} blocked by Fish malware protection`,
                      {
                        httpStatus: 403,
                        details: { url: managed.redactor.scrubText(targetUrl) },
                      },
                    );
                  }
                  throw new ControlPlaneToolError(
                    'navigation_blocked',
                    `Navigation to ${managed.redactor.scrubText(targetUrl)} blocked by security policy`,
                    {
                      httpStatus: 403,
                      details: { url: managed.redactor.scrubText(targetUrl) },
                    },
                  );
                }
                throw err;
              }
            })) as ToolResponseMap[K];
          }

          case 'browser_tab_switch': {
            const req = input as ToolRequestMap['browser_tab_switch'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
              throw new ControlPlaneToolError(
                'keeper_fill_active',
                `Session '${req.sessionId}' is executing keeper_fill`,
                { httpStatus: 409, retryable: true },
              );
            }
            return (await withSessionExclusive(managed, async (_signal, controlEpoch) => {
              const switched = await sessionManager.activateTab(req.sessionId, req.tabId);
              const response: BrowserTabSwitchResponse = {
                sessionId: req.sessionId,
                tab: switched.tab,
                activeTabId: switched.activeTabId,
                tabs: switched.tabs,
                ariaEpoch: managed.ariaEpoch,
                controlEpoch,
              };
              return response;
            })) as ToolResponseMap[K];
          }

          case 'browser_tab_close': {
            const req = input as ToolRequestMap['browser_tab_close'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
              throw new ControlPlaneToolError(
                'keeper_fill_active',
                `Session '${req.sessionId}' is executing keeper_fill`,
                { httpStatus: 409, retryable: true },
              );
            }
            return (await withSessionExclusive(managed, async (_signal, controlEpoch) => {
              const closed = await sessionManager.closeTab(req.sessionId, req.tabId);
              const response: BrowserTabCloseResponse = {
                sessionId: req.sessionId,
                closedTabId: closed.closedTabId,
                activeTabId: closed.activeTabId,
                tabs: closed.tabs,
                ariaEpoch: managed.ariaEpoch,
                controlEpoch,
              };
              return response;
            })) as ToolResponseMap[K];
          }

          case 'browser_navigate': {
            const req = input as ToolRequestMap['browser_navigate'];
            const managed = requireAgentAccessibleSession(req.sessionId);

            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              tab.lastMainFrameBlockReason = null;

              try {
                const result = await driver.navigate({
                  url: req.url,
                  waitUntil: req.waitUntil,
                  timeoutMs: req.timeoutMs,
                });
                sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
                return {
                  ...result,
                  state: managed.state,
                  needsHumanReason: managed.needsHumanReason,
                  ariaEpoch: managed.ariaEpoch,
                  controlEpoch: managed.lock.getControlEpoch(),
                };
              } catch (err) {
                // Deterministic mapping of mainFrame adblock malware vs security block on ERR_BLOCKED_BY_CLIENT.
                const lastBlock = tab.lastMainFrameBlockReason as LastMainFrameBlockReason | null;
                if (
                  lastBlock &&
                  now() - lastBlock.timestamp <= MAIN_FRAME_BLOCK_CORRELATION_WINDOW_MS &&
                  isBlockedByClientError(err)
                ) {
                  tab.lastMainFrameBlockReason = null;
                  if (lastBlock.reason === 'adblock_malware') {
                    throw new ControlPlaneToolError(
                      'adblock_malware_blocked',
                      `Navigation to ${managed.redactor.scrubText(req.url)} blocked by Fish malware protection`,
                      {
                        httpStatus: 403,
                        details: { url: managed.redactor.scrubText(req.url) },
                      },
                    );
                  }
                  throw new ControlPlaneToolError(
                    'navigation_blocked',
                    `Navigation to ${managed.redactor.scrubText(req.url)} blocked by security policy`,
                    {
                      httpStatus: 403,
                      details: { url: managed.redactor.scrubText(req.url) },
                    },
                  );
                }

                if (
                  managed.state === 'needs_human' &&
                  (managed.needsHumanReason === 'tls_pin' ||
                    managed.needsHumanReason === 'auth_401')
                ) {
                  const response: BrowserNavigateResponse = {
                    sessionId: req.sessionId,
                    url: managed.redactor.scrubText(req.url),
                    title: '',
                    status: null,
                    state: 'needs_human',
                    needsHumanReason: managed.needsHumanReason,
                    ariaEpoch: managed.ariaEpoch,
                    controlEpoch: managed.lock.getControlEpoch(),
                  };
                  return response;
                }
                throw err;
              }
            })) as ToolResponseMap[K];
          }

          case 'browser_snapshot': {
            const req = input as ToolRequestMap['browser_snapshot'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const result = await driver.snapshot({
                mode: req.interactiveOnly ? 'interactive' : 'full',
                interactiveOnly: req.interactiveOnly,
                maxChars: req.maxChars,
                includeIframes: req.includeIframes,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return {
                sessionId: result.sessionId,
                url: result.url,
                title: result.title,
                ariaEpoch: managed.ariaEpoch,
                controlEpoch: result.controlEpoch,
                secretTainted: result.secretTainted,
                truncated: result.truncated,
                yaml: result.yaml,
              };
            })) as ToolResponseMap[K];
          }

          case 'browser_click': {
            const req = input as ToolRequestMap['browser_click'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const delta = await driver.click({
                ref: req.ref,
                epoch: req.epoch,
                button: req.button,
                clickCount: req.clickCount,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return delta;
            })) as ToolResponseMap[K];
          }

          case 'browser_type': {
            const req = input as ToolRequestMap['browser_type'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const delta = await driver.type({
                ref: req.ref,
                text: req.text,
                epoch: req.epoch,
                clear: req.clear,
                submit: req.submit,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return delta;
            })) as ToolResponseMap[K];
          }

          case 'browser_select': {
            const req = input as ToolRequestMap['browser_select'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const delta = await driver.select({
                ref: req.ref,
                values: req.values,
                epoch: req.epoch,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return delta;
            })) as ToolResponseMap[K];
          }

          case 'browser_press': {
            const req = input as ToolRequestMap['browser_press'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const delta = await driver.press({
                key: req.key,
                ref: req.ref,
                epoch: req.epoch,
                modifiers: req.modifiers,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return delta;
            })) as ToolResponseMap[K];
          }

          case 'browser_scroll': {
            const req = input as ToolRequestMap['browser_scroll'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const delta = await driver.scroll({
                direction: req.direction,
                amount: req.amount,
                ref: req.ref,
                epoch: req.epoch,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return delta;
            })) as ToolResponseMap[K];
          }

          case 'browser_wait': {
            const req = input as ToolRequestMap['browser_wait'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              return await driver.wait({
                condition: req.condition,
                timeoutMs: req.timeoutMs,
              });
            })) as ToolResponseMap[K];
          }

          case 'browser_screenshot': {
            const req = input as ToolRequestMap['browser_screenshot'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              return await driver.screenshot({
                fullPage: req.fullPage,
                annotated: req.annotated,
                format: req.format,
                quality: req.quality,
              });
            })) as ToolResponseMap[K];
          }

          case 'browser_evaluate': {
            const req = input as ToolRequestMap['browser_evaluate'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              return await driver.evaluate({
                expression: req.expression,
                awaitPromise: req.awaitPromise,
              });
            })) as ToolResponseMap[K];
          }

          case 'browser_fill_secret': {
            const req = input as ToolRequestMap['browser_fill_secret'];
            const managed = requireAgentAccessibleSession(req.sessionId);

            // Lazy on-demand Keeper auto-pair BEFORE entering non-preemptible lock.
            let attemptedAutoPair = false;
            if (!keeperClient.hasCredentials()) {
              attemptedAutoPair = true;
              await attemptKeeperAutoPair();
            }

            // Single-retry recovery for broken pipe / stale RAM credentials after a Keeper restart.
            const recoveringConsumer: SecretRedeemer = {
              redeem: async (redeemParams) => {
                const epochBeforeRedeem = keeperCredentialEpoch;
                try {
                  return await keeperClient.redeem(redeemParams);
                } catch (err) {
                  const isRecoverable =
                    err instanceof KeeperConsumerError &&
                    (err.code === 'unpaired' ||
                      err.code === 'pipe_unreachable' ||
                      err.code === 'unauthorized');
                  if (!isRecoverable || attemptedAutoPair || runtimeStopped) {
                    throw err;
                  }
                  attemptedAutoPair = true;

                  if (keeperCredentialEpoch !== epochBeforeRedeem && keeperClient.hasCredentials()) {
                    return await keeperClient.redeem(redeemParams);
                  }

                  const generationBeforeRepair = keeperPairGeneration;
                  if (keeperCredentialEpoch === epochBeforeRedeem && keeperClient.hasCredentials()) {
                    keeperClient.clearCredentials();
                  }

                  const repaired = await attemptKeeperAutoPair();
                  if (!repaired || !keeperClient.hasCredentials()) {
                    if (
                      !runtimeStopped &&
                      keeperAutoPairLoopActive &&
                      keeperPairGeneration === generationBeforeRepair &&
                      !keeperClient.hasCredentials()
                    ) {
                      scheduleNextKeeperAutoPairRetry();
                    }
                    throw err;
                  }

                  return await keeperClient.redeem(redeemParams);
                }
              },
            };

            // Acquire non-preemptible lock ONCE at the outer boundary, resolve activeTab + refs INSIDE,
            // and pass the pass-through SessionLock adapter into fillSecret (zero self-deadlock!).
            const fillOutcome = await withSessionExclusive(
              managed,
              async (signal, controlEpoch) => {
                const tab = sessionManager.getActiveTab(managed);
                const targetEntry = tab.snapshotEngine.resolveRef(req.ref, req.epoch);
                const submitEntry = req.submitRef
                  ? tab.snapshotEngine.resolveRef(req.submitRef, req.epoch)
                  : undefined;

                // Best-effort zero-leak geometry capture helper (never reads values, text, or labels).
                const captureEntryBox = async (
                  entry: typeof targetEntry,
                ): Promise<ElementViewportBox | null> => {
                  try {
                    return await resolveElementViewportBox(tab.cdp, tab.snapshotEngine, entry);
                  } catch {
                    return null;
                  }
                };
                const capturedBoxes: {
                  target: ElementViewportBox | null;
                  submit: ElementViewportBox | null;
                } = {
                  target: null,
                  submit: null,
                };

                const wc = tab.window.webContents;
                const isSubframeTarget =
                  targetEntry.ref.startsWith('@f') || Boolean(targetEntry.cdpSessionId);

                const filled = await secretInjector.fillSecret({
                  cdp: tab.cdp,
                  redactor: tab.tabRedactor,
                  lock: createPassThroughLock(managed),
                  consumer: recoveringConsumer,
                  target: {
                    ref: targetEntry.ref,
                    backendNodeId: targetEntry.backendNodeId,
                    frameId: targetEntry.frameId,
                    cdpSessionId: targetEntry.cdpSessionId,
                  },
                  secretRef: req.secretRef,
                  clear: req.clear,
                  submitRef: submitEntry
                    ? {
                        ref: submitEntry.ref,
                        backendNodeId: submitEntry.backendNodeId,
                        frameId: submitEntry.frameId,
                        cdpSessionId: submitEntry.cdpSessionId,
                      }
                    : undefined,
                  expectedField: req.expectedField,
                  screencast: {
                    pause: () => screencastManager.setKeeperFillActive(req.sessionId, true),
                    resume: async () => {
                      await screencastManager.setKeeperFillActive(req.sessionId, false);
                      // Capture post-focus, pre-submit geometry after DOM.focus scrolled target into view
                      // and before optional submitRef click can trigger navigation.
                      capturedBoxes.target = await captureEntryBox(targetEntry);
                      if (submitEntry) {
                        capturedBoxes.submit = await captureEntryBox(submitEntry);
                      }
                    },
                  },
                  insertUserCss:
                    isSubframeTarget || !wc.insertCSS
                      ? undefined
                      : async (css: string) => {
                          if (!wc.isDestroyed()) {
                            await wc.insertCSS!(css, { cssOrigin: 'user' });
                          }
                        },
                });

                const nextAriaEpoch = sessionManager.bumpAriaEpoch(req.sessionId);
                sessionManager.emitSessionActivity(
                  req.sessionId,
                  'keeper_fill',
                  `Filled Keeper ${filled.field} credential on ${filled.origin}`,
                  {
                    field: filled.field,
                    origin: filled.origin,
                    submitted: filled.submitted,
                    secretTainted: filled.tabTainted,
                    tabId: tab.tabId,
                  },
                );

                const pointerEvents: AgentPointerPayload[] = [];
                if (!signal.aborted) {
                  const vp = { ...managed.viewport };
                  const targetBox = capturedBoxes.target;
                  if (targetBox) {
                    const fillPtr = normalizeAgentPointer({
                      sessionId: req.sessionId,
                      tabId: tab.tabId,
                      action: 'fill_secret',
                      x: targetBox.cx,
                      y: targetBox.cy,
                      viewportWidth: vp.width,
                      viewportHeight: vp.height,
                      box: {
                        x: targetBox.x,
                        y: targetBox.y,
                        width: targetBox.width,
                        height: targetBox.height,
                      },
                      ts: now(),
                    });
                    if (fillPtr) {
                      pointerEvents.push(fillPtr);
                    }
                  }
                  const submitBox = capturedBoxes.submit;
                  if (filled.submitted && submitBox) {
                    const submitPtr = normalizeAgentPointer({
                      sessionId: req.sessionId,
                      tabId: tab.tabId,
                      action: 'click',
                      x: submitBox.cx,
                      y: submitBox.cy,
                      viewportWidth: vp.width,
                      viewportHeight: vp.height,
                      box: {
                        x: submitBox.x,
                        y: submitBox.y,
                        width: submitBox.width,
                        height: submitBox.height,
                      },
                      ts: now(),
                    });
                    if (submitPtr) {
                      pointerEvents.push(submitPtr);
                    }
                  }
                }

                const response: BrowserFillSecretResponse = {
                  sessionId: req.sessionId,
                  filled: true,
                  submitted: filled.submitted,
                  field: filled.field,
                  origin: filled.origin,
                  secretTainted: true,
                  url: wc.isDestroyed() ? '' : managed.redactor.scrubText(wc.getURL()),
                  title: wc.isDestroyed() ? '' : managed.redactor.scrubText(wc.getTitle()),
                  ariaEpoch: nextAriaEpoch,
                  controlEpoch,
                };
                return { response, pointerEvents, aborted: signal.aborted };
              },
              { nonPreemptible: true },
            );

            // Emit strictly non-secret pointer events immediately AFTER non-preemptible keeper_fill
            // lock & privacy.mask have cleared cleanly.
            if (!fillOutcome.aborted && !managed.closed) {
              for (const ptr of fillOutcome.pointerEvents) {
                wsHub.broadcastAgentPointer(ptr);
              }
            }
            return fillOutcome.response as ToolResponseMap[K];
          }

          case 'browser_ask_human': {
            const req = input as ToolRequestMap['browser_ask_human'];
            const managed = requireAgentAccessibleSession(req.sessionId);

            if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
              throw new ControlPlaneToolError(
                'keeper_fill_active',
                `Session '${req.sessionId}' is executing keeper_fill`,
                { httpStatus: 409, retryable: true },
              );
            }
            if (managed.lock.isHumanControl() || managed.state === 'human_control') {
              throw new ControlPlaneToolError(
                'human_control_active',
                `Session '${req.sessionId}' is under human control`,
                { httpStatus: 409, retryable: true },
              );
            }
            if (managed.lock.isPaused() || managed.state === 'paused') {
              throw new ControlPlaneToolError(
                'session_paused',
                `Session '${req.sessionId}' is paused by owner`,
                { httpStatus: 409, retryable: true },
              );
            }

            // Transition to needs_human strictly inside exclusive lock so it queues behind any active working tool.
            await managed.lock.withExclusive(async () => {
              managed.state = 'needs_human';
              managed.needsHumanReason = req.reason;
              managed.needsHumanMessage = managed.redactor.scrubText(req.message);
              managed.updatedAt = new Date(now()).toISOString();
              sessionManager.notifySessionUpdated(req.sessionId);
              sessionManager.emitSessionActivity(
                req.sessionId,
                'needs_human',
                managed.needsHumanMessage,
                { reason: req.reason },
              );
            });

            const resolution = await new Promise<HumanWaiterResolution>((resolve) => {
              let done = false;
              const finish = (res: HumanWaiterResolution) => {
                if (!done) {
                  done = true;
                  clearTimeout(timer);
                  resolve(res);
                }
              };

              const timer = setTimeout(() => {
                if (!done) {
                  done = true;
                  sessionManager.unregisterHumanWaiter(req.sessionId, finish);
                  if (managed.state === 'needs_human') {
                    managed.state = 'idle';
                    managed.needsHumanReason = null;
                    managed.needsHumanMessage = null;
                    managed.updatedAt = new Date(now()).toISOString();
                    sessionManager.notifySessionUpdated(req.sessionId);
                  }
                  resolve({ resolved: false, humanNote: null });
                }
              }, req.timeoutMs);

              sessionManager.registerHumanWaiter(req.sessionId, finish);
            });

            const current = sessionManager.getSession(req.sessionId);
            const wc = current?.window.webContents;
            const response: BrowserAskHumanResponse = {
              sessionId: req.sessionId,
              resolved: resolution.resolved,
              state: current?.state ?? 'closed',
              humanNote: resolution.humanNote,
              url:
                current && wc && !wc.isDestroyed()
                  ? current.redactor.scrubText(wc.getURL())
                  : '',
              title:
                current && wc && !wc.isDestroyed()
                  ? current.redactor.scrubText(wc.getTitle())
                  : '',
              ariaEpoch: current?.ariaEpoch ?? managed.ariaEpoch,
              controlEpoch: current?.lock.getControlEpoch() ?? managed.lock.getControlEpoch(),
            };
            return response as ToolResponseMap[K];
          }

          case 'browser_handle_dialog': {
            const req = input as ToolRequestMap['browser_handle_dialog'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            const handled = await managed.lock.withExclusive(async () =>
              sessionManager.handleDialog(req.sessionId, req.accept, req.promptText),
            );
            return {
              sessionId: req.sessionId,
              handled: handled.handled,
              dialogType: handled.dialogType,
              message: handled.message,
              ariaEpoch: managed.ariaEpoch,
              controlEpoch: managed.lock.getControlEpoch(),
            } as ToolResponseMap[K];
          }

          case 'browser_upload_file': {
            const req = input as ToolRequestMap['browser_upload_file'];
            const managed = requireAgentAccessibleSession(req.sessionId);
            return (await withSessionExclusive(managed, async () => {
              const tab = sessionManager.getActiveTab(managed);
              const driver = getOrCreateTabDriver(managed, tab);
              const res = await driver.uploadFile({
                ref: req.ref,
                filePaths: req.filePaths,
                epoch: req.epoch,
              });
              sessionManager.syncAriaEpochFromSnapshotEngine(managed.sessionId);
              return res;
            })) as ToolResponseMap[K];
          }

          default:
            throw new ControlPlaneToolError('invalid_input', `Unsupported tool: ${String(toolName)}`);
        }
      } catch (err) {
        throw mapToolError(err);
      }
    },
  };

  /**
   * Executes a mutating Owner HTTP tab/navigation operation with strict lock gating:
   * - Rejects `409 keeper_fill_active` and `409 human_control_active`.
   * - When `!isPaused()`, runs via raw `managed.lock.withExclusive` (preserving `needs_human` state);
   *   if `SessionLockError('session_paused')` races while `!isHumanControl() && !isNonPreemptibleActive()`,
   *   falls back cleanly so paused Owner operations never spuriously fail.
   */
  const runOwnerMutatingSessionOp = async <T>(
    sessionId: SessionId,
    fn: (managed: ManagedAgentSession) => Promise<T>,
  ): Promise<T> => {
    const managed = sessionManager.getSession(sessionId);
    if (!managed) {
      const existingSummary = sessionManager.getSessionSummary(sessionId);
      if (existingSummary?.state === 'closed') {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }

    if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
      throw new OwnerPlaneError(
        'keeper_fill_active',
        `Cannot mutate session '${sessionId}' while keeper_fill is active`,
        { retryable: true },
      );
    }
    if (managed.lock.isHumanControl() || managed.state === 'human_control') {
      throw new OwnerPlaneError(
        'human_control_active',
        `Cannot mutate session '${sessionId}' over HTTP while human control is active`,
        { retryable: true },
      );
    }

    if (managed.lock.isPaused()) {
      return await fn(managed);
    }

    try {
      return await managed.lock.withExclusive(async () => await fn(managed));
    } catch (err) {
      if (
        err instanceof SessionLockError &&
        err.code === 'session_paused' &&
        !managed.lock.isHumanControl() &&
        !managed.lock.isNonPreemptibleActive()
      ) {
        return await fn(managed);
      }
      throw err;
    }
  };

  const ownerBackend: OwnerPlaneBackend = {
    getInfo() {
      return getNodeInfo();
    },

    listSessions(includeClosed) {
      return sessionManager.listSessions(includeClosed);
    },

    async createSession(input) {
      const ownerOnly = input.shareWithAgents === true ? false : input.ownerOnly !== false;
      const managed = await sessionManager.openSession({
        url: input.url,
        label: input.label,
        viewport: input.viewport,
        allowLanTargets: true,
        ownerOnly,
      });
      if (ownerOnly) {
        agentTokenStore.markOwnerOnlySession(managed.sessionId, true);
      }
      return sessionManager.toSummary(managed);
    },

    async closeSession(sessionId) {
      const existed = await sessionManager.closeSession(sessionId);
      if (!existed) {
        throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
      }
      return { sessionId, closed: true };
    },

    async pauseSession(sessionId, reason) {
      return await sessionManager.pauseSession(sessionId, reason);
    },

    async resumeSession(sessionId) {
      return await sessionManager.resumeSession(sessionId);
    },

    listTabs(sessionId) {
      return sessionManager.listTabs(sessionId);
    },

    async openTab(sessionId, input) {
      return await runOwnerMutatingSessionOp(sessionId, async (managed) => {
        try {
          return await sessionManager.openTab(sessionId, {
            url: input.url,
            activate: input.activate,
          });
        } catch (err) {
          const lastBlock =
            typeof err === 'object' && err !== null && 'lastMainFrameBlockReason' in err
              ? (err as { lastMainFrameBlockReason?: LastMainFrameBlockReason })
                  .lastMainFrameBlockReason
              : undefined;
          if (
            lastBlock &&
            now() - lastBlock.timestamp <= MAIN_FRAME_BLOCK_CORRELATION_WINDOW_MS &&
            isBlockedByClientError(err)
          ) {
            throw new OwnerPlaneError(
              'forbidden',
              `Navigation to ${managed.redactor.scrubText(input.url)} blocked by ${
                lastBlock.reason === 'adblock_malware' ? 'malware protection' : 'security policy'
              }`,
              { details: { reason: lastBlock.reason } },
            );
          }
          throw err;
        }
      });
    },

    async activateTab(sessionId, tabId) {
      return await runOwnerMutatingSessionOp(
        sessionId,
        async () => await sessionManager.activateTab(sessionId, tabId),
      );
    },

    async closeTab(sessionId, tabId) {
      return await runOwnerMutatingSessionOp(
        sessionId,
        async () => await sessionManager.closeTab(sessionId, tabId),
      );
    },

    async navigateSession(sessionId, input) {
      return await runOwnerMutatingSessionOp(
        sessionId,
        async () => await sessionManager.navigateActiveTab(sessionId, input),
      );
    },

    listTlsPins() {
      return pinStore.listPins();
    },

    listPendingTlsApprovals() {
      return pinStore.listPendingApprovals();
    },

    async decideTlsApproval(decision) {
      return await sessionManager.decideTlsApproval(decision);
    },

    async revokeTlsPin(origin) {
      const revoked = await pinStore.revokePin(origin);
      return { origin, revoked };
    },

    listActivity({ sessionId, limit }) {
      return getRecentActivity({ sessionId, limit });
    },

    async autoPairKeeper() {
      await attemptKeeperAutoPair();
      return keeperClient.getPairStatus();
    },

    clearKeeper() {
      keeperPairGeneration += 1;
      stopKeeperAutoPairLoop();
      keeperClient.clearCredentials();
      return keeperClient.getPairStatus();
    },

    getAdblockStats() {
      return adblockEngine.getStats();
    },

    updateAdblockPolicy(update) {
      adblockEngine.updatePolicy(update);
      return adblockEngine.getStats();
    },
  };

  const agentServer = createAgentPlaneServer({
    host: config.agentHost,
    port: config.agentPort,
    version: fishVersion,
    tokenStore: agentTokenStore,
    backend: agentBackend,
  });

  const ownerServer = createOwnerPlaneServer({
    host: config.ownerHost,
    port: config.ownerPort,
    tls: {
      cert: ownerTlsIdentity.certPem,
      key: ownerTlsIdentity.keyPem,
      ...(config.ownerClientCaCertPath ? { clientCaCertPath: config.ownerClientCaCertPath } : {}),
      ...(config.ownerClientAllowedFingerprints
        ? { allowedClientFingerprints: config.ownerClientAllowedFingerprints }
        : {}),
      ...(config.ownerClientAllowedSubjects
        ? { allowedClientSubjects: config.ownerClientAllowedSubjects }
        : {}),
    },
    ownerTokenStore,
    agentTokenStore,
    backend: ownerBackend,
    allowedHosts: ownerNetMeta.allowedHosts,
    ownerAllowedCidrs: config.ownerAllowedCidrs,
    maxOwnerWsConnections: options.maxOwnerWsConnections,
    onOwnerWebSocket: (ws, auth) => {
      wsHub.handleConnection(ws, auth);
    },
  });

  let startedOwnerUrl: string | null = null;
  let runtimeJsonPath: string | null = null;
  let adblockAutoRefreshTimer: ReturnType<typeof setInterval> | null = null;

  const resolveDiscoveryOwnerUrl = (): string => {
    const ownerAddr = ownerServer.address();
    const effectivePort = ownerAddr?.port ?? config.ownerPort;
    const announceHost = config.discovery?.announceHost?.trim();
    if (announceHost && !isWildcardHost(announceHost)) {
      return `https://${formatHostForUrl(announceHost)}:${effectivePort}`;
    }
    if (isWildcardHost(config.ownerHost) || (ownerAddr && isWildcardHost(ownerAddr.host))) {
      const parsedCidrs = config.ownerAllowedCidrs
        .map((raw) => parseCidr(raw))
        .filter((c): c is NonNullable<typeof c> => c !== null);
      const matchedIp = ownerNetMeta.nonInternalIps.find((ip) =>
        parsedCidrs.some((cidr) => isIpInCidr(ip, cidr)),
      );
      const chosenHost = matchedIp ?? ownerNetMeta.nonInternalIps[0] ?? '127.0.0.1';
      return `https://${formatHostForUrl(chosenHost)}:${effectivePort}`;
    }
    return startedOwnerUrl ?? `https://${formatHostForUrl(config.ownerHost)}:${effectivePort}`;
  };

  const discoveryAnnouncer =
    config.discovery?.enabled === true && config.discovery.registryUrl
      ? new DiscoveryAnnouncer({
          config: config.discovery,
          getPayload: () => ({
            nodeId: config.nodeId,
            nodeName: config.nodeName,
            ownerUrl: resolveDiscoveryOwnerUrl(),
            certSha256: ownerTlsIdentity.certSha256,
            fishVersion,
            protocolMajor: OWNER_PROTOCOL_MAJOR,
            protocolMinor: OWNER_PROTOCOL_MINOR,
            capabilities: [...runtimeCapabilities],
            hostname: os.hostname() || 'fish-node',
            platform: process.platform,
            arch: process.arch,
            activeSessions: sessionManager.getActiveSessionCount(),
            maxSessions: sessionManager.getMaxTotalSessions(),
            timestamp: new Date(now()).toISOString(),
          }),
        })
      : null;

  return {
    config,
    adblockEngine,
    adblockRefresher,
    pinStore,
    screencastManager,
    sessionManager,
    takeoverManager,
    wsHub,
    agentTokenStore,
    ownerTokenStore,
    agentServer,
    ownerServer,
    keeperClient,
    ownerTlsIdentity,
    discoveryAnnouncer,
    agentBackend,
    ownerBackend,

    getNodeInfo,
    getRecentActivity,
    attemptKeeperAutoPair,
    startKeeperAutoPairLoop,
    stopKeeperAutoPairLoop,

    async start(): Promise<StartedFishRuntime> {
      const agentAddress = await agentServer.start();
      const ownerAddress = await ownerServer.start();
      startedOwnerUrl = ownerAddress.url;

      const runtimeOwnerUrl =
        isWildcardHost(config.ownerHost) || isWildcardHost(ownerAddress.host)
          ? `https://127.0.0.1:${ownerAddress.port}`
          : ownerAddress.url;

      if (persistRuntimeFiles) {
        runtimeJsonPath = path.join(config.fishDir, 'runtime.json');
        const metadata: FishRuntimeFileMetadata = {
          nodeId: config.nodeId,
          nodeName: config.nodeName,
          ownerUrl: runtimeOwnerUrl,
          certSha256: ownerTlsIdentity.certSha256,
          pid: process.pid,
          startedAt: new Date(now()).toISOString(),
        };
        writeSensitiveFileSync(
          runtimeJsonPath,
          `${JSON.stringify(metadata, null, 2)}\n`,
          options.sensitiveFsOptions,
        );
      }

      if (config.adblock.autoRefresh === true && adblockAutoRefreshTimer === null) {
        const intervalMs =
          options.adblockAutoRefreshIntervalMs ?? DEFAULT_ADBLOCK_AUTO_REFRESH_INTERVAL_MS;
        if (intervalMs > 0) {
          adblockAutoRefreshTimer = setInterval(() => {
            if (!adblockRefresher.isRefreshing()) {
              void adblockRefresher.refresh().catch(() => undefined);
            }
          }, intervalMs);
          adblockAutoRefreshTimer.unref?.();
        }
      }

      discoveryAnnouncer?.start();

      return {
        agentAddress,
        ownerAddress,
        certSha256: ownerTlsIdentity.certSha256,
        localAgentToken,
        localOwnerToken,
        runtimeJsonPath,
      };
    },

    async stop(): Promise<void> {
      runtimeStopped = true;
      keeperPairGeneration += 1;
      stopKeeperAutoPairLoop();
      if (adblockAutoRefreshTimer !== null) {
        clearInterval(adblockAutoRefreshTimer);
        adblockAutoRefreshTimer = null;
      }
      discoveryAnnouncer?.stop();
      wsHub.dispose();
      takeoverManager.dispose();
      screencastManager.dispose();

      await Promise.allSettled([
        agentServer.stop().catch(() => undefined),
        ownerServer.stop().catch(() => undefined),
      ]);

      await sessionManager.closeAllSessions();
      sessionManager.dispose();
      activeLockContexts.clear();

      keeperClient.dispose();

      if (runtimeJsonPath) {
        try {
          fs.unlinkSync(runtimeJsonPath);
        } catch {
          // Ignore if already removed.
        }
        runtimeJsonPath = null;
      }
    },
  };
}
