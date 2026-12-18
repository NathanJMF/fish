import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FiltersEngine, Request } from '@ghostery/adblocker';
import {
  AdblockPolicySchema,
  AdblockPolicyUpdateSchema,
  type AdblockCategory,
  type AdblockEngineStatus,
  type AdblockPolicy,
  type AdblockPolicyUpdate,
  type AdblockStats,
} from '@fish/protocol';
import { extractHostname, extractScheme, matchesAnyDomainRule } from './domains.js';
import { readFileSecureIfValid } from './file-security.js';
import { isMainFrameResourceType, mapElectronResourceType } from './resource-types.js';
import {
  ADBLOCK_ENGINE_PARSE_CONFIG,
  FALLBACK_AD_RULES,
  FALLBACK_MALWARE_RULES,
  MAX_LIST_DOWNLOAD_BYTES,
  getEngineNetworkRuleCount,
  verifyEngineCanaries,
} from './sources.js';

export const MALWARE_SNAPSHOT_FILENAME = 'malware-engine.bin';
export const ADS_SNAPSHOT_FILENAME = 'ads-engine.bin';

const NETWORK_SCHEMES = new Set(['http', 'https', 'ws', 'wss']);

const STRICT_POLICY_UPDATE_SCHEMA = AdblockPolicyUpdateSchema.strict();

export interface AdblockEvaluateRequestInput {
  readonly url: string;
  readonly sourceUrl?: string;
  readonly resourceType: string;
  readonly isVerifiedLan?: boolean;
}

export type AdblockDecisionReason =
  | 'disabled'
  | 'verified_lan_bypass'
  | 'malware_allowlist'
  | 'ads_bypass_domain'
  | 'main_frame_ads_skipped'
  | 'malware_blocked'
  | 'ads_blocked'
  | 'allowed';

export interface AdblockDecision {
  readonly blocked: boolean;
  readonly category?: AdblockCategory;
  readonly filter?: string;
  readonly reason?: AdblockDecisionReason;
}

export interface FishAdblockEngineOptions {
  readonly policy?: Partial<AdblockPolicy>;
  readonly bundledAssetsDir?: string;
  readonly cacheDir?: string;
  readonly useCache?: boolean;
  readonly malwareSnapshot?: Uint8Array;
  readonly adsSnapshot?: Uint8Array;
}

export interface EngineSwapPayload {
  readonly malwareBuffer?: Uint8Array;
  readonly adsBuffer?: Uint8Array;
  readonly malwareRuleCount?: number;
  readonly adsRuleCount?: number;
  readonly refreshedAt?: string;
}

/**
 * Returns the default user-scoped adblock snapshot cache directory (`~/.fish/adblock-cache`).
 */
export function getDefaultAdblockCacheDir(): string {
  return path.join(os.homedir(), '.fish', 'adblock-cache');
}

/**
 * Resolves the bundled pre-serialized `.bin` assets directory across both compiled `dist/`
 * and direct `src/` test execution.
 */
export function resolveBundledAssetsDir(): string {
  const candidates = [
    fileURLToPath(new URL('./assets', import.meta.url)),
    fileURLToPath(new URL('../assets', import.meta.url)),
    fileURLToPath(new URL('../dist/assets', import.meta.url)),
  ];

  for (const candidate of candidates) {
    if (
      fs.existsSync(path.join(candidate, MALWARE_SNAPSHOT_FILENAME)) &&
      fs.existsSync(path.join(candidate, ADS_SNAPSHOT_FILENAME))
    ) {
      return candidate;
    }
  }

  return candidates[0] ?? path.resolve('assets');
}

function normalizeDomainList(domains: readonly string[]): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const domain of domains) {
    const lower = domain.trim().toLowerCase();
    if (lower && !seen.has(lower)) {
      seen.add(lower);
      normalized.push(lower);
    }
  }
  return normalized;
}

interface LoadedEngineSlot {
  readonly engine: FiltersEngine;
  readonly ruleCount: number;
  readonly degraded: boolean;
  readonly fromCacheMtimeMs: number | null;
}

/**
 * Dual pre-serialized `@ghostery/adblocker` network matcher for `Fish`.
 *
 * Designed to be instantiated once at daemon startup and shared read-only across all
 * browser sessions in the unified single-dispatcher `onBeforeRequest` pipeline:
 *
 * - Stage 3a (`malware-engine.bin`): evaluated on ALL requests (`mainFrame` + every
 *   subresource + `webSocket` + popups). ONLY bypassed by explicit config/Owner-only
 *   `allowMalwareDomains` — NEVER by `bypassDomains`.
 * - Stage 3b (`ads-engine.bin`): evaluated ONLY on non-`mainFrame` requests and popups,
 *   and respects exact / leading-dot `bypassDomains`.
 */
export class FishAdblockEngine {
  private malwareEngine: FiltersEngine;
  private adsEngine: FiltersEngine;
  private malwareRuleCount: number;
  private adsRuleCount: number;
  private policy: AdblockPolicy;
  private status: AdblockEngineStatus;
  private degraded: boolean;
  private totalBlocked = 0;
  private malwareBlocked = 0;
  private adsBlocked = 0;
  private lastRefreshedAt: string | null = null;
  private readonly cacheDir: string;

  constructor(options: FishAdblockEngineOptions = {}) {
    const parsedPolicy = AdblockPolicySchema.parse(options.policy ?? {});
    this.policy = {
      enabled: parsedPolicy.enabled,
      bypassDomains: normalizeDomainList(parsedPolicy.bypassDomains),
      allowMalwareDomains: normalizeDomainList(parsedPolicy.allowMalwareDomains),
      autoRefresh: parsedPolicy.autoRefresh,
    };

    this.cacheDir = options.cacheDir ?? getDefaultAdblockCacheDir();
    const useCache = options.useCache !== false;
    const assetsDir = options.bundledAssetsDir ?? resolveBundledAssetsDir();

    const malwareSlot = this.loadInitialEngine(
      'malware',
      options.malwareSnapshot,
      path.join(assetsDir, MALWARE_SNAPSHOT_FILENAME),
      useCache ? path.join(this.cacheDir, MALWARE_SNAPSHOT_FILENAME) : null,
    );

    const adsSlot = this.loadInitialEngine(
      'ads',
      options.adsSnapshot,
      path.join(assetsDir, ADS_SNAPSHOT_FILENAME),
      useCache ? path.join(this.cacheDir, ADS_SNAPSHOT_FILENAME) : null,
    );

    this.malwareEngine = malwareSlot.engine;
    this.adsEngine = adsSlot.engine;
    this.malwareRuleCount = malwareSlot.ruleCount;
    this.adsRuleCount = adsSlot.ruleCount;
    this.degraded = malwareSlot.degraded || adsSlot.degraded;

    const latestCacheMtime = Math.max(
      malwareSlot.fromCacheMtimeMs ?? 0,
      adsSlot.fromCacheMtimeMs ?? 0,
    );
    if (latestCacheMtime > 0) {
      this.lastRefreshedAt = new Date(latestCacheMtime).toISOString();
    }

    this.status = this.computeBaseStatus();
  }

  private computeBaseStatus(): AdblockEngineStatus {
    if (!this.policy.enabled) {
      return 'disabled';
    }
    if (this.degraded) {
      return 'degraded';
    }
    return 'ready';
  }

  private loadInitialEngine(
    category: AdblockCategory,
    injectedSnapshot: Uint8Array | undefined,
    bundledPath: string,
    cachePath: string | null,
  ): LoadedEngineSlot {
    if (injectedSnapshot !== undefined) {
      const engine = FiltersEngine.deserialize(injectedSnapshot);
      return {
        engine,
        ruleCount: getEngineNetworkRuleCount(engine),
        degraded: false,
        fromCacheMtimeMs: null,
      };
    }

    // Prefer cache override ONLY if it passes secure read, is newer than bundled,
    // deserializes cleanly, and passes canary check.
    if (cachePath !== null) {
      const cached = readFileSecureIfValid(cachePath, MAX_LIST_DOWNLOAD_BYTES * 2);
      if (cached !== null) {
        let bundledMtimeMs = 0;
        try {
          const stat = fs.statSync(bundledPath);
          if (stat.isFile() && stat.size > 0) {
            bundledMtimeMs = stat.mtimeMs;
          }
        } catch {
          bundledMtimeMs = 0;
        }

        if (bundledMtimeMs === 0 || cached.mtimeMs > bundledMtimeMs) {
          try {
            const engine = FiltersEngine.deserialize(cached.data);
            const canary = verifyEngineCanaries(engine, category);
            if (canary.ok) {
              return {
                engine,
                ruleCount: getEngineNetworkRuleCount(engine),
                degraded: false,
                fromCacheMtimeMs: cached.mtimeMs,
              };
            }
          } catch {
            // Fall through cleanly to bundled snapshot
          }
        }
      }
    }

    try {
      const raw = fs.readFileSync(bundledPath);
      if (raw.byteLength > 0) {
        const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
        const engine = FiltersEngine.deserialize(bytes);
        return {
          engine,
          ruleCount: getEngineNetworkRuleCount(engine),
          degraded: false,
          fromCacheMtimeMs: null,
        };
      }
    } catch {
      // Fall through to deterministic minimal fallback
    }

    // Fallback: deterministic minimal rule set so engine remains safe & operational even if assets are missing
    const fallbackRules = category === 'malware' ? FALLBACK_MALWARE_RULES : FALLBACK_AD_RULES;
    const engine = FiltersEngine.parse(fallbackRules.join('\n'), ADBLOCK_ENGINE_PARSE_CONFIG);
    return {
      engine,
      ruleCount: getEngineNetworkRuleCount(engine),
      degraded: true,
      fromCacheMtimeMs: null,
    };
  }

  /**
   * Synchronous `< 0.2 ms` Stage 3 request matcher for Electron's `onBeforeRequest` dispatcher.
   */
  public evaluateRequest(input: AdblockEvaluateRequestInput): AdblockDecision {
    if (!this.policy.enabled) {
      return { blocked: false, reason: 'disabled' };
    }

    if (input.isVerifiedLan === true) {
      return { blocked: false, reason: 'verified_lan_bypass' };
    }

    const scheme = extractScheme(input.url);
    if (!scheme || !NETWORK_SCHEMES.has(scheme)) {
      return { blocked: false, reason: 'allowed' };
    }

    const targetHost = extractHostname(input.url);
    if (!targetHost) {
      return { blocked: false, reason: 'allowed' };
    }

    const sourceHost = input.sourceUrl ? extractHostname(input.sourceUrl) : null;
    const isMainFrame = isMainFrameResourceType(input.resourceType);
    const mappedType = mapElectronResourceType(input.resourceType);

    const request = Request.fromRawDetails({
      url: input.url,
      sourceUrl: input.sourceUrl ?? '',
      type: mappedType,
    });

    // Stage 3a: Malware engine — ALL requests (mainFrame + subresources + webSocket).
    // NEVER bypassed by `bypassDomains`; only explicit `allowMalwareDomains` can exempt.
    const malwareAllowed = matchesAnyDomainRule(targetHost, this.policy.allowMalwareDomains);
    if (!malwareAllowed) {
      const malwareMatch = this.malwareEngine.match(request);
      if (malwareMatch.match) {
        this.malwareBlocked += 1;
        this.totalBlocked += 1;
        return {
          blocked: true,
          category: 'malware',
          filter: malwareMatch.filter?.toString(),
          reason: 'malware_blocked',
        };
      }
    }

    // Stage 3b: Ads engine — ONLY non-mainFrame resource types, respecting `bypassDomains`.
    if (isMainFrame) {
      return {
        blocked: false,
        reason: malwareAllowed ? 'malware_allowlist' : 'main_frame_ads_skipped',
      };
    }

    if (
      matchesAnyDomainRule(targetHost, this.policy.bypassDomains) ||
      matchesAnyDomainRule(sourceHost, this.policy.bypassDomains)
    ) {
      return { blocked: false, reason: 'ads_bypass_domain' };
    }

    const adsMatch = this.adsEngine.match(request);
    if (adsMatch.match) {
      this.adsBlocked += 1;
      this.totalBlocked += 1;
      return {
        blocked: true,
        category: 'ads',
        filter: adsMatch.filter?.toString(),
        reason: 'ads_blocked',
      };
    }

    return { blocked: false, reason: 'allowed' };
  }

  /**
   * Synchronous pre-filter for `wc.setWindowOpenHandler` before creating a child popup `WebContentsView`.
   * Checks BOTH `malware-engine.bin` (`main_frame`) and `ads-engine.bin` (`sub_frame` / `other`).
   * Respects `isVerifiedLan` and `bypassDomains` (for ads ONLY — NEVER for malware).
   */
  public evaluatePopup(
    targetUrl: string,
    sourceUrl?: string,
    isVerifiedLan?: boolean,
  ): AdblockDecision {
    if (!this.policy.enabled) {
      return { blocked: false, reason: 'disabled' };
    }

    if (isVerifiedLan === true) {
      return { blocked: false, reason: 'verified_lan_bypass' };
    }

    const scheme = extractScheme(targetUrl);
    if (!scheme || !NETWORK_SCHEMES.has(scheme)) {
      return { blocked: false, reason: 'allowed' };
    }

    const targetHost = extractHostname(targetUrl);
    if (!targetHost) {
      return { blocked: false, reason: 'allowed' };
    }

    const sourceHost = sourceUrl ? extractHostname(sourceUrl) : null;

    // Stage 3a: Malware engine on popup navigation (NEVER bypassed by bypassDomains).
    if (!matchesAnyDomainRule(targetHost, this.policy.allowMalwareDomains)) {
      const mainFrameRequest = Request.fromRawDetails({
        url: targetUrl,
        sourceUrl: sourceUrl ?? '',
        type: 'main_frame',
      });
      const malwareMatch = this.malwareEngine.match(mainFrameRequest);
      if (malwareMatch.match) {
        this.malwareBlocked += 1;
        this.totalBlocked += 1;
        return {
          blocked: true,
          category: 'malware',
          filter: malwareMatch.filter?.toString(),
          reason: 'malware_blocked',
        };
      }
    }

    // Stage 3b: Ads engine on popup URL (respects bypassDomains on target or opener host).
    if (
      matchesAnyDomainRule(targetHost, this.policy.bypassDomains) ||
      matchesAnyDomainRule(sourceHost, this.policy.bypassDomains)
    ) {
      return { blocked: false, reason: 'ads_bypass_domain' };
    }

    const subFrameRequest = Request.fromRawDetails({
      url: targetUrl,
      sourceUrl: sourceUrl ?? '',
      type: 'sub_frame',
    });
    const subFrameMatch = this.adsEngine.match(subFrameRequest);
    if (subFrameMatch.match) {
      this.adsBlocked += 1;
      this.totalBlocked += 1;
      return {
        blocked: true,
        category: 'ads',
        filter: subFrameMatch.filter?.toString(),
        reason: 'ads_blocked',
      };
    }

    const otherRequest = Request.fromRawDetails({
      url: targetUrl,
      sourceUrl: sourceUrl ?? '',
      type: 'other',
    });
    const otherMatch = this.adsEngine.match(otherRequest);
    if (otherMatch.match) {
      this.adsBlocked += 1;
      this.totalBlocked += 1;
      return {
        blocked: true,
        category: 'ads',
        filter: otherMatch.filter?.toString(),
        reason: 'ads_blocked',
      };
    }

    return { blocked: false, reason: 'allowed' };
  }

  /**
   * Returns a runtime metrics and policy snapshot conforming to `AdblockStatsSchema`.
   */
  public getStats(): AdblockStats {
    return {
      enabled: this.policy.enabled,
      status: this.status,
      totalBlocked: this.totalBlocked,
      malwareBlocked: this.malwareBlocked,
      adsBlocked: this.adsBlocked,
      malwareRuleCount: this.malwareRuleCount,
      adsRuleCount: this.adsRuleCount,
      lastRefreshedAt: this.lastRefreshedAt,
      bypassDomains: [...this.policy.bypassDomains],
      allowMalwareDomains: [...this.policy.allowMalwareDomains],
    };
  }

  /**
   * Returns a defensive clone of the current `AdblockPolicy`.
   */
  public getPolicy(): AdblockPolicy {
    return {
      enabled: this.policy.enabled,
      bypassDomains: [...this.policy.bypassDomains],
      allowMalwareDomains: [...this.policy.allowMalwareDomains],
      autoRefresh: this.policy.autoRefresh,
    };
  }

  /**
   * Returns the configured cache directory path (`~/.fish/adblock-cache` by default).
   */
  public getCacheDir(): string {
    return this.cacheDir;
  }

  /**
   * Updates mutable Owner Plane adblock policy (`enabled` and validated `bypassDomains` ONLY).
   *
   * Security invariant:
   * - Rejects any unknown fields (arbitrary filter list URLs, `allowMalwareDomains`, etc.).
   * - Never mutates `allowMalwareDomains`.
   */
  public updatePolicy(update: AdblockPolicyUpdate): AdblockPolicy {
    const validated = STRICT_POLICY_UPDATE_SCHEMA.parse(update);

    if (validated.enabled !== undefined) {
      this.policy = {
        ...this.policy,
        enabled: validated.enabled,
      };
    }

    if (validated.bypassDomains !== undefined) {
      this.policy = {
        ...this.policy,
        bypassDomains: normalizeDomainList(validated.bypassDomains),
      };
    }

    if (this.status !== 'refreshing') {
      this.status = this.computeBaseStatus();
    }

    return this.getPolicy();
  }

  /**
   * Validates and atomically swaps in-memory `FiltersEngine` instances after a
   * successful background worker refresh.
   *
   * If deserialization or canary verification fails for either buffer, throws an Error
   * and leaves the existing live engines completely untouched.
   */
  public swapEngines(payload: EngineSwapPayload): void {
    let nextMalwareEngine: FiltersEngine | null = null;
    let nextMalwareRuleCount: number | null = null;
    let nextAdsEngine: FiltersEngine | null = null;
    let nextAdsRuleCount: number | null = null;

    if (payload.malwareBuffer !== undefined) {
      const candidate = FiltersEngine.deserialize(payload.malwareBuffer);
      const canary = verifyEngineCanaries(candidate, 'malware');
      if (!canary.ok) {
        throw new Error(canary.reason ?? 'Malware engine canary check failed');
      }
      nextMalwareEngine = candidate;
      nextMalwareRuleCount =
        payload.malwareRuleCount !== undefined
          ? payload.malwareRuleCount
          : getEngineNetworkRuleCount(candidate);
    }

    if (payload.adsBuffer !== undefined) {
      const candidate = FiltersEngine.deserialize(payload.adsBuffer);
      const canary = verifyEngineCanaries(candidate, 'ads');
      if (!canary.ok) {
        throw new Error(canary.reason ?? 'Ads engine canary check failed');
      }
      nextAdsEngine = candidate;
      nextAdsRuleCount =
        payload.adsRuleCount !== undefined
          ? payload.adsRuleCount
          : getEngineNetworkRuleCount(candidate);
    }

    // Atomic reference swap after all validation passes
    if (nextMalwareEngine !== null && nextMalwareRuleCount !== null) {
      this.malwareEngine = nextMalwareEngine;
      this.malwareRuleCount = nextMalwareRuleCount;
    }
    if (nextAdsEngine !== null && nextAdsRuleCount !== null) {
      this.adsEngine = nextAdsEngine;
      this.adsRuleCount = nextAdsRuleCount;
    }

    if (nextMalwareEngine !== null || nextAdsEngine !== null) {
      this.degraded = false;
      this.lastRefreshedAt = payload.refreshedAt ?? new Date().toISOString();
      this.status = this.computeBaseStatus();
    }
  }

  /**
   * Updates operational status (used by `AdblockRefresher` to reflect `'refreshing'` state).
   */
  public setStatus(nextStatus: AdblockEngineStatus): void {
    this.status = nextStatus;
  }

  /**
   * Restores operational status to its computed baseline (`'ready'`, `'disabled'`, or `'degraded'`).
   */
  public restoreBaseStatus(): void {
    this.status = this.computeBaseStatus();
  }
}
