import { Request } from '@ghostery/adblocker';
import type { Config, FiltersEngine } from '@ghostery/adblocker';
import type { AdblockCategory } from '@fish/protocol';

export type AdblockListFormat = 'abp' | 'domains' | 'hosts';

export interface PinnedAdblockSource {
  readonly id: string;
  readonly name: string;
  readonly category: AdblockCategory;
  readonly url: string;
  readonly format: AdblockListFormat;
}

/**
 * Maximum download size per upstream filter list (15 MiB).
 */
export const MAX_LIST_DOWNLOAD_BYTES = 15 * 1024 * 1024;

/**
 * Maximum number of malware network rules compiled into `malware-engine.bin`.
 */
export const MAX_MALWARE_RULES = 250_000;

/**
 * Shared `@ghostery/adblocker` parse options: network-only, zero cosmetic filters,
 * optimizations + codebook compression enabled for `< 40 ms` startup & `< 35 MiB` RSS.
 */
export const ADBLOCK_ENGINE_PARSE_CONFIG: Readonly<Partial<Config>> = Object.freeze({
  loadCosmeticFilters: false,
  loadGenericCosmeticsFilters: false,
  enableOptimizations: true,
  enableCompression: true,
});

/**
 * Immutable pinned HTTPS-only upstream filter list allowlist.
 *
 * Security invariant:
 * - Refreshers NEVER accept arbitrary list URLs from policy updates or network callers.
 * - Every source URL is strictly HTTPS and frozen at module load time.
 */
export const PINNED_ADBLOCK_SOURCES: readonly PinnedAdblockSource[] = Object.freeze([
  Object.freeze({
    id: 'urlhaus-domains',
    name: 'URLHaus Malicious Domains',
    category: 'malware',
    url: 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt',
    format: 'domains',
  }),
  Object.freeze({
    id: 'hagezi-tif-mini',
    name: 'Hagezi Threat Intelligence Feeds (Mini)',
    category: 'malware',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt',
    format: 'abp',
  }),
  Object.freeze({
    id: 'easylist',
    name: 'EasyList',
    category: 'ads',
    url: 'https://easylist.to/easylist/easylist.txt',
    format: 'abp',
  }),
  Object.freeze({
    id: 'easyprivacy',
    name: 'EasyPrivacy',
    category: 'ads',
    url: 'https://easylist.to/easylist/easyprivacy.txt',
    format: 'abp',
  }),
]);

export const MALWARE_CANARY_DOMAIN = 'malware-canary.fish.invalid';
export const MALWARE_CANARY_RULE = `||${MALWARE_CANARY_DOMAIN}^`;
export const MALWARE_CANARY_URL = `https://${MALWARE_CANARY_DOMAIN}/payload.exe`;

export const AD_CANARY_URLS: readonly string[] = Object.freeze([
  'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
  'https://ad.doubleclick.net/ddm/ad.js',
]);

export const SAFE_CANARY_URLS: readonly string[] = Object.freeze([
  'https://example.com/',
  'https://example.com/assets/app.js',
]);

/**
 * Deterministic fallback rules used only if upstream endpoints are unreachable
 * during an offline snapshot build.
 */
export const FALLBACK_MALWARE_RULES: readonly string[] = Object.freeze([
  MALWARE_CANARY_RULE,
  '||phishing-canary.fish.invalid^',
  '||malvertising-canary.fish.invalid^',
]);

export const FALLBACK_AD_RULES: readonly string[] = Object.freeze([
  '||pagead2.googlesyndication.com^',
  '||ad.doubleclick.net^',
  '||doubleclick.net^',
  '||googlesyndication.com^',
  '||google-analytics.com^',
  '||googletagmanager.com^',
]);

const PINNED_SOURCE_URL_SET: ReadonlySet<string> = new Set(
  PINNED_ADBLOCK_SOURCES.map((source) => source.url),
);

const IGNORED_HOST_ENTRIES = new Set([
  'localhost',
  'localhost.localdomain',
  'local',
  'broadcasthost',
  'ip6-localhost',
  'ip6-loopback',
  '0.0.0.0',
  '127.0.0.1',
  '::1',
]);

const VALID_HOST_OR_IP_REGEX = /^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$/i;

/**
 * Returns `true` ONLY if `rawUrl` is a strict HTTPS URL matching an entry in `PINNED_ADBLOCK_SOURCES`.
 */
export function isPinnedSourceUrl(rawUrl: string): boolean {
  if (!PINNED_SOURCE_URL_SET.has(rawUrl)) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Converts a raw upstream list (ABP syntax, plain domain list, or hosts file)
 * into clean ABP network filter lines, respecting an optional `maxRules` cap.
 */
export function normalizeListToAbp(
  rawText: string,
  format: AdblockListFormat,
  maxRules?: number,
): { abpText: string; ruleCount: number } {
  const cap = maxRules !== undefined && maxRules >= 0 ? maxRules : Number.POSITIVE_INFINITY;
  const lines = rawText.split(/\r?\n/);
  const output: string[] = [];

  for (let i = 0; i < lines.length && output.length < cap; i += 1) {
    const rawLine = lines[i];
    if (rawLine === undefined) {
      continue;
    }
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('#') || trimmed.startsWith('[')) {
      continue;
    }

    if (format === 'abp') {
      // Skip cosmetic filters early to reduce parse memory/time
      if (trimmed.includes('##') || trimmed.includes('#@#') || trimmed.includes('#?#')) {
        continue;
      }
      output.push(trimmed);
      continue;
    }

    let candidate: string;
    if (format === 'hosts') {
      const noInlineComment = trimmed.split('#', 1)[0]?.trim() ?? '';
      const parts = noInlineComment.split(/\s+/);
      if (parts.length < 2) {
        continue;
      }
      candidate = (parts[1] ?? '').toLowerCase();
    } else {
      candidate = (trimmed.split('#', 1)[0]?.trim() ?? '').toLowerCase();
    }

    if (
      !candidate ||
      IGNORED_HOST_ENTRIES.has(candidate) ||
      !VALID_HOST_OR_IP_REGEX.test(candidate) ||
      !candidate.includes('.')
    ) {
      continue;
    }
    output.push(`||${candidate}^`);
  }

  return {
    abpText: output.join('\n'),
    ruleCount: output.length,
  };
}

export interface CanaryVerificationResult {
  readonly ok: boolean;
  readonly reason?: string;
}

/**
 * Verifies a compiled `FiltersEngine` against mandatory safe & positive canary URLs.
 *
 * - Safe canary: `https://example.com/` MUST NOT be blocked (prevents poisoned/wildcard lists).
 * - Positive canary (`malware`): `MALWARE_CANARY_URL` MUST be blocked on both `main_frame` and `script`.
 * - Positive canary (`ads`): `AD_CANARY_URLS` MUST be blocked as `script` subresources.
 */
export function verifyEngineCanaries(
  engine: FiltersEngine,
  category: AdblockCategory,
): CanaryVerificationResult {
  for (const safeUrl of SAFE_CANARY_URLS) {
    const mainReq = Request.fromRawDetails({
      url: safeUrl,
      sourceUrl: safeUrl,
      type: 'main_frame',
    });
    if (engine.match(mainReq).match) {
      return {
        ok: false,
        reason: `Canary failed (${category}): safe URL ${safeUrl} was blocked as main_frame`,
      };
    }

    const subReq = Request.fromRawDetails({
      url: safeUrl,
      sourceUrl: 'https://example.com/',
      type: 'script',
    });
    if (engine.match(subReq).match) {
      return {
        ok: false,
        reason: `Canary failed (${category}): safe URL ${safeUrl} was blocked as script`,
      };
    }
  }

  if (category === 'malware') {
    const mainMalware = Request.fromRawDetails({
      url: MALWARE_CANARY_URL,
      sourceUrl: MALWARE_CANARY_URL,
      type: 'main_frame',
    });
    if (!engine.match(mainMalware).match) {
      return {
        ok: false,
        reason: `Canary failed (malware): ${MALWARE_CANARY_URL} was NOT blocked as main_frame`,
      };
    }

    const subMalware = Request.fromRawDetails({
      url: MALWARE_CANARY_URL,
      sourceUrl: 'https://example.com/',
      type: 'script',
    });
    if (!engine.match(subMalware).match) {
      return {
        ok: false,
        reason: `Canary failed (malware): ${MALWARE_CANARY_URL} was NOT blocked as script`,
      };
    }
    return { ok: true };
  }

  for (const adUrl of AD_CANARY_URLS) {
    const adReq = Request.fromRawDetails({
      url: adUrl,
      sourceUrl: 'https://example.com/',
      type: 'script',
    });
    if (!engine.match(adReq).match) {
      return {
        ok: false,
        reason: `Canary failed (ads): ${adUrl} was NOT blocked as script`,
      };
    }
  }

  return { ok: true };
}

/**
 * Computes the network filter count of a `FiltersEngine` in O(1) time without
 * allocating or decompressing filter objects.
 */
export function getEngineNetworkRuleCount(engine: FiltersEngine): number {
  const metaCount = engine.lists.get('fish:meta:ruleCount');
  if (metaCount !== undefined) {
    const parsed = Number.parseInt(metaCount, 10);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }

  const buckets = [
    engine.filters,
    engine.exceptions,
    engine.importants,
    engine.redirects,
    engine.removeparams,
    engine.csp,
    engine.hideExceptions,
  ];

  let total = 0;
  for (const bucket of buckets) {
    const indexObj = bucket?.index as unknown as { numberOfFilters?: number } | undefined;
    if (typeof indexObj?.numberOfFilters === 'number' && indexObj.numberOfFilters > 0) {
      total += indexObj.numberOfFilters;
    }
  }
  return total;
}
