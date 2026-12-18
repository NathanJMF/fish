#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { FiltersEngine, Request } from '@ghostery/adblocker';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PACKAGE_DIR = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(PACKAGE_DIR, 'assets');

const MAX_LIST_DOWNLOAD_BYTES = 15 * 1024 * 1024;
const MAX_MALWARE_RULES = 250_000;
const FETCH_TIMEOUT_MS = 30_000;

const PARSE_CONFIG = Object.freeze({
  loadCosmeticFilters: false,
  loadGenericCosmeticsFilters: false,
  enableOptimizations: true,
  enableCompression: true,
});

const PINNED_SOURCES = Object.freeze([
  {
    id: 'urlhaus-domains',
    category: 'malware',
    format: 'domains',
    url: 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt',
  },
  {
    id: 'hagezi-tif-mini',
    category: 'malware',
    format: 'abp',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt',
  },
  {
    id: 'easylist',
    category: 'ads',
    format: 'abp',
    url: 'https://easylist.to/easylist/easylist.txt',
  },
  {
    id: 'easyprivacy',
    category: 'ads',
    format: 'abp',
    url: 'https://easylist.to/easylist/easyprivacy.txt',
  },
]);

const MALWARE_CANARY_DOMAIN = 'malware-canary.fish.invalid';
const MALWARE_CANARY_RULE = `||${MALWARE_CANARY_DOMAIN}^`;
const MALWARE_CANARY_URL = `https://${MALWARE_CANARY_DOMAIN}/payload.exe`;

const AD_CANARY_URLS = [
  'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
  'https://ad.doubleclick.net/ddm/ad.js',
];

const SAFE_CANARY_URLS = [
  'https://example.com/',
  'https://example.com/assets/app.js',
];

const FALLBACK_MALWARE_RULES = [
  MALWARE_CANARY_RULE,
  '||phishing-canary.fish.invalid^',
  '||malvertising-canary.fish.invalid^',
];

const FALLBACK_AD_RULES = [
  '||pagead2.googlesyndication.com^',
  '||ad.doubleclick.net^',
  '||doubleclick.net^',
  '||googlesyndication.com^',
  '||google-analytics.com^',
  '||googletagmanager.com^',
];

const IGNORED_HOSTS = new Set([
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

const VALID_HOST_OR_IP = /^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$/i;

async function fetchWithLimit(url) {
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:') {
    throw new Error(`Refusing non-HTTPS URL: ${url}`);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'user-agent': 'fish-adblock-snapshot-builder/0.2',
        accept: 'text/plain, */*;q=0.1',
      },
    });

    if (res.url && new URL(res.url).protocol !== 'https:') {
      throw new Error(`Refusing HTTPS downgrade redirect for ${url}`);
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} for ${url}`);
    }

    const declaredLen = res.headers.get('content-length');
    if (declaredLen !== null && Number.parseInt(declaredLen, 10) > MAX_LIST_DOWNLOAD_BYTES) {
      throw new Error(`Exceeds ${MAX_LIST_DOWNLOAD_BYTES} byte limit: ${url}`);
    }

    if (!res.body) {
      const text = await res.text();
      if (Buffer.byteLength(text, 'utf8') > MAX_LIST_DOWNLOAD_BYTES) {
        throw new Error(`Exceeds ${MAX_LIST_DOWNLOAD_BYTES} byte limit: ${url}`);
      }
      return text;
    }

    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_LIST_DOWNLOAD_BYTES) {
          await reader.cancel();
          throw new Error(`Stream exceeded ${MAX_LIST_DOWNLOAD_BYTES} byte limit: ${url}`);
        }
        chunks.push(value);
      }
    }

    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    clearTimeout(timer);
  }
}

function normalizeList(rawText, format, maxRules = Number.POSITIVE_INFINITY) {
  const lines = rawText.split(/\r?\n/);
  const rules = [];
  let sampleDomain = null;

  for (let i = 0; i < lines.length && rules.length < maxRules; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('#') || trimmed.startsWith('[')) {
      continue;
    }

    if (format === 'abp') {
      if (trimmed.includes('##') || trimmed.includes('#@#') || trimmed.includes('#?#')) {
        continue;
      }
      rules.push(trimmed);
      if (sampleDomain === null && trimmed.startsWith('||') && trimmed.endsWith('^')) {
        const candidate = trimmed.slice(2, -1);
        if (VALID_HOST_OR_IP.test(candidate) && candidate.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(candidate)) {
          sampleDomain = candidate;
        }
      }
      continue;
    }

    let candidate = '';
    if (format === 'hosts') {
      const parts = (trimmed.split('#', 1)[0] ?? '').trim().split(/\s+/);
      if (parts.length < 2) continue;
      candidate = parts[1].toLowerCase();
    } else {
      candidate = (trimmed.split('#', 1)[0] ?? '').trim().toLowerCase();
    }

    if (!candidate || IGNORED_HOSTS.has(candidate) || !VALID_HOST_OR_IP.test(candidate) || !candidate.includes('.')) {
      continue;
    }

    rules.push(`||${candidate}^`);
    if (sampleDomain === null && !/^\d+\.\d+\.\d+\.\d+$/.test(candidate)) {
      sampleDomain = candidate;
    }
  }

  return { rules, sampleDomain };
}

function getNetworkRuleCount(engine) {
  const buckets = [
    engine.filters,
    engine.exceptions,
    engine.importants,
    engine.redirects,
    engine.removeparams,
    engine.csp,
    engine.hideExceptions,
  ];
  return buckets.reduce((acc, b) => acc + (b?.index?.numberOfFilters ?? 0), 0);
}

function verifyCanaries(engine, category, extraMalwareSamples) {
  for (const safeUrl of SAFE_CANARY_URLS) {
    if (engine.match(Request.fromRawDetails({ url: safeUrl, sourceUrl: safeUrl, type: 'main_frame' })).match) {
      throw new Error(`Canary failure (${category}): safe URL ${safeUrl} blocked as main_frame`);
    }
    if (engine.match(Request.fromRawDetails({ url: safeUrl, sourceUrl: 'https://example.com/', type: 'script' })).match) {
      throw new Error(`Canary failure (${category}): safe URL ${safeUrl} blocked as script`);
    }
  }

  if (category === 'malware') {
    if (!engine.match(Request.fromRawDetails({ url: MALWARE_CANARY_URL, type: 'main_frame' })).match) {
      throw new Error(`Canary failure (malware): ${MALWARE_CANARY_URL} was NOT blocked`);
    }
    for (const domain of extraMalwareSamples) {
      const probeUrl = `https://${domain}/`;
      if (!engine.match(Request.fromRawDetails({ url: probeUrl, type: 'main_frame' })).match) {
        throw new Error(`Canary failure (malware): sampled real upstream domain ${domain} was NOT blocked`);
      }
    }
    return;
  }

  for (const adUrl of AD_CANARY_URLS) {
    if (!engine.match(Request.fromRawDetails({ url: adUrl, sourceUrl: 'https://example.com/', type: 'script' })).match) {
      throw new Error(`Canary failure (ads): ${adUrl} was NOT blocked`);
    }
  }
}

function writeAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}`;
  fs.writeFileSync(tmpPath, data);
  fs.renameSync(tmpPath, filePath);
}

async function main() {
  const builtAt = new Date().toISOString();
  const fetchedSources = [];
  const malwareRuleParts = [MALWARE_CANARY_RULE];
  const adsRuleParts = [];
  const sampledRealMalwareDomains = [];

  let remainingMalwareBudget = MAX_MALWARE_RULES - 1;
  let malwareLiveCount = 0;
  let adsLiveCount = 0;

  for (const source of PINNED_SOURCES) {
    try {
      const raw = await fetchWithLimit(source.url);
      if (source.category === 'malware') {
        const { rules, sampleDomain } = normalizeList(raw, source.format, remainingMalwareBudget);
        if (rules.length > 0) {
          malwareRuleParts.push(rules.join('\n'));
          remainingMalwareBudget -= rules.length;
          malwareLiveCount += 1;
          fetchedSources.push(`${source.id}:${rules.length}`);
          if (sampleDomain) {
            sampledRealMalwareDomains.push(sampleDomain);
          }
        }
      } else {
        const { rules } = normalizeList(raw, source.format);
        if (rules.length > 0) {
          adsRuleParts.push(rules.join('\n'));
          adsLiveCount += 1;
          fetchedSources.push(`${source.id}:${rules.length}`);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.warn(`[adblock:build-snapshots] WARN: failed to fetch ${source.id} (${msg}); continuing with fallback if needed.`);
    }
  }

  if (malwareLiveCount === 0) {
    console.warn('[adblock:build-snapshots] WARN: no live malware lists reachable; using deterministic fallback rules.');
    malwareRuleParts.push(...FALLBACK_MALWARE_RULES);
  }
  if (adsLiveCount === 0) {
    console.warn('[adblock:build-snapshots] WARN: no live ads lists reachable; using deterministic fallback rules.');
    adsRuleParts.push(...FALLBACK_AD_RULES);
  }

  const tParseStart = performance.now();
  const malwareEngine = FiltersEngine.parse(malwareRuleParts.join('\n'), PARSE_CONFIG);
  const adsEngine = FiltersEngine.parse(adsRuleParts.join('\n'), PARSE_CONFIG);
  const parseMs = performance.now() - tParseStart;

  verifyCanaries(malwareEngine, 'malware', sampledRealMalwareDomains);
  verifyCanaries(adsEngine, 'ads', []);

  const malwareRuleCount = getNetworkRuleCount(malwareEngine);
  const adsRuleCount = getNetworkRuleCount(adsEngine);

  malwareEngine.lists.set('fish:meta:ruleCount', String(malwareRuleCount));
  malwareEngine.lists.set('fish:meta:builtAt', builtAt);
  malwareEngine.lists.set('fish:meta:sources', fetchedSources.join(','));

  adsEngine.lists.set('fish:meta:ruleCount', String(adsRuleCount));
  adsEngine.lists.set('fish:meta:builtAt', builtAt);
  adsEngine.lists.set('fish:meta:sources', fetchedSources.join(','));

  const malwareBin = malwareEngine.serialize();
  const adsBin = adsEngine.serialize();

  const malwareOut = path.join(ASSETS_DIR, 'malware-engine.bin');
  const adsOut = path.join(ASSETS_DIR, 'ads-engine.bin');
  writeAtomic(malwareOut, malwareBin);
  writeAtomic(adsOut, adsBin);

  // Verify round-trip deserialization & canaries directly from disk bytes
  const diskMalware = fs.readFileSync(malwareOut);
  const diskAds = fs.readFileSync(adsOut);
  const tDeserStart = performance.now();
  const loadedMalware = FiltersEngine.deserialize(
    new Uint8Array(diskMalware.buffer, diskMalware.byteOffset, diskMalware.byteLength),
  );
  const loadedAds = FiltersEngine.deserialize(
    new Uint8Array(diskAds.buffer, diskAds.byteOffset, diskAds.byteLength),
  );
  const deserMs = performance.now() - tDeserStart;

  verifyCanaries(loadedMalware, 'malware', sampledRealMalwareDomains);
  verifyCanaries(loadedAds, 'ads', []);

  console.log('[adblock:build-snapshots] Built snapshots successfully:');
  console.log(
    `  malware-engine.bin: ${(malwareBin.byteLength / 1048576).toFixed(2)} MiB (${malwareBin.byteLength} bytes), ${malwareRuleCount} rules`,
  );
  console.log(
    `  ads-engine.bin:     ${(adsBin.byteLength / 1048576).toFixed(2)} MiB (${adsBin.byteLength} bytes), ${adsRuleCount} rules`,
  );
  console.log(
    `  combined size:      ${((malwareBin.byteLength + adsBin.byteLength) / 1048576).toFixed(2)} MiB | parse=${parseMs.toFixed(0)}ms | round-trip deserialize=${deserMs.toFixed(2)}ms`,
  );
  console.log(`  sources:            ${fetchedSources.join(', ') || 'fallback-only'}`);
  console.log(
    `  canary checks:      PASS (example.com safe; adsbygoogle/doubleclick blocked; malware-canary + ${sampledRealMalwareDomains.length} live upstream samples blocked)`,
  );
}

main().catch((err) => {
  console.error('[adblock:build-snapshots] ERROR:', err);
  process.exitCode = 1;
});
