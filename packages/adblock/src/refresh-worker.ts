import { parentPort, workerData } from 'node:worker_threads';
import { FiltersEngine } from '@ghostery/adblocker';
import {
  ADBLOCK_ENGINE_PARSE_CONFIG,
  MALWARE_CANARY_RULE,
  MAX_LIST_DOWNLOAD_BYTES,
  MAX_MALWARE_RULES,
  PINNED_ADBLOCK_SOURCES,
  getEngineNetworkRuleCount,
  isPinnedSourceUrl,
  normalizeListToAbp,
  verifyEngineCanaries,
  type AdblockListFormat,
} from './sources.js';

export interface InlineListInput {
  readonly text: string;
  readonly format: AdblockListFormat;
}

export type RefreshWorkerInput =
  | {
      readonly mode: 'pinned';
      readonly timeoutMs: number;
      readonly maxListBytes: number;
    }
  | {
      readonly mode: 'inline';
      readonly malwareLists: readonly InlineListInput[];
      readonly adsLists: readonly InlineListInput[];
      readonly maxListBytes: number;
    };

export type RefreshWorkerOutput =
  | {
      readonly ok: true;
      readonly malwareBuffer: Uint8Array;
      readonly adsBuffer: Uint8Array;
      readonly malwareRuleCount: number;
      readonly adsRuleCount: number;
      readonly refreshedAt: string;
    }
  | {
      readonly ok: false;
      readonly error: string;
    };

/**
 * Downloads a single pinned HTTPS list with strict streaming byte-size enforcement
 * and HTTPS redirect validation.
 */
async function fetchPinnedListWithLimit(
  url: string,
  maxBytes: number,
  timeoutMs: number,
): Promise<string> {
  if (!isPinnedSourceUrl(url)) {
    throw new Error(`Refusing non-pinned or non-HTTPS adblock source: ${url}`);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'user-agent': 'fish-adblock-refresher/0.2',
        accept: 'text/plain, */*;q=0.1',
      },
    });

    // Enforce HTTPS even after redirects
    if (response.url) {
      const finalUrl = new URL(response.url);
      if (finalUrl.protocol !== 'https:') {
        throw new Error(`Refusing HTTPS downgrade redirect for ${url} -> ${finalUrl.protocol}`);
      }
    }

    if (!response.ok) {
      throw new Error(`Failed to fetch ${url}: HTTP ${response.status}`);
    }

    const contentLengthHeader = response.headers.get('content-length');
    if (contentLengthHeader !== null) {
      const declared = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declared) && declared > maxBytes) {
        throw new Error(`List ${url} exceeds ${maxBytes} byte limit (Content-Length: ${declared})`);
      }
    }

    if (!response.body) {
      const fallbackText = await response.text();
      if (Buffer.byteLength(fallbackText, 'utf8') > maxBytes) {
        throw new Error(`List ${url} exceeds ${maxBytes} byte limit`);
      }
      return fallbackText;
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          throw new Error(`List ${url} exceeded ${maxBytes} byte limit while streaming`);
        }
        chunks.push(value);
      }
    }

    return Buffer.concat(chunks, totalBytes).toString('utf8');
  } finally {
    clearTimeout(timer);
  }
}

function compileAndVerifySnapshots(
  malwareLists: readonly InlineListInput[],
  adsLists: readonly InlineListInput[],
  maxListBytes: number,
): {
  malwareBuffer: Uint8Array;
  adsBuffer: Uint8Array;
  malwareRuleCount: number;
  adsRuleCount: number;
  refreshedAt: string;
} {
  for (const list of malwareLists) {
    if (Buffer.byteLength(list.text, 'utf8') > maxListBytes) {
      throw new Error(`Malware list exceeds ${maxListBytes} byte limit`);
    }
  }
  for (const list of adsLists) {
    if (Buffer.byteLength(list.text, 'utf8') > maxListBytes) {
      throw new Error(`Ads list exceeds ${maxListBytes} byte limit`);
    }
  }

  let remainingMalwareBudget = MAX_MALWARE_RULES - 1;
  const malwareParts: string[] = [MALWARE_CANARY_RULE];

  for (const list of malwareLists) {
    if (remainingMalwareBudget <= 0) {
      break;
    }
    const normalized = normalizeListToAbp(list.text, list.format, remainingMalwareBudget);
    if (normalized.abpText.length > 0) {
      malwareParts.push(normalized.abpText);
      remainingMalwareBudget -= normalized.ruleCount;
    }
  }

  const adsParts: string[] = [];
  for (const list of adsLists) {
    const normalized = normalizeListToAbp(list.text, list.format);
    if (normalized.abpText.length > 0) {
      adsParts.push(normalized.abpText);
    }
  }

  const malwareEngine = FiltersEngine.parse(malwareParts.join('\n'), ADBLOCK_ENGINE_PARSE_CONFIG);
  const malwareCanary = verifyEngineCanaries(malwareEngine, 'malware');
  if (!malwareCanary.ok) {
    throw new Error(malwareCanary.reason ?? 'Malware canary verification failed');
  }

  const adsEngine = FiltersEngine.parse(adsParts.join('\n'), ADBLOCK_ENGINE_PARSE_CONFIG);
  const adsCanary = verifyEngineCanaries(adsEngine, 'ads');
  if (!adsCanary.ok) {
    throw new Error(adsCanary.reason ?? 'Ads canary verification failed');
  }

  const refreshedAt = new Date().toISOString();
  const malwareRuleCount = getEngineNetworkRuleCount(malwareEngine);
  const adsRuleCount = getEngineNetworkRuleCount(adsEngine);

  malwareEngine.lists.set('fish:meta:ruleCount', String(malwareRuleCount));
  malwareEngine.lists.set('fish:meta:builtAt', refreshedAt);

  adsEngine.lists.set('fish:meta:ruleCount', String(adsRuleCount));
  adsEngine.lists.set('fish:meta:builtAt', refreshedAt);

  const malwareBuffer = malwareEngine.serialize();
  const adsBuffer = adsEngine.serialize();

  return {
    malwareBuffer,
    adsBuffer,
    malwareRuleCount,
    adsRuleCount,
    refreshedAt,
  };
}

async function runWorker(): Promise<void> {
  if (!parentPort) {
    return;
  }

  const input = workerData as RefreshWorkerInput;
  const maxListBytes =
    typeof input?.maxListBytes === 'number' &&
    input.maxListBytes > 0 &&
    input.maxListBytes <= MAX_LIST_DOWNLOAD_BYTES
      ? input.maxListBytes
      : MAX_LIST_DOWNLOAD_BYTES;

  try {
    let malwareLists: InlineListInput[];
    let adsLists: InlineListInput[];

    if (input.mode === 'inline') {
      malwareLists = [...input.malwareLists];
      adsLists = [...input.adsLists];
    } else if (input.mode === 'pinned') {
      const timeoutMs =
        typeof input.timeoutMs === 'number' && input.timeoutMs > 0 ? input.timeoutMs : 30_000;

      const malwareSources = PINNED_ADBLOCK_SOURCES.filter((s) => s.category === 'malware');
      const adsSources = PINNED_ADBLOCK_SOURCES.filter((s) => s.category === 'ads');

      const [fetchedMalware, fetchedAds] = await Promise.all([
        Promise.all(
          malwareSources.map(async (source) => ({
            text: await fetchPinnedListWithLimit(source.url, maxListBytes, timeoutMs),
            format: source.format,
          })),
        ),
        Promise.all(
          adsSources.map(async (source) => ({
            text: await fetchPinnedListWithLimit(source.url, maxListBytes, timeoutMs),
            format: source.format,
          })),
        ),
      ]);

      malwareLists = fetchedMalware;
      adsLists = fetchedAds;
    } else {
      throw new Error('Invalid refresh worker mode');
    }

    const compiled = compileAndVerifySnapshots(malwareLists, adsLists, maxListBytes);

    // Ensure standalone ArrayBuffers before zero-copy transfer
    const malwareCopy =
      compiled.malwareBuffer.byteOffset === 0 &&
      compiled.malwareBuffer.byteLength === compiled.malwareBuffer.buffer.byteLength
        ? compiled.malwareBuffer
        : compiled.malwareBuffer.slice();

    const adsCopy =
      compiled.adsBuffer.byteOffset === 0 &&
      compiled.adsBuffer.byteLength === compiled.adsBuffer.buffer.byteLength
        ? compiled.adsBuffer
        : compiled.adsBuffer.slice();

    const message: RefreshWorkerOutput = {
      ok: true,
      malwareBuffer: malwareCopy,
      adsBuffer: adsCopy,
      malwareRuleCount: compiled.malwareRuleCount,
      adsRuleCount: compiled.adsRuleCount,
      refreshedAt: compiled.refreshedAt,
    };

    parentPort.postMessage(message, [
      malwareCopy.buffer as ArrayBuffer,
      adsCopy.buffer as ArrayBuffer,
    ]);
  } catch (err) {
    const errorMessage = err instanceof Error ? err.message : String(err);
    const failure: RefreshWorkerOutput = {
      ok: false,
      error: errorMessage,
    };
    parentPort.postMessage(failure);
  }
}

void runWorker();
