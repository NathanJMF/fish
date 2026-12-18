import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import {
  ADS_SNAPSHOT_FILENAME,
  MALWARE_SNAPSHOT_FILENAME,
  type FishAdblockEngine,
} from './engine.js';
import { writeFileAtomicSecure } from './file-security.js';
import type {
  InlineListInput,
  RefreshWorkerInput,
  RefreshWorkerOutput,
} from './refresh-worker.js';
import { MAX_LIST_DOWNLOAD_BYTES } from './sources.js';

export interface AdblockRefresherOptions {
  readonly cacheDir?: string;
  readonly timeoutMs?: number;
  readonly maxListBytes?: number;
  readonly workerUrl?: URL;
}

export interface AdblockRefreshResult {
  readonly refreshedAt: string;
  readonly malwareRuleCount: number;
  readonly adsRuleCount: number;
  readonly malwareBytes: number;
  readonly adsBytes: number;
  readonly cacheDir: string;
}

export interface InlineRefreshInput {
  readonly malwareLists: readonly InlineListInput[];
  readonly adsLists: readonly InlineListInput[];
  readonly maxListBytes?: number;
}

export interface ResolveRefreshWorkerUrlOptions {
  readonly baseUrl?: string | URL;
  readonly existsSync?: (filePath: string) => boolean;
}

/**
 * Resolves the `refresh-worker` script URL across packaged ASAR builds (`app.asar.unpacked`),
 * compiled `dist/` builds, and direct `src/` tests.
 */
export function resolveRefreshWorkerUrl(options: ResolveRefreshWorkerUrlOptions = {}): URL {
  const baseUrl = options.baseUrl ?? import.meta.url;
  const existsSync = options.existsSync ?? fs.existsSync;

  const candidates = [
    new URL('./refresh-worker.js', baseUrl),
    new URL('../dist/refresh-worker.js', baseUrl),
    new URL('./refresh-worker.ts', baseUrl),
  ];

  for (const candidate of candidates) {
    const candidatePath = fileURLToPath(candidate);
    const unpackedPath = candidatePath.replace(/([\\/])app\.asar([\\/])/, '$1app.asar.unpacked$2');
    if (unpackedPath !== candidatePath && existsSync(unpackedPath)) {
      return pathToFileURL(unpackedPath);
    }
    if (existsSync(candidatePath)) {
      return candidate;
    }
  }

  const fallbackPath = fileURLToPath(candidates[0] as URL);
  const unpackedFallback = fallbackPath.replace(/([\\/])app\.asar([\\/])/, '$1app.asar.unpacked$2');
  if (unpackedFallback !== fallbackPath) {
    return pathToFileURL(unpackedFallback);
  }
  return candidates[0] as URL;
}

/**
 * Runs adblock list compilation in a dedicated Node `worker_threads` Worker
 * (never blocking the Electron Main thread), verifies canaries, writes serialized
 * snapshots atomically to `cacheDir` with owner-only permissions, and atomically
 * swaps in-memory `FiltersEngine` instances on `FishAdblockEngine`.
 */
export class AdblockRefresher {
  private readonly engine: FishAdblockEngine;
  private readonly cacheDir: string;
  private readonly defaultTimeoutMs: number;
  private readonly maxListBytes: number;
  private readonly workerUrl: URL;
  private inFlight: Promise<AdblockRefreshResult> | null = null;

  constructor(engine: FishAdblockEngine, options: AdblockRefresherOptions = {}) {
    this.engine = engine;
    this.cacheDir = options.cacheDir ?? engine.getCacheDir();
    this.defaultTimeoutMs = options.timeoutMs ?? 30_000;
    this.maxListBytes =
      options.maxListBytes !== undefined &&
      options.maxListBytes > 0 &&
      options.maxListBytes <= MAX_LIST_DOWNLOAD_BYTES
        ? options.maxListBytes
        : MAX_LIST_DOWNLOAD_BYTES;
    this.workerUrl = options.workerUrl ?? resolveRefreshWorkerUrl();
  }

  /**
   * Returns `true` if a background worker refresh is currently in progress.
   */
  public isRefreshing(): boolean {
    return this.inFlight !== null;
  }

  /**
   * Fetches the pinned HTTPS-only `PINNED_ADBLOCK_SOURCES` inside a worker thread,
   * validates size cap + parse + canaries, persists atomically to `cacheDir`, and
   * atomically swaps live engine references.
   *
   * Security invariant: NEVER accepts arbitrary list URLs.
   */
  public refresh(options?: { timeoutMs?: number }): Promise<AdblockRefreshResult> {
    if (this.inFlight !== null) {
      return this.inFlight;
    }

    const workerInput: RefreshWorkerInput = {
      mode: 'pinned',
      timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
      maxListBytes: this.maxListBytes,
    };

    return this.executeWorkerRefresh(workerInput);
  }

  /**
   * Compiles and verifies caller-supplied in-memory list text inside the real
   * `worker_threads` worker (zero network URLs accepted), persists atomically to
   * `cacheDir`, and atomically swaps live engine references.
   *
   * Primarily used for deterministic offline tests of size caps, canary poisoning
   * rejection, atomic cache persistence, and engine hot-swapping.
   */
  public refreshFromInlineLists(input: InlineRefreshInput): Promise<AdblockRefreshResult> {
    if (this.inFlight !== null) {
      return this.inFlight;
    }

    const cap =
      input.maxListBytes !== undefined &&
      input.maxListBytes > 0 &&
      input.maxListBytes <= MAX_LIST_DOWNLOAD_BYTES
        ? input.maxListBytes
        : this.maxListBytes;

    const workerInput: RefreshWorkerInput = {
      mode: 'inline',
      malwareLists: input.malwareLists,
      adsLists: input.adsLists,
      maxListBytes: cap,
    };

    return this.executeWorkerRefresh(workerInput);
  }

  private executeWorkerRefresh(workerInput: RefreshWorkerInput): Promise<AdblockRefreshResult> {
    this.engine.setStatus('refreshing');

    const run = this.spawnWorker(workerInput)
      .then((output) => {
        if (!output.ok) {
          throw new Error(output.error);
        }

        // First validate & swap live engines in-memory (also runs canary check in main thread)
        this.engine.swapEngines({
          malwareBuffer: output.malwareBuffer,
          adsBuffer: output.adsBuffer,
          malwareRuleCount: output.malwareRuleCount,
          adsRuleCount: output.adsRuleCount,
          refreshedAt: output.refreshedAt,
        });

        // Persist atomically to cacheDir with owner-only permissions & symlink rejection
        writeFileAtomicSecure(
          path.join(this.cacheDir, MALWARE_SNAPSHOT_FILENAME),
          output.malwareBuffer,
        );
        writeFileAtomicSecure(
          path.join(this.cacheDir, ADS_SNAPSHOT_FILENAME),
          output.adsBuffer,
        );

        return {
          refreshedAt: output.refreshedAt,
          malwareRuleCount: output.malwareRuleCount,
          adsRuleCount: output.adsRuleCount,
          malwareBytes: output.malwareBuffer.byteLength,
          adsBytes: output.adsBuffer.byteLength,
          cacheDir: this.cacheDir,
        };
      })
      .finally(() => {
        this.inFlight = null;
        this.engine.restoreBaseStatus();
      });

    this.inFlight = run;
    return run;
  }

  private spawnWorker(workerInput: RefreshWorkerInput): Promise<RefreshWorkerOutput> {
    return new Promise<RefreshWorkerOutput>((resolve, reject) => {
      let settled = false;
      const worker = new Worker(this.workerUrl, {
        workerData: workerInput,
      });

      const finishResolve = (value: RefreshWorkerOutput): void => {
        if (settled) {
          return;
        }
        settled = true;
        resolve(value);
      };

      const finishReject = (err: Error): void => {
        if (settled) {
          return;
        }
        settled = true;
        reject(err);
      };

      worker.once('message', (msg: RefreshWorkerOutput) => {
        finishResolve(msg);
      });

      worker.once('error', (err) => {
        finishReject(err instanceof Error ? err : new Error(String(err)));
      });

      worker.once('exit', (code) => {
        if (!settled) {
          finishReject(new Error(`Adblock refresh worker exited unexpectedly with code ${code}`));
        }
      });
    });
  }
}
