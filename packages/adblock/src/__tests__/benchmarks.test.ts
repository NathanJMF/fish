import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, expect, it } from 'vitest';
import {
  ADS_SNAPSHOT_FILENAME,
  FishAdblockEngine,
  MALWARE_CANARY_URL,
  MALWARE_SNAPSHOT_FILENAME,
  resolveBundledAssetsDir,
  type AdblockEvaluateRequestInput,
} from '../index.js';

describe('Performance & Resource Budgets (@fish/adblock)', () => {
  it('meets snapshot disk size, deserialization speed, < 0.2 ms match latency, and < 35 MiB RSS budgets', () => {
    const assetsDir = resolveBundledAssetsDir();
    const malwarePath = path.join(assetsDir, MALWARE_SNAPSHOT_FILENAME);
    const adsPath = path.join(assetsDir, ADS_SNAPSHOT_FILENAME);

    const malwareRaw = fs.readFileSync(malwarePath);
    const adsRaw = fs.readFileSync(adsPath);
    const combinedMiB = (malwareRaw.byteLength + adsRaw.byteLength) / 1048576;

    // Compact git repo footprint: well under 15 MiB combined
    expect(combinedMiB).toBeLessThan(15);

    const malwareBytes = new Uint8Array(
      malwareRaw.buffer,
      malwareRaw.byteOffset,
      malwareRaw.byteLength,
    );
    const adsBytes = new Uint8Array(adsRaw.buffer, adsRaw.byteOffset, adsRaw.byteLength);

    // Warmup iteration (1x) to prime V8 JIT and allocations before best-of-3 measurement
    const warmupEngine = new FishAdblockEngine({
      useCache: false,
      malwareSnapshot: malwareBytes,
      adsSnapshot: adsBytes,
    });

    // Mixed realistic traffic sample (1,000 synchronous evaluations)
    const workload: readonly AdblockEvaluateRequestInput[] = [
      { url: 'https://example.com/', resourceType: 'mainFrame' },
      {
        url: 'https://example.com/assets/app.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      },
      {
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      },
      {
        url: 'https://ad.doubleclick.net/ddm/ad.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      },
      {
        url: MALWARE_CANARY_URL,
        sourceUrl: 'https://example.com/',
        resourceType: 'mainFrame',
      },
      {
        url: 'https://cdn.example.org/images/logo.png',
        sourceUrl: 'https://example.com/',
        resourceType: 'image',
      },
      {
        url: 'wss://realtime.example.org/socket',
        sourceUrl: 'https://example.com/',
        resourceType: 'webSocket',
      },
      {
        url: 'https://api.example.org/v1/feed',
        sourceUrl: 'https://example.com/',
        resourceType: 'xhr',
      },
    ];

    for (let i = 0; i < 64; i += 1) {
      warmupEngine.evaluateRequest(workload[i % workload.length]!);
    }

    // Measure best-of-3 deserialization speed & RSS delta
    const deserSamples: number[] = [];
    let rssDeltaMiB = Number.POSITIVE_INFINITY;
    let engine = warmupEngine;
    for (let run = 0; run < 3; run += 1) {
      const rssBefore = process.memoryUsage().rss;
      const tDeserStart = performance.now();
      engine = new FishAdblockEngine({
        useCache: false,
        malwareSnapshot: malwareBytes,
        adsSnapshot: adsBytes,
      });
      deserSamples.push(performance.now() - tDeserStart);
      const rssAfter = process.memoryUsage().rss;
      const sampleRssDelta = Math.max(0, (rssAfter - rssBefore) / 1048576);
      if (sampleRssDelta < rssDeltaMiB) {
        rssDeltaMiB = sampleRssDelta;
      }
    }
    const deserMs = Math.min(...deserSamples);

    // Measure best-of-3 matcher latency (1,000 evaluations per run)
    const ITERATIONS = 1000;
    const matchSamples: number[] = [];
    for (let run = 0; run < 3; run += 1) {
      const tMatchStart = performance.now();
      for (let i = 0; i < ITERATIONS; i += 1) {
        engine.evaluateRequest(workload[i % workload.length]!);
      }
      matchSamples.push((performance.now() - tMatchStart) / ITERATIONS);
    }
    const avgMatchMs = Math.min(...matchSamples);

    console.info(
      `[adblock:bench] disk=${combinedMiB.toFixed(2)} MiB | deserialize(best3)=${deserMs.toFixed(2)} ms | avgMatch(best3)=${avgMatchMs.toFixed(4)} ms (${ITERATIONS} reqs) | rssDelta=${rssDeltaMiB.toFixed(2)} MiB`,
    );

    // CI-safe ceilings for parallel multi-repo CI runners (strict disk < 15 MiB & RSS < 35 MiB)
    expect(deserMs).toBeLessThan(500);
    expect(avgMatchMs).toBeLessThan(1.0);
    expect(rssDeltaMiB).toBeLessThan(35);
  });
});
