import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ADS_SNAPSHOT_FILENAME,
  AdblockRefresher,
  FALLBACK_AD_RULES,
  FishAdblockEngine,
  MALWARE_SNAPSHOT_FILENAME,
  PINNED_ADBLOCK_SOURCES,
  isPinnedSourceUrl,
  resolveRefreshWorkerUrl,
} from '../index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-adblock-refresher-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('PINNED_ADBLOCK_SOURCES', () => {
  it('is frozen, HTTPS-only, and contains URLHaus, Hagezi TIF Mini, EasyList, and EasyPrivacy', () => {
    expect(Object.isFrozen(PINNED_ADBLOCK_SOURCES)).toBe(true);
    expect(PINNED_ADBLOCK_SOURCES.length).toBe(4);

    for (const source of PINNED_ADBLOCK_SOURCES) {
      expect(Object.isFrozen(source)).toBe(true);
      expect(new URL(source.url).protocol).toBe('https:');
      expect(isPinnedSourceUrl(source.url)).toBe(true);
    }

    const ids = PINNED_ADBLOCK_SOURCES.map((s) => s.id);
    expect(ids).toContain('urlhaus-domains');
    expect(ids).toContain('hagezi-tif-mini');
    expect(ids).toContain('easylist');
    expect(ids).toContain('easyprivacy');

    expect(isPinnedSourceUrl('https://evil.invalid/list.txt')).toBe(false);
    expect(isPinnedSourceUrl('http://easylist.to/easylist/easylist.txt')).toBe(false);
  });
});

describe('AdblockRefresher (worker_threads)', () => {
  it('rejects a poisoned malware list that blocks https://example.com and leaves live engine untouched', async () => {
    const cacheDir = makeTempDir();
    const engine = new FishAdblockEngine({ cacheDir, useCache: false });
    const refresher = new AdblockRefresher(engine, { cacheDir });

    await expect(
      refresher.refreshFromInlineLists({
        malwareLists: [
          {
            format: 'abp',
            text: '||example.com^\n||poisoned-malware.fish.invalid^',
          },
        ],
        adsLists: [
          {
            format: 'abp',
            text: FALLBACK_AD_RULES.join('\n'),
          },
        ],
      }),
    ).rejects.toThrow(/canary/i);

    // Live engine MUST remain untouched and not block example.com or poisoned-malware
    expect(engine.getStats().status).toBe('ready');
    expect(
      engine.evaluateRequest({
        url: 'https://example.com/',
        resourceType: 'mainFrame',
      }).blocked,
    ).toBe(false);
    expect(
      engine.evaluateRequest({
        url: 'https://poisoned-malware.fish.invalid/',
        resourceType: 'mainFrame',
      }).blocked,
    ).toBe(false);

    // Cache directory must not contain written snapshots
    expect(fs.existsSync(path.join(cacheDir, MALWARE_SNAPSHOT_FILENAME))).toBe(false);
    expect(fs.existsSync(path.join(cacheDir, ADS_SNAPSHOT_FILENAME))).toBe(false);
  });

  it('rejects a poisoned ads list that blocks https://example.com', async () => {
    const cacheDir = makeTempDir();
    const engine = new FishAdblockEngine({ cacheDir, useCache: false });
    const refresher = new AdblockRefresher(engine, { cacheDir });

    await expect(
      refresher.refreshFromInlineLists({
        malwareLists: [{ format: 'domains', text: 'bad-domain.fish.invalid\n' }],
        adsLists: [
          {
            format: 'abp',
            text: `||example.com^\n${FALLBACK_AD_RULES.join('\n')}`,
          },
        ],
      }),
    ).rejects.toThrow(/canary/i);

    expect(engine.getStats().status).toBe('ready');
    expect(
      engine.evaluateRequest({
        url: 'https://example.com/app.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }).blocked,
    ).toBe(false);
  });

  it('rejects an ads list that fails positive ad canaries and rejects oversized lists', async () => {
    const cacheDir = makeTempDir();
    const engine = new FishAdblockEngine({ cacheDir, useCache: false });
    const refresher = new AdblockRefresher(engine, { cacheDir });

    await expect(
      refresher.refreshFromInlineLists({
        malwareLists: [{ format: 'domains', text: 'bad-domain.fish.invalid\n' }],
        adsLists: [{ format: 'abp', text: '||unrelated-only.fish.invalid^' }],
      }),
    ).rejects.toThrow(/canary/i);

    // Oversized list cap check
    await expect(
      refresher.refreshFromInlineLists({
        malwareLists: [{ format: 'abp', text: 'a'.repeat(4096) }],
        adsLists: [{ format: 'abp', text: FALLBACK_AD_RULES.join('\n') }],
        maxListBytes: 1024,
      }),
    ).rejects.toThrow(/byte limit/i);
  });

  it('accepts valid lists in worker_threads, writes cache atomically, and swaps live engine references', async () => {
    const cacheDir = makeTempDir();
    const engine = new FishAdblockEngine({ cacheDir, useCache: false });
    const refresher = new AdblockRefresher(engine, { cacheDir });

    // Not blocked before refresh
    expect(
      engine.evaluateRequest({
        url: 'https://fresh-malware-domain.fish.invalid/drop.bin',
        resourceType: 'mainFrame',
      }).blocked,
    ).toBe(false);
    expect(
      engine.evaluateRequest({
        url: 'https://fresh-tracker-domain.fish.invalid/track.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }).blocked,
    ).toBe(false);

    const result = await refresher.refreshFromInlineLists({
      malwareLists: [
        {
          format: 'domains',
          text: '# URLHaus test fixture\nfresh-malware-domain.fish.invalid\n',
        },
        {
          format: 'hosts',
          text: '0.0.0.0 fresh-hosts-malware.fish.invalid\n127.0.0.1 localhost\n',
        },
      ],
      adsLists: [
        {
          format: 'abp',
          text: `${FALLBACK_AD_RULES.join('\n')}\n||fresh-tracker-domain.fish.invalid^`,
        },
      ],
    });

    expect(result.malwareRuleCount).toBeGreaterThanOrEqual(3);
    expect(result.adsRuleCount).toBeGreaterThanOrEqual(FALLBACK_AD_RULES.length + 1);
    expect(result.malwareBytes).toBeGreaterThan(0);
    expect(result.adsBytes).toBeGreaterThan(0);
    expect(result.refreshedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    // Atomic cache files persisted
    expect(fs.existsSync(path.join(cacheDir, MALWARE_SNAPSHOT_FILENAME))).toBe(true);
    expect(fs.existsSync(path.join(cacheDir, ADS_SNAPSHOT_FILENAME))).toBe(true);

    // Live engine atomically swapped
    expect(engine.getStats().status).toBe('ready');
    expect(engine.getStats().lastRefreshedAt).toBe(result.refreshedAt);

    expect(
      engine.evaluateRequest({
        url: 'https://fresh-malware-domain.fish.invalid/drop.bin',
        resourceType: 'mainFrame',
      }),
    ).toMatchObject({ blocked: true, category: 'malware' });

    expect(
      engine.evaluateRequest({
        url: 'https://fresh-hosts-malware.fish.invalid/a',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: true, category: 'malware' });

    expect(
      engine.evaluateRequest({
        url: 'https://fresh-tracker-domain.fish.invalid/track.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: true, category: 'ads' });

    // Safe URL still allowed
    expect(
      engine.evaluateRequest({
        url: 'https://example.com/',
        resourceType: 'mainFrame',
      }).blocked,
    ).toBe(false);
  });

  it('rewrites app.asar paths to app.asar.unpacked in resolveRefreshWorkerUrl and ships a self-contained dist/refresh-worker.js bundle', () => {
    const tmpBase = makeTempDir();
    const asarDir = path.join(tmpBase, 'resources', 'app.asar', 'node_modules', '@fish', 'adblock', 'dist');
    const unpackedDir = path.join(
      tmpBase,
      'resources',
      'app.asar.unpacked',
      'node_modules',
      '@fish',
      'adblock',
      'dist',
    );
    fs.mkdirSync(asarDir, { recursive: true });
    fs.mkdirSync(unpackedDir, { recursive: true });

    const asarWorker = path.join(asarDir, 'refresh-worker.js');
    const unpackedWorker = path.join(unpackedDir, 'refresh-worker.js');
    fs.writeFileSync(asarWorker, '// asar placeholder\n', 'utf8');
    fs.writeFileSync(unpackedWorker, '// unpacked worker\n', 'utf8');

    const baseUrl = pathToFileURL(path.join(asarDir, 'refresher.js'));
    const resolved = resolveRefreshWorkerUrl({ baseUrl });
    expect(fileURLToPath(resolved)).toBe(unpackedWorker);

    // Verify compiled dist/refresh-worker.js is self-contained (zero bare package imports).
    const distWorkerPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../dist/refresh-worker.js',
    );
    expect(fs.existsSync(distWorkerPath)).toBe(true);
    const workerSource = fs.readFileSync(distWorkerPath, 'utf8');
    expect(workerSource).not.toMatch(/from\s+['"]@ghostery\/adblocker['"]/);
    expect(workerSource).not.toMatch(/from\s+['"]@fish\//);
  });
});
