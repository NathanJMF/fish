import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FiltersEngine } from '@ghostery/adblocker';
import { AdblockStatsSchema } from '@fish/protocol';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ADBLOCK_ENGINE_PARSE_CONFIG,
  ADS_SNAPSHOT_FILENAME,
  FishAdblockEngine,
  MALWARE_CANARY_DOMAIN,
  MALWARE_CANARY_RULE,
  MALWARE_CANARY_URL,
  MALWARE_SNAPSHOT_FILENAME,
  MAX_MALWARE_RULES,
  type ElectronResourceType,
} from '../index.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-adblock-engine-test-'));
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

describe('FishAdblockEngine', () => {
  it('loads real bundled snapshots and exposes valid AdblockStats', () => {
    const engine = new FishAdblockEngine({ useCache: false });
    const stats = engine.getStats();

    expect(() => AdblockStatsSchema.parse(stats)).not.toThrow();
    expect(stats.enabled).toBe(true);
    expect(stats.status).toBe('ready');
    expect(stats.malwareRuleCount).toBeGreaterThan(0);
    expect(stats.malwareRuleCount).toBeLessThanOrEqual(MAX_MALWARE_RULES);
    expect(stats.adsRuleCount).toBeGreaterThan(0);
    expect(stats.totalBlocked).toBe(0);
    expect(stats.malwareBlocked).toBe(0);
    expect(stats.adsBlocked).toBe(0);
  });

  it('blocks malware on mainFrame, subresources, and webSocket, and NEVER bypasses via bypassDomains', () => {
    const engine = new FishAdblockEngine({
      useCache: false,
      policy: {
        enabled: true,
        bypassDomains: [MALWARE_CANARY_DOMAIN, '.fish.invalid', 'example.com'],
      },
    });

    const cases: Array<{ url: string; resourceType: ElectronResourceType }> = [
      { url: MALWARE_CANARY_URL, resourceType: 'mainFrame' },
      { url: `https://${MALWARE_CANARY_DOMAIN}/dropper.js`, resourceType: 'script' },
      { url: `https://${MALWARE_CANARY_DOMAIN}/pixel.png`, resourceType: 'image' },
      { url: `https://${MALWARE_CANARY_DOMAIN}/frame.html`, resourceType: 'subFrame' },
      { url: `https://${MALWARE_CANARY_DOMAIN}/api`, resourceType: 'xhr' },
      { url: `wss://${MALWARE_CANARY_DOMAIN}/c2`, resourceType: 'webSocket' },
      { url: `ws://${MALWARE_CANARY_DOMAIN}/c2`, resourceType: 'webSocket' },
    ];

    for (const tc of cases) {
      const decision = engine.evaluateRequest({
        url: tc.url,
        sourceUrl: 'https://example.com/',
        resourceType: tc.resourceType,
      });
      expect(decision.blocked).toBe(true);
      expect(decision.category).toBe('malware');
      expect(decision.reason).toBe('malware_blocked');
    }

    const stats = engine.getStats();
    expect(stats.malwareBlocked).toBe(cases.length);
    expect(stats.adsBlocked).toBe(0);
    expect(stats.totalBlocked).toBe(cases.length);
  });

  it('allows malware domain ONLY when explicitly configured in allowMalwareDomains', () => {
    const engine = new FishAdblockEngine({
      useCache: false,
      policy: {
        enabled: true,
        allowMalwareDomains: [MALWARE_CANARY_DOMAIN],
      },
    });

    const mainDecision = engine.evaluateRequest({
      url: MALWARE_CANARY_URL,
      resourceType: 'mainFrame',
    });
    expect(mainDecision.blocked).toBe(false);
    expect(mainDecision.reason).toBe('malware_allowlist');

    const subDecision = engine.evaluateRequest({
      url: `https://${MALWARE_CANARY_DOMAIN}/script.js`,
      sourceUrl: 'https://example.com/',
      resourceType: 'script',
    });
    expect(subDecision.blocked).toBe(false);
  });

  it('blocks ads across all 12 non-mainFrame resource types, NEVER blocks mainFrame navigations', () => {
    const engine = new FishAdblockEngine({ useCache: false });

    // mainFrame navigation to an ad URL must NOT be blocked by ads engine
    const mainAdNav = engine.evaluateRequest({
      url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
      resourceType: 'mainFrame',
    });
    expect(mainAdNav.blocked).toBe(false);
    expect(mainAdNav.reason).toBe('main_frame_ads_skipped');

    const mainDoubleClick = engine.evaluateRequest({
      url: 'https://ad.doubleclick.net/ddm/ad.js',
      resourceType: 'mainFrame',
    });
    expect(mainDoubleClick.blocked).toBe(false);

    // Safe mainFrame and subresource are never blocked
    expect(
      engine.evaluateRequest({
        url: 'https://example.com/',
        resourceType: 'mainFrame',
      }).blocked,
    ).toBe(false);
    expect(
      engine.evaluateRequest({
        url: 'https://example.com/assets/main.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }).blocked,
    ).toBe(false);

    // Every non-mainFrame Electron resource type is evaluated by ads engine
    const nonMainTypes: ElectronResourceType[] = [
      'subFrame',
      'xhr',
      'webSocket',
      'stylesheet',
      'script',
      'image',
      'font',
      'object',
      'ping',
      'cspReport',
      'media',
      'other',
    ];

    for (const resourceType of nonMainTypes) {
      const url =
        resourceType === 'webSocket'
          ? 'wss://pagead2.googlesyndication.com/pagead/ws'
          : 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js';

      const decision = engine.evaluateRequest({
        url,
        sourceUrl: 'https://example.com/',
        resourceType,
      });
      expect(decision.blocked, `expected ${resourceType} to be blocked`).toBe(true);
      expect(decision.category).toBe('ads');
      expect(decision.reason).toBe('ads_blocked');
    }

    const stats = engine.getStats();
    expect(stats.adsBlocked).toBe(nonMainTypes.length);
    expect(stats.malwareBlocked).toBe(0);
    expect(stats.totalBlocked).toBe(nonMainTypes.length);
  });

  it('respects exact and leading-dot bypassDomains for ads (on page sourceUrl and target host)', () => {
    const engine = new FishAdblockEngine({
      useCache: false,
      policy: {
        enabled: true,
        bypassDomains: ['exact-site.example', '.suffix-site.example'],
      },
    });

    // Exact page host bypassed
    expect(
      engine.evaluateRequest({
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://exact-site.example/article',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: false, reason: 'ads_bypass_domain' });

    // Subdomain of exact rule is NOT bypassed
    expect(
      engine.evaluateRequest({
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://sub.exact-site.example/article',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: true, category: 'ads' });

    // Partial suffix collision is NOT bypassed
    expect(
      engine.evaluateRequest({
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://notexact-site.example/article',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: true, category: 'ads' });

    // Leading-dot suffix matches both apex and nested subdomains
    expect(
      engine.evaluateRequest({
        url: 'https://ad.doubleclick.net/ddm/ad.js',
        sourceUrl: 'https://suffix-site.example/',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: false, reason: 'ads_bypass_domain' });

    expect(
      engine.evaluateRequest({
        url: 'https://ad.doubleclick.net/ddm/ad.js',
        sourceUrl: 'https://deep.sub.suffix-site.example/',
        resourceType: 'script',
      }),
    ).toMatchObject({ blocked: false, reason: 'ads_bypass_domain' });
  });

  it('evaluates popups against BOTH malware and ads engines and respects verified-LAN & bypassDomains', () => {
    const engine = new FishAdblockEngine({
      useCache: false,
      policy: {
        enabled: true,
        bypassDomains: ['trusted-opener.example'],
      },
    });

    // Clean popup allowed
    expect(engine.evaluatePopup('https://example.com/help', 'https://example.com/').blocked).toBe(
      false,
    );

    // Malware popup blocked EVEN from a bypassed opener
    expect(
      engine.evaluatePopup(MALWARE_CANARY_URL, 'https://trusted-opener.example/'),
    ).toMatchObject({
      blocked: true,
      category: 'malware',
    });

    // Ad popup blocked from normal opener
    expect(
      engine.evaluatePopup(
        'https://ad.doubleclick.net/ddm/ad.js',
        'https://news.example.org/',
      ),
    ).toMatchObject({
      blocked: true,
      category: 'ads',
    });

    // Ad popup bypassed from bypassDomains opener
    expect(
      engine.evaluatePopup(
        'https://ad.doubleclick.net/ddm/ad.js',
        'https://trusted-opener.example/',
      ),
    ).toMatchObject({
      blocked: false,
      reason: 'ads_bypass_domain',
    });

    // Verified LAN bypass skips both engines for popups
    expect(
      engine.evaluatePopup(MALWARE_CANARY_URL, 'https://192.0.2.10/', true),
    ).toMatchObject({
      blocked: false,
      reason: 'verified_lan_bypass',
    });
  });

  it('skips both engines on verified LAN bypass, disabled state, and non-network schemes', () => {
    const engine = new FishAdblockEngine({ useCache: false });

    expect(
      engine.evaluateRequest({
        url: MALWARE_CANARY_URL,
        resourceType: 'mainFrame',
        isVerifiedLan: true,
      }),
    ).toEqual({ blocked: false, reason: 'verified_lan_bypass' });

    expect(
      engine.evaluateRequest({
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://192.0.2.10/',
        resourceType: 'script',
        isVerifiedLan: true,
      }),
    ).toEqual({ blocked: false, reason: 'verified_lan_bypass' });

    expect(
      engine.evaluateRequest({
        url: 'about:blank',
        resourceType: 'mainFrame',
      }),
    ).toEqual({ blocked: false, reason: 'allowed' });

    engine.updatePolicy({ enabled: false });
    expect(engine.getStats().status).toBe('disabled');
    expect(
      engine.evaluateRequest({
        url: MALWARE_CANARY_URL,
        resourceType: 'mainFrame',
      }),
    ).toEqual({ blocked: false, reason: 'disabled' });
  });

  it('enforces updatePolicy security invariants (rejects arbitrary URLs & allowMalwareDomains mutation)', () => {
    const engine = new FishAdblockEngine({
      useCache: false,
      policy: {
        enabled: true,
        allowMalwareDomains: ['approved-lab.example'],
      },
    });

    // Valid update succeeds
    const updated = engine.updatePolicy({
      enabled: true,
      bypassDomains: ['Example.COM', '.trusted.example', 'example.com'],
    });
    expect(updated.bypassDomains).toEqual(['example.com', '.trusted.example']);
    expect(updated.allowMalwareDomains).toEqual(['approved-lab.example']);

    // Arbitrary list URLs rejected
    expect(() =>
      engine.updatePolicy({
        enabled: true,
        listUrls: ['https://attacker.invalid/evil-list.txt'],
      } as never),
    ).toThrow();

    // Mutating allowMalwareDomains rejected
    expect(() =>
      engine.updatePolicy({
        allowMalwareDomains: [MALWARE_CANARY_DOMAIN],
      } as never),
    ).toThrow();
    expect(engine.getPolicy().allowMalwareDomains).toEqual(['approved-lab.example']);

    // Invalid domain syntax (URL, wildcard, path) rejected
    expect(() =>
      engine.updatePolicy({
        bypassDomains: ['https://example.com'],
      }),
    ).toThrow();

    expect(() =>
      engine.updatePolicy({
        bypassDomains: ['*.example.com'],
      }),
    ).toThrow();
  });

  it('loads valid newer cache snapshot and falls back safely if cached snapshot is poisoned or corrupt', () => {
    const cacheDir = makeTempDir();

    // Write a valid newer malware snapshot with a custom domain
    const customMalware = FiltersEngine.parse(
      `${MALWARE_CANARY_RULE}\n||custom-cached-malware.fish.invalid^`,
      ADBLOCK_ENGINE_PARSE_CONFIG,
    ).serialize();
    const malwareCachePath = path.join(cacheDir, MALWARE_SNAPSHOT_FILENAME);
    fs.writeFileSync(malwareCachePath, customMalware, { mode: 0o600 });
    if (process.platform !== 'win32') {
      fs.chmodSync(malwareCachePath, 0o600);
    }

    // Ensure cache mtime is newer than bundled assets
    const future = new Date(Date.now() + 60_000);
    fs.utimesSync(malwareCachePath, future, future);

    const engineWithCache = new FishAdblockEngine({ cacheDir, useCache: true });
    expect(
      engineWithCache.evaluateRequest({
        url: 'https://custom-cached-malware.fish.invalid/a',
        resourceType: 'mainFrame',
      }),
    ).toMatchObject({ blocked: true, category: 'malware' });
    expect(engineWithCache.getStats().lastRefreshedAt).not.toBeNull();

    // Now write a poisoned ads cache that blocks example.com -> MUST be rejected & fall back to bundled
    const poisonedAds = FiltersEngine.parse(
      '||example.com^\n||pagead2.googlesyndication.com^\n||ad.doubleclick.net^',
      ADBLOCK_ENGINE_PARSE_CONFIG,
    ).serialize();
    const adsCachePath = path.join(cacheDir, ADS_SNAPSHOT_FILENAME);
    fs.writeFileSync(adsCachePath, poisonedAds, { mode: 0o600 });
    if (process.platform !== 'win32') {
      fs.chmodSync(adsCachePath, 0o600);
    }
    fs.utimesSync(adsCachePath, future, future);

    const engineFallback = new FishAdblockEngine({ cacheDir, useCache: true });
    expect(
      engineFallback.evaluateRequest({
        url: 'https://example.com/assets/app.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }).blocked,
    ).toBe(false);
    expect(
      engineFallback.evaluateRequest({
        url: 'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        sourceUrl: 'https://example.com/',
        resourceType: 'script',
      }).blocked,
    ).toBe(true);
  });

  it('allows standard embedded auth/challenge iframe, script, XHR, and image URLs against bundled snapshots', () => {
    const engine = new FishAdblockEngine({ useCache: false });
    expect(engine.getStats().status).toBe('ready');

    const cases: Array<{
      url: string;
      sourceUrl: string;
      resourceType: ElectronResourceType;
    }> = [
      // google.com/recaptcha
      {
        url: 'https://www.google.com/recaptcha/api2/anchor?ar=1&k=example-sitekey',
        sourceUrl: 'https://example.com/login',
        resourceType: 'subFrame',
      },
      {
        url: 'https://www.google.com/recaptcha/api2/bframe?hl=en&k=example-sitekey',
        sourceUrl: 'https://example.com/login',
        resourceType: 'subFrame',
      },
      {
        url: 'https://www.google.com/recaptcha/api.js',
        sourceUrl: 'https://example.com/login',
        resourceType: 'script',
      },
      {
        url: 'https://www.google.com/recaptcha/enterprise.js',
        sourceUrl: 'https://example.com/login',
        resourceType: 'script',
      },
      {
        url: 'https://www.google.com/recaptcha/api2/reload?k=example-sitekey',
        sourceUrl: 'https://www.google.com/recaptcha/api2/bframe?hl=en&k=example-sitekey',
        resourceType: 'xhr',
      },
      {
        url: 'https://www.google.com/recaptcha/api2/payload?p=example&k=example-sitekey',
        sourceUrl: 'https://www.google.com/recaptcha/api2/bframe?hl=en&k=example-sitekey',
        resourceType: 'image',
      },
      // recaptcha.net
      {
        url: 'https://www.recaptcha.net/recaptcha/api2/anchor?ar=1&k=example-sitekey',
        sourceUrl: 'https://example.com/login',
        resourceType: 'subFrame',
      },
      {
        url: 'https://www.recaptcha.net/recaptcha/api.js',
        sourceUrl: 'https://example.com/login',
        resourceType: 'script',
      },
      {
        url: 'https://www.recaptcha.net/recaptcha/api2/reload?k=example-sitekey',
        sourceUrl: 'https://www.recaptcha.net/recaptcha/api2/bframe?hl=en&k=example-sitekey',
        resourceType: 'xhr',
      },
      // gstatic.com/recaptcha
      {
        url: 'https://www.gstatic.com/recaptcha/releases/example/recaptcha__en.js',
        sourceUrl: 'https://www.google.com/recaptcha/api2/anchor?ar=1&k=example-sitekey',
        resourceType: 'script',
      },
      {
        url: 'https://www.gstatic.com/recaptcha/api2/logo_48.png',
        sourceUrl: 'https://www.google.com/recaptcha/api2/anchor?ar=1&k=example-sitekey',
        resourceType: 'image',
      },
      // challenges.cloudflare.com
      {
        url: 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/example/sitekey/auto/normal',
        sourceUrl: 'https://example.com/login',
        resourceType: 'subFrame',
      },
      {
        url: 'https://challenges.cloudflare.com/turnstile/v0/api.js',
        sourceUrl: 'https://example.com/login',
        resourceType: 'script',
      },
      {
        url: 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/flow/ov1/example',
        sourceUrl:
          'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/example/sitekey/auto/normal',
        resourceType: 'xhr',
      },
      // js.hcaptcha.com
      {
        url: 'https://js.hcaptcha.com/1/api.js',
        sourceUrl: 'https://example.com/login',
        resourceType: 'script',
      },
      // newassets.hcaptcha.com
      {
        url: 'https://newassets.hcaptcha.com/captcha/v1/example/static/hcaptcha.html',
        sourceUrl: 'https://example.com/login',
        resourceType: 'subFrame',
      },
      {
        url: 'https://newassets.hcaptcha.com/captcha/v1/example/hcaptcha-checkbox.js',
        sourceUrl: 'https://newassets.hcaptcha.com/captcha/v1/example/static/hcaptcha.html',
        resourceType: 'script',
      },
      {
        url: 'https://newassets.hcaptcha.com/captcha/v1/example/static/themes/default/logo.png',
        sourceUrl: 'https://newassets.hcaptcha.com/captcha/v1/example/static/hcaptcha.html',
        resourceType: 'image',
      },
    ];

    for (const tc of cases) {
      const decision = engine.evaluateRequest({
        url: tc.url,
        sourceUrl: tc.sourceUrl,
        resourceType: tc.resourceType,
      });
      expect(decision.blocked, `expected ${tc.resourceType} ${tc.url} to be allowed`).toBe(false);
      expect(decision.reason).toBe('allowed');
    }

    const stats = engine.getStats();
    expect(stats.totalBlocked).toBe(0);
    expect(stats.malwareBlocked).toBe(0);
    expect(stats.adsBlocked).toBe(0);
  });
});
