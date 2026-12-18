import { describe, expect, it } from 'vitest';
import {
  ELECTRON_TO_ADBLOCK_RESOURCE_TYPE,
  extractHostname,
  isMainFrameResourceType,
  mapElectronResourceType,
  matchesAnyDomainRule,
  matchesDomainRule,
  type ElectronResourceType,
} from '../index.js';

describe('ELECTRON_TO_ADBLOCK_RESOURCE_TYPE', () => {
  const EXPECTED_MAPPINGS: Record<ElectronResourceType, string> = {
    mainFrame: 'main_frame',
    subFrame: 'sub_frame',
    xhr: 'xmlhttprequest',
    webSocket: 'websocket',
    stylesheet: 'stylesheet',
    script: 'script',
    image: 'image',
    font: 'font',
    object: 'object',
    ping: 'ping',
    cspReport: 'csp_report',
    media: 'media',
    other: 'other',
  };

  it('explicitly maps all 13 Electron webRequest resource types and is frozen', () => {
    expect(Object.isFrozen(ELECTRON_TO_ADBLOCK_RESOURCE_TYPE)).toBe(true);
    expect(Object.keys(ELECTRON_TO_ADBLOCK_RESOURCE_TYPE)).toHaveLength(13);

    for (const [electronType, adblockType] of Object.entries(EXPECTED_MAPPINGS)) {
      expect(
        ELECTRON_TO_ADBLOCK_RESOURCE_TYPE[electronType as ElectronResourceType],
      ).toBe(adblockType);
      expect(mapElectronResourceType(electronType)).toBe(adblockType);
    }
  });

  it('defaults unknown and prototype-property resource types safely to other', () => {
    expect(mapElectronResourceType('unknownType')).toBe('other');
    expect(mapElectronResourceType('')).toBe('other');
    expect(mapElectronResourceType('fetch')).toBe('other');
    expect(mapElectronResourceType('__proto__')).toBe('other');
    expect(mapElectronResourceType('toString')).toBe('other');
    expect(mapElectronResourceType('constructor')).toBe('other');
  });

  it('identifies mainFrame independently', () => {
    expect(isMainFrameResourceType('mainFrame')).toBe(true);
    expect(isMainFrameResourceType('subFrame')).toBe(false);
    expect(isMainFrameResourceType('main_frame')).toBe(false);
    expect(isMainFrameResourceType('script')).toBe(false);
  });
});

describe('matchesDomainRule & extractHostname', () => {
  it('matches exact domain rules case-insensitively without partial suffix leaks', () => {
    expect(matchesDomainRule('example.com', 'example.com')).toBe(true);
    expect(matchesDomainRule('EXAMPLE.COM', 'example.com')).toBe(true);
    expect(matchesDomainRule('example.com.', 'example.com')).toBe(true);

    expect(matchesDomainRule('sub.example.com', 'example.com')).toBe(false);
    expect(matchesDomainRule('notexample.com', 'example.com')).toBe(false);
    expect(matchesDomainRule('example.com.evil.invalid', 'example.com')).toBe(false);
  });

  it('matches leading-dot suffix rules for apex and subdomains without partial suffix leaks', () => {
    expect(matchesDomainRule('example.com', '.example.com')).toBe(true);
    expect(matchesDomainRule('sub.example.com', '.example.com')).toBe(true);
    expect(matchesDomainRule('a.b.example.com', '.example.com')).toBe(true);
    expect(matchesDomainRule('SUB.EXAMPLE.COM.', '.example.com')).toBe(true);

    expect(matchesDomainRule('notexample.com', '.example.com')).toBe(false);
    expect(matchesDomainRule('example.com.evil.invalid', '.example.com')).toBe(false);
  });

  it('handles invalid/empty inputs and matchesAnyDomainRule safely', () => {
    expect(matchesDomainRule('', 'example.com')).toBe(false);
    expect(matchesDomainRule('example.com', '')).toBe(false);
    expect(matchesDomainRule('example.com', '.')).toBe(false);
    expect(matchesDomainRule('example.com', '..example.com')).toBe(false);

    expect(matchesAnyDomainRule(null, ['example.com'])).toBe(false);
    expect(matchesAnyDomainRule('sub.example.com', ['other.test', '.example.com'])).toBe(true);
  });

  it('extracts normalized hostnames from valid URLs and returns null for invalid URLs', () => {
    expect(extractHostname('https://Sub.Example.COM:8443/path?x=1')).toBe('sub.example.com');
    expect(extractHostname('wss://stream.example.org/ws')).toBe('stream.example.org');
    expect(extractHostname('about:blank')).toBeNull();
    expect(extractHostname('not a url')).toBeNull();
  });
});
