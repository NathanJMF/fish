import { describe, expect, it } from 'vitest';
import {
  ActivityEventKindSchema,
  ActivityEventSchema,
  AdblockCategorySchema,
  AdblockDomainSchema,
  AdblockEngineStatusSchema,
  AdblockPolicySchema,
  AdblockPolicyUpdateSchema,
  AdblockStatsSchema,
  AgentTokenScopeSchema,
  AllowedCidrSchema,
  AllowedNavigationUrlSchema,
  BrowserAskHumanRequestSchema,
  BrowserAskHumanResponseSchema,
  BrowserClickRequestSchema,
  BrowserClickResponseSchema,
  BrowserCloseRequestSchema,
  BrowserCloseResponseSchema,
  BrowserEvaluateRequestSchema,
  BrowserEvaluateResponseSchema,
  BrowserFillSecretRequestSchema,
  BrowserFillSecretResponseSchema,
  BrowserHandleDialogRequestSchema,
  BrowserHandleDialogResponseSchema,
  BrowserListRequestSchema,
  BrowserListResponseSchema,
  BrowserNavigateRequestSchema,
  BrowserNavigateResponseSchema,
  BrowserOpenRequestSchema,
  BrowserOpenResponseSchema,
  BrowserPressRequestSchema,
  BrowserPressResponseSchema,
  BrowserScreenshotRequestSchema,
  BrowserScreenshotResponseSchema,
  BrowserScrollRequestSchema,
  BrowserScrollResponseSchema,
  BrowserSelectRequestSchema,
  BrowserSelectResponseSchema,
  BrowserSnapshotRequestSchema,
  BrowserSnapshotResponseSchema,
  BrowserTabCloseRequestSchema,
  BrowserTabCloseResponseSchema,
  BrowserTabNewRequestSchema,
  BrowserTabNewResponseSchema,
  BrowserTabSwitchRequestSchema,
  BrowserTabSwitchResponseSchema,
  BrowserTabsRequestSchema,
  BrowserTabsResponseSchema,
  BrowserTypeRequestSchema,
  BrowserTypeResponseSchema,
  BrowserUploadFileRequestSchema,
  BrowserUploadFileResponseSchema,
  BrowserWaitRequestSchema,
  BrowserWaitResponseSchema,
  ConsumerPairStatusSchema,
  ConsumerRedeemRequestSchema,
  ConsumerRedeemResponseSchema,
  DesktopConfigSchema,
  DialogTypeSchema,
  ElementRefSchema,
  FishNodeConfigSchema,
  LanTlsPinSchema,
  NeedsHumanReasonSchema,
  OpenActivityEventKindSchema,
  OpenActivityEventSchema,
  PROTOCOL_VERSION,
  PendingAuthSummarySchema,
  PendingDialogSummarySchema,
  PendingTlsApprovalSchema,
  SecretFieldSchema,
  SecretRefTokenSchema,
  SessionStateSchema,
  SessionSummarySchema,
  Sha256HexSchema,
  TAB_ID_REGEX,
  TOOL_SCHEMAS,
  TabIdSchema,
  TabSummarySchema,
  TlsPinDecisionSchema,
  TlsPinScopeSchema,
  ToolErrorCodeSchema,
  ToolNameSchema,
  TrustedLanCidrSchema,
  TrustedLanCidrsSchema,
  isIpInCidr,
  isValidAdblockDomain,
  isValidCidr,
  isValidRfc1918Ipv4Cidr,
  parseCidr,
  parseRfc1918Ipv4Cidr,
  type CdpEventHandler,
  type CdpSessionTransport,
  type ConsumerPipeTransport,
  type RedactorGuard,
  type SessionLock,
} from '../index.js';

const VALID_SHA256 = '0123456789abcdef'.repeat(4);
const VALID_SECRET_REF = `kpref_${'abcdef0123456789'.repeat(4)}`;
const NOW_ISO = '2026-12-18T00:00:00.000Z';
const PLUS_10D_ISO = '2026-12-28T00:00:00.000Z';
const PLUS_31D_ISO = '2027-01-18T00:00:01.000Z';

const SAMPLE_SESSION_SUMMARY = {
  sessionId: 'sess_router_01',
  title: 'Example Router',
  url: 'https://192.168.10.1/',
  origin: 'https://192.168.10.1',
  state: 'idle' as const,
  needsHumanReason: null,
  needsHumanMessage: null,
  secretTainted: false,
  controlEpoch: 1,
  ariaEpoch: 3,
  parentSessionId: null,
  createdAt: NOW_ISO,
  updatedAt: NOW_ISO,
};

const SAMPLE_DELTA = {
  sessionId: 'sess_router_01',
  url: 'https://192.168.10.1/webpages/index.html',
  title: 'Example Router',
  state: 'idle' as const,
  ariaEpoch: 4,
  controlEpoch: 1,
  urlChanged: true,
  titleChanged: false,
  dialogOpen: false,
  secretTainted: false,
};

describe('@fish/protocol — session & security contracts', () => {
  it('exports protocol version 0.3.2 and all session states / activity kinds / tool error codes', () => {
    expect(PROTOCOL_VERSION).toBe('0.3.2');

    expect(SessionStateSchema.options).toEqual([
      'idle',
      'working',
      'keeper_fill',
      'needs_human',
      'human_control',
      'paused',
      'closed',
    ]);

    expect(NeedsHumanReasonSchema.options).toEqual([
      'tls_pin',
      'captcha',
      'mfa',
      'payment',
      'agent_request',
      'auth_401',
    ]);

    expect(ActivityEventKindSchema.options).toContain('adblock_blocked');
    expect(ActivityEventKindSchema.options).toContain('session_paused');
    expect(ActivityEventKindSchema.options).toContain('session_resumed');
    expect(ActivityEventKindSchema.options).toContain('tab_opened');
    expect(ActivityEventKindSchema.options).toContain('tab_switched');
    expect(ActivityEventKindSchema.options).toContain('tab_closed');

    // TabIdSchema & TabSummarySchema
    expect(TAB_ID_REGEX.test('tab_abc-123_XYZ')).toBe(true);
    expect(TabIdSchema.safeParse('tab_01').success).toBe(true);
    expect(TabIdSchema.safeParse('tab_').success).toBe(false);
    expect(TabIdSchema.safeParse('not_a_tab').success).toBe(false);
    expect(TabIdSchema.safeParse('tab_bad/slash').success).toBe(false);
    expect(TabIdSchema.safeParse(`tab_${'a'.repeat(65)}`).success).toBe(false);

    const sampleTab = TabSummarySchema.parse({
      tabId: 'tab_01',
      index: 0,
      title: 'New Tab',
      url: 'about:blank',
      origin: null,
      active: true,
      loading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    });
    expect(sampleTab.origin).toBeNull();

    expect(ToolErrorCodeSchema.options).toContain('session_paused');
    expect(ToolErrorCodeSchema.options).toContain('keeper_fill_active');
    expect(ToolErrorCodeSchema.options).toContain('adblock_malware_blocked');

    expect(OpenActivityEventKindSchema.parse('future_v1_2_event')).toBe('future_v1_2_event');

    const parsedSummary = SessionSummarySchema.parse({
      ...SAMPLE_SESSION_SUMMARY,
      adblockBlockedCount: 7,
      pauseReason: null,
      ownerOnly: true,
      pendingDialog: { type: 'confirm', message: 'Continue?' },
      pendingAuth: {
        host: 'router.example.local',
        port: 443,
        realm: 'Admin',
        scheme: 'Basic',
        url: 'https://router.example.local/',
      },
      activeTabId: 'tab_01',
      tabs: [sampleTab],
      unknownFutureMinorField: 'stripped-cleanly',
    });
    expect(parsedSummary.sessionId).toBe('sess_router_01');
    expect(parsedSummary.adblockBlockedCount).toBe(7);
    expect(parsedSummary.ownerOnly).toBe(true);
    expect(parsedSummary.pendingDialog?.type).toBe('confirm');
    expect(parsedSummary.pendingAuth?.host).toBe('router.example.local');
    expect(parsedSummary.activeTabId).toBe('tab_01');
    expect(parsedSummary.tabs).toHaveLength(1);
    expect('unknownFutureMinorField' in parsedSummary).toBe(false);

    expect(DialogTypeSchema.options).toEqual(['alert', 'confirm', 'prompt', 'beforeunload']);
    expect(
      PendingDialogSummarySchema.parse({ type: 'prompt', message: 'Tag?', defaultPrompt: 'v1' })
        .defaultPrompt,
    ).toBe('v1');
    expect(
      PendingAuthSummarySchema.parse({
        host: '192.0.2.5',
        port: 8443,
        realm: 'Console',
        scheme: 'Digest',
        url: 'https://192.0.2.5:8443/',
      }).port,
    ).toBe(8443);

    const parsedEvent = ActivityEventSchema.parse({
      id: 'evt_1',
      sessionId: 'sess_router_01',
      timestamp: NOW_ISO,
      kind: 'session_paused',
      summary: 'Owner paused session',
      controlEpoch: 2,
      ok: true,
    });
    expect(parsedEvent.kind).toBe('session_paused');

    const openEvent = OpenActivityEventSchema.parse({
      id: 'evt_2',
      sessionId: 'sess_router_01',
      timestamp: NOW_ISO,
      kind: 'future_event_kind',
      summary: 'Forward-compatible kind',
    });
    expect(openEvent.kind).toBe('future_event_kind');
  });

  it('defaults AgentTokenScope to fail-closed (all false)', () => {
    const scope = AgentTokenScopeSchema.parse({});
    expect(scope).toEqual({
      allowKeeperFill: false,
      allowLanTargets: false,
      allowFileUpload: false,
    });
  });
});

describe('@fish/protocol — TLS pinning, RFC1918 CIDRs, general IPv4/IPv6 CIDRs & FishNodeConfig', () => {
  it('accepts exact 64-char lowercase hex SHA-256 and rejects malformed digests', () => {
    expect(Sha256HexSchema.parse(VALID_SHA256)).toBe(VALID_SHA256);

    const invalidDigests = [
      '',
      VALID_SHA256.toUpperCase(),
      VALID_SHA256.slice(0, 63),
      `${VALID_SHA256}0`,
      `g${VALID_SHA256.slice(1)}`,
      VALID_SHA256.match(/.{2}/g)!.join(':'),
      ` ${VALID_SHA256}`,
    ];

    for (const digest of invalidDigests) {
      expect(Sha256HexSchema.safeParse(digest).success, `expected failure for "${digest}"`).toBe(
        false,
      );
    }
  });

  it('validates LanTlsPin scope, 30-day persistent TTL cap, and PendingTlsApproval', () => {
    expect(TlsPinScopeSchema.options).toEqual(['session', 'persistent']);

    const sessionPin = LanTlsPinSchema.parse({
      origin: 'https://192.168.10.1',
      leafSha256: VALID_SHA256,
      scope: 'session',
      resolvedPrivateIp: '192.168.10.1',
      createdAt: NOW_ISO,
      expiresAt: null,
    });
    expect(sessionPin.scope).toBe('session');

    const persistentPin = LanTlsPinSchema.parse({
      origin: 'https://router.example.local:8443',
      leafSha256: VALID_SHA256,
      scope: 'persistent',
      resolvedPrivateIp: '192.168.10.1',
      createdAt: NOW_ISO,
      expiresAt: PLUS_10D_ISO,
    });
    expect(persistentPin.expiresAt).toBe(PLUS_10D_ISO);

    expect(
      LanTlsPinSchema.safeParse({
        origin: 'https://192.168.10.1',
        leafSha256: VALID_SHA256,
        scope: 'persistent',
        resolvedPrivateIp: '192.168.10.1',
        createdAt: NOW_ISO,
        expiresAt: null,
      }).success,
    ).toBe(false);

    expect(
      LanTlsPinSchema.safeParse({
        origin: 'https://192.168.10.1',
        leafSha256: VALID_SHA256,
        scope: 'persistent',
        resolvedPrivateIp: '192.168.10.1',
        createdAt: NOW_ISO,
        expiresAt: PLUS_31D_ISO,
      }).success,
    ).toBe(false);

    const pending = PendingTlsApprovalSchema.parse({
      approvalId: 'tls_appr_1',
      sessionId: 'sess_router_01',
      tabId: 'tab_lan_01',
      origin: 'https://192.168.10.1',
      url: 'https://192.168.10.1/',
      resolvedPrivateIp: '192.168.10.1',
      leafSha256: VALID_SHA256,
      subject: 'CN=192.168.10.1',
      issuer: 'CN=192.168.10.1',
      validFrom: NOW_ISO,
      validTo: PLUS_31D_ISO,
      errorCode: -202,
      errorDescription: 'ERR_CERT_AUTHORITY_INVALID',
      isSelfSigned: true,
      requestedAt: NOW_ISO,
    });
    expect(pending.sanList).toEqual([]);
    expect(pending.tabId).toBe('tab_lan_01');

    const decision = TlsPinDecisionSchema.parse({
      approvalId: 'tls_appr_1',
      approved: true,
    });
    expect(decision.scope).toBe('session');
  });

  it('strictly validates RFC1918 private IPv4 trustedLanCidrs', () => {
    const validCidrs = [
      '10.0.0.0/8',
      '10.20.30.0/24',
      '10.10.0.1/32',
      '172.16.0.0/12',
      '172.16.4.0/22',
      '172.31.255.0/24',
      '192.168.0.0/16',
      '192.168.10.0/24',
      '192.168.10.22/32',
    ];
    for (const cidr of validCidrs) {
      expect(isValidRfc1918Ipv4Cidr(cidr), `expected valid RFC1918 CIDR: ${cidr}`).toBe(true);
      expect(TrustedLanCidrSchema.safeParse(cidr).success).toBe(true);
      expect(parseRfc1918Ipv4Cidr(cidr)?.cidr).toBe(cidr);
    }

    const rejectedCidrs = [
      '',
      '*',
      '0.0.0.0/0',
      '127.0.0.0/8',
      '169.254.0.0/16',
      '100.64.0.0/10',
      '10.0.0.0/7',
      '172.16.0.0/11',
      '192.168.0.0/15',
      '192.168.10.1/24',
      '192.168.10.1',
      '010.0.0.0/8',
      'fc00::/7',
      '::/0',
    ];
    for (const bad of rejectedCidrs) {
      expect(isValidRfc1918Ipv4Cidr(bad), `expected rejected RFC1918 CIDR: ${bad}`).toBe(false);
    }

    expect(TrustedLanCidrsSchema.parse(undefined)).toEqual([]);
    expect(DesktopConfigSchema.parse({})).toEqual({ trustedLanCidrs: [] });
  });

  it('parses IPv4 and IPv6 CIDRs with parseCidr and matches IPv4-mapped IPv6 via isIpInCidr', () => {
    const cLoopback4 = parseCidr('127.0.0.0/8');
    const cRfc1918 = parseCidr('192.168.10.0/24');
    const cTen = parseCidr('10.0.0.0/8');
    const cCgnat = parseCidr('100.64.0.0/10');
    const cLoopback6 = parseCidr('::1/128');
    const cUla = parseCidr('fc00::/7');
    const cLinkLocal6 = parseCidr('fe80::/10');
    const cDoc6 = parseCidr('2001:0db8:0000:0000::/32');

    expect(cLoopback4?.family).toBe(4);
    expect(cRfc1918?.cidr).toBe('192.168.10.0/24');
    expect(cTen?.cidr).toBe('10.0.0.0/8');
    expect(cCgnat?.cidr).toBe('100.64.0.0/10');
    expect(cLoopback6).toMatchObject({ family: 6, cidr: '::1/128', prefixLength: 128 });
    expect(cUla).toMatchObject({ family: 6, cidr: 'fc00::/7', prefixLength: 7 });
    expect(cLinkLocal6).toMatchObject({ family: 6, cidr: 'fe80::/10', prefixLength: 10 });
    expect(cDoc6).toMatchObject({ family: 6, cidr: '2001:db8::/32', prefixLength: 32 });

    // IPv4 matching including ::ffff:a.b.c.d canonicalization
    expect(isIpInCidr('127.0.0.1', cLoopback4!)).toBe(true);
    expect(isIpInCidr('::ffff:127.0.0.1', cLoopback4!)).toBe(true);
    expect(isIpInCidr('192.168.10.42', cRfc1918!)).toBe(true);
    expect(isIpInCidr('::ffff:192.168.10.42', cRfc1918!)).toBe(true);
    expect(isIpInCidr('::ffff:c0a8:0a2a', cRfc1918!)).toBe(true);
    expect(isIpInCidr('192.168.11.1', cRfc1918!)).toBe(false);
    expect(isIpInCidr('::ffff:192.168.11.1', cRfc1918!)).toBe(false);
    expect(isIpInCidr('10.10.0.5', cTen!)).toBe(true);
    expect(isIpInCidr('::1', cLoopback4!)).toBe(false);

    // IPv6 matching including link-local zone IDs
    expect(isIpInCidr('::1', cLoopback6!)).toBe(true);
    expect(isIpInCidr('0:0:0:0:0:0:0:1', cLoopback6!)).toBe(true);
    expect(isIpInCidr('::2', cLoopback6!)).toBe(false);
    expect(isIpInCidr('fd12:3456:789a::1', cUla!)).toBe(true);
    expect(isIpInCidr('2001:db8::1', cUla!)).toBe(false);
    expect(isIpInCidr('fe80::1234', cLinkLocal6!)).toBe(true);
    expect(isIpInCidr('fe80::1234%eth0', cLinkLocal6!)).toBe(true);
    expect(isIpInCidr('fd00::1%eth0', cUla!)).toBe(false); // zone ID only valid on link-local

    // Explicit rejections
    const invalidGeneral = [
      '0.0.0.0/0',
      '::/0',
      '0:0:0:0:0:0:0:0/0',
      '192.168.10.1/24',
      '10.0.0.1/8',
      'fe80::1/10',
      'fc00::1/7',
      '::ffff:192.168.10.0/120',
      '::ffff:0:0/96',
      'fe80::%eth0/10',
      '[::1]/128',
      '127.0.0.1',
      '127.0.0.0/33',
      '::1/129',
      'not-a-cidr',
      '',
    ];
    for (const bad of invalidGeneral) {
      expect(isValidCidr(bad), `expected rejected CIDR: ${bad}`).toBe(false);
      expect(AllowedCidrSchema.safeParse(bad).success).toBe(false);
    }
  });

  it('strictly validates FishNodeConfigSchema (rejects unknown keys and wildcard CIDRs)', () => {
    expect(FishNodeConfigSchema.parse({})).toEqual({ trustedLanCidrs: [] });

    const validCfg = FishNodeConfigSchema.parse({
      nodeId: 'worker-01',
      nodeName: 'Example Worker',
      agentHost: '127.0.0.1',
      agentPort: 17420,
      ownerHost: '192.0.2.20',
      ownerPort: 17421,
      ownerAllowedCidrs: ['127.0.0.0/8', '::1/128', '10.10.0.0/24'],
      ownerClientAllowedFingerprints: [VALID_SHA256],
      ownerClientAllowedSubjects: ['CN=owner-client'],
      mtlsOnly: true,
      trustedLanCidrs: ['192.168.10.0/24'],
      keeperConsumerId: 'fish',
      adblock: {
        enabled: true,
        bypassDomains: ['example.com'],
        allowMalwareDomains: [],
        autoRefresh: false,
      },
      discovery: {
        enabled: false,
        registryUrl: 'https://registry.example.local:8443/api/v1/nodes',
        intervalMs: 30_000,
      },
    });
    expect(validCfg.mtlsOnly).toBe(true);
    expect(validCfg.adblock?.enabled).toBe(true);

    expect(FishNodeConfigSchema.safeParse({ unknownField: 1 }).success).toBe(false);
    expect(FishNodeConfigSchema.safeParse({ ownerAllowedCidrs: ['0.0.0.0/0'] }).success).toBe(false);
    expect(FishNodeConfigSchema.safeParse({ ownerAllowedCidrs: ['::/0'] }).success).toBe(false);
  });
});

describe('@fish/protocol — adblock schemas', () => {
  it('validates adblock categories, statuses, stats, policy, and strips disallowed fields on policy update', () => {
    expect(AdblockCategorySchema.options).toEqual(['malware', 'ads']);
    expect(AdblockEngineStatusSchema.options).toEqual([
      'ready',
      'disabled',
      'refreshing',
      'degraded',
      'error',
    ]);

    expect(isValidAdblockDomain('example.com')).toBe(true);
    expect(isValidAdblockDomain('.sub.example.com')).toBe(true);
    expect(isValidAdblockDomain('https://example.com/list.txt')).toBe(false);
    expect(isValidAdblockDomain('*.example.com')).toBe(false);
    expect(isValidAdblockDomain('..example.com')).toBe(false);
    expect(AdblockDomainSchema.safeParse('bad domain').success).toBe(false);

    const stats = AdblockStatsSchema.parse({
      enabled: true,
      totalBlocked: 10,
      malwareBlocked: 1,
      adsBlocked: 9,
      malwareRuleCount: 120_000,
      adsRuleCount: 80_000,
      bypassDomains: ['example.com'],
    });
    expect(stats.status).toBe('ready');
    expect(stats.lastRefreshedAt).toBeNull();
    expect(stats.allowMalwareDomains).toEqual([]);

    const policy = AdblockPolicySchema.parse({});
    expect(policy).toEqual({
      enabled: true,
      bypassDomains: [],
      allowMalwareDomains: [],
      autoRefresh: false,
    });

    // Policy update strips arbitrary list URLs and allowMalwareDomains
    const update = AdblockPolicyUpdateSchema.parse({
      enabled: false,
      bypassDomains: ['.docs.example.com'],
      filterListUrls: ['https://attacker.example/evil.txt'],
      allowMalwareDomains: ['malware.example'],
    } as Record<string, unknown>);
    expect(update).toEqual({
      enabled: false,
      bypassDomains: ['.docs.example.com'],
    });
    expect('filterListUrls' in update).toBe(false);
    expect('allowMalwareDomains' in update).toBe(false);
  });
});

describe('@fish/protocol — Keeper v0.3.1 Consumer Pipe wire contract', () => {
  it('validates SecretField, ConsumerRedeemRequest, ConsumerRedeemResponse, and ConsumerPairStatus', () => {
    expect(SecretFieldSchema.options).toEqual([
      'password',
      'username',
      'totp',
      'url',
      'attr',
      'file',
    ]);

    const req = ConsumerRedeemRequestSchema.parse({
      consumer_id: 'fish',
      consumer_secret: 'super-high-entropy-secret',
      origin: 'https://192.168.10.1',
      secret_ref: VALID_SECRET_REF,
    });
    expect(req.op).toBe('consumer_redeem_secret_ref');

    expect(
      ConsumerRedeemRequestSchema.safeParse({
        consumer_id: 'fish',
        consumer_secret: 'short',
        origin: 'https://192.168.10.1',
        secret_ref: VALID_SECRET_REF,
      }).success,
    ).toBe(false);

    expect(SecretRefTokenSchema.safeParse('not_a_token').success).toBe(false);

    const okResp = ConsumerRedeemResponseSchema.parse({
      ok: true,
      consumer_id: 'fish',
      origin: 'https://192.168.10.1',
      vault_id: '11111111-2222-4333-8444-555555555555',
      entry_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      field: 'password',
      value_b64: 'c2VjcmV0MTIz',
    });
    expect(okResp.ok).toBe(true);

    const errResp = ConsumerRedeemResponseSchema.parse({
      ok: false,
      error_code: 'scope_mismatch',
      message: 'origin mismatch',
    });
    expect(errResp.ok).toBe(false);

    const pairStatus = ConsumerPairStatusSchema.parse({
      state: 'paired_ram',
      consumerId: 'fish',
      pipePath: '/run/user/1000/keeper/consumer.sock',
    });
    expect(pairStatus.keychainStorage).toBe('ram_only');
  });
});

describe('@fish/protocol — navigation allowlist & all 21 MCP tool schemas', () => {
  it('allows http:, https:, about:blank and rejects dangerous schemes', () => {
    for (const url of [
      'https://192.168.10.1/',
      'https://example.com:8443/login?next=%2Fhome#top',
      'http://localhost:3000/health',
      'about:blank',
    ]) {
      expect(AllowedNavigationUrlSchema.safeParse(url).success).toBe(true);
    }

    for (const bad of [
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'file:///etc/passwd',
      'mailto:admin@example.com',
      'blob:https://example.com/1234',
      'ftp://192.0.2.1/file',
      'chrome://settings',
      'about:srcdoc',
      '',
    ]) {
      expect(BrowserNavigateRequestSchema.safeParse({ sessionId: 'sess_1', url: bad }).success).toBe(
        false,
      );
      expect(BrowserOpenRequestSchema.safeParse({ url: bad }).success).toBe(false);
    }
  });

  it('covers all 21 registered tool request and response schemas', () => {
    expect(ToolNameSchema.options).toHaveLength(21);
    expect(Object.keys(TOOL_SCHEMAS)).toHaveLength(21);

    expect(BrowserOpenRequestSchema.parse({ label: 'Router' }).label).toBe('Router');
    expect(
      BrowserOpenResponseSchema.parse({ session: SAMPLE_SESSION_SUMMARY }).session.sessionId,
    ).toBe('sess_router_01');
    expect(BrowserCloseRequestSchema.parse({ sessionId: 'sess_router_01' }).sessionId).toBe(
      'sess_router_01',
    );
    expect(
      BrowserCloseResponseSchema.parse({ sessionId: 'sess_router_01', closed: true }).closed,
    ).toBe(true);
    expect(BrowserListRequestSchema.parse({}).includeClosed).toBe(false);
    expect(
      BrowserListResponseSchema.parse({ sessions: [SAMPLE_SESSION_SUMMARY] }).sessions,
    ).toHaveLength(1);
    expect(
      BrowserNavigateResponseSchema.parse({
        sessionId: 'sess_router_01',
        url: 'https://192.168.10.1/',
        title: 'Example Router',
        status: 200,
        state: 'idle',
        ariaEpoch: 1,
        controlEpoch: 1,
      }).status,
    ).toBe(200);
    expect(BrowserSnapshotRequestSchema.parse({ sessionId: 'sess_router_01' }).maxChars).toBe(
      32_000,
    );
    expect(
      BrowserSnapshotResponseSchema.parse({
        sessionId: 'sess_router_01',
        url: 'https://192.168.10.1/',
        title: 'Example Router',
        ariaEpoch: 1,
        controlEpoch: 1,
        secretTainted: false,
        truncated: false,
        yaml: '- textbox "Password" [ref=@e3]',
      }).yaml,
    ).toContain('@e3');
    expect(
      BrowserClickRequestSchema.parse({ sessionId: 'sess_router_01', ref: '@e5' }).button,
    ).toBe('left');
    expect(BrowserClickResponseSchema.parse(SAMPLE_DELTA).ariaEpoch).toBe(4);
    expect(
      BrowserTypeRequestSchema.parse({
        sessionId: 'sess_router_01',
        ref: '@e2',
        text: 'admin',
      }).clear,
    ).toBe(false);
    expect(BrowserTypeResponseSchema.parse(SAMPLE_DELTA).urlChanged).toBe(true);
    expect(
      BrowserSelectRequestSchema.parse({
        sessionId: 'sess_router_01',
        ref: '@e7',
        values: ['WPA3'],
      }).values,
    ).toEqual(['WPA3']);
    expect(BrowserSelectResponseSchema.parse(SAMPLE_DELTA).state).toBe('idle');
    expect(
      BrowserPressRequestSchema.parse({
        sessionId: 'sess_router_01',
        key: 'Enter',
      }).modifiers,
    ).toEqual([]);
    expect(BrowserPressResponseSchema.parse(SAMPLE_DELTA).controlEpoch).toBe(1);
    expect(
      BrowserScrollRequestSchema.parse({
        sessionId: 'sess_router_01',
        direction: 'down',
      }).amount,
    ).toBe(600);
    expect(BrowserScrollResponseSchema.parse(SAMPLE_DELTA).dialogOpen).toBe(false);
    expect(
      BrowserWaitRequestSchema.parse({
        sessionId: 'sess_router_01',
        condition: { kind: 'text', text: 'Network Map' },
      }).timeoutMs,
    ).toBe(15_000);
    expect(
      BrowserWaitResponseSchema.parse({
        sessionId: 'sess_router_01',
        matched: true,
        elapsedMs: 420,
        url: 'https://192.168.10.1/',
        title: 'Example Router',
        ariaEpoch: 5,
        controlEpoch: 1,
      }).matched,
    ).toBe(true);
    expect(BrowserScreenshotRequestSchema.parse({ sessionId: 'sess_router_01' }).format).toBe(
      'png',
    );
    expect(
      BrowserScreenshotResponseSchema.parse({
        sessionId: 'sess_router_01',
        mimeType: 'image/png',
        dataBase64: 'iVBORw0KGgo=',
        width: 1280,
        height: 720,
        annotated: true,
        redacted: true,
        ariaEpoch: 5,
        controlEpoch: 1,
      }).redacted,
    ).toBe(true);
    expect(
      BrowserEvaluateRequestSchema.parse({
        sessionId: 'sess_router_01',
        expression: 'document.title',
      }).awaitPromise,
    ).toBe(true);
    expect(
      BrowserEvaluateResponseSchema.parse({
        sessionId: 'sess_router_01',
        value: 'Example Router',
      }).truncated,
    ).toBe(false);
    expect(ElementRefSchema.parse('@f1e4')).toBe('@f1e4');
    expect(
      BrowserFillSecretRequestSchema.parse({
        sessionId: 'sess_router_01',
        ref: '@e3',
        secretRef: VALID_SECRET_REF,
      }).clear,
    ).toBe(true);
    expect(
      BrowserFillSecretResponseSchema.parse({
        sessionId: 'sess_router_01',
        filled: true,
        submitted: true,
        field: 'password',
        origin: 'https://192.168.10.1',
        secretTainted: true,
        url: 'https://192.168.10.1/',
        title: 'Example Router',
        ariaEpoch: 5,
        controlEpoch: 1,
      }).secretTainted,
    ).toBe(true);
    expect(
      BrowserAskHumanRequestSchema.parse({
        sessionId: 'sess_router_01',
        reason: 'mfa',
        message: 'Please approve MFA',
      }).timeoutMs,
    ).toBe(300_000);
    expect(
      BrowserAskHumanResponseSchema.parse({
        sessionId: 'sess_router_01',
        resolved: true,
        state: 'idle',
        url: 'https://192.168.10.1/dashboard',
        title: 'Dashboard',
        ariaEpoch: 6,
        controlEpoch: 3,
      }).humanNote,
    ).toBeNull();
    expect(
      BrowserHandleDialogRequestSchema.parse({
        sessionId: 'sess_router_01',
        accept: true,
      }).accept,
    ).toBe(true);
    expect(
      BrowserHandleDialogResponseSchema.parse({
        sessionId: 'sess_router_01',
        handled: true,
        dialogType: 'confirm',
        message: 'Reboot router?',
        ariaEpoch: 6,
        controlEpoch: 3,
      }).dialogType,
    ).toBe('confirm');
    expect(
      BrowserUploadFileRequestSchema.parse({
        sessionId: 'sess_router_01',
        ref: '@e12',
        filePaths: ['/tmp/example-firmware.bin'],
      }).filePaths,
    ).toHaveLength(1);
    expect(
      BrowserUploadFileResponseSchema.parse({
        sessionId: 'sess_router_01',
        uploadedCount: 1,
        fileNames: ['example-firmware.bin'],
        ariaEpoch: 7,
        controlEpoch: 3,
      }).uploadedCount,
    ).toBe(1);

    const sampleTab = {
      tabId: 'tab_01',
      index: 0,
      title: 'Example Router',
      url: 'https://192.168.10.1/',
      origin: 'https://192.168.10.1',
      active: true,
      loading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt: NOW_ISO,
      updatedAt: NOW_ISO,
    };

    expect(BrowserTabsRequestSchema.parse({ sessionId: 'sess_router_01' }).sessionId).toBe(
      'sess_router_01',
    );
    expect(
      BrowserTabsResponseSchema.parse({
        sessionId: 'sess_router_01',
        activeTabId: 'tab_01',
        tabs: [sampleTab],
      }).tabs,
    ).toHaveLength(1);

    expect(
      BrowserTabNewRequestSchema.parse({
        sessionId: 'sess_router_01',
        url: 'https://example.com/',
        activate: false,
      }).activate,
    ).toBe(false);
    expect(
      BrowserTabNewRequestSchema.safeParse({
        sessionId: 'sess_router_01',
        url: 'javascript:alert(1)',
      }).success,
    ).toBe(false);
    expect(
      BrowserTabNewResponseSchema.parse({
        sessionId: 'sess_router_01',
        tab: sampleTab,
        activeTabId: 'tab_01',
        tabs: [sampleTab],
        ariaEpoch: 8,
        controlEpoch: 3,
      }).ariaEpoch,
    ).toBe(8);

    expect(
      BrowserTabSwitchRequestSchema.parse({
        sessionId: 'sess_router_01',
        tabId: 'tab_01',
      }).tabId,
    ).toBe('tab_01');
    expect(
      BrowserTabSwitchResponseSchema.parse({
        sessionId: 'sess_router_01',
        tab: sampleTab,
        activeTabId: 'tab_01',
        tabs: [sampleTab],
        ariaEpoch: 9,
        controlEpoch: 3,
      }).activeTabId,
    ).toBe('tab_01');

    expect(
      BrowserTabCloseRequestSchema.parse({
        sessionId: 'sess_router_01',
        tabId: 'tab_02',
      }).tabId,
    ).toBe('tab_02');
    expect(
      BrowserTabCloseResponseSchema.parse({
        sessionId: 'sess_router_01',
        closedTabId: 'tab_02',
        activeTabId: 'tab_01',
        tabs: [sampleTab],
        ariaEpoch: 10,
        controlEpoch: 3,
      }).closedTabId,
    ).toBe('tab_02');
  });
});

describe('@fish/protocol — consolidated interface contracts', () => {
  it('supports mock implementations of CdpSessionTransport, RedactorGuard, extended SessionLock, and ConsumerPipeTransport', async () => {
    const listeners = new Map<string, Set<CdpEventHandler>>();
    const cdp: CdpSessionTransport = {
      async send<T = Record<string, unknown>>() {
        return {} as T;
      },
      on(event, handler) {
        const set = listeners.get(event) ?? new Set<CdpEventHandler>();
        set.add(handler);
        listeners.set(event, set);
      },
      off(event, handler) {
        listeners.get(event)?.delete(handler);
      },
    };

    let tainted = false;
    const taintedNodes = new Set<number>();
    const guard: RedactorGuard = {
      isSessionTainted: () => tainted,
      markTainted: () => {
        tainted = true;
      },
      registerSecret: () => {
        tainted = true;
      },
      isTaintedNode: (id) => taintedNodes.has(id),
      addTaintedNode: (id) => {
        taintedNodes.add(id);
      },
      scrubText: (text) => text,
      assertEvaluateAllowed: () => {
        if (tainted) throw new Error('evaluate blocked');
      },
      assertActionAllowed: () => {},
      getRedactionRects: async () => [],
      zeroize: () => {
        taintedNodes.clear();
      },
    };

    let epoch = 0;
    let human = false;
    let paused = false;
    let nonPreemptible = false;
    const lock: SessionLock = {
      async withExclusive(fn, options) {
        nonPreemptible = Boolean(options?.nonPreemptible);
        try {
          return await fn(new AbortController().signal, epoch);
        } finally {
          nonPreemptible = false;
        }
      },
      async acquireHumanTakeover(_options) {
        paused = false;
        human = true;
        epoch += 1;
        return epoch;
      },
      async releaseHumanTakeover(options) {
        human = false;
        paused = Boolean(options?.pause);
        epoch += 1;
        return epoch;
      },
      async setPaused(nextPaused) {
        paused = nextPaused;
        epoch += 1;
        return epoch;
      },
      isPaused: () => paused,
      isNonPreemptibleActive: () => nonPreemptible,
      getControlEpoch: () => epoch,
      isHumanControl: () => human,
    };

    const pipe: ConsumerPipeTransport = {
      async redeemSecretRef(request) {
        return {
          ok: true,
          consumer_id: request.consumer_id,
          origin: request.origin,
          vault_id: '11111111-2222-4333-8444-555555555555',
          entry_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
          field: 'password',
          value_b64: 'c2VjcmV0',
        };
      },
    };

    expect(await cdp.send('Runtime.enable')).toEqual({});
    guard.markTainted();
    expect(guard.isSessionTainted()).toBe(true);
    expect(() => guard.assertEvaluateAllowed()).toThrow();

    await lock.withExclusive(
      async () => {
        expect(lock.isNonPreemptibleActive()).toBe(true);
      },
      { nonPreemptible: true },
    );
    expect(lock.isNonPreemptibleActive()).toBe(false);

    expect(await lock.acquireHumanTakeover({ timeoutMs: 5000 })).toBe(1);
    expect(lock.isHumanControl()).toBe(true);
    expect(await lock.releaseHumanTakeover({ pause: true })).toBe(2);
    expect(lock.isHumanControl()).toBe(false);
    expect(lock.isPaused()).toBe(true);
    expect(await lock.setPaused(false)).toBe(3);
    expect(lock.isPaused()).toBe(false);

    const redeemed = await pipe.redeemSecretRef({
      op: 'consumer_redeem_secret_ref',
      consumer_id: 'fish',
      consumer_secret: 'high-entropy-secret',
      origin: 'https://192.168.10.1',
      secret_ref: VALID_SECRET_REF,
    });
    expect(redeemed.ok).toBe(true);
  });
});
