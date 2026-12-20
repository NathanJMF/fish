import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AD_CANARY_URLS, FishAdblockEngine, MALWARE_CANARY_URL } from '@fish/adblock';
import { SessionLockImpl } from '@fish/browser-engine';
import { AgentTokenStore, executeAuthorizedTool } from '@fish/control-plane';
import type { ActivityEvent, PendingTlsApproval } from '@fish/protocol';
import {
  FISH_TRUSTED_LAN_CIDRS_ENV,
  LanTlsPinStore,
  PendingNavigationTracker,
  ScreencastManager,
  SecurityStartupError,
  SessionManager,
  SessionPoolLimitError,
  TrustedLanCidrConfigError,
  assertSafeProcessArgv,
  classifyLanTarget,
  computeLeafSha256,
  createCertificateVerifyProc,
  createFishRuntime,
  createOnBeforeRequestGuard,
  createOnResponseStartedGuard,
  isBlockedTaintedShortcut,
  isPrivateLanIp,
  isVerifiedLanTarget,
  loadFishConfig,
  matchTrustedLanCidr,
  parseTrustedLanCidrs,
  parseTrustedLanCidrsEnv,
  parseX509CertificateMetadata,
  type CertificateVerifyProcRequest,
  type DownloadItemLike,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type OnBeforeRequestListenerDetails,
  type OnBeforeRequestResponse,
  type OnResponseStartedListenerDetails,
  type ResolvedHost,
  type SessionFactory,
  type SessionLike,
  type TrustedLanCidrAuditEvent,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
  type WindowOpenHandlerDetails,
  type WindowOpenHandlerResponse,
} from '../index.js';

// ============================================================================
// Pure Node crypto X.509v3 self-signed CA:FALSE 20-year certificate generator
// ============================================================================

function derEncodeLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derEncodeLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bytes: Buffer): Buffer {
  let buf = bytes;
  while (buf.length > 1 && buf[0] === 0 && (buf[1]! & 0x80) === 0) {
    buf = buf.subarray(1);
  }
  if (buf[0]! & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number.parseInt(p, 10));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    const encoded: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(value: string): Buffer {
  return derTag(0x0c, Buffer.from(value, 'utf8'));
}

function derGeneralizedTime(date: Date): Buffer {
  const pad = (n: number, w = 2): string => String(n).padStart(w, '0');
  const str =
    `${pad(date.getUTCFullYear(), 4)}` +
    `${pad(date.getUTCMonth() + 1)}` +
    `${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}` +
    `${pad(date.getUTCMinutes())}` +
    `${pad(date.getUTCSeconds())}Z`;
  return derTag(0x18, Buffer.from(str, 'ascii'));
}

function derOctetString(content: Buffer): Buffer {
  return derTag(0x04, content);
}

function derBitString(content: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), content]));
}

function derBoolean(value: boolean): Buffer {
  return derTag(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function generateSelfSignedCertPem(options: {
  cn: string;
  sanDns?: string[];
  sanIps?: string[];
  yearsValid?: number;
  isCa?: boolean;
}): { pem: string; der: Buffer; expectedSha256: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) | 0x01;

  const sha256WithRsaAlg = derSequence([
    derOid('1.2.840.113549.1.1.11'),
    Buffer.from([0x05, 0x00]),
  ]);

  const name = derSequence([
    derSet([derSequence([derOid('2.5.4.3'), derUtf8String(options.cn)])]),
  ]);

  const notBefore = new Date(Date.UTC(2026, 0, 1, 0, 0, 0));
  const notAfter = new Date(Date.UTC(2026 + (options.yearsValid ?? 20), 0, 1, 0, 0, 0));
  const validity = derSequence([derGeneralizedTime(notBefore), derGeneralizedTime(notAfter)]);

  const bcValue = options.isCa ? derSequence([derBoolean(true)]) : derSequence([]);
  const bcExtension = derSequence([
    derOid('2.5.29.19'),
    derBoolean(true),
    derOctetString(bcValue),
  ]);

  const sanEntries: Buffer[] = [];
  for (const dns of options.sanDns ?? []) {
    sanEntries.push(derTag(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const ip of options.sanIps ?? []) {
    const octets = ip.split('.').map((n) => Number.parseInt(n, 10));
    sanEntries.push(derTag(0x87, Buffer.from(octets)));
  }

  const extensionsList: Buffer[] = [bcExtension];
  if (sanEntries.length > 0) {
    extensionsList.push(
      derSequence([derOid('2.5.29.17'), derOctetString(derSequence(sanEntries))]),
    );
  }

  const tbsCertificate = derSequence([
    derTag(0xa0, derInteger(Buffer.from([0x02]))),
    derInteger(serial),
    sha256WithRsaAlg,
    name,
    validity,
    name,
    spkiDer,
    derTag(0xa3, derSequence(extensionsList)),
  ]);

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSequence([tbsCertificate, sha256WithRsaAlg, derBitString(signature)]);

  const b64 = certDer.toString('base64');
  const wrapped = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
  const pem = `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----\n`;
  const expectedSha256 = crypto.createHash('sha256').update(certDer).digest('hex');

  return { pem, der: certDer, expectedSha256 };
}

// ============================================================================
// Mock Electron 35.7.5 Candidate B Headless Test Harness
// ============================================================================

class MockDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
  attachedVersion: string | undefined;
  readonly commands: Array<{
    method: string;
    params: Record<string, unknown>;
    sessionId?: string;
  }> = [];
  commandHandler?: (
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ) => unknown;

  attach(protocolVersion?: string): void {
    this.attached = true;
    this.attachedVersion = protocolVersion;
  }

  detach(): void {
    this.attached = false;
  }

  isAttached(): boolean {
    return this.attached;
  }

  async sendCommand<T = Record<string, unknown>>(
    method: string,
    commandParams: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    this.commands.push({ method, params: commandParams, sessionId });
    if (this.commandHandler) {
      return (await this.commandHandler(method, commandParams, sessionId)) as T;
    }
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]).toString('base64'),
      } as T;
    }
    return {} as T;
  }

  emitCdpEvent(
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): void {
    this.emit('message', { preventDefault() {} }, method, params, sessionId);
  }
}

class MockSession extends EventEmitter implements SessionLike {
  readonly partition: string;
  verifyProc:
    | ((
        request: CertificateVerifyProcRequest,
        callback: (verificationResult: number) => void,
      ) => void)
    | null = null;
  beforeRequestListener:
    | ((
        details: OnBeforeRequestListenerDetails,
        callback: (response: OnBeforeRequestResponse) => void,
      ) => void)
    | null = null;
  beforeRequestRegistrations = 0;
  responseStartedListener: ((details: OnResponseStartedListenerDetails) => void) | null = null;
  permissionRequestHandler: Parameters<SessionLike['setPermissionRequestHandler']>[0] = null;
  permissionCheckHandler: NonNullable<
    Parameters<NonNullable<SessionLike['setPermissionCheckHandler']>>[0]
  > | null = null;

  setCertificateVerifyProcCalls = 0;
  clearHostResolverCacheCalls = 0;
  closeAllConnectionsCalls = 0;
  clearAuthCacheCalls = 0;
  clearStorageDataCalls = 0;
  readonly dnsMap = new Map<string, string[]>();

  readonly webRequest = {
    onBeforeRequest: (
      _filter: unknown,
      listener:
        | ((
            details: OnBeforeRequestListenerDetails,
            callback: (response: OnBeforeRequestResponse) => void,
          ) => void)
        | null,
    ) => {
      this.beforeRequestRegistrations += 1;
      this.beforeRequestListener = listener;
    },
    onResponseStarted: (
      _filter: unknown,
      listener: ((details: OnResponseStartedListenerDetails) => void) | null,
    ) => {
      this.responseStartedListener = listener;
    },
  };

  constructor(partition: string) {
    super();
    this.partition = partition;
  }

  setCertificateVerifyProc(
    proc:
      | ((
          request: CertificateVerifyProcRequest,
          callback: (verificationResult: number) => void,
        ) => void)
      | null,
  ): void {
    this.setCertificateVerifyProcCalls += 1;
    this.verifyProc = proc;
  }

  async resolveHost(host: string): Promise<ResolvedHost> {
    const ips = this.dnsMap.get(host.toLowerCase()) ?? [];
    return {
      endpoints: ips.map((address) => ({ address })),
    };
  }

  async clearHostResolverCache(): Promise<void> {
    this.clearHostResolverCacheCalls += 1;
  }

  async closeAllConnections(): Promise<void> {
    this.closeAllConnectionsCalls += 1;
  }

  async clearAuthCache(): Promise<void> {
    this.clearAuthCacheCalls += 1;
  }

  async clearStorageData(): Promise<void> {
    this.clearStorageDataCalls += 1;
  }

  setPermissionRequestHandler(
    handler: Parameters<SessionLike['setPermissionRequestHandler']>[0],
  ): void {
    this.permissionRequestHandler = handler;
  }

  setPermissionCheckHandler(
    handler: Parameters<NonNullable<SessionLike['setPermissionCheckHandler']>>[0],
  ): void {
    this.permissionCheckHandler = handler;
  }
}

class MockWebContents extends EventEmitter implements WebContentsLike {
  readonly id: number;
  readonly mainFrame: WebFrameMainLike;
  readonly session: MockSession;
  readonly debugger = new MockDebugger();
  destroyed = false;
  url = 'about:blank';
  title = '';
  focusCalls = 0;
  stopCalls = 0;
  closeCalls = 0;
  painting = false;
  frameRate = 60;
  readonly paintingHistory: Array<'start' | 'stop'> = [];
  readonly frameRateHistory: number[] = [];
  webrtcPolicy: string | undefined;
  windowOpenHandler:
    | ((details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse)
    | null = null;

  constructor(id: number, session: MockSession, url = 'about:blank') {
    super();
    this.id = id;
    this.session = session;
    this.url = url;
    this.mainFrame = {
      routingId: id * 100,
      frameTreeNodeId: id * 100,
      url,
      top: null,
    };
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }

  getURL(): string {
    return this.url;
  }

  getTitle(): string {
    return this.title;
  }

  async loadURL(url: string): Promise<void> {
    this.url = url;
  }

  stop(): void {
    this.stopCalls += 1;
  }

  focus(): void {
    this.focusCalls += 1;
  }

  close(): void {
    this.closeCalls += 1;
    this.destroyed = true;
    this.emit('destroyed');
  }

  startPainting(): void {
    this.painting = true;
    this.paintingHistory.push('start');
  }

  stopPainting(): void {
    this.painting = false;
    this.paintingHistory.push('stop');
  }

  isPainting(): boolean {
    return this.painting;
  }

  setFrameRate(fps: number): void {
    this.frameRate = fps;
    this.frameRateHistory.push(fps);
  }

  getFrameRate(): number {
    return this.frameRate;
  }

  setWindowOpenHandler(
    handler: (details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse,
  ): void {
    this.windowOpenHandler = handler;
  }

  setWebRTCIPHandlingPolicy(policy: string): void {
    this.webrtcPolicy = policy;
  }
}

class MockHeadlessWindow implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  readonly options: HeadlessWindowOptions;
  width: number;
  height: number;
  destroyed = false;

  constructor(webContents: MockWebContents, options: HeadlessWindowOptions) {
    this.webContents = webContents;
    this.options = options;
    this.width = options.width;
    this.height = options.height;
  }

  setContentSize(width: number, height: number): void {
    this.width = width;
    this.height = height;
  }

  getContentSize(): [number, number] {
    return [this.width, this.height];
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }

  destroy(): void {
    this.destroyed = true;
    if (!this.webContents.isDestroyed()) {
      this.webContents.close();
    }
  }

  close(): void {
    this.destroy();
  }
}

function createHarness() {
  let nextWcId = 1;
  const sessionsByPartition = new Map<string, MockSession>();
  const createdWindows: MockHeadlessWindow[] = [];

  const sessionFactory: SessionFactory = {
    fromPartition(partition: string): SessionLike {
      let ses = sessionsByPartition.get(partition);
      if (!ses) {
        ses = new MockSession(partition);
        sessionsByPartition.set(partition, ses);
      }
      return ses;
    },
  };

  const createHeadlessWindow = (options: HeadlessWindowOptions): MockHeadlessWindow => {
    const wc = new MockWebContents(nextWcId++, options.webPreferences.session as MockSession);
    const win = new MockHeadlessWindow(wc, options);
    createdWindows.push(win);
    return win;
  };

  return {
    sessionFactory,
    createHeadlessWindow,
    sessionsByPartition,
    createdWindows,
  };
}

function invokeVerifyProc(
  verifyProc: (
    request: CertificateVerifyProcRequest,
    callback: (result: number) => void,
  ) => void,
  request: CertificateVerifyProcRequest,
): Promise<number> {
  return new Promise<number>((resolve) => {
    verifyProc(request, (result) => resolve(result));
  });
}

function invokeBeforeRequest(
  guard: (
    details: OnBeforeRequestListenerDetails,
    callback: (response: OnBeforeRequestResponse) => void,
  ) => void,
  details: OnBeforeRequestListenerDetails,
): OnBeforeRequestResponse {
  let captured: OnBeforeRequestResponse = {};
  guard(details, (response) => {
    captured = response;
  });
  return captured;
}

// ============================================================================
// Test Suite (100% Zero-PII Fixtures — RFC 1918 192.168.10.x / 10.10.0.x / 203.0.113.x)
// ============================================================================

describe('Fish Runtime Security — LAN TLS, PNA, Dual-Port SSRF, Unified Adblock & Candidate B', () => {
  const routerCert = generateSelfSignedCertPem({
    cn: 'tplinkwifi.net',
    sanDns: ['tplinkwifi.net'],
    sanIps: ['192.168.10.1'],
    yearsValid: 20,
    isCa: false,
  });

  const alternateCert = generateSelfSignedCertPem({
    cn: 'tplinkwifi.net',
    sanDns: ['tplinkwifi.net'],
    sanIps: ['192.168.10.1'],
    yearsValid: 20,
    isCa: false,
  });

  const labServerCert = generateSelfSignedCertPem({
    cn: '192.168.10.22',
    sanIps: ['192.168.10.22'],
    yearsValid: 10,
    isCa: false,
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('1. Real X.509 CA:FALSE 20-year cert & LAN TLS Pinning Policy', () => {
    it('computes exact lowercase DER SHA-256 fingerprint from PEM', () => {
      const parsed = new crypto.X509Certificate(routerCert.pem);
      expect(parsed.verify(parsed.publicKey)).toBe(true);
      expect(parsed.ca).toBe(false);
      expect(parsed.subject).toContain('CN=tplinkwifi.net');
      expect(
        new Date(parsed.validTo).getUTCFullYear() - new Date(parsed.validFrom).getUTCFullYear(),
      ).toBe(20);

      const computed = computeLeafSha256(routerCert.pem);
      expect(computed).toBe(routerCert.expectedSha256);
      expect(computed).toMatch(/^[0-9a-f]{64}$/);

      const meta = parseX509CertificateMetadata(routerCert.pem);
      expect(meta.leafSha256).toBe(routerCert.expectedSha256);
      expect(meta.isSelfSigned).toBe(true);
      expect(meta.isCa).toBe(false);
      expect(meta.sanList.some((s) => s.includes('tplinkwifi.net'))).toBe(true);
    });

    it('strictly classifies RFC1918 & ULA while excluding loopback and link-local/cloud-metadata', () => {
      expect(isPrivateLanIp('10.10.0.1')).toBe(true);
      expect(isPrivateLanIp('172.16.5.9')).toBe(true);
      expect(isPrivateLanIp('172.31.255.254')).toBe(true);
      expect(isPrivateLanIp('192.168.10.1')).toBe(true);
      expect(isPrivateLanIp('fd12:3456:789a::1')).toBe(true);
      expect(isPrivateLanIp('fc00::1')).toBe(true);
      expect(isPrivateLanIp('::ffff:192.168.10.1')).toBe(true);

      expect(isPrivateLanIp('127.0.0.1')).toBe(false);
      expect(isPrivateLanIp('127.255.255.254')).toBe(false);
      expect(isPrivateLanIp('::1')).toBe(false);
      expect(isPrivateLanIp('::ffff:127.0.0.1')).toBe(false);
      expect(isPrivateLanIp('169.254.169.254')).toBe(false);
      expect(isPrivateLanIp('fe80::1')).toBe(false);
      expect(isPrivateLanIp('172.32.0.1')).toBe(false);
      expect(isPrivateLanIp('192.0.2.1')).toBe(false);

      expect(classifyLanTarget('127.0.0.1').eligible).toBe(false);
      expect(classifyLanTarget('::1').eligible).toBe(false);
      expect(classifyLanTarget('localhost').eligible).toBe(false);
      expect(classifyLanTarget('169.254.169.254').eligible).toBe(false);
      expect(classifyLanTarget('fe80::1').eligible).toBe(false);
      expect(classifyLanTarget('example.com').eligible).toBe(false);

      expect(classifyLanTarget('192.168.10.1').eligible).toBe(true);
      expect(classifyLanTarget('lab.lan').eligible).toBe(true);
      expect(classifyLanTarget('router.example.local').eligible).toBe(true);
      expect(classifyLanTarget('nas.home.arpa').eligible).toBe(true);
      expect(classifyLanTarget('auth.internal').eligible).toBe(true);
      expect(classifyLanTarget('tplinkwifi.net').eligible).toBe(true);
      expect(classifyLanTarget('tplinkwifi.net').requiresDnsPrivateCheck).toBe(true);
    });

    it('fails closed on unpinned LAN CA:FALSE cert, raises PendingTlsApproval ONLY on mainFrame (never subresource)', async () => {
      const ses = new MockSession('fish-tls-1');
      ses.dnsMap.set('tplinkwifi.net', ['192.168.10.1']);

      const pinStore = new LanTlsPinStore();
      pinStore.attachSession(ses);
      const tracker = new PendingNavigationTracker();
      const approvals: PendingTlsApproval[] = [];

      const onBefore = createOnBeforeRequestGuard({ pinStore, navigationTracker: tracker });
      const verifyProc = createCertificateVerifyProc({
        sessionId: 'sess_router',
        session: ses,
        pinStore,
        navigationTracker: tracker,
        onPendingTlsApproval: (approval) => approvals.push(approval),
      });

      // Subresource -> fail closed (-2), NO approval prompt
      invokeBeforeRequest(onBefore, {
        id: 1,
        url: 'https://tplinkwifi.net/api/status',
        method: 'GET',
        resourceType: 'xhr',
        timestamp: Date.now(),
      });
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'tplinkwifi.net',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-2);
      expect(approvals).toHaveLength(0);

      // Main-frame -> fail closed (-2) AND raises PendingTlsApproval
      invokeBeforeRequest(onBefore, {
        id: 2,
        url: 'https://tplinkwifi.net/',
        method: 'GET',
        resourceType: 'mainFrame',
        timestamp: Date.now(),
      });
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'tplinkwifi.net',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-2);
      expect(approvals).toHaveLength(1);
      expect(approvals[0]!.origin).toBe('https://tplinkwifi.net');
      expect(approvals[0]!.leafSha256).toBe(routerCert.expectedSha256);
      expect(approvals[0]!.resolvedPrivateIp).toBe('192.168.10.1');

      // Approve pin -> flushes connections + auth cache
      const { pin } = await pinStore.resolvePendingApproval({
        approvalId: approvals[0]!.approvalId,
        approved: true,
        scope: 'session',
      });
      expect(pin).not.toBeNull();
      expect(ses.closeAllConnectionsCalls).toBe(1);
      expect(ses.clearAuthCacheCalls).toBe(1);

      // Exact SHA-256 match -> approved (0)
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'tplinkwifi.net',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(0);

      // Different cert (MITM) -> rejected (-2)
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'tplinkwifi.net',
          certificate: { data: alternateCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-2);

      // Revoke flushes connections + auth cache
      expect(await pinStore.revokePin('https://tplinkwifi.net')).toBe(true);
      expect(ses.closeAllConnectionsCalls).toBe(2);
      expect(ses.clearAuthCacheCalls).toBe(2);
    });

    it('allows valid public-CA LAN certs (-3) and enforces <= 30d persistent TTL with expiry flush', async () => {
      let currentTime = Date.UTC(2026, 0, 1, 0, 0, 0);
      const ses = new MockSession('fish-tls-ttl');
      ses.dnsMap.set('lab.lan', ['192.168.10.10']);
      ses.dnsMap.set('tplinkwifi.net', ['203.0.113.34']);

      const pinStore = new LanTlsPinStore({ now: () => currentTime });
      pinStore.attachSession(ses);
      const tracker = new PendingNavigationTracker();
      const approvals: PendingTlsApproval[] = [];

      const verifyProc = createCertificateVerifyProc({
        sessionId: 'sess_ca',
        session: ses,
        pinStore,
        navigationTracker: tracker,
        onPendingTlsApproval: (a) => approvals.push(a),
      });

      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'lab.lan',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::OK',
          errorCode: 0,
          isIssuedByKnownRoot: true,
          isMainFrame: true,
        }),
      ).toBe(-3);

      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'example.com',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
          isMainFrame: true,
        }),
      ).toBe(-3);

      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'tplinkwifi.net',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
          isMainFrame: true,
        }),
      ).toBe(-3);
      expect(approvals).toHaveLength(0);

      await expect(
        pinStore.addPin({
          origin: 'https://192.168.10.1',
          leafSha256: routerCert.expectedSha256,
          resolvedPrivateIp: '192.168.10.1',
          scope: 'persistent',
          ttlDays: 31,
        }),
      ).rejects.toThrow(/30 days/);

      await pinStore.addPin({
        origin: 'https://192.168.10.1',
        leafSha256: routerCert.expectedSha256,
        resolvedPrivateIp: '192.168.10.1',
        scope: 'persistent',
        ttlDays: 7,
      });
      currentTime += 8 * 24 * 60 * 60 * 1000;
      expect(await pinStore.purgeExpired()).toEqual(['https://192.168.10.1']);
      expect(ses.closeAllConnectionsCalls).toBe(2);
      expect(ses.clearAuthCacheCalls).toBe(2);
    });

    it('invalidates Chromium CachingCertVerifier on pin approve and revoke by re-applying setCertificateVerifyProc, clearHostResolverCache, and closeAllConnections', async () => {
      const harness = createHarness();
      const approvals: PendingTlsApproval[] = [];
      const mgr = new SessionManager({
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        argv: ['electron', 'dist/app.js'],
        onPendingTlsApproval: (approval) => approvals.push(approval),
      });

      const managed = await mgr.openSession({
        sessionId: 'tls_cache_flush',
        url: 'about:blank',
      });
      const mockSes = managed.session as MockSession;
      mockSes.dnsMap.set('tplinkwifi.net', ['192.168.10.1']);

      // Initial wireNetworkAndTlsGuards bound setCertificateVerifyProc once.
      expect(mockSes.setCertificateVerifyProcCalls).toBe(1);
      expect(mockSes.clearHostResolverCacheCalls).toBe(0);
      expect(mockSes.closeAllConnectionsCalls).toBe(0);
      expect(mockSes.clearAuthCacheCalls).toBe(0);

      // Trigger mainFrame untrusted LAN cert -> registers PendingTlsApproval and defers (-3)
      // to `webContents.on('certificate-error')` so Chromium's CachingCertVerifier never caches a sticky -2.
      invokeBeforeRequest(mockSes.beforeRequestListener!, {
        id: 101,
        url: 'https://tplinkwifi.net/',
        method: 'GET',
        webContentsId: managed.window.webContents.id,
        resourceType: 'mainFrame',
        timestamp: Date.now(),
      });
      expect(
        await invokeVerifyProc(mockSes.verifyProc!, {
          hostname: 'tplinkwifi.net',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-3);
      expect(approvals).toHaveLength(1);

      const mockWc = managed.window.webContents as MockWebContents;
      const invokeCertError = (
        certPem: string,
        targetUrl = 'https://tplinkwifi.net/',
        ...rest: [boolean | undefined] | []
      ): Promise<boolean> => {
        const isMainFrame = rest.length > 0 ? rest[0] : true;
        return new Promise((resolve) => {
          let prevented = false;
          mockWc.emit(
            'certificate-error',
            { preventDefault: () => { prevented = true; } },
            targetUrl,
            'net::ERR_CERT_AUTHORITY_INVALID',
            { data: certPem },
            (trusted: boolean) => {
              expect(prevented).toBe(true);
              resolve(trusted);
            },
            isMainFrame,
          );
        });
      };

      // Unpinned -> certificate-error fails closed (false); omitted/false isMainFrame NEVER raises PendingTlsApproval.
      expect(await invokeCertError(routerCert.pem)).toBe(false);
      expect(await invokeCertError(routerCert.pem, 'wss://tplinkwifi.net/ws', undefined)).toBe(false);
      expect(approvals).toHaveLength(1);

      // Approve pin -> flushes session & certificate-error accepts both https: and wss: for exact pinned cert!
      await mgr.decideTlsApproval({
        approvalId: approvals[0]!.approvalId,
        approved: true,
        scope: 'session',
      });
      expect(mockSes.setCertificateVerifyProcCalls).toBe(2);
      expect(mockSes.clearHostResolverCacheCalls).toBe(1);
      expect(mockSes.closeAllConnectionsCalls).toBe(1);
      expect(mockSes.clearAuthCacheCalls).toBe(1);
      expect(await invokeCertError(routerCert.pem)).toBe(true);
      expect(await invokeCertError(routerCert.pem, 'wss://tplinkwifi.net/ws', false)).toBe(true);

      // Pin mismatch on certificate-error -> fails closed (false).
      expect(await invokeCertError(alternateCert.pem)).toBe(false);

      // DNS rebinding to public IP while pinned -> fails closed (false) & closes connections!
      mockSes.dnsMap.set('tplinkwifi.net', ['198.51.100.42']);
      expect(await invokeCertError(routerCert.pem)).toBe(false);
      expect(mockSes.closeAllConnectionsCalls).toBe(2);
      mockSes.dnsMap.set('tplinkwifi.net', ['192.168.10.1']);

      // Revoke pin -> flushes session & certificate-error immediately rejects again (false),
      // raising a fresh PendingTlsApproval ONLY when isMainFrame === true on https: (never undefined/wss:).
      expect(await mgr.getPinStore().revokePin('https://tplinkwifi.net')).toBe(true);
      expect(mockSes.setCertificateVerifyProcCalls).toBe(3);
      expect(mockSes.clearHostResolverCacheCalls).toBe(2);
      expect(mockSes.closeAllConnectionsCalls).toBe(3);
      expect(mockSes.clearAuthCacheCalls).toBe(2);
      expect(await invokeCertError(routerCert.pem, 'https://tplinkwifi.net/', undefined)).toBe(false);
      expect(approvals).toHaveLength(1);
      expect(await invokeCertError(routerCert.pem, 'wss://tplinkwifi.net/ws', true)).toBe(false);
      expect(approvals).toHaveLength(1);
      expect(await invokeCertError(routerCert.pem, 'https://tplinkwifi.net/', true)).toBe(false);
      expect(approvals).toHaveLength(2);

      await mgr.closeAllSessions();
    });
  });

  describe('2. Dual-Port Multi-NIC Canonicalized SSRF Guard & PNA Hardening', () => {
    it('blocks BOTH Agent (17420) and Owner (17421) ports across loopback, local NIC IP, and IPv4-mapped IPv6 in onBeforeRequest and onResponseStarted', () => {
      const ses = new MockSession('fish-ssrf-dual');
      const wc = new MockWebContents(44, ses);
      const pinStore = new LanTlsPinStore();
      const tracker = new PendingNavigationTracker();
      const blocks: string[] = [];
      const rebinds: string[] = [];

      const onBefore = createOnBeforeRequestGuard({
        pinStore,
        navigationTracker: tracker,
        blockedControlPorts: [17420, 17421],
        blockedControlHosts: ['10.10.0.5', 'worker.example.local'],
        onSecurityBlock: (e) => blocks.push(`${e.reason}:${e.url}`),
      });

      const onResponseStarted = createOnResponseStartedGuard({
        session: ses,
        pinStore,
        navigationTracker: tracker,
        blockedControlPorts: [17420, 17421],
        blockedControlHosts: ['10.10.0.5', 'worker.example.local'],
        getWebContents: () => wc,
        onDnsRebindingDetected: (e) => rebinds.push(`${e.origin}->${e.ip}`),
      });

      // 1. Agent Plane port (17420) on loopback blocked
      expect(
        invokeBeforeRequest(onBefore, {
          id: 1,
          url: 'http://127.0.0.1:17420/mcp',
          method: 'POST',
          resourceType: 'xhr',
          initiator: 'https://evil.example.com',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // 2. Owner Plane port (17421) on loopback, local NIC IP, and IPv4-mapped IPv6 blocked!
      for (const targetUrl of [
        'https://localhost:17421/api/v1/owner/info',
        'https://10.10.0.5:17421/api/v1/owner/sessions',
        'https://[::ffff:10.10.0.5]:17421/api/v1/owner/tokens',
        'wss://[::ffff:10.10.0.5]:17421/ws/v1/owner',
        'https://worker.example.local:17421/api/v1/owner/info',
      ]) {
        expect(
          invokeBeforeRequest(onBefore, {
            id: 2,
            url: targetUrl,
            method: 'GET',
            resourceType: 'xhr',
            initiator: 'https://10.10.0.1',
            timestamp: Date.now(),
          }),
          `should block ${targetUrl}`,
        ).toEqual({ cancel: true });
      }

      // 3. Non-control port on local NIC is allowed for LAN-initiated requests
      expect(
        invokeBeforeRequest(onBefore, {
          id: 3,
          url: 'https://10.10.0.5:8443/app',
          method: 'GET',
          resourceType: 'xhr',
          initiator: 'https://10.10.0.1',
          timestamp: Date.now(),
        }),
      ).toEqual({});

      // 4. DNS rebinding in onResponseStarted resolving to ::ffff:10.10.0.5:17421 aborts immediately!
      const stopsBefore = wc.stopCalls;
      onResponseStarted({
        id: 4,
        url: 'https://rebind.example.com:17421/api/v1/owner/info',
        method: 'GET',
        webContentsId: wc.id,
        resourceType: 'xhr',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '::ffff:10.10.0.5',
        fromCache: false,
        timestamp: Date.now(),
      });
      expect(wc.stopCalls).toBe(stopsBefore + 1);
      expect(rebinds).toContain('https://rebind.example.com:17421->::ffff:10.10.0.5');
    });

    it('blocks wss: PNA to pinned origins and preserves all fb3d931 PNA / DNS rebinding / Council R2-R4 invariants', async () => {
      const harness = createHarness();
      const securityBlocks: Array<{ reason: string; url: string; initiator?: string }> = [];
      const rebindEvents: Array<{ origin: string; url: string; ip: string }> = [];
      const acceptedAudits: TrustedLanCidrAuditEvent[] = [];

      const mgr = new SessionManager({
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        argv: ['electron', 'dist/app.js'],
        trustedLanCidrs: ['192.168.10.0/24'],
        onSecurityBlock: (_sid, evt) =>
          securityBlocks.push({
            reason: evt.reason,
            url: evt.url,
            initiator: evt.initiator,
          }),
        onDnsRebindingDetected: (_sid, evt) =>
          rebindEvents.push({ origin: evt.origin, url: evt.url, ip: evt.ip }),
        onTrustedLanCidrAccepted: (evt) => acceptedAudits.push(evt),
      });

      const managed = await mgr.openSession({
        sessionId: 'r4_pna_e2e',
        url: 'about:blank',
      });
      managed.redactor.markTainted();
      managed.redactor.registerSecret(Buffer.from('R4InitSecret99!'), 'password');

      const mockSes = managed.session as MockSession;
      const mockWc = managed.window.webContents as MockWebContents;

      // 1. Publicly-resolved DEFAULT_ROUTER_HOSTNAMES (tplinkwifi.net -> 203.0.113.10) is marked public IP
      invokeBeforeRequest(mockSes.beforeRequestListener!, {
        id: 201,
        url: 'https://tplinkwifi.net/',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        timestamp: Date.now(),
      });
      mockSes.responseStartedListener!({
        id: 201,
        url: 'https://tplinkwifi.net/',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '203.0.113.10',
        fromCache: false,
        responseHeaders: { 'Content-Type': ['text/html'] },
        timestamp: Date.now(),
      });
      mockWc.emit('did-navigate', { preventDefault() {} }, 'https://tplinkwifi.net/');

      // 2. Non-renderable binary MIME (application/octet-stream) MUST NOT downgrade public tab!
      mockSes.responseStartedListener!({
        id: 202,
        url: 'https://192.168.10.22:8006/firmware.bin',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '192.168.10.22',
        fromCache: false,
        responseHeaders: { 'Content-Type': ['application/octet-stream'] },
        timestamp: Date.now(),
      });
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 203,
          url: 'wss://192.168.10.22:8006/ws?secret=R4InitSecret99!',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'webSocket',
          initiator: 'https://tplinkwifi.net',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });
      expect(securityBlocks.at(-1)?.url).toBe(
        'wss://192.168.10.22:8006/ws?secret=[REDACTED:keeper]',
      );

      // 3. Provisional private mainFrame stages early subresource before did-navigate
      invokeBeforeRequest(mockSes.beforeRequestListener!, {
        id: 204,
        url: 'https://192.168.10.22:8006/',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        timestamp: Date.now(),
      });
      mockSes.responseStartedListener!({
        id: 204,
        url: 'https://192.168.10.22:8006/',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '192.168.10.22',
        fromCache: false,
        responseHeaders: { 'Content-Type': ['text/html'] },
        timestamp: Date.now(),
      });

      const stopsBeforeEarlySub = mockWc.stopCalls;
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 205,
          url: 'https://192.168.10.22:8006/assets/app.css',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'stylesheet',
          initiator: 'https://192.168.10.22:8006',
          frame: { url: 'https://192.168.10.22:8006/' },
          timestamp: Date.now(),
        }),
      ).toEqual({});
      mockSes.responseStartedListener!({
        id: 205,
        url: 'https://192.168.10.22:8006/assets/app.css',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'stylesheet',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '192.168.10.22',
        fromCache: false,
        timestamp: Date.now(),
      });
      expect(mockWc.stopCalls).toBe(stopsBeforeEarlySub);

      // 4. Provisional subresource with public frame ancestor is STILL blocked
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 206,
          url: 'https://192.168.10.22:8006/api/version',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'xhr',
          initiator: 'https://192.168.10.22:8006',
          frame: {
            url: 'https://192.168.10.22:8006/frame',
            parent: { url: 'https://evil.example.com/' },
            top: { url: 'https://evil.example.com/' },
          },
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // 5. will-download clears staged provisional private origin
      const downloadItem: DownloadItemLike = Object.assign(new EventEmitter(), {
        getFilename: () => 'backup.bin',
        getURL: () => 'https://192.168.10.22:8006/backup.bin',
        getTotalBytes: () => 512,
        getReceivedBytes: () => 512,
        setSavePath: () => undefined,
        cancel: () => undefined,
      });
      mockSes.emit('will-download', { preventDefault() {} }, downloadItem, mockWc);
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 207,
          url: 'https://192.168.10.22:8006/api/after-download',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'xhr',
          initiator: 'https://192.168.10.22:8006',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // 6. about:blank keepalive from previously public-resolved tplinkwifi.net STILL blocked
      mockWc.emit('did-navigate', { preventDefault() {} }, 'about:blank');
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 208,
          url: 'https://192.168.10.22:8006/api/keepalive',
          method: 'POST',
          webContentsId: mockWc.id,
          resourceType: 'ping',
          initiator: 'https://tplinkwifi.net',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // 7. bfcache back navigation to literal private IP restores private state
      mockWc.emit('did-navigate', { preventDefault() {} }, 'https://192.168.10.1/');
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 209,
          url: 'https://192.168.10.1/api/status',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'xhr',
          initiator: 'https://192.168.10.1',
          timestamp: Date.now(),
        }),
      ).toEqual({});

      // 8. >32 nested about:srcdoc iframe chain fails closed
      const lanTop: WebFrameMainLike = { url: 'https://192.168.10.1/' };
      const evilEmbed: WebFrameMainLike = {
        url: 'https://evil.example.com/',
        parent: lanTop,
        top: lanTop,
      };
      let deepFrame: WebFrameMainLike = evilEmbed;
      for (let depth = 0; depth < 35; depth += 1) {
        deepFrame = { url: 'about:srcdoc', parent: deepFrame, top: lanTop };
      }
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 210,
          url: 'https://192.168.10.22:8006/deep-nested',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'xhr',
          initiator: 'null',
          frame: deepFrame,
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // 9. Pinned origin wss: PNA check + trustedLanCidr audit URL scrubbing
      await mgr.getPinStore().addPin({
        origin: 'https://pinned.example.internal',
        leafSha256: labServerCert.expectedSha256,
        resolvedPrivateIp: '192.168.10.22',
        scope: 'session',
      });
      expect(
        invokeBeforeRequest(mockSes.beforeRequestListener!, {
          id: 211,
          url: 'wss://pinned.example.internal/ws',
          method: 'GET',
          webContentsId: mockWc.id,
          resourceType: 'webSocket',
          initiator: 'https://evil.example.com',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });

      // Scrubbed trustedLanCidr audit (deferred via -3 -> certificate-error so CachingCertVerifier never caches sticky 0)
      invokeBeforeRequest(mockSes.beforeRequestListener!, {
        id: 212,
        url: 'https://192.168.10.22:8006/api?token=R4InitSecret99!',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        timestamp: Date.now(),
      });
      expect(
        await invokeVerifyProc(mockSes.verifyProc!, {
          hostname: '192.168.10.22',
          certificate: { data: labServerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-3);
      const cidrAccepted = await new Promise<boolean>((resolve) => {
        mockWc.emit(
          'certificate-error',
          { preventDefault: () => {} },
          'https://192.168.10.22:8006/api?token=R4InitSecret99!',
          'net::ERR_CERT_AUTHORITY_INVALID',
          { data: labServerCert.pem },
          (trusted: boolean) => resolve(trusted),
          true,
        );
      });
      expect(cidrAccepted).toBe(true);
      expect(acceptedAudits).toHaveLength(1);
      expect(acceptedAudits[0]!.url).toBe(
        'https://192.168.10.22:8006/api?token=[REDACTED:keeper]',
      );

      // Scrubbed initiator in onSecurityBlock
      invokeBeforeRequest(mockSes.beforeRequestListener!, {
        id: 213,
        url: 'https://192.168.10.22:8006/probe',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'xhr',
        referrer: 'https://evil.example.com/page?token=R4InitSecret99!',
        timestamp: Date.now(),
      });
      expect(securityBlocks.at(-1)?.initiator).toBe(
        'https://evil.example.com/page?token=[REDACTED:keeper]',
      );

      // Scrubbed DNS rebinding callback
      mockSes.responseStartedListener!({
        id: 214,
        url: 'https://rebind.example.com/cb?token=R4InitSecret99!',
        method: 'GET',
        webContentsId: mockWc.id,
        resourceType: 'mainFrame',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        ip: '192.168.10.22',
        fromCache: false,
        timestamp: Date.now(),
      });
      expect(rebindEvents.at(-1)?.url).toBe(
        'https://rebind.example.com/cb?token=[REDACTED:keeper]',
      );

      await mgr.closeAllSessions();
    });

    it('enforces hostname-scoped pin precedence, allowLanTargets=false fail-closed, and intra-VLAN trustedCidrHostnames rebinding protection', async () => {
      let currentTime = Date.UTC(2026, 5, 1, 0, 0, 0);
      const ses = new MockSession('fish-hostname-pin');
      const wc = new MockWebContents(606, ses);
      ses.dnsMap.set('lab.lan', ['192.168.10.22']);

      const pinStore = new LanTlsPinStore({ now: () => currentTime });
      const tracker = new PendingNavigationTracker(1_000);
      const rebinds: string[] = [];

      await pinStore.addPin({
        origin: 'https://192.168.10.1',
        leafSha256: routerCert.expectedSha256,
        resolvedPrivateIp: '192.168.10.1',
        scope: 'session',
      });

      // IPv4-mapped IPv6 canonicalization in getPinsForHostname
      expect(pinStore.getPinsForHostname('::ffff:192.168.10.1')).toHaveLength(1);

      const onBefore = createOnBeforeRequestGuard({
        pinStore,
        navigationTracker: tracker,
        now: () => currentTime,
      });
      const verifyProc = createCertificateVerifyProc({
        sessionId: 'sess_cidr',
        session: ses,
        pinStore,
        navigationTracker: tracker,
        trustedLanCidrs: ['192.168.10.0/24'],
        onDnsRebindingDetected: (e) => rebinds.push(`verify:${e.origin}->${e.ip}`),
        now: () => currentTime,
      });

      // Multi-port mismatch on pinned host fails closed (-2), never bypassing via trustedLanCidrs
      invokeBeforeRequest(onBefore, {
        id: 1,
        url: 'https://192.168.10.1:8443/',
        method: 'GET',
        resourceType: 'mainFrame',
        timestamp: currentTime,
      });
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: '192.168.10.1',
          certificate: { data: alternateCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(-2);

      // allowLanTargets=false fails closed before shared pinStore
      const noLanVerify = createCertificateVerifyProc({
        sessionId: 'sess_nolan',
        session: ses,
        pinStore,
        navigationTracker: new PendingNavigationTracker(),
        allowLanTargets: false,
        trustedLanCidrs: ['192.168.10.0/24'],
      });
      expect(
        await invokeVerifyProc(noLanVerify, {
          hostname: '192.168.10.1',
          certificate: { data: routerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
          isMainFrame: true,
        }),
      ).toBe(-2);

      // Initial trustedLanCidr auto-trust for lab.lan:8006 -> intra-VLAN rebind to 10.99.0.5 fails closed (-2)!
      invokeBeforeRequest(onBefore, {
        id: 2,
        url: 'https://lab.lan:8006/',
        method: 'GET',
        webContentsId: wc.id,
        resourceType: 'mainFrame',
        timestamp: currentTime,
      });
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'lab.lan',
          certificate: { data: labServerCert.pem },
          verificationResult: 'net::ERR_CERT_AUTHORITY_INVALID',
          errorCode: -202,
          isIssuedByKnownRoot: false,
        }),
      ).toBe(0);
      expect(tracker.hasTrustedCidrHostname('lab.lan')).toBe(true);

      ses.dnsMap.set('lab.lan', ['10.99.0.5']);
      invokeBeforeRequest(onBefore, {
        id: 3,
        url: 'https://lab.lan/',
        method: 'GET',
        webContentsId: wc.id,
        resourceType: 'mainFrame',
        timestamp: currentTime,
      });
      expect(
        await invokeVerifyProc(verifyProc, {
          hostname: 'lab.lan',
          certificate: { data: labServerCert.pem },
          verificationResult: 'net::OK',
          errorCode: 0,
          isIssuedByKnownRoot: true,
        }),
      ).toBe(-2);
      expect(rebinds).toContain('verify:https://lab.lan->10.99.0.5');

      // matchTrustedLanCidr rejects non-RFC1918 / outside range
      const parsedCidrs = parseTrustedLanCidrs(['192.168.10.0/24']);
      expect(matchTrustedLanCidr('192.168.10.22', parsedCidrs)?.cidr).toBe('192.168.10.0/24');
      expect(matchTrustedLanCidr('::ffff:192.168.10.22', parsedCidrs)?.cidr).toBe('192.168.10.0/24');
      expect(matchTrustedLanCidr('192.168.20.22', parsedCidrs)).toBeNull();
      expect(matchTrustedLanCidr('127.0.0.1', parsedCidrs)).toBeNull();
      expect(matchTrustedLanCidr('169.254.169.254', parsedCidrs)).toBeNull();
    });
  });

  describe('3. Unified 4-Stage onBeforeRequest Pipeline, Adblock & Deterministic Malware Error Mapping', () => {
    it('registers exactly ONE onBeforeRequest listener, runs Stages 1->2->3->4, never bypasses unverified .lan/router hostnames, and pre-filters popups', async () => {
      const harness = createHarness();
      const events: ActivityEvent[] = [];
      const adblock = new FishAdblockEngine({
        policy: { enabled: true, bypassDomains: ['allowed-ads.example'], allowMalwareDomains: [] },
        useCache: false,
      });

      const mgr = new SessionManager({
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        adblockEngine: adblock,
        blockedControlPorts: [17420, 17421],
        trustedLanCidrs: ['192.168.10.0/24'],
        argv: ['electron', 'dist/app.js'],
        onActivityEvent: (evt) => events.push(evt),
      });

      const managed = await mgr.openSession({ sessionId: 'adblock_pipe_1' });
      const ses = managed.session as MockSession;
      const wc = managed.window.webContents as MockWebContents;

      // Invariant: EXACTLY ONE webRequest.onBeforeRequest dispatcher per session!
      expect(ses.beforeRequestRegistrations).toBe(1);

      // Stage 2 verification: isVerifiedLanTarget returns true ONLY for literal private/loopback IP or verified pin/CIDR
      const pinStore = mgr.getPinStore();
      const tracker = new PendingNavigationTracker();
      expect(isVerifiedLanTarget('https://192.168.10.1/', 'https://192.168.10.1', '192.168.10.1', pinStore, tracker)).toBe(true);
      expect(isVerifiedLanTarget('http://127.0.0.1:8080/', 'http://127.0.0.1:8080', '127.0.0.1', pinStore, tracker)).toBe(true);
      // Unverified .lan and DEFAULT_ROUTER_HOSTNAMES MUST NOT bypass Stage 3!
      expect(isVerifiedLanTarget('https://unverified.lan/', 'https://unverified.lan', 'unverified.lan', pinStore, tracker)).toBe(false);
      expect(isVerifiedLanTarget('https://tplinkwifi.net/', 'https://tplinkwifi.net', 'tplinkwifi.net', pinStore, tracker)).toBe(false);

      // Stage 3a: Malware blocked on mainFrame AND records lastMainFrameBlockReason = 'adblock_malware'
      expect(
        invokeBeforeRequest(ses.beforeRequestListener!, {
          id: 1,
          url: MALWARE_CANARY_URL,
          method: 'GET',
          webContentsId: wc.id,
          resourceType: 'mainFrame',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });
      expect(managed.lastMainFrameBlockReason?.reason).toBe('adblock_malware');
      expect(managed.adblockBlockedCount).toBe(1);
      expect(events.some((e) => e.kind === 'adblock_blocked')).toBe(true);

      // Stage 3b: Ads blocked on non-mainFrame subresource (script/image), NOT on mainFrame
      const adCanaryUrl = AD_CANARY_URLS[0]!;
      expect(
        invokeBeforeRequest(ses.beforeRequestListener!, {
          id: 2,
          url: adCanaryUrl,
          method: 'GET',
          webContentsId: wc.id,
          resourceType: 'script',
          initiator: 'https://example.com',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });
      expect(managed.adblockBlockedCount).toBe(2);

      // bypassDomains exempts ads on bypassed source domain
      expect(
        invokeBeforeRequest(ses.beforeRequestListener!, {
          id: 21,
          url: adCanaryUrl,
          method: 'GET',
          webContentsId: wc.id,
          resourceType: 'script',
          initiator: 'https://allowed-ads.example',
          timestamp: Date.now(),
        }),
      ).toEqual({});

      // Main-frame navigation to an ad-list domain (non-malware) is allowed (Stage 3b skips mainFrame)
      expect(
        invokeBeforeRequest(ses.beforeRequestListener!, {
          id: 3,
          url: adCanaryUrl,
          method: 'GET',
          webContentsId: wc.id,
          resourceType: 'mainFrame',
          timestamp: Date.now(),
        }),
      ).toEqual({});

      // Stage 1 takes precedence over Stage 2 (loopback control plane SSRF still blocked!)
      expect(
        invokeBeforeRequest(ses.beforeRequestListener!, {
          id: 4,
          url: 'http://127.0.0.1:17420/mcp',
          method: 'GET',
          webContentsId: wc.id,
          resourceType: 'mainFrame',
          timestamp: Date.now(),
        }),
      ).toEqual({ cancel: true });
      expect(managed.lastMainFrameBlockReason?.reason).toBe('security_block');

      // Popup pre-filter blocks malware popup BEFORE creating child session
      const popupRes = wc.windowOpenHandler!({
        url: MALWARE_CANARY_URL,
        frameName: '_blank',
        features: '',
        disposition: 'new-window',
      });
      expect(popupRes).toEqual({ action: 'deny' });
      await new Promise((r) => setTimeout(r, 15));
      expect(managed.childSessionIds.size).toBe(0);
      expect(managed.adblockBlockedCount).toBe(3);

      await mgr.closeAllSessions();
    });

    it('maps browser_navigate ERR_BLOCKED_BY_CLIENT deterministically to adblock_malware_blocked vs navigation_blocked', async () => {
      const harness = createHarness();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-nav-map-'));
      try {
        const adblock = new FishAdblockEngine({ useCache: false });
        const runtime = createFishRuntime({
          config: loadFishConfig({ env: {}, homeDir: tmpDir }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          adblockEngine: adblock,
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        const managed = await runtime.sessionManager.openSession({ sessionId: 'nav_err_map' });
        const ses = managed.session as MockSession;
        const wc = managed.window.webContents as MockWebContents;

        // Wire Page.navigate CDP command to simulate Electron invoking onBeforeRequest and rejecting with ERR_BLOCKED_BY_CLIENT
        wc.debugger.commandHandler = (method, params) => {
          if (method === 'Page.navigate') {
            const url = String(params.url ?? '');
            const resp = invokeBeforeRequest(ses.beforeRequestListener!, {
              id: 50,
              url,
              method: 'GET',
              webContentsId: wc.id,
              resourceType: 'mainFrame',
              timestamp: Date.now(),
            });
            if (resp.cancel) {
              return { errorText: 'net::ERR_BLOCKED_BY_CLIENT' };
            }
            return { frameId: 'f1' };
          }
          return {};
        };

        const agentCtx = {
          agentId: 'test-agent',
          tokenId: 'atok_1',
          scopes: { allowKeeperFill: false, allowLanTargets: true, allowFileUpload: false },
          isRemoteLan: false,
          isAdmin: true,
        };

        // 1. Malware URL -> deterministic `adblock_malware_blocked` (403)
        await expect(
          runtime.agentBackend.invokeTool(
            'browser_navigate',
            { sessionId: 'nav_err_map', url: MALWARE_CANARY_URL, waitUntil: 'load', timeoutMs: 5000 },
            agentCtx,
          ),
        ).rejects.toMatchObject({ code: 'adblock_malware_blocked', httpStatus: 403 });

        // 2. Stage 1 SSRF block -> deterministic `navigation_blocked` (403)
        await expect(
          runtime.agentBackend.invokeTool(
            'browser_navigate',
            {
              sessionId: 'nav_err_map',
              url: `http://127.0.0.1:${runtime.config.agentPort}/mcp`,
              waitUntil: 'load',
              timeoutMs: 5000,
            },
            agentCtx,
          ),
        ).rejects.toMatchObject({ code: 'navigation_blocked', httpStatus: 403 });

        await runtime.stop();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('4. ownerOnly Isolation, Candidate B Screencast & Startup Argv/Config Security', () => {
    it('enforces ownerOnly session isolation even for admin agent tokens and propagates ownerOnly to popups', async () => {
      const harness = createHarness();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-owner-only-'));
      try {
        const runtime = createFishRuntime({
          config: loadFishConfig({ env: {}, homeDir: tmpDir }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        const ownerAuth = {
          method: 'bearer' as const,
          remoteAddress: '127.0.0.1',
          token: { tokenId: 'otok_1', label: 'owner' },
        };
        // Owner opens a session -> defaults to ownerOnly: true
        const ownerSess = await runtime.ownerBackend.createSession(
          { ownerOnly: true, shareWithAgents: false, label: 'Private Owner Tab' },
          ownerAuth,
        );
        expect(ownerSess.ownerOnly).toBe(true);

        // Even an ADMIN agent token cannot see or access ownerOnly sessions!
        const adminAgentStore = runtime.agentTokenStore;
        const { token: adminToken } = adminAgentStore.issueToken({
          agentId: 'admin-agent',
          isAdmin: true,
          scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
        });
        const adminAgent = adminAgentStore.verifyToken(adminToken)!;
        expect(adminAgent.isAdmin).toBe(true);

        const listed = await executeAuthorizedTool(
          'browser_list',
          { includeClosed: false },
          adminAgent,
          adminAgentStore,
          runtime.agentBackend,
        );
        expect((listed.result as { sessions: unknown[] }).sessions).toHaveLength(0);

        await expect(
          executeAuthorizedTool(
            'browser_navigate',
            { sessionId: ownerSess.sessionId, url: 'https://example.com' },
            adminAgent,
            adminAgentStore,
            runtime.agentBackend,
          ),
        ).rejects.toMatchObject({ code: 'scope_denied', httpStatus: 403 });

        // Popup spawned from ownerOnly session opens as an in-session managed tab inheriting ownerOnly: true!
        const managedOwner = runtime.sessionManager.getSession(ownerSess.sessionId)!;
        const ownerWc = managedOwner.window.webContents as MockWebContents;
        ownerWc.windowOpenHandler!({
          url: 'https://example.com/popup',
          frameName: '_blank',
          features: '',
          disposition: 'new-window',
        });
        await new Promise((r) => setTimeout(r, 20));
        expect(managedOwner.tabs).toHaveLength(2);
        expect(managedOwner.ownerOnly).toBe(true);
        const popupTab = managedOwner.tabs[1]!;

        await expect(
          executeAuthorizedTool(
            'browser_tabs',
            { sessionId: ownerSess.sessionId },
            adminAgent,
            adminAgentStore,
            runtime.agentBackend,
          ),
        ).rejects.toMatchObject({ code: 'scope_denied', httpStatus: 403 });

        await expect(
          executeAuthorizedTool(
            'browser_tab_close',
            { sessionId: ownerSess.sessionId, tabId: popupTab.tabId },
            adminAgent,
            adminAgentStore,
            runtime.agentBackend,
          ),
        ).rejects.toMatchObject({ code: 'scope_denied', httpStatus: 403 });

        await runtime.stop();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('enforces Wave 0B Candidate B OSR controls across 4 screencast tiers, pre-decode dedup, idle capture pulse & keeper_fill zeroization', async () => {
      vi.useFakeTimers();
      const ses = new MockSession('fish-osr-1');
      const wc = new MockWebContents(10, ses);
      const commands: Array<{ method: string; params: Record<string, unknown> }> = [];
      const cdp = {
        send: async <T = Record<string, unknown>>(
          method: string,
          params: Record<string, unknown> = {},
        ): Promise<T> => {
          commands.push({ method, params });
          return await wc.debugger.sendCommand<T>(method, params);
        },
        on: (event: string, handler: (p: Record<string, unknown>) => void) => {
          wc.debugger.on(`cdp:${event}`, handler);
        },
        off: (event: string, handler: (p: Record<string, unknown>) => void) => {
          wc.debugger.off(`cdp:${event}`, handler);
        },
      };

      const frames: Array<{ frame: Uint8Array; immediateCapture: boolean; tier: string }> = [];
      const masks: Array<{ masked: boolean; reason?: string }> = [];
      const manager = new ScreencastManager({
        onFrame: (p) =>
          frames.push({ frame: p.frame, immediateCapture: p.immediateCapture, tier: p.tier }),
        onPrivacyMaskChange: (s) => masks.push({ masked: s.masked, reason: s.reason }),
      });

      manager.registerSession('sess_osr', cdp, {
        webContents: wc,
        initialTier: 'none',
        getViewport: () => ({ width: 1280, height: 800 }),
      });

      // Idle initialization: stopPainting + setFrameRate(1)
      expect(wc.isPainting()).toBe(false);
      expect(wc.getFrameRate()).toBe(1);

      // Idle captureImmediateFrame pulses setFrameRate(30) + startPainting(), passes clip, and restores stopPainting() + setFrameRate(1)
      const immediateBytes = await manager.captureImmediateFrame('sess_osr');
      expect(immediateBytes).not.toBeNull();
      expect(commands.at(-1)).toEqual({
        method: 'Page.captureScreenshot',
        params: {
          format: 'jpeg',
          quality: 65,
          clip: { x: 0, y: 0, width: 1280, height: 800, scale: 1 },
        },
      });
      expect(wc.frameRateHistory).toContain(30);
      expect(wc.isPainting()).toBe(false);
      expect(wc.getFrameRate()).toBe(1);

      // Switch to thumb tier (2 fps, Q50, 480x360, ackDelay 500ms) -> starts screencast & captures immediate frame
      await manager.setSessionTier('sess_osr', 'thumb');
      expect(wc.isPainting()).toBe(true);
      expect(wc.getFrameRate()).toBe(2);
      expect(commands).toContainEqual({
        method: 'Page.startScreencast',
        params: { format: 'jpeg', quality: 50, maxWidth: 480, maxHeight: 360, everyNthFrame: 1 },
      });
      expect(commands.at(-1)?.method).toBe('Page.captureScreenshot');

      // Emit duplicate frames -> second identical base64 is deduplicated pre-decode, ACK still paces at 500ms
      const jpegBuf = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x11, 0x22, 0x33]);
      const jpegB64 = jpegBuf.toString('base64');
      const countBefore = frames.length;
      wc.debugger.emit('cdp:Page.screencastFrame', { data: jpegB64, sessionId: 1 });
      wc.debugger.emit('cdp:Page.screencastFrame', { data: jpegB64, sessionId: 2 });
      expect(frames.length).toBe(countBefore + 1);

      await vi.advanceTimersByTimeAsync(500);
      expect(commands.at(-1)).toEqual({ method: 'Page.screencastFrameAck', params: { sessionId: 2 } });

      // Cached clean frame exists and is zeroized on keeper_fill!
      const cachedRef = manager.getLastCleanFrame('sess_osr')!;
      expect(cachedRef).not.toBeNull();
      const cachedBytesRef = cachedRef.frame;
      expect(cachedBytesRef[0]).toBe(0xff);

      await manager.setKeeperFillActive('sess_osr', true);
      expect(masks.at(-1)).toEqual({ masked: true, reason: 'keeper_fill' });
      expect(manager.getLastCleanFrame('sess_osr')).toBeNull();
      expect(Array.from(cachedBytesRef).every((b) => b === 0)).toBe(true);
      expect(wc.isPainting()).toBe(false);
      expect(wc.getFrameRate()).toBe(1);

      // Resume from keeper_fill and switch to takeover tier (30 fps, Q75, 1440x1080)
      await manager.setKeeperFillActive('sess_osr', false);
      await manager.setSessionTier('sess_osr', 'takeover');
      expect(wc.getFrameRate()).toBe(30);
      expect(wc.isPainting()).toBe(true);
      expect(commands).toContainEqual({
        method: 'Page.startScreencast',
        params: { format: 'jpeg', quality: 75, maxWidth: 1440, maxHeight: 1080, everyNthFrame: 1 },
      });
      expect(commands.at(-1)?.method).toBe('Page.captureScreenshot');

      // Back to none -> stops screencast, stops painting, drops to 1 Hz!
      await manager.setSessionTier('sess_osr', 'none');
      expect(commands.at(-1)?.method).toBe('Page.stopScreencast');
      expect(wc.isPainting()).toBe(false);
      expect(wc.getFrameRate()).toBe(1);

      manager.dispose();
    });

    it('rejects all 9 forbidden debug/security flags in assertSafeProcessArgv and enforces strict FishNodeConfigSchema & CIDR validation', () => {
      const forbidden = [
        '--remote-debugging-port=9222',
        '--remote-debugging-port',
        '-remote-debugging-port=9222',
        '--remote-debugging-pipe',
        '--inspect',
        '-inspect',
        '--inspect=9229',
        '--inspect-brk',
        '--inspect-port=9230',
        '--inspect-publish-uid=http',
        '--remote-allow-origins=*',
        '--disable-web-security',
        '-disable-web-security',
        '--ignore-certificate-errors',
        '-ignore-certificate-errors',
      ];
      for (const flag of forbidden) {
        expect(() => assertSafeProcessArgv(['electron', flag]), `flag ${flag}`).toThrow(
          SecurityStartupError,
        );
      }
      // Skips argv[0] (executable path) and allows clean arguments
      expect(() => assertSafeProcessArgv(['--inspect', 'dist/app.js'])).not.toThrow();
      expect(() => assertSafeProcessArgv(['electron', 'dist/app.js'])).not.toThrow();

      // Reject forbidden CIDRs everywhere
      for (const bad of [
        '0.0.0.0/0',
        '8.8.8.0/24',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '100.64.0.0/10',
        '192.168.10.1/24',
        '192.168.10.*',
      ]) {
        expect(() => parseTrustedLanCidrs([bad])).toThrow(TrustedLanCidrConfigError);
        expect(() => parseTrustedLanCidrsEnv(bad)).toThrow(TrustedLanCidrConfigError);
      }

      // Config loading with env overrides & fail-closed default
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-cfg-'));
      try {
        const missingPath = path.join(tmpRoot, 'missing.json');
        const defCfg = loadFishConfig({
          env: {},
          configPath: missingPath,
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(defCfg.trustedLanCidrs).toEqual([]);
        expect(defCfg.agentPort).toBe(17420);
        expect(defCfg.ownerPort).toBe(17421);
        expect(defCfg.source).toBe('default');

        const cfgFile = path.join(tmpRoot, 'config.json');
        fs.writeFileSync(
          cfgFile,
          JSON.stringify({ trustedLanCidrs: ['192.168.10.0/24', '10.10.0.0/16'] }),
          { encoding: 'utf8', mode: 0o600 },
        );
        const fileCfg = loadFishConfig({
          env: {},
          configPath: cfgFile,
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(fileCfg.trustedLanCidrs).toEqual(['192.168.10.0/24', '10.10.0.0/16']);
        expect(fileCfg.source).toBe('config_file');

        const envCfg = loadFishConfig({
          env: {
            [FISH_TRUSTED_LAN_CIDRS_ENV]: '172.16.4.0/24',
            FISH_AGENT_PORT: '17500',
            FISH_OWNER_PORT: '17501',
            FISH_KEEPER_CONSUMER_ID: 'custom-consumer',
          },
          configPath: cfgFile,
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(envCfg.trustedLanCidrs).toEqual(['172.16.4.0/24']);
        expect(envCfg.agentPort).toBe(17500);
        expect(envCfg.ownerPort).toBe(17501);
        expect(envCfg.keeperConsumerId).toBe('custom-consumer');
        expect(envCfg.source).toBe('env');
      } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      }
    });

    it('enforces isolated Candidate B sessions, 16-session pool cap, tainted shortcut lockdown, and full closeSession teardown purging pending TLS approvals', async () => {
      const harness = createHarness();
      const tlsResolved: Array<{ approvalId: string; approved: boolean }> = [];
      const mgr = new SessionManager({
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        quarantineRootDir: path.join('C:', 'quarantine'),
        argv: ['electron', 'dist/app.js'],
        onTlsResolved: (e) => tlsResolved.push({ approvalId: e.approvalId, approved: e.approved }),
      });

      const parent = await mgr.openSession({
        sessionId: 'parent_1',
        url: 'https://example.com/login',
      });

      const win = harness.createdWindows[0]!;
      expect(parent.partition).toBe('fish-parent_1');
      expect(parent.partition.startsWith('persist:')).toBe(false);
      expect(win.options.show).toBe(false);
      expect(win.options.useContentSize).toBe(true);
      expect(win.options.webPreferences).toMatchObject({
        offscreen: true,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        webSecurity: true,
        allowRunningInsecureContent: false,
        devTools: false,
      });

      const wc = parent.window.webContents as MockWebContents;
      expect(wc.debugger.isAttached()).toBe(true);
      expect(wc.debugger.attachedVersion).toBe('1.3');
      expect(
        wc.debugger.commands.some(
          (c) => c.method === 'Page.setInterceptFileChooserDialog' && c.params.enabled === true,
        ),
      ).toBe(true);

      // Register a pending TLS approval for parent_1 -> closeSession MUST purge it & emit tls.resolved!
      mgr.getPinStore().registerPendingApproval({
        approvalId: 'tls_purge_test',
        sessionId: 'parent_1',
        origin: 'https://192.168.10.1',
        url: 'https://192.168.10.1/',
        resolvedPrivateIp: '192.168.10.1',
        leafSha256: routerCert.expectedSha256,
        subject: 'CN=router.example.local',
        issuer: 'CN=router.example.local',
        validFrom: new Date(Date.UTC(2026, 0, 1)).toISOString(),
        validTo: new Date(Date.UTC(2046, 0, 1)).toISOString(),
        errorCode: -202,
        errorDescription: 'net::ERR_CERT_AUTHORITY_INVALID',
        isSelfSigned: true,
        sanList: [],
        requestedAt: new Date().toISOString(),
      });

      // Tainted shortcut check
      expect(isBlockedTaintedShortcut({ type: 'keyDown', key: 'Insert', control: true })).toBe(true);
      expect(isBlockedTaintedShortcut({ type: 'keyDown', key: 'Delete', shift: true })).toBe(true);
      expect(isBlockedTaintedShortcut({ type: 'keyUp', key: 'c', control: true })).toBe(false);

      // Verify consolidated SessionLockImpl is used
      expect(parent.lock).toBeInstanceOf(SessionLockImpl);

      const zeroizeSpy = vi.spyOn(parent.redactor, 'zeroize');
      await mgr.closeSession('parent_1');
      expect(zeroizeSpy).toHaveBeenCalledTimes(1);
      expect(win.isDestroyed()).toBe(true);
      expect(mgr.getPinStore().getPendingApproval('tls_purge_test')).toBeUndefined();
      expect(tlsResolved).toEqual([{ approvalId: 'tls_purge_test', approved: false }]);

      // Enforce 16-session pool cap
      for (let i = 0; i < 16; i += 1) {
        await mgr.openSession({ sessionId: `pool_${i}` });
      }
      await expect(mgr.openSession({ sessionId: 'pool_overflow' })).rejects.toBeInstanceOf(
        SessionPoolLimitError,
      );

      await mgr.closeAllSessions();
    });
  });
});
