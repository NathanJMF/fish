import fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import { parseCidr } from '@fish/protocol';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  AgentTokenStore,
  AuthRateLimiter,
  OWNER_TOKEN_PREFIX,
  OWNER_TOKEN_REGEX,
  OwnerTokenStore,
  authenticateAgentRequest,
  authenticateOwnerRequest,
  buildAllowedHostSet,
  checkRemoteIpAllowed,
  ensureSensitiveDirSync,
  extractHostAndPortFromHostHeader,
  isLanOrLocalTargetUrl,
  normalizeIpAddress,
  readSensitiveTextFileSync,
  scrubUrlForLog,
  validateAgentBindConfiguration,
  validateOwnerBindConfiguration,
  verifyMtlsClientCertificate,
  writeSensitiveFileSync,
  type AgentHttpSecurityPolicy,
  type OwnerHttpSecurityPolicy,
} from '../index.js';

describe('@fish/control-plane auth stores, guards & sensitive-fs', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces strict dual-plane token prefixes, SHA-256 hash-only storage, revocation, and TTL expiry', () => {
    const agentStore = new AgentTokenStore();
    const ownerStore = new OwnerTokenStore();

    const agentIssued = agentStore.issueToken({
      agentId: 'worker-1',
      scopes: { allowKeeperFill: true, allowLanTargets: false, allowFileUpload: false },
      ttlSec: 3600,
    });
    const ownerIssued = ownerStore.issueToken({
      label: 'workstation-owner',
      ttlSec: 3600,
    });

    expect(AGENT_TOKEN_REGEX.test(agentIssued.token)).toBe(true);
    expect(OWNER_TOKEN_REGEX.test(ownerIssued.token)).toBe(true);

    // Plaintext tokens are NEVER stored in memory structures.
    expect(JSON.stringify(agentStore)).not.toContain(agentIssued.token);
    expect(JSON.stringify(ownerStore)).not.toContain(ownerIssued.token);

    // Same-plane authentication works.
    expect(agentStore.verifyToken(agentIssued.token)?.agentId).toBe('worker-1');
    expect(ownerStore.verifyToken(ownerIssued.token)?.tokenId).toBe(ownerIssued.record.tokenId);

    // Cross-plane isolation: ftk_ NEVER authenticates on OwnerTokenStore and fown_ NEVER on AgentTokenStore.
    expect(ownerStore.verifyToken(agentIssued.token)).toBeNull();
    expect(agentStore.verifyToken(ownerIssued.token)).toBeNull();

    // Cross-plane registration throws immediately.
    expect(() => agentStore.registerToken(ownerIssued.token, { agentId: 'bad' })).toThrow(/ftk_/);
    expect(() => ownerStore.registerToken(agentIssued.token, { label: 'bad' })).toThrow(/fown_/);
    expect(() => agentStore.registerToken(`${AGENT_TOKEN_PREFIX}short`, { agentId: 'bad' })).toThrow();
    expect(() => ownerStore.registerToken(`${OWNER_TOKEN_PREFIX}short`)).toThrow();

    // TTL expiration works.
    const farFuture = Date.now() + 7200 * 1000;
    expect(agentStore.verifyToken(agentIssued.token, farFuture)).toBeNull();
    expect(ownerStore.verifyToken(ownerIssued.token, { nowMs: farFuture })).toBeNull();

    // Revocation works.
    expect(agentStore.revokeToken(agentIssued.record.tokenId)).toBe(true);
    expect(agentStore.verifyToken(agentIssued.token)).toBeNull();
    expect(ownerStore.revokeToken(ownerIssued.record.tokenId)).toBe(true);
    expect(ownerStore.verifyToken(ownerIssued.token)).toBeNull();
  });

  it('supports pre-seeded local tokens and strict mtlsOnly mode on OwnerTokenStore', () => {
    const preSeededAgent = `${AGENT_TOKEN_PREFIX}${'1'.repeat(64)}`;
    const preSeededOwner = `${OWNER_TOKEN_PREFIX}${'2'.repeat(64)}`;

    const agentStore = new AgentTokenStore({
      preSeededLocalToken: preSeededAgent,
      localAgentId: 'local-cli',
      localScopes: { allowKeeperFill: true },
    });
    expect(agentStore.verifyToken(preSeededAgent)?.agentId).toBe('local-cli');

    const mtlsOwnerStore = new OwnerTokenStore({
      mtlsOnly: true,
      preSeededOwnerToken: preSeededOwner,
    });
    // Bearer-only check MUST fail when mtlsOnly is true.
    expect(mtlsOwnerStore.verifyToken(preSeededOwner)).toBeNull();
    // Only passes when mTLS has also been verified.
    expect(mtlsOwnerStore.verifyToken(preSeededOwner, { mtlsVerified: true })).not.toBeNull();
  });

  it('blocks ownerOnly sessions from all agent tokens including isAdmin agents', () => {
    const agentStore = new AgentTokenStore();
    const admin = agentStore.issueToken({
      agentId: 'admin-agent',
      isAdmin: true,
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
    });
    const verifiedAdmin = agentStore.verifyToken(admin.token)!;

    expect(agentStore.canAccessSession(verifiedAdmin, 'sess_shared', null, false)).toBe(true);
    expect(agentStore.canAccessSession(verifiedAdmin, 'sess_owner_1', null, true)).toBe(false);

    agentStore.markOwnerOnlySession('sess_owner_2', true);
    expect(agentStore.canAccessSession(verifiedAdmin, 'sess_owner_2', null)).toBe(false);
    // Child popup inheriting from an ownerOnly parent is also blocked.
    expect(agentStore.canAccessSession(verifiedAdmin, 'sess_popup_child', 'sess_owner_2')).toBe(
      false,
    );
  });

  it('enforces fail-closed remoteAddress & CIDR guards and rejects wildcard CIDRs 0.0.0.0/0 and ::/0', () => {
    const allowed = [parseCidr('10.10.0.0/24')!, parseCidr('192.168.10.0/24')!, parseCidr('fd00:1234::/32')!];

    // Fail-closed when remoteAddress is missing, empty, or garbage.
    expect(checkRemoteIpAllowed(undefined, true, []).ok).toBe(false);
    expect(checkRemoteIpAllowed('', true, []).ok).toBe(false);
    expect(checkRemoteIpAllowed(undefined, false, allowed).ok).toBe(false);
    expect(checkRemoteIpAllowed('not-an-ip', false, allowed).ok).toBe(false);

    // Loopback bind: ONLY loopback allowed (127.0.0.1, ::1, ::ffff:127.0.0.1).
    expect(checkRemoteIpAllowed('127.0.0.1', true, []).ok).toBe(true);
    expect(checkRemoteIpAllowed('::1', true, []).ok).toBe(true);
    expect(checkRemoteIpAllowed('::ffff:127.0.0.1', true, []).ok).toBe(true);
    expect(checkRemoteIpAllowed('10.10.0.5', true, allowed).ok).toBe(false);

    // Non-loopback bind: loopback OR matching CIDR allowed (including ::ffff:-mapped IPv4).
    expect(checkRemoteIpAllowed('127.0.0.1', false, allowed).ok).toBe(true);
    expect(checkRemoteIpAllowed('10.10.0.42', false, allowed).ok).toBe(true);
    expect(checkRemoteIpAllowed('::ffff:192.168.10.77', false, allowed).ok).toBe(true);
    expect(checkRemoteIpAllowed('fd00:1234::9', false, allowed).ok).toBe(true);
    expect(checkRemoteIpAllowed('192.0.2.55', false, allowed).ok).toBe(false);

    // Bind configuration validation.
    const agentStore = new AgentTokenStore();
    const ownerStore = new OwnerTokenStore();

    expect(() =>
      validateAgentBindConfiguration({ host: '0.0.0.0', tokenStore: agentStore }),
    ).toThrow(/loopback-only/i);
    expect(() =>
      validateAgentBindConfiguration({ host: '127.0.0.1', tokenStore: agentStore }),
    ).not.toThrow();

    expect(() =>
      validateOwnerBindConfiguration({
        host: '10.10.0.10',
        ownerTokenStore: ownerStore,
      }),
    ).toThrow(/ownerAllowedCidrs/i);

    expect(() =>
      validateOwnerBindConfiguration({
        host: '10.10.0.10',
        ownerTokenStore: ownerStore,
        ownerAllowedCidrs: ['0.0.0.0/0'],
      }),
    ).toThrow(/0\.0\.0\.0\/0/);

    expect(() =>
      validateOwnerBindConfiguration({
        host: '10.10.0.10',
        ownerTokenStore: ownerStore,
        ownerAllowedCidrs: ['::/0'],
      }),
    ).toThrow(/::\/0/);

    expect(() =>
      validateOwnerBindConfiguration({
        host: '10.10.0.10',
        ownerTokenStore: ownerStore,
        ownerAllowedCidrs: ['10.10.0.0/24'],
      }),
    ).not.toThrow();

    const mtlsOnlyStore = new OwnerTokenStore({ mtlsOnly: true });
    expect(() =>
      validateOwnerBindConfiguration({
        host: '127.0.0.1',
        ownerTokenStore: mtlsOnlyStore,
        hasClientCa: false,
      }),
    ).toThrow(/mtlsOnly/i);
  });

  it('rejects requests with missing socket.remoteAddress in authenticateAgentRequest and authenticateOwnerRequest', () => {
    const agentStore = new AgentTokenStore();
    const agentToken = agentStore.issueToken({ agentId: 'a' }).token;
    const ownerStore = new OwnerTokenStore();
    const ownerToken = ownerStore.issueToken({ label: 'o' }).token;

    const agentPolicy: AgentHttpSecurityPolicy = {
      tokenStore: agentStore,
      allowedHosts: buildAllowedHostSet(),
      isLoopbackBind: true,
      maxBodyBytes: 1024,
      rateLimiter: new AuthRateLimiter(),
    };
    const ownerPolicy: OwnerHttpSecurityPolicy = {
      ownerTokenStore: ownerStore,
      allowedHosts: buildAllowedHostSet(),
      isLoopbackBind: true,
      ownerAllowedCidrs: [],
      maxBodyBytes: 1024,
      rateLimiter: new AuthRateLimiter(),
      clientCaConfigured: false,
      mtlsPolicy: {},
    };

    const fakeReqNoRemote = {
      method: 'GET',
      url: '/health',
      headers: {
        host: '127.0.0.1:17420',
        authorization: `Bearer ${agentToken}`,
        'x-fish-protocol': '1',
      },
      socket: { remoteAddress: undefined },
    } as unknown as IncomingMessage;

    const agentRes = authenticateAgentRequest(fakeReqNoRemote, agentPolicy);
    expect(agentRes.ok).toBe(false);
    if (!agentRes.ok) {
      expect(agentRes.statusCode).toBe(403);
    }

    const fakeOwnerNoRemote = {
      method: 'GET',
      url: '/api/v1/owner/info',
      headers: {
        host: '127.0.0.1:17421',
        authorization: `Bearer ${ownerToken}`,
        'x-fish-protocol': '1',
      },
      socket: { remoteAddress: undefined },
    } as unknown as IncomingMessage;

    const ownerRes = authenticateOwnerRequest(fakeOwnerNoRemote, ownerPolicy);
    expect(ownerRes.ok).toBe(false);
    if (!ownerRes.ok) {
      expect(ownerRes.statusCode).toBe(403);
    }
  });

  it('validates Host headers, scrubs query params for logs, and classifies LAN target URLs', () => {
    expect(extractHostAndPortFromHostHeader('127.0.0.1:17420')).toEqual({
      host: '127.0.0.1',
      port: 17420,
    });
    expect(extractHostAndPortFromHostHeader('[::1]:17421')).toEqual({
      host: '::1',
      port: 17421,
    });
    expect(extractHostAndPortFromHostHeader('localhost.')).toBeNull();
    expect(extractHostAndPortFromHostHeader('evil.example:99999')).toBeNull();
    expect(extractHostAndPortFromHostHeader('user@127.0.0.1')).toBeNull();

    expect(scrubUrlForLog('/api/v1/owner/sessions?token=fown_secret&foo=bar#frag')).toBe(
      '/api/v1/owner/sessions',
    );
    expect(scrubUrlForLog('/health')).toBe('/health');

    expect(normalizeIpAddress('::ffff:192.168.10.5')).toBe('192.168.10.5');
    expect(isLanOrLocalTargetUrl('https://192.168.10.1/login')).toBe(true);
    expect(isLanOrLocalTargetUrl('http://tplinkwifi.net/')).toBe(true);
    expect(isLanOrLocalTargetUrl('https://node.example.local:8443/')).toBe(true);
    expect(isLanOrLocalTargetUrl('http://localhost./')).toBe(true);
    expect(isLanOrLocalTargetUrl('http://router.lan./')).toBe(true);
    expect(isLanOrLocalTargetUrl('https://gateway.home.arpa./')).toBe(true);
    expect(isLanOrLocalTargetUrl('https://example.com/')).toBe(false);
    expect(isLanOrLocalTargetUrl('about:blank')).toBe(false);
  });

  it('rate-limits auth failures per canonical IP with sliding window and bounded IP map capacity', () => {
    const limiter = new AuthRateLimiter({
      maxFailures: 3,
      windowMs: 1000,
      maxTrackedIps: 5,
    });

    const t0 = 10_000;
    expect(limiter.check('127.0.0.1', t0).allowed).toBe(true);
    limiter.recordFailure('127.0.0.1', t0);
    limiter.recordFailure('::ffff:127.0.0.1', t0 + 100);
    expect(limiter.check('127.0.0.1', t0 + 200).allowed).toBe(true);
    limiter.recordFailure('127.0.0.1', t0 + 200);

    // Canonicalized IP now has 3 failures in window -> blocked.
    const blocked = limiter.check('::ffff:127.0.0.1', t0 + 300);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThanOrEqual(1);

    // After window slides past t0, 1 failure expires -> allowed again.
    expect(limiter.check('127.0.0.1', t0 + 1001).allowed).toBe(true);

    // Bounded capacity prevents memory DoS from distinct IP churn.
    for (let i = 1; i <= 20; i += 1) {
      limiter.recordFailure(`192.0.2.${i}`, t0 + 2000 + i);
    }
    expect(limiter.size()).toBeLessThanOrEqual(5);
  });

  it('verifies mTLS client certs with fingerprint and subject allowlists fail-closed', () => {
    const fp = 'a'.repeat(64);
    const colonFp = fp.match(/.{2}/g)!.join(':').toUpperCase();

    const makeMockSocket = (overrides: {
      authorized: boolean;
      authorizationError?: Error | string;
      peerCert: Record<string, unknown>;
    }): tls.TLSSocket =>
      ({
        authorized: overrides.authorized,
        authorizationError: overrides.authorizationError,
        getPeerCertificate: () => overrides.peerCert,
      }) as unknown as tls.TLSSocket;

    // No cert presented -> no_cert
    expect(
      verifyMtlsClientCertificate(
        makeMockSocket({ authorized: false, peerCert: {} }),
        {},
      ),
    ).toEqual({ state: 'no_cert' });

    // Unauthorized cert presented -> rejected fail-closed
    const unauthorized = verifyMtlsClientCertificate(
      makeMockSocket({
        authorized: false,
        authorizationError: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
        peerCert: { fingerprint256: colonFp, subject: { CN: 'rogue' } },
      }),
      {},
    );
    expect(unauthorized.state).toBe('rejected');

    // Authorized cert matching both fingerprint and subject allowlists -> verified
    const ok = verifyMtlsClientCertificate(
      makeMockSocket({
        authorized: true,
        peerCert: { fingerprint256: colonFp, subject: { CN: 'owner-client', OU: 'owners' } },
      }),
      {
        allowedFingerprints: [fp],
        allowedSubjects: ['CN=owner-client, OU=owners'],
      },
    );
    expect(ok.state).toBe('verified');

    // Authorized cert failing fingerprint allowlist -> rejected
    const badFp = verifyMtlsClientCertificate(
      makeMockSocket({
        authorized: true,
        peerCert: { fingerprint256: colonFp, subject: { CN: 'owner-client' } },
      }),
      {
        allowedFingerprints: ['b'.repeat(64)],
      },
    );
    expect(badFp.state).toBe('rejected');

    // Authorized cert failing subject allowlist -> rejected
    const badSubj = verifyMtlsClientCertificate(
      makeMockSocket({
        authorized: true,
        peerCert: { fingerprint256: colonFp, subject: { CN: 'owner-client', OU: 'guests' } },
      }),
      {
        allowedSubjects: ['CN=owner-client, OU=owners'],
      },
    );
    expect(badSubj.state).toBe('rejected');
  });

  it('writes and reads sensitive files with OS ACLs and rejects symlinks/junctions fail-closed', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-cp-fs-'));
    tempDirs.push(tmpBase);

    const sensitiveDir = path.join(tmpBase, 'secrets');
    ensureSensitiveDirSync(sensitiveDir);

    const tokenFile = path.join(sensitiveDir, 'owner-token');
    const secretContent = `${OWNER_TOKEN_PREFIX}${'c'.repeat(64)}`;
    writeSensitiveFileSync(tokenFile, secretContent);

    expect(readSensitiveTextFileSync(tokenFile)).toBe(secretContent);

    if (process.platform !== 'win32') {
      const mode = fs.statSync(tokenFile).mode & 0o777;
      expect(mode).toBe(0o600);
    }

    // Create a symlink / junction pointing to the sensitive directory and verify rejection.
    const linkPath = path.join(tmpBase, 'symlink-dir');
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    fs.symlinkSync(sensitiveDir, linkPath, linkType);

    expect(() => ensureSensitiveDirSync(linkPath)).toThrow(/symlink|reparse/i);
    expect(() =>
      writeSensitiveFileSync(path.join(linkPath, 'evil-token'), 'x'),
    ).toThrow(/symlink|reparse/i);
  });

  it('preserves read access to pre-existing files inside a directory hardened by ensureSensitiveDirSync and writeSensitiveFileSync', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-cp-fs-inherit-'));
    tempDirs.push(tmpBase);

    const fishDir = path.join(tmpBase, '.fish');
    fs.mkdirSync(fishDir, { recursive: true, mode: 0o700 });

    const preExistingConfig = path.join(fishDir, 'config.json');
    const configPayload = '{"trustedLanCidrs":["192.168.10.0/24"]}\n';
    fs.writeFileSync(preExistingConfig, configPayload, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      fs.chmodSync(preExistingConfig, 0o600);
    }

    // Hardening the parent directory and writing sibling sensitive files MUST preserve
    // owner read access to pre-existing files (no Windows icacls EPERM regression).
    ensureSensitiveDirSync(fishDir);
    writeSensitiveFileSync(path.join(fishDir, 'token'), `${AGENT_TOKEN_PREFIX}${'d'.repeat(64)}\n`);

    expect(readSensitiveTextFileSync(preExistingConfig)).toBe(configPayload);
  });
});
