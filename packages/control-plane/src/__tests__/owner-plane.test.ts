import https from 'node:https';
import tls from 'node:tls';
import type { IncomingHttpHeaders } from 'node:http';
import {
  OWNER_PROTOCOL_HEADER,
  OWNER_WS_SUBPROTOCOL,
  type ActivityEvent,
  type AdblockStats,
  type ConsumerPairStatus,
  type HttpsOrigin,
  type LanTlsPin,
  type OwnerNodeInfo,
  type OwnerTokenCreateResponse,
  type PendingTlsApproval,
  type SessionSummary,
} from '@fish/protocol';
import { WebSocket } from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AgentTokenStore,
  OwnerPlaneError,
  OwnerTokenStore,
  createOwnerPlaneServer,
  type OwnerAuthContext,
  type OwnerPlaneBackend,
  type OwnerPlaneServer,
} from '../index.js';
import {
  generateTestCa,
  generateTestClientCert,
  generateTestServerCert,
  type GeneratedCertBundle,
} from './test-certs.js';

interface RawHttpsResponse {
  statusCode: number;
  headers: IncomingHttpHeaders;
  bodyText: string;
  json(): unknown;
}

function sendHttpsRequest(options: {
  port: number;
  ca: string;
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  clientCert?: string;
  clientKey?: string;
  maxVersion?: tls.SecureVersion;
  checkServerIdentity?: typeof tls.checkServerIdentity;
}): Promise<RawHttpsResponse> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (
      options.body !== undefined &&
      !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')
    ) {
      headers['Content-Length'] = String(Buffer.byteLength(options.body, 'utf8'));
    }
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: options.port,
        method: options.method ?? 'GET',
        path: options.path,
        headers,
        ca: options.ca,
        cert: options.clientCert,
        key: options.clientKey,
        maxVersion: options.maxVersion,
        ...(options.checkServerIdentity ? { checkServerIdentity: options.checkServerIdentity } : {}),
        rejectUnauthorized: true,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const bodyText = Buffer.concat(chunks).toString('utf8');
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            bodyText,
            json: () => JSON.parse(bodyText) as unknown,
          });
        });
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function connectWs(options: {
  port: number;
  ca: string;
  path?: string;
  protocols?: string | string[];
  headers?: Record<string, string>;
  clientCert?: string;
  clientKey?: string;
}): Promise<
  | { ok: true; ws: WebSocket }
  | { ok: false; statusCode: number | null; bodyText: string; error?: Error }
> {
  return new Promise((resolve) => {
    const url = `wss://127.0.0.1:${options.port}${options.path ?? '/ws/v1/owner'}`;
    const ws = new WebSocket(url, options.protocols, {
      ca: options.ca,
      cert: options.clientCert,
      key: options.clientKey,
      headers: options.headers,
      rejectUnauthorized: true,
    });

    let settled = false;
    ws.once('open', () => {
      if (settled) return;
      settled = true;
      resolve({ ok: true, ws });
    });

    ws.once('unexpected-response', (_req, res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({
          ok: false,
          statusCode: res.statusCode ?? null,
          bodyText: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });

    ws.once('error', (err) => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, statusCode: null, bodyText: '', error: err });
    });
  });
}

function createMockOwnerBackend(): {
  backend: OwnerPlaneBackend;
  sessions: Map<string, SessionSummary>;
  pins: Map<HttpsOrigin, LanTlsPin>;
  pendingApprovals: Map<string, PendingTlsApproval>;
  resolvedApprovals: Set<string>;
  adblockStats: AdblockStats;
  keeperStatus: ConsumerPairStatus;
} {
  const now = new Date().toISOString();
  const sessions = new Map<string, SessionSummary>();
  const pins = new Map<HttpsOrigin, LanTlsPin>();
  const pendingApprovals = new Map<string, PendingTlsApproval>();
  const resolvedApprovals = new Set<string>();
  const events: ActivityEvent[] = [
    {
      id: 'evt_1',
      sessionId: 'sess_seed',
      timestamp: now,
      kind: 'session_opened',
      summary: 'Seeded activity event',
    },
  ];
  let seq = 0;

  const approvalId = 'appr_1';
  pendingApprovals.set(approvalId, {
    approvalId,
    sessionId: 'sess_seed',
    origin: 'https://192.168.10.1',
    url: 'https://192.168.10.1/',
    resolvedPrivateIp: '192.168.10.1',
    leafSha256: 'a'.repeat(64),
    subject: 'CN=router.example.local',
    issuer: 'CN=router.example.local',
    validFrom: now,
    validTo: new Date(Date.now() + 86400_000).toISOString(),
    errorCode: -202,
    errorDescription: 'ERR_CERT_AUTHORITY_INVALID',
    isSelfSigned: true,
    sanList: ['DNS:router.example.local'],
    requestedAt: now,
  });

  let keeperStatus: ConsumerPairStatus = {
    state: 'unpaired',
    consumerId: 'fish',
    pipePath: null,
    keychainStorage: 'ram_only',
    keeperVersion: null,
    lastCheckedAt: now,
    errorMessage: null,
  };

  let adblockStats: AdblockStats = {
    enabled: true,
    status: 'ready',
    totalBlocked: 12,
    malwareBlocked: 2,
    adsBlocked: 10,
    malwareRuleCount: 50000,
    adsRuleCount: 75000,
    lastRefreshedAt: now,
    bypassDomains: [],
    allowMalwareDomains: [],
  };

  const backend: OwnerPlaneBackend = {
    getInfo(): OwnerNodeInfo {
      return {
        nodeId: 'node-test-01',
        nodeName: 'Test Node',
        fishVersion: '0.2.0',
        protocolMajor: 1,
        protocolMinor: 0,
        capabilities: ['adblock', 'remote_takeover'],
        hostname: 'node.example.local',
        platform: process.platform,
        arch: process.arch,
        keeperStatus,
        trustedLanCidrs: ['192.168.10.0/24'],
        adblock: adblockStats,
        uptimeSec: 42,
        activeSessions: [...sessions.values()].filter((s) => s.state !== 'closed').length,
        maxSessions: 16,
      };
    },
    listSessions(includeClosed) {
      return [...sessions.values()].filter((s) => includeClosed || s.state !== 'closed');
    },
    createSession(input) {
      const id = `osess_${++seq}`;
      const ts = new Date().toISOString();
      const url = input.url ?? 'about:blank';
      const summary: SessionSummary = {
        sessionId: id,
        title: input.label ?? 'Owner Tab',
        url,
        origin: url === 'about:blank' ? null : new URL(url).origin,
        state: 'idle',
        needsHumanReason: null,
        needsHumanMessage: null,
        secretTainted: false,
        controlEpoch: 0,
        ariaEpoch: 1,
        parentSessionId: null,
        createdAt: ts,
        updatedAt: ts,
        ownerOnly: input.ownerOnly,
        ...(input.label ? { label: input.label } : {}),
      };
      sessions.set(id, summary);
      return summary;
    },
    closeSession(sessionId) {
      const existing = sessions.get(sessionId);
      if (!existing) {
        throw new OwnerPlaneError('session_not_found', `Session ${sessionId} not found`);
      }
      sessions.set(sessionId, { ...existing, state: 'closed', updatedAt: new Date().toISOString() });
      return { sessionId, closed: true };
    },
    pauseSession(sessionId, reason) {
      const existing = sessions.get(sessionId);
      if (!existing) {
        throw new OwnerPlaneError('session_not_found', `Session ${sessionId} not found`);
      }
      if (existing.state === 'keeper_fill') {
        throw new OwnerPlaneError('keeper_fill_active', 'Cannot pause during keeper_fill');
      }
      const updated: SessionSummary = {
        ...existing,
        state: 'paused',
        pauseReason: reason ?? null,
        controlEpoch: existing.controlEpoch + 1,
        updatedAt: new Date().toISOString(),
      };
      sessions.set(sessionId, updated);
      return updated;
    },
    resumeSession(sessionId) {
      const existing = sessions.get(sessionId);
      if (!existing) {
        throw new OwnerPlaneError('session_not_found', `Session ${sessionId} not found`);
      }
      if (existing.state === 'human_control') {
        throw new OwnerPlaneError('human_control_active', 'Cannot resume during human_control');
      }
      const updated: SessionSummary = {
        ...existing,
        state: 'idle',
        pauseReason: null,
        controlEpoch: existing.controlEpoch + 1,
        updatedAt: new Date().toISOString(),
      };
      sessions.set(sessionId, updated);
      return updated;
    },
    listTlsPins() {
      return [...pins.values()];
    },
    listPendingTlsApprovals() {
      return [...pendingApprovals.values()];
    },
    decideTlsApproval(decision) {
      if (resolvedApprovals.has(decision.approvalId)) {
        throw new OwnerPlaneError('already_resolved', 'Approval already resolved');
      }
      const pending = pendingApprovals.get(decision.approvalId);
      if (!pending) {
        throw new OwnerPlaneError('not_found', 'Pending approval not found');
      }
      pendingApprovals.delete(decision.approvalId);
      resolvedApprovals.add(decision.approvalId);
      let pin: LanTlsPin | null = null;
      if (decision.approved) {
        const ts = new Date().toISOString();
        pin = {
          origin: pending.origin,
          leafSha256: pending.leafSha256,
          scope: decision.scope,
          resolvedPrivateIp: pending.resolvedPrivateIp,
          createdAt: ts,
          expiresAt:
            decision.scope === 'persistent'
              ? new Date(Date.now() + (decision.ttlDays ?? 7) * 86400_000).toISOString()
              : null,
        };
        pins.set(pin.origin, pin);
      }
      return { approvalId: decision.approvalId, approved: decision.approved, pin };
    },
    revokeTlsPin(origin) {
      const existed = pins.delete(origin);
      return { origin, revoked: existed };
    },
    listActivity(opts) {
      const filtered = opts.sessionId
        ? events.filter((e) => e.sessionId === opts.sessionId)
        : events;
      return filtered.slice(0, opts.limit);
    },
    autoPairKeeper() {
      keeperStatus = {
        ...keeperStatus,
        state: 'paired_ram',
        keeperVersion: '0.3.1',
        lastCheckedAt: new Date().toISOString(),
      };
      return keeperStatus;
    },
    clearKeeper() {
      keeperStatus = {
        ...keeperStatus,
        state: 'unpaired',
        lastCheckedAt: new Date().toISOString(),
      };
      return keeperStatus;
    },
    getAdblockStats() {
      return adblockStats;
    },
    updateAdblockPolicy(update) {
      adblockStats = {
        ...adblockStats,
        ...(update.enabled !== undefined ? { enabled: update.enabled } : {}),
        ...(update.bypassDomains !== undefined ? { bypassDomains: update.bypassDomains } : {}),
      };
      return adblockStats;
    },
  };

  return { backend, sessions, pins, pendingApprovals, resolvedApprovals, adblockStats, keeperStatus };
}

describe('@fish/control-plane Owner Plane TLS 1.3 HTTPS + WSS', () => {
  const serverCa: GeneratedCertBundle = generateTestCa('Test Fish Server CA');
  const serverCert: GeneratedCertBundle = generateTestServerCert(serverCa);
  const clientCa: GeneratedCertBundle = generateTestCa('Test Fish Owner Client CA');
  const rogueCa: GeneratedCertBundle = generateTestCa('Test Rogue CA');
  const allowedClientCert: GeneratedCertBundle = generateTestClientCert(clientCa, {
    CN: 'owner-workstation',
    OU: 'owners',
    O: 'Fish Test PKI',
  });
  const otherClientCert: GeneratedCertBundle = generateTestClientCert(clientCa, {
    CN: 'other-client',
    OU: 'guests',
    O: 'Fish Test PKI',
  });
  const untrustedClientCert: GeneratedCertBundle = generateTestClientCert(rogueCa, {
    CN: 'owner-workstation',
    OU: 'owners',
    O: 'Fish Test PKI',
  });

  let ownerStore: OwnerTokenStore;
  let agentStore: AgentTokenStore;
  let ownerServer: OwnerPlaneServer;
  let mock: ReturnType<typeof createMockOwnerBackend>;
  let port: number;
  let ownerToken: string;
  let agentToken: string;
  const wsAuthContexts: OwnerAuthContext[] = [];
  const openSockets: WebSocket[] = [];

  beforeEach(async () => {
    ownerStore = new OwnerTokenStore();
    agentStore = new AgentTokenStore();
    mock = createMockOwnerBackend();
    wsAuthContexts.length = 0;

    ownerToken = ownerStore.issueToken({ label: 'primary-owner' }).token;
    agentToken = agentStore.issueToken({ agentId: 'agent-1' }).token;

    ownerServer = createOwnerPlaneServer({
      host: '127.0.0.1',
      port: 0,
      tls: {
        cert: serverCert.certPem,
        key: serverCert.keyPem,
      },
      ownerTokenStore: ownerStore,
      agentTokenStore: agentStore,
      backend: mock.backend,
      maxOwnerWsConnections: 8,
      onOwnerWebSocket: (ws, auth) => {
        wsAuthContexts.push(auth);
        ws.on('message', (data) => {
          ws.send(JSON.stringify({ type: 'echo', len: Buffer.byteLength(data.toString()) }));
        });
      },
    });
    const started = await ownerServer.start();
    port = started.port;
  });

  afterEach(async () => {
    for (const ws of openSockets.splice(0)) {
      try {
        ws.terminate();
      } catch {
        // ignore
      }
    }
    await ownerServer.stop();
  });

  it('enforces TLS 1.3 minimum and rejects TLS 1.2 connections at handshake', async () => {
    // TLS 1.3 succeeds.
    const ok = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(ok.statusCode).toBe(200);

    // TLS 1.2 MUST be rejected by server minVersion: 'TLSv1.3'.
    await expect(
      sendHttpsRequest({
        port,
        ca: serverCa.certPem,
        path: '/api/v1/owner/info',
        maxVersion: 'TLSv1.2',
        headers: {
          [OWNER_PROTOCOL_HEADER]: '1',
          Authorization: `Bearer ${ownerToken}`,
        },
      }),
    ).rejects.toThrow();
  });

  it('rejects ftk_ Agent tokens on Owner Plane and returns 404 for Agent endpoints (/mcp, /api/v1/tools/*)', async () => {
    const crossPlane = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${agentToken}`,
      },
    });
    expect(crossPlane.statusCode).toBe(401);

    for (const agentPath of ['/mcp', '/api/v1/tools/browser_list', '/health']) {
      const res = await sendHttpsRequest({
        port,
        ca: serverCa.certPem,
        method: agentPath === '/health' ? 'GET' : 'POST',
        path: agentPath,
        headers: {
          [OWNER_PROTOCOL_HEADER]: '1',
          Authorization: `Bearer ${ownerToken}`,
          'Content-Type': 'application/json',
        },
        body: agentPath === '/health' ? undefined : '{}',
      });
      expect(res.statusCode).toBe(404);
    }
  });

  it('enforces X-Fish-Protocol: 1 (426 Upgrade Required on missing or unsupported major) and CSRF/Host/?token= guards', async () => {
    const missingHeader = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(missingHeader.statusCode).toBe(426);
    expect((missingHeader.json() as { error: { code: string } }).error.code).toBe(
      'protocol_version_mismatch',
    );

    const wrongMajor = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '2',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(wrongMajor.statusCode).toBe(426);
    expect((wrongMajor.json() as { error: { code: string } }).error.code).toBe(
      'protocol_version_mismatch',
    );

    const originBlocked = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'https://evil.example',
      },
    });
    expect(originBlocked.statusCode).toBe(403);

    const secFetchBlocked = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
        'Sec-Fetch-Site': 'cross-site',
      },
    });
    expect(secFetchBlocked.statusCode).toBe(403);

    const hostBlocked = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      // Complete TLS to loopback cert so the spoofed HTTP Host header reaches the server guard.
      checkServerIdentity: () => undefined,
      headers: {
        Host: 'attacker.example:17421',
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(hostBlocked.statusCode).toBe(403);

    const queryTokenBlocked = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: `/api/v1/owner/info?token=${encodeURIComponent(ownerToken)}`,
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(queryTokenBlocked.statusCode).toBe(401);
  });

  it('enforces per-IP auth failure rate limiting (429 with Retry-After after 10 failures)', async () => {
    const badOwnerToken = `fown_${'0'.repeat(64)}`;
    for (let i = 0; i < 10; i += 1) {
      const fail = await sendHttpsRequest({
        port,
        ca: serverCa.certPem,
        path: '/api/v1/owner/info',
        headers: {
          [OWNER_PROTOCOL_HEADER]: '1',
          Authorization: `Bearer ${badOwnerToken}`,
        },
      });
      expect(fail.statusCode).toBe(401);
    }

    const limited = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('implements all Owner HTTP endpoints with schema validation, 409 conflict mapping, token CRUD, and strict adblock policy', async () => {
    const authHeaders = {
      [OWNER_PROTOCOL_HEADER]: '1',
      Authorization: `Bearer ${ownerToken}`,
    };
    const jsonHeaders = {
      ...authHeaders,
      'Content-Type': 'application/json',
    };

    // 1. GET /api/v1/owner/info
    const infoRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/info',
      headers: authHeaders,
    });
    expect(infoRes.statusCode).toBe(200);
    expect((infoRes.json() as OwnerNodeInfo).nodeId).toBe('node-test-01');

    // 2. POST /api/v1/owner/sessions (defaults ownerOnly: true)
    const createDefault = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/sessions',
      headers: jsonHeaders,
      body: JSON.stringify({ url: 'https://example.com', label: 'owner-private' }),
    });
    expect(createDefault.statusCode).toBe(201);
    const createdSession = (createDefault.json() as { session: SessionSummary }).session;
    expect(createdSession.ownerOnly).toBe(true);
    expect(agentStore.isOwnerOnlySession(createdSession.sessionId)).toBe(true);

    // POST /api/v1/owner/sessions with shareWithAgents: true -> ownerOnly: false
    const createShared = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/sessions',
      headers: jsonHeaders,
      body: JSON.stringify({ url: 'https://example.com', shareWithAgents: true }),
    });
    expect(createShared.statusCode).toBe(201);
    expect((createShared.json() as { session: SessionSummary }).session.ownerOnly).toBe(false);

    // 3. GET /api/v1/owner/sessions
    const listRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/sessions?includeClosed=false',
      headers: authHeaders,
    });
    expect(listRes.statusCode).toBe(200);
    expect((listRes.json() as { sessions: SessionSummary[] }).sessions).toHaveLength(2);

    // 4. POST pause & resume (including 409 keeper_fill_active / human_control_active)
    const pauseRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: `/api/v1/owner/sessions/${createdSession.sessionId}/pause`,
      headers: jsonHeaders,
      body: JSON.stringify({ reason: 'reviewing form' }),
    });
    expect(pauseRes.statusCode).toBe(200);
    expect((pauseRes.json() as { session: SessionSummary }).session.state).toBe('paused');

    const resumeRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: `/api/v1/owner/sessions/${createdSession.sessionId}/resume`,
      headers: authHeaders,
    });
    expect(resumeRes.statusCode).toBe(200);
    expect((resumeRes.json() as { session: SessionSummary }).session.state).toBe('idle');

    // Simulate keeper_fill -> pause returns 409 keeper_fill_active
    mock.sessions.set(createdSession.sessionId, {
      ...mock.sessions.get(createdSession.sessionId)!,
      state: 'keeper_fill',
    });
    const pauseConflict = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: `/api/v1/owner/sessions/${createdSession.sessionId}/pause`,
      headers: authHeaders,
    });
    expect(pauseConflict.statusCode).toBe(409);
    expect((pauseConflict.json() as { error: { code: string } }).error.code).toBe(
      'keeper_fill_active',
    );

    // 5. DELETE /api/v1/owner/sessions/:sessionId
    const closeRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'DELETE',
      path: `/api/v1/owner/sessions/${createdSession.sessionId}`,
      headers: authHeaders,
    });
    expect(closeRes.statusCode).toBe(200);
    expect(closeRes.json()).toEqual({ sessionId: createdSession.sessionId, closed: true });

    // 6. TLS pending, decide (with 409 already_resolved), pins list, and revoke
    const pendingRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/tls/pending',
      headers: authHeaders,
    });
    expect(pendingRes.statusCode).toBe(200);
    expect((pendingRes.json() as { pending: PendingTlsApproval[] }).pending).toHaveLength(1);

    const decideOk = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/tls/decide',
      headers: jsonHeaders,
      body: JSON.stringify({ approvalId: 'appr_1', approved: true, scope: 'session' }),
    });
    expect(decideOk.statusCode).toBe(200);

    const decideDup = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/tls/decide',
      headers: jsonHeaders,
      body: JSON.stringify({ approvalId: 'appr_1', approved: true, scope: 'session' }),
    });
    expect(decideDup.statusCode).toBe(409);
    expect((decideDup.json() as { error: { code: string } }).error.code).toBe('already_resolved');

    const pinsRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/tls/pins',
      headers: authHeaders,
    });
    expect(pinsRes.statusCode).toBe(200);
    expect((pinsRes.json() as { pins: LanTlsPin[] }).pins).toHaveLength(1);

    const revokePin = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'DELETE',
      path: '/api/v1/owner/tls/pins',
      headers: jsonHeaders,
      body: JSON.stringify({ origin: 'https://192.168.10.1' }),
    });
    expect(revokePin.statusCode).toBe(200);
    expect(revokePin.json()).toEqual({ origin: 'https://192.168.10.1', revoked: true });

    // 7. Token CRUD (issue scoped ftk_ and fown_, list, revoke)
    const createAgentTok = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/tokens',
      headers: jsonHeaders,
      body: JSON.stringify({
        kind: 'agent',
        label: 'ci-agent',
        scope: { allowKeeperFill: true, allowLanTargets: false, allowFileUpload: false },
      }),
    });
    expect(createAgentTok.statusCode).toBe(201);
    const createdAgentTokBody = createAgentTok.json() as OwnerTokenCreateResponse;
    expect(createdAgentTokBody.token.startsWith('ftk_')).toBe(true);
    expect(agentStore.verifyToken(createdAgentTokBody.token)?.scopes.allowKeeperFill).toBe(true);

    const createOwnerTok = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/tokens',
      headers: jsonHeaders,
      body: JSON.stringify({ kind: 'owner', label: 'secondary-dashboard', ttlSec: 3600 }),
    });
    expect(createOwnerTok.statusCode).toBe(201);
    const createdOwnerTokBody = createOwnerTok.json() as OwnerTokenCreateResponse;
    expect(createdOwnerTokBody.token.startsWith('fown_')).toBe(true);

    const listToks = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/tokens',
      headers: authHeaders,
    });
    expect(listToks.statusCode).toBe(200);
    expect((listToks.json() as { tokens: unknown[] }).tokens.length).toBeGreaterThanOrEqual(4);

    const revokeTok = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'DELETE',
      path: `/api/v1/owner/tokens/${createdAgentTokBody.info.tokenId}`,
      headers: authHeaders,
    });
    expect(revokeTok.statusCode).toBe(200);
    expect(agentStore.verifyToken(createdAgentTokBody.token)).toBeNull();

    // 8. Activity
    const actRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/activity?sessionId=sess_seed&limit=50',
      headers: authHeaders,
    });
    expect(actRes.statusCode).toBe(200);
    expect((actRes.json() as { events: ActivityEvent[] }).events).toHaveLength(1);

    // 9. Keeper auto-pair & clear
    const pairRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/keeper/auto-pair',
      headers: authHeaders,
    });
    expect(pairRes.statusCode).toBe(200);
    expect((pairRes.json() as { status: ConsumerPairStatus }).status.state).toBe('paired_ram');

    const clearRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/keeper/clear',
      headers: authHeaders,
    });
    expect(clearRes.statusCode).toBe(200);
    expect((clearRes.json() as { status: ConsumerPairStatus }).status.state).toBe('unpaired');

    // 10. Adblock stats & policy (strict rejection of unknown list URL fields & invalid domains)
    const abStats = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      path: '/api/v1/owner/adblock/stats',
      headers: authHeaders,
    });
    expect(abStats.statusCode).toBe(200);
    expect((abStats.json() as AdblockStats).enabled).toBe(true);

    const abBadListUrl = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/adblock/policy',
      headers: jsonHeaders,
      body: JSON.stringify({
        enabled: true,
        listUrls: ['https://attacker.example/custom.txt'],
      }),
    });
    expect(abBadListUrl.statusCode).toBe(400);

    const abBadDomain = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/adblock/policy',
      headers: jsonHeaders,
      body: JSON.stringify({
        bypassDomains: ['https://not-a-domain.example/path'],
      }),
    });
    expect(abBadDomain.statusCode).toBe(400);

    const abGood = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'POST',
      path: '/api/v1/owner/adblock/policy',
      headers: jsonHeaders,
      body: JSON.stringify({
        enabled: false,
        bypassDomains: ['docs.example.com', '.internal.example'],
      }),
    });
    expect(abGood.statusCode).toBe(200);
    expect((abGood.json() as AdblockStats).enabled).toBe(false);
    expect((abGood.json() as AdblockStats).bypassDomains).toEqual([
      'docs.example.com',
      '.internal.example',
    ]);
  });

  it('enforces WSS /ws/v1/owner subprotocol (426), Origin/Sec-Fetch-Site/?token=, cross-plane token rejection, and max 8 concurrent connections', async () => {
    // Missing subprotocol -> 426
    const missingProto = await connectWs({
      port,
      ca: serverCa.certPem,
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(missingProto.ok).toBe(false);
    if (!missingProto.ok) {
      expect(missingProto.statusCode).toBe(426);
    }

    // Wrong subprotocol -> 426
    const wrongProto = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: 'fish-owner.v2',
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(wrongProto.ok).toBe(false);
    if (!wrongProto.ok) {
      expect(wrongProto.statusCode).toBe(426);
    }

    // Origin header -> 403
    const withOrigin = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'https://evil.example',
      },
    });
    expect(withOrigin.ok).toBe(false);
    if (!withOrigin.ok) {
      expect(withOrigin.statusCode).toBe(403);
    }

    // Sec-Fetch-Site header -> 403
    const withSecFetch = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        'Sec-Fetch-Site': 'cross-site',
      },
    });
    expect(withSecFetch.ok).toBe(false);
    if (!withSecFetch.ok) {
      expect(withSecFetch.statusCode).toBe(403);
    }

    // ?token= query param -> 401
    const withQueryToken = await connectWs({
      port,
      ca: serverCa.certPem,
      path: `/ws/v1/owner?token=${encodeURIComponent(ownerToken)}`,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(withQueryToken.ok).toBe(false);
    if (!withQueryToken.ok) {
      expect(withQueryToken.statusCode).toBe(401);
    }

    // Cross-plane ftk_ token on Owner WS -> 401
    const withAgentToken = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: { Authorization: `Bearer ${agentToken}` },
    });
    expect(withAgentToken.ok).toBe(false);
    if (!withAgentToken.ok) {
      expect(withAgentToken.statusCode).toBe(401);
    }

    // Open 8 concurrent valid Owner WS connections (all succeed)
    for (let i = 0; i < 8; i += 1) {
      const conn = await connectWs({
        port,
        ca: serverCa.certPem,
        protocols: OWNER_WS_SUBPROTOCOL,
        headers: { Authorization: `Bearer ${ownerToken}` },
      });
      expect(conn.ok).toBe(true);
      if (conn.ok) {
        expect(conn.ws.protocol).toBe(OWNER_WS_SUBPROTOCOL);
        openSockets.push(conn.ws);
      }
    }
    expect(ownerServer.activeWebSocketCount()).toBe(8);

    // 9th concurrent Owner WS connection MUST be rejected with 429.
    const ninth = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(ninth.ok).toBe(false);
    if (!ninth.ok) {
      expect(ninth.statusCode).toBe(429);
    }

    // Close one socket -> a new connection succeeds again.
    const closedOne = openSockets.pop()!;
    await new Promise<void>((resolve) => {
      closedOne.once('close', () => resolve());
      closedOne.close();
    });
    // Yield a microtask so server-side close handler removes the socket.
    await new Promise((r) => setTimeout(r, 30));

    const replacement = await connectWs({
      port,
      ca: serverCa.certPem,
      protocols: OWNER_WS_SUBPROTOCOL,
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(replacement.ok).toBe(true);
    if (replacement.ok) {
      openSockets.push(replacement.ws);
    }
  });

  it('enforces real mTLS client CA, fingerprint/subject allowlists, and mtlsOnly mode fail-closed', async () => {
    const mtlsOwnerStore = new OwnerTokenStore({ mtlsOnly: true });
    const mtlsBearerToken = mtlsOwnerStore.issueToken({ label: 'mtls-bound' }).token;

    const mtlsServer = createOwnerPlaneServer({
      host: '127.0.0.1',
      port: 0,
      tls: {
        cert: serverCert.certPem,
        key: serverCert.keyPem,
        clientCa: clientCa.certPem,
        allowedClientFingerprints: [allowedClientCert.fingerprint256],
        allowedClientSubjects: ['CN=owner-workstation, OU=owners'],
      },
      ownerTokenStore: mtlsOwnerStore,
      backend: mock.backend,
    });
    const started = await mtlsServer.start();

    try {
      // 1. Allowed mTLS client cert WITHOUT Bearer token succeeds on HTTPS & WSS!
      const okHttps = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        clientCert: allowedClientCert.certPem,
        clientKey: allowedClientCert.keyPem,
        path: '/api/v1/owner/info',
        headers: { [OWNER_PROTOCOL_HEADER]: '1' },
      });
      expect(okHttps.statusCode).toBe(200);

      const okWs = await connectWs({
        port: started.port,
        ca: serverCa.certPem,
        clientCert: allowedClientCert.certPem,
        clientKey: allowedClientCert.keyPem,
        protocols: OWNER_WS_SUBPROTOCOL,
      });
      expect(okWs.ok).toBe(true);
      if (okWs.ok) {
        okWs.ws.close();
      }

      // 2. Bearer-only client (no client cert) fails closed at TLS handshake in mtlsOnly mode!
      await expect(
        sendHttpsRequest({
          port: started.port,
          ca: serverCa.certPem,
          path: '/api/v1/owner/info',
          headers: {
            [OWNER_PROTOCOL_HEADER]: '1',
            Authorization: `Bearer ${mtlsBearerToken}`,
          },
        }),
      ).rejects.toThrow();

      // 3. Client cert signed by untrusted rogue CA fails closed at TLS handshake!
      await expect(
        sendHttpsRequest({
          port: started.port,
          ca: serverCa.certPem,
          clientCert: untrustedClientCert.certPem,
          clientKey: untrustedClientCert.keyPem,
          path: '/api/v1/owner/info',
          headers: { [OWNER_PROTOCOL_HEADER]: '1' },
        }),
      ).rejects.toThrow();

      // 4. Client cert signed by trusted Client CA, but NOT on fingerprint/subject allowlist -> 403 fail-closed!
      const notAllowlisted = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        clientCert: otherClientCert.certPem,
        clientKey: otherClientCert.keyPem,
        path: '/api/v1/owner/info',
        headers: { [OWNER_PROTOCOL_HEADER]: '1' },
      });
      expect(notAllowlisted.statusCode).toBe(403);
    } finally {
      await mtlsServer.stop();
    }
  });

  it('routes all 5 Owner HTTP tab/navigate endpoints cleanly, falls back with 501 on legacy mocks, and maps tab limits to 429 rate_limited', async () => {
    // 1. Legacy mock without optional tab methods returns 501 cleanly
    const legacyRes = await sendHttpsRequest({
      port,
      ca: serverCa.certPem,
      method: 'GET',
      path: '/api/v1/owner/sessions/sess_1/tabs',
      headers: {
        [OWNER_PROTOCOL_HEADER]: '1',
        Authorization: `Bearer ${ownerToken}`,
      },
    });
    expect(legacyRes.statusCode).toBe(501);

    // 2. Backend implementing all 5 multi-tab / navigate methods
    let closeSessionCalled = 0;
    const nowIso = new Date().toISOString();
    const tab1 = {
      tabId: 'tab_001',
      index: 0,
      title: 'Tab 1',
      url: 'https://example.com/1',
      origin: 'https://example.com',
      active: true,
      loading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const tab2 = {
      tabId: 'tab_002',
      index: 1,
      title: 'Tab 2',
      url: 'https://example.com/2',
      origin: 'https://example.com',
      active: false,
      loading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const makeSummary = (activeTabId: string, tabs: typeof tab1[]) => ({
      sessionId: 'sess_mt',
      title: tabs.find((t) => t.tabId === activeTabId)?.title ?? '',
      url: tabs.find((t) => t.tabId === activeTabId)?.url ?? 'about:blank',
      origin: 'https://example.com',
      state: 'idle' as const,
      needsHumanReason: null,
      needsHumanMessage: null,
      secretTainted: false,
      controlEpoch: 2,
      ariaEpoch: 3,
      parentSessionId: null,
      createdAt: nowIso,
      updatedAt: nowIso,
      activeTabId,
      tabs,
    });

    const tabBackend: OwnerPlaneBackend = {
      ...mock.backend,
      closeSession(sessionId) {
        closeSessionCalled += 1;
        return { sessionId, closed: true };
      },
      listTabs() {
        return { tabs: [tab1, tab2], activeTabId: 'tab_001', controlEpoch: 2 };
      },
      openTab(_sid, input) {
        if (input.url === 'https://limit.example/') {
          const limitErr = new Error('Session reached maximum open tab cap (12)');
          limitErr.name = 'SessionPoolLimitError';
          throw limitErr;
        }
        const created = { ...tab2, url: input.url, active: input.activate };
        return {
          tab: created,
          tabs: [tab1, created],
          activeTabId: input.activate ? created.tabId : tab1.tabId,
          session: makeSummary(input.activate ? created.tabId : tab1.tabId, [tab1, created]),
        };
      },
      activateTab(_sid, tabId) {
        const active = { ...tab2, tabId, active: true };
        return {
          tab: active,
          tabs: [{ ...tab1, active: false }, active],
          activeTabId: tabId,
          session: makeSummary(tabId, [{ ...tab1, active: false }, active]),
        };
      },
      closeTab(_sid, tabId) {
        return {
          closedTabId: tabId,
          activeTabId: 'tab_001',
          tabs: [tab1],
          session: makeSummary('tab_001', [tab1]),
        };
      },
      navigateSession(_sid, input) {
        const navTab = { ...tab1, url: input.url ?? tab1.url };
        return { session: makeSummary('tab_001', [navTab]) };
      },
    };

    const tabServer = createOwnerPlaneServer({
      host: '127.0.0.1',
      port: 0,
      tls: { cert: serverCert.certPem, key: serverCert.keyPem },
      ownerTokenStore: ownerStore,
      backend: tabBackend,
    });
    const started = await tabServer.start();
    const authHeaders = {
      [OWNER_PROTOCOL_HEADER]: '1',
      Authorization: `Bearer ${ownerToken}`,
    };

    try {
      const getTabs = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'GET',
        path: '/api/v1/owner/sessions/sess_mt/tabs',
        headers: authHeaders,
      });
      expect(getTabs.statusCode).toBe(200);
      expect((getTabs.json() as { activeTabId: string; tabs: unknown[] }).tabs).toHaveLength(2);

      const postTab = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'POST',
        path: '/api/v1/owner/sessions/sess_mt/tabs',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://example.com/new', activate: true }),
      });
      expect(postTab.statusCode).toBe(201);
      expect((postTab.json() as { activeTabId: string }).activeTabId).toBe('tab_002');

      // Tab limit error maps strictly to v1.0 429 rate_limited + details.reason = tab_limit_reached
      const limitTab = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'POST',
        path: '/api/v1/owner/sessions/sess_mt/tabs',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://limit.example/' }),
      });
      expect(limitTab.statusCode).toBe(429);
      expect(limitTab.json()).toMatchObject({
        ok: false,
        error: {
          code: 'rate_limited',
          retryable: true,
          details: { reason: 'tab_limit_reached' },
        },
      });

      const actTab = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'POST',
        path: '/api/v1/owner/sessions/sess_mt/tabs/tab_002/activate',
        headers: authHeaders,
      });
      expect(actTab.statusCode).toBe(200);
      expect((actTab.json() as { activeTabId: string }).activeTabId).toBe('tab_002');

      // DELETE .../tabs/:tabId must NOT collide with DELETE .../sessions/:sessionId
      const delTab = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'DELETE',
        path: '/api/v1/owner/sessions/sess_mt/tabs/tab_002',
        headers: authHeaders,
      });
      expect(delTab.statusCode).toBe(200);
      expect((delTab.json() as { closedTabId: string }).closedTabId).toBe('tab_002');
      expect(closeSessionCalled).toBe(0);

      // POST /navigate validates goto url requirement
      const badNav = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'POST',
        path: '/api/v1/owner/sessions/sess_mt/navigate',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'goto' }),
      });
      expect(badNav.statusCode).toBe(400);

      const okNav = await sendHttpsRequest({
        port: started.port,
        ca: serverCa.certPem,
        method: 'POST',
        path: '/api/v1/owner/sessions/sess_mt/navigate',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'goto', url: 'https://example.com/dest' }),
      });
      expect(okNav.statusCode).toBe(200);
      expect((okNav.json() as { session: { url: string } }).session.url).toBe(
        'https://example.com/dest',
      );
    } finally {
      await tabServer.stop();
    }
  });
});
