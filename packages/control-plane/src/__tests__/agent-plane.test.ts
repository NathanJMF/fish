import http from 'node:http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type {
  SessionSummary,
  ToolError,
  ToolName,
  ToolRequestMap,
  ToolResponseMap,
} from '@fish/protocol';
import {
  AgentTokenStore,
  OwnerTokenStore,
  createAgentPlaneServer,
  type AgentPlaneServer,
  type ControlPlaneBackend,
  type ToolExecutionContext,
} from '../index.js';

interface RawHttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
  json(): unknown;
}

function sendRawHttp(options: {
  port: number;
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: options.port,
        method: options.method ?? 'GET',
        path: options.path,
        headers: options.headers,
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

class MockSessionLockError extends Error {
  public readonly code: string;
  public readonly retryable = true;

  public constructor(code: string, message: string) {
    super(message);
    this.name = 'SessionLockError';
    this.code = code;
  }
}

function createMockAgentBackend(): {
  backend: ControlPlaneBackend;
  sessions: Map<string, SessionSummary>;
  calls: Array<{ toolName: ToolName; input: unknown; ctx: ToolExecutionContext }>;
  nextErrorBySession: Map<string, Error>;
} {
  const sessions = new Map<string, SessionSummary>();
  const calls: Array<{ toolName: ToolName; input: unknown; ctx: ToolExecutionContext }> = [];
  const nextErrorBySession = new Map<string, Error>();
  let seq = 0;

  const backend: ControlPlaneBackend = {
    getSessionSummary(sessionId) {
      return sessions.get(sessionId) ?? null;
    },
    isOwnerOnlySession(sessionId) {
      return sessions.get(sessionId)?.ownerOnly === true;
    },
    async listSessions(_ctx, includeClosed) {
      return [...sessions.values()].filter((s) => includeClosed || s.state !== 'closed');
    },
    async invokeTool<K extends ToolName>(
      toolName: K,
      input: ToolRequestMap[K],
      ctx: ToolExecutionContext,
    ): Promise<ToolResponseMap[K]> {
      calls.push({ toolName, input, ctx });
      const now = new Date().toISOString();

      const maybeSid =
        typeof input === 'object' && input !== null && 'sessionId' in input
          ? (input as { sessionId?: string }).sessionId
          : undefined;
      if (maybeSid && nextErrorBySession.has(maybeSid)) {
        const err = nextErrorBySession.get(maybeSid)!;
        nextErrorBySession.delete(maybeSid);
        throw err;
      }

      switch (toolName) {
        case 'browser_open': {
          const req = input as ToolRequestMap['browser_open'];
          const sessionId = `sess_${++seq}`;
          const url = req.url ?? 'about:blank';
          const origin = url === 'about:blank' ? null : new URL(url).origin;
          const summary: SessionSummary = {
            sessionId,
            title: url === 'about:blank' ? 'Blank' : `Page ${sessionId}`,
            url,
            origin,
            state: 'idle',
            needsHumanReason: null,
            needsHumanMessage: null,
            secretTainted: false,
            controlEpoch: 0,
            ariaEpoch: 1,
            parentSessionId: null,
            createdAt: now,
            updatedAt: now,
            ownerOnly: false,
            ...(req.label ? { label: req.label } : {}),
          };
          sessions.set(sessionId, summary);
          return { session: summary } as ToolResponseMap[K];
        }

        case 'browser_close': {
          const req = input as ToolRequestMap['browser_close'];
          const existing = sessions.get(req.sessionId);
          if (existing) {
            sessions.set(req.sessionId, { ...existing, state: 'closed', updatedAt: now });
          }
          return { sessionId: req.sessionId, closed: true } as ToolResponseMap[K];
        }

        case 'browser_list': {
          const req = input as ToolRequestMap['browser_list'];
          const list = [...sessions.values()].filter(
            (s) => req.includeClosed || s.state !== 'closed',
          );
          return { sessions: list } as ToolResponseMap[K];
        }

        case 'browser_snapshot': {
          const req = input as ToolRequestMap['browser_snapshot'];
          const existing = sessions.get(req.sessionId)!;
          return {
            sessionId: req.sessionId,
            url: existing.url,
            title: existing.title,
            ariaEpoch: existing.ariaEpoch,
            controlEpoch: existing.controlEpoch,
            secretTainted: existing.secretTainted,
            truncated: false,
            yaml: '- document "Login":\n  - textbox "Password" [ref=@e1]\n  - button "Log In" [ref=@e2]\n',
          } as ToolResponseMap[K];
        }

        case 'browser_click': {
          const req = input as ToolRequestMap['browser_click'];
          const existing = sessions.get(req.sessionId)!;
          return {
            sessionId: req.sessionId,
            url: existing.url,
            title: existing.title,
            state: existing.state,
            ariaEpoch: existing.ariaEpoch,
            controlEpoch: existing.controlEpoch,
            urlChanged: false,
            titleChanged: false,
            dialogOpen: false,
            secretTainted: existing.secretTainted,
          } as ToolResponseMap[K];
        }

        case 'browser_fill_secret': {
          const req = input as ToolRequestMap['browser_fill_secret'];
          const existing = sessions.get(req.sessionId)!;
          const updated: SessionSummary = {
            ...existing,
            secretTainted: true,
            ariaEpoch: existing.ariaEpoch + 1,
            updatedAt: now,
          };
          sessions.set(req.sessionId, updated);
          return {
            sessionId: req.sessionId,
            filled: true,
            submitted: Boolean(req.submitRef),
            field: req.expectedField ?? 'password',
            origin: existing.origin ?? 'https://192.168.10.1',
            secretTainted: true,
            url: existing.url,
            title: existing.title,
            ariaEpoch: updated.ariaEpoch,
            controlEpoch: updated.controlEpoch,
          } as ToolResponseMap[K];
        }

        case 'browser_upload_file': {
          const req = input as ToolRequestMap['browser_upload_file'];
          const existing = sessions.get(req.sessionId)!;
          return {
            sessionId: req.sessionId,
            uploadedCount: req.filePaths.length,
            fileNames: req.filePaths.map((p) => p.split(/[\\/]/).pop() ?? p),
            ariaEpoch: existing.ariaEpoch,
            controlEpoch: existing.controlEpoch,
          } as ToolResponseMap[K];
        }

        default:
          throw new Error(`Unexpected tool in mock backend: ${toolName}`);
      }
    },
  };

  return { backend, sessions, calls, nextErrorBySession };
}

describe('@fish/control-plane Agent Plane HTTP/MCP security & isolation', () => {
  let agentStore: AgentTokenStore;
  let ownerStore: OwnerTokenStore;
  let server: AgentPlaneServer;
  let port: number;
  let mock: ReturnType<typeof createMockAgentBackend>;

  let agentAToken: string;
  let agentBToken: string;
  let adminAgentToken: string;
  let ownerToken: string;

  beforeEach(async () => {
    agentStore = new AgentTokenStore();
    ownerStore = new OwnerTokenStore();
    mock = createMockAgentBackend();

    agentAToken = agentStore.issueToken({
      agentId: 'agent-a',
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
    }).token;

    agentBToken = agentStore.issueToken({
      agentId: 'agent-b',
      scopes: { allowKeeperFill: false, allowLanTargets: false, allowFileUpload: false },
    }).token;

    adminAgentToken = agentStore.issueToken({
      agentId: 'admin-agent',
      isAdmin: true,
      scopes: { allowKeeperFill: true, allowLanTargets: true, allowFileUpload: true },
    }).token;

    ownerToken = ownerStore.issueToken({ label: 'owner-primary' }).token;

    server = createAgentPlaneServer({
      host: '127.0.0.1',
      port: 0,
      tokenStore: agentStore,
      backend: mock.backend,
      maxBodyBytes: 4096,
      rateLimiter: { maxFailures: 10, windowMs: 60_000 },
    });
    const started = await server.start();
    port = started.port;
  });

  afterEach(async () => {
    await server.stop();
  });

  it('rejects fown_ Owner tokens on Agent Plane and returns 404 for all /api/v1/owner/* routes', async () => {
    const ownerTokenRes = await sendRawHttp({
      port,
      path: '/health',
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(ownerTokenRes.statusCode).toBe(401);

    // Valid Agent token hitting Owner Plane routes -> 404.
    for (const ownerPath of [
      '/api/v1/owner/info',
      '/api/v1/owner/sessions',
      '/api/v1/owner/tokens',
      '/api/v1/owner/tls/pins',
      '/api/v1/owner/adblock/stats',
    ]) {
      const res = await sendRawHttp({
        port,
        path: ownerPath,
        headers: { Authorization: `Bearer ${agentAToken}` },
      });
      expect(res.statusCode).toBe(404);
    }

    // Valid Agent token on /health -> 200.
    const health = await sendRawHttp({
      port,
      path: '/health',
      headers: { Authorization: `Bearer ${agentAToken}` },
    });
    expect(health.statusCode).toBe(200);
    expect((health.json() as { status: string; plane: string }).plane).toBe('agent');
  });

  it('enforces Origin, Sec-Fetch-Site, spoofed Host, ?token=, Content-Type, and body size guards', async () => {
    const withOrigin = await sendRawHttp({
      port,
      path: '/health',
      headers: { Authorization: `Bearer ${agentAToken}`, Origin: 'https://evil.example' },
    });
    expect(withOrigin.statusCode).toBe(403);

    const withSecFetch = await sendRawHttp({
      port,
      path: '/health',
      headers: { Authorization: `Bearer ${agentAToken}`, 'Sec-Fetch-Site': 'same-site' },
    });
    expect(withSecFetch.statusCode).toBe(403);

    const spoofedHost = await sendRawHttp({
      port,
      path: '/health',
      headers: { Host: 'evil.example:17420', Authorization: `Bearer ${agentAToken}` },
    });
    expect(spoofedHost.statusCode).toBe(403);

    const queryToken = await sendRawHttp({
      port,
      path: `/health?token=${encodeURIComponent(agentAToken)}`,
      headers: { Authorization: `Bearer ${agentAToken}` },
    });
    expect(queryToken.statusCode).toBe(401);

    const badContentType = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_list',
      headers: { Authorization: `Bearer ${agentAToken}`, 'Content-Type': 'text/plain' },
      body: '{}',
    });
    expect(badContentType.statusCode).toBe(415);

    const tooLarge = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_open',
      headers: { Authorization: `Bearer ${agentAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'x'.repeat(5000) }),
    });
    expect(tooLarge.statusCode).toBe(413);
  });

  it('strictly hides ownerOnly: true sessions from browser_list, /api/v1/sessions, and tool calls even for admin agents', async () => {
    const now = new Date().toISOString();
    mock.sessions.set('sess_owner_private', {
      sessionId: 'sess_owner_private',
      title: 'Owner Vault',
      url: 'https://node.example.local/admin',
      origin: 'https://node.example.local',
      state: 'idle',
      needsHumanReason: null,
      needsHumanMessage: null,
      secretTainted: false,
      controlEpoch: 0,
      ariaEpoch: 1,
      parentSessionId: null,
      createdAt: now,
      updatedAt: now,
      ownerOnly: true,
    });

    // Even admin agent cannot see ownerOnly session in /api/v1/sessions.
    const restList = await sendRawHttp({
      port,
      path: '/api/v1/sessions',
      headers: { Authorization: `Bearer ${adminAgentToken}` },
    });
    expect(restList.statusCode).toBe(200);
    expect(restList.json()).toEqual({ sessions: [] });

    // Even admin agent cannot see ownerOnly session via browser_list tool.
    const toolList = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_list',
      headers: { Authorization: `Bearer ${adminAgentToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(toolList.statusCode).toBe(200);
    expect(
      (toolList.json() as { ok: true; result: { sessions: SessionSummary[] } }).result.sessions,
    ).toEqual([]);

    // Even admin agent attempting browser_snapshot on ownerOnly session -> 403 BEFORE dispatch.
    const callsBefore = mock.calls.length;
    const snapDenied = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_snapshot',
      headers: { Authorization: `Bearer ${adminAgentToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'sess_owner_private' }),
    });
    expect(snapDenied.statusCode).toBe(403);
    expect(mock.calls.length).toBe(callsBefore);
  });

  it('maps SessionLockError (session_paused, human_control_active, keeper_fill_active) to HTTP 409 with structured ToolError JSON', async () => {
    const openRes = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_open',
      headers: { Authorization: `Bearer ${agentAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    expect(openRes.statusCode).toBe(200);
    const sessionId = (openRes.json() as { result: { session: SessionSummary } }).result.session
      .sessionId;

    for (const lockCode of ['session_paused', 'human_control_active', 'keeper_fill_active'] as const) {
      mock.nextErrorBySession.set(
        sessionId,
        new MockSessionLockError(lockCode, `Blocked by ${lockCode}`),
      );
      const res = await sendRawHttp({
        port,
        method: 'POST',
        path: '/api/v1/tools/browser_click',
        headers: { Authorization: `Bearer ${agentAToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId, ref: '@e1' }),
      });
      expect(res.statusCode).toBe(409);
      const body = res.json() as { ok: false; error: ToolError };
      expect(body.ok).toBe(false);
      expect(body.error.code).toBe(lockCode);
      expect(body.error.retryable).toBe(true);
    }
  });

  it('enforces per-IP auth failure rate limiting (429 with Retry-After after 10 failures)', async () => {
    const badToken = `ftk_${'0'.repeat(64)}`;
    for (let i = 0; i < 10; i += 1) {
      const failRes = await sendRawHttp({
        port,
        path: '/health',
        headers: { Authorization: `Bearer ${badToken}` },
      });
      expect(failRes.statusCode).toBe(401);
    }

    // 11th request (even with a valid token!) is throttled with 429 + Retry-After.
    const throttled = await sendRawHttp({
      port,
      path: '/health',
      headers: { Authorization: `Bearer ${agentAToken}` },
    });
    expect(throttled.statusCode).toBe(429);
    expect(Number(throttled.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('enforces scope policies (including browser_tab_new LAN guard) and completes full MCP JSON-RPC initialize -> tools/list (21) -> tools/call round-trip', async () => {
    // Agent B lacks allowLanTargets -> 403 on LAN URLs.
    for (const blockedUrl of [
      'https://192.168.10.1',
      'http://localhost./',
      'http://router.lan./',
      'https://gateway.home.arpa./',
    ]) {
      const denied = await sendRawHttp({
        port,
        method: 'POST',
        path: '/api/v1/tools/browser_open',
        headers: { Authorization: `Bearer ${agentBToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: blockedUrl }),
      });
      expect(denied.statusCode).toBe(403);
    }

    const mcpPost = (payload: Record<string, unknown>) =>
      sendRawHttp({
        port,
        method: 'POST',
        path: '/mcp',
        headers: { Authorization: `Bearer ${agentAToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

    const initRes = await mcpPost({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {} },
    });
    expect(initRes.statusCode).toBe(200);
    expect((initRes.json() as { result: { serverInfo: { name: string } } }).result.serverInfo.name).toBe(
      'fish-agent-plane',
    );

    const listRes = await mcpPost({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(listRes.statusCode).toBe(200);
    const tools = (listRes.json() as { result: { tools: Array<{ name: string }> } }).result.tools;
    expect(tools).toHaveLength(21);
    const toolNames = new Set(tools.map((t) => t.name));
    expect(toolNames.has('browser_tabs')).toBe(true);
    expect(toolNames.has('browser_tab_new')).toBe(true);
    expect(toolNames.has('browser_tab_switch')).toBe(true);
    expect(toolNames.has('browser_tab_close')).toBe(true);

    // Agent B lacks allowLanTargets -> browser_tab_new to LAN/local URL MUST fail closed with 403 scope_denied!
    const publicSession = await sendRawHttp({
      port,
      method: 'POST',
      path: '/api/v1/tools/browser_open',
      headers: { Authorization: `Bearer ${agentBToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    expect(publicSession.statusCode).toBe(200);
    const publicSid = (publicSession.json() as { result: { session: SessionSummary } }).result.session
      .sessionId;
    for (const lanUrl of ['https://192.168.10.1', 'http://127.0.0.1:8080']) {
      const deniedTab = await sendRawHttp({
        port,
        method: 'POST',
        path: '/api/v1/tools/browser_tab_new',
        headers: { Authorization: `Bearer ${agentBToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: publicSid, url: lanUrl }),
      });
      expect(deniedTab.statusCode).toBe(403);
      expect((deniedTab.json() as { error: { code: string } }).error.code).toBe('scope_denied');
    }

    const openRes = await mcpPost({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'browser_open', arguments: { url: 'https://192.168.10.1', label: 'router' } },
    });
    expect(openRes.statusCode).toBe(200);
    const sid = (
      openRes.json() as { result: { structuredContent: { session: SessionSummary } } }
    ).result.structuredContent.session.sessionId;

    const fillRes = await mcpPost({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'browser_fill_secret',
        arguments: { sessionId: sid, ref: '@e1', secretRef: `kpref_${'b'.repeat(64)}` },
      },
    });
    expect(fillRes.statusCode).toBe(200);
    expect(
      (fillRes.json() as { result: { isError: boolean; structuredContent: { filled: boolean } } })
        .result.structuredContent.filled,
    ).toBe(true);
  });
});
