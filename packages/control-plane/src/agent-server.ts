import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';
import { PROTOCOL_VERSION, type BrowserListResponse } from '@fish/protocol';
import {
  AuthRateLimiter,
  DEFAULT_MAX_BODY_BYTES,
  authenticateAgentRequest,
  buildAllowedHostSet,
  validateAgentBindConfiguration,
  type AgentHttpSecurityPolicy,
  type AgentTokenStore,
  type AuthRateLimiterOptions,
} from './auth.js';
import {
  McpHandler,
  executeAuthorizedTool,
  normalizeBackendErrorToToolError,
  type ControlPlaneBackend,
} from './mcp-handler.js';

export const DEFAULT_AGENT_PLANE_HOST = '127.0.0.1';
export const DEFAULT_AGENT_PLANE_PORT = 17420;

export interface AgentPlaneServerOptions {
  /** Loopback bind host (default: `127.0.0.1`). Non-loopback addresses are rejected. */
  host?: string;
  /** Agent Plane listen port (default: `17420`). */
  port?: number;
  version?: string;
  serverName?: string;
  tokenStore: AgentTokenStore;
  backend: ControlPlaneBackend;
  /** Maximum JSON request body size in bytes (default: 2 MiB). */
  maxBodyBytes?: number;
  /** Optional shared or custom per-IP auth failure rate limiter. */
  rateLimiter?: AuthRateLimiter | AuthRateLimiterOptions;
}

export interface StartedAgentPlaneAddress {
  host: string;
  port: number;
  url: string;
}

export interface AgentPlaneServer {
  readonly server: http.Server;
  readonly policy: AgentHttpSecurityPolicy;
  start(): Promise<StartedAgentPlaneAddress>;
  stop(): Promise<void>;
  address(): StartedAgentPlaneAddress | null;
}

class BodyReadError extends Error {
  public readonly statusCode: 400 | 413;
  public readonly errorCode: string;

  public constructor(statusCode: 400 | 413, errorCode: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  return await new Promise<unknown>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer | string) => {
      if (settled) {
        return;
      }
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        req.pause();
        fail(
          new BodyReadError(
            413,
            'payload_too_large',
            `Request body exceeds maximum size of ${maxBytes} bytes`,
          ),
        );
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) {
        return;
      }
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (raw.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new BodyReadError(400, 'invalid_json', 'Request body is not valid JSON'));
      }
    });

    req.on('error', (err) => {
      fail(err);
    });

    req.on('aborted', () => {
      fail(new BodyReadError(400, 'request_aborted', 'Request stream aborted'));
    });
  });
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    ...(extraHeaders ?? {}),
  });
  res.end(body);
}

function sendEmpty(res: ServerResponse, statusCode: number): void {
  res.writeHead(statusCode, {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end();
}

function writeRawHttpReject(
  socket: Duplex,
  statusCode: number,
  statusText: string,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): void {
  const json = JSON.stringify(body);
  const headers = [
    `HTTP/1.1 ${statusCode} ${statusText}`,
    'Content-Type: application/json; charset=utf-8',
    `Content-Length: ${Buffer.byteLength(json, 'utf8')}`,
    'Connection: close',
    ...Object.entries(extraHeaders ?? {}).map(([k, v]) => `${k}: ${v}`),
  ];
  socket.write(`${headers.join('\r\n')}\r\n\r\n${json}`);
  socket.destroy();
}

/**
 * Creates the loopback-only HTTP Agent Plane server (`127.0.0.1:17420`).
 *
 * Serves ONLY Agent Plane endpoints:
 * - `GET /health` (and `GET /api/v1/health`)
 * - `GET /api/v1/sessions`
 * - `POST /api/v1/tools/:toolName`
 * - `POST /mcp`
 *
 * Strictly enforces `ftk_<64-hex>` tokens, loopback-only IP/Host guards, zero `Origin`/
 * `Sec-Fetch-Site`/`?token=`, per-IP rate limiting, `ownerOnly` session invisibility,
 * and exposes ZERO Owner endpoints (`/api/v1/owner/*` returns `404`).
 */
export function createAgentPlaneServer(options: AgentPlaneServerOptions): AgentPlaneServer {
  const host = options.host ?? DEFAULT_AGENT_PLANE_HOST;
  const port = options.port ?? DEFAULT_AGENT_PLANE_PORT;
  const version = options.version ?? PROTOCOL_VERSION;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;

  validateAgentBindConfiguration({
    host,
    tokenStore: options.tokenStore,
  });

  const rateLimiter =
    options.rateLimiter instanceof AuthRateLimiter
      ? options.rateLimiter
      : new AuthRateLimiter(options.rateLimiter);

  const policy: AgentHttpSecurityPolicy = {
    tokenStore: options.tokenStore,
    allowedHosts: buildAllowedHostSet(),
    isLoopbackBind: true,
    maxBodyBytes,
    rateLimiter,
  };

  const mcpHandler = new McpHandler({
    tokenStore: options.tokenStore,
    backend: options.backend,
    serverName: options.serverName,
    version,
  });

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const authResult = authenticateAgentRequest(req, policy);
    if (!authResult.ok) {
      const extraHeaders: Record<string, string> = {};
      if (authResult.wwwAuthenticate) {
        extraHeaders['WWW-Authenticate'] = authResult.wwwAuthenticate;
      }
      if (authResult.retryAfterSec !== undefined) {
        extraHeaders['Retry-After'] = String(authResult.retryAfterSec);
      }
      sendJson(
        res,
        authResult.statusCode,
        {
          ok: false,
          error: {
            code: authResult.errorCode,
            message: authResult.message,
          },
        },
        extraHeaders,
      );
      return;
    }

    const { agent, url } = authResult;
    const method = (req.method ?? 'GET').toUpperCase();
    const pathname = url.pathname;

    // 1. GET /health and GET /api/v1/health (minimal non-secret status; requires Agent Bearer auth)
    if (pathname === '/health' || pathname === '/api/v1/health') {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, error: { code: 'method_not_allowed', message: 'Use GET' } });
        return;
      }
      sendJson(res, 200, { status: 'ok', plane: 'agent', version });
      return;
    }

    // 2. GET /api/v1/sessions (list agent-accessible sessions; strictly excludes ownerOnly sessions)
    if (pathname === '/api/v1/sessions') {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, error: { code: 'method_not_allowed', message: 'Use GET' } });
        return;
      }
      const includeClosed = url.searchParams.get('includeClosed') === 'true';
      try {
        if (options.backend.listSessions) {
          const allSessions = await options.backend.listSessions(
            {
              agentId: agent.agentId,
              tokenId: agent.tokenId,
              scopes: { ...agent.scopes },
              isRemoteLan: agent.isRemoteLan,
              isAdmin: agent.isAdmin,
            },
            includeClosed,
          );
          const visible = allSessions.filter(
            (session) =>
              session.ownerOnly !== true &&
              options.tokenStore.canAccessSession(
                agent,
                session.sessionId,
                session.parentSessionId,
                session.ownerOnly,
              ),
          );
          sendJson(res, 200, { sessions: visible });
          return;
        }

        const { result } = await executeAuthorizedTool(
          'browser_list',
          { includeClosed },
          agent,
          options.tokenStore,
          options.backend,
        );
        const listResult = result as BrowserListResponse;
        sendJson(res, 200, { sessions: listResult.sessions });
        return;
      } catch (err) {
        const toolErr = normalizeBackendErrorToToolError(err);
        sendJson(res, toolErr.httpStatus, { ok: false, error: toolErr.toToolError() });
        return;
      }
    }

    // 3. POST /api/v1/tools/:toolName (REST tool invoke for `fish` CLI)
    const toolMatch = /^\/api\/v1\/tools\/([a-z0-9_]+)$/.exec(pathname);
    if (toolMatch && toolMatch[1]) {
      if (method !== 'POST') {
        sendJson(res, 405, { ok: false, error: { code: 'method_not_allowed', message: 'Use POST' } });
        return;
      }
      let body: unknown;
      try {
        body = await readJsonBody(req, policy.maxBodyBytes);
      } catch (err) {
        if (err instanceof BodyReadError) {
          sendJson(res, err.statusCode, {
            ok: false,
            error: { code: err.errorCode, message: err.message },
          });
          return;
        }
        sendJson(res, 400, {
          ok: false,
          error: { code: 'bad_request', message: err instanceof Error ? err.message : String(err) },
        });
        return;
      }

      try {
        const { result } = await executeAuthorizedTool(
          toolMatch[1],
          body,
          agent,
          options.tokenStore,
          options.backend,
        );
        sendJson(res, 200, { ok: true, result });
        return;
      } catch (err) {
        const toolErr = normalizeBackendErrorToToolError(err);
        sendJson(res, toolErr.httpStatus, { ok: false, error: toolErr.toToolError() });
        return;
      }
    }

    // 4. POST /mcp (Streamable HTTP MCP endpoint)
    if (pathname === '/mcp') {
      if (method !== 'POST') {
        sendJson(res, 405, { ok: false, error: { code: 'method_not_allowed', message: 'Use POST' } });
        return;
      }

      let body: unknown;
      try {
        body = await readJsonBody(req, policy.maxBodyBytes);
      } catch (err) {
        if (err instanceof BodyReadError) {
          if (err.statusCode === 413) {
            sendJson(res, 413, {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32000, message: err.message },
            });
            return;
          }
          sendJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: `Parse error: ${err.message}` },
          });
          return;
        }
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: err instanceof Error ? err.message : String(err),
          },
        });
        return;
      }

      const mcpRes = await mcpHandler.handleMessage(body, agent);
      if (mcpRes.body === null) {
        sendEmpty(res, mcpRes.statusCode);
        return;
      }
      sendJson(res, mcpRes.statusCode, mcpRes.body);
      return;
    }

    // All other routes — including any `/api/v1/owner/*` paths — return 404 on Agent Plane.
    sendJson(res, 404, {
      ok: false,
      error: { code: 'not_found', message: `Unknown Agent Plane route: ${pathname}` },
    });
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, {
          ok: false,
          error: {
            code: 'internal_error',
            message: err instanceof Error ? err.message : String(err),
          },
        });
      } else {
        res.end();
      }
    });
  });

  // Agent Plane exposes no WebSocket endpoints; enforce guards and reject upgrades with 404.
  server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
    const authResult = authenticateAgentRequest(req, policy, { requireJsonContentType: false });
    if (!authResult.ok) {
      const statusText =
        authResult.statusCode === 401
          ? 'Unauthorized'
          : authResult.statusCode === 429
            ? 'Too Many Requests'
            : 'Forbidden';
      const extraHeaders: Record<string, string> = {};
      if (authResult.wwwAuthenticate) {
        extraHeaders['WWW-Authenticate'] = authResult.wwwAuthenticate;
      }
      if (authResult.retryAfterSec !== undefined) {
        extraHeaders['Retry-After'] = String(authResult.retryAfterSec);
      }
      writeRawHttpReject(
        socket,
        authResult.statusCode,
        statusText,
        {
          ok: false,
          error: { code: authResult.errorCode, message: authResult.message },
        },
        extraHeaders,
      );
      return;
    }

    writeRawHttpReject(socket, 404, 'Not Found', {
      ok: false,
      error: { code: 'not_found', message: 'WebSocket upgrades are not supported on Agent Plane' },
    });
  });

  const formatAddress = (): StartedAgentPlaneAddress | null => {
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      return null;
    }
    const info = addr as AddressInfo;
    const displayHost = info.address.includes(':') ? `[${info.address}]` : info.address;
    return {
      host: info.address,
      port: info.port,
      url: `http://${displayHost}:${info.port}`,
    };
  };

  return {
    server,
    policy,
    async start(): Promise<StartedAgentPlaneAddress> {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error): void => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = (): void => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(port, host);
      });

      const started = formatAddress();
      if (!started) {
        throw new Error('Failed to determine bound Agent Plane address');
      }
      return started;
    },

    async stop(): Promise<void> {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
      });
    },

    address: formatAddress,
  };
}
