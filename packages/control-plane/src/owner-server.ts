import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';
import {
  AdblockPolicyUpdateSchema,
  HttpsOriginSchema,
  OWNER_PROTOCOL_MAJOR,
  OWNER_WS_SUBPROTOCOL,
  OwnerErrorCodeSchema,
  OwnerErrorSchema,
  OwnerNavigateRequestSchema,
  OwnerSessionCreateRequestSchema,
  OwnerSessionPauseRequestSchema,
  OwnerTabCreateRequestSchema,
  OwnerTokenCreateRequestSchema,
  SessionIdSchema,
  TabIdSchema,
  TlsPinDecisionSchema,
  type ActivityEvent,
  type AdblockPolicyUpdate,
  type AdblockStats,
  type ConsumerPairStatus,
  type HttpsOrigin,
  type LanTlsPin,
  type OwnerError,
  type OwnerErrorCode,
  type OwnerNavigateRequest,
  type OwnerNavigateResponse,
  type OwnerNodeInfo,
  type OwnerSessionCreateRequest,
  type OwnerTabActivateResponse,
  type OwnerTabCloseResponse,
  type OwnerTabCreateRequest,
  type OwnerTabCreateResponse,
  type OwnerTabListResponse,
  type OwnerTokenCreateRequest,
  type OwnerTokenCreateResponse,
  type OwnerTokenInfo,
  type PendingTlsApproval,
  type SessionId,
  type SessionSummary,
  type TabId,
  type TlsPinDecision,
} from '@fish/protocol';
import { WebSocketServer, type WebSocket } from 'ws';
import { z } from 'zod';
import {
  AuthRateLimiter,
  DEFAULT_MAX_BODY_BYTES,
  authenticateOwnerRequest,
  buildAllowedHostSet,
  checkContentLengthHeader,
  checkRemoteIpAllowed,
  hasQueryTokenParam,
  isAllowedHostHeader,
  isJsonContentType,
  normalizeAllowedHost,
  parseBearerToken,
  readSensitiveFileSync,
  validateOwnerBindConfiguration,
  verifyMtlsClientCertificate,
  type AgentTokenStore,
  type AuthRateLimiterOptions,
  type AuthenticatedMtlsClient,
  type AuthenticatedOwnerToken,
  type OwnerAuthContext,
  type OwnerHttpSecurityPolicy,
  type OwnerTokenStore,
} from './auth.js';

export const DEFAULT_OWNER_PLANE_HOST = '127.0.0.1';
export const DEFAULT_OWNER_PLANE_PORT = 17421;
export const DEFAULT_MAX_OWNER_WS_CONNECTIONS = 8;
export const DEFAULT_OWNER_WS_MAX_PAYLOAD_BYTES = 256 * 1024; // 256 KiB

const StrictAdblockPolicyUpdateSchema = AdblockPolicyUpdateSchema.strict();

const RevokeTlsPinBodySchema = z
  .object({
    origin: HttpsOriginSchema,
  })
  .strict();

/**
 * Structured Owner Plane error mapping protocol `OwnerErrorCode` to HTTP status codes.
 */
export class OwnerPlaneError extends Error {
  public readonly code: OwnerErrorCode;
  public readonly httpStatus: number;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  public constructor(
    code: OwnerErrorCode,
    message: string,
    options?: {
      httpStatus?: number;
      retryable?: boolean;
      details?: Record<string, unknown>;
    },
  ) {
    super(message);
    this.name = 'OwnerPlaneError';
    this.code = code;
    this.httpStatus = options?.httpStatus ?? defaultHttpStatusForOwnerError(code);
    this.retryable = options?.retryable ?? defaultRetryableForOwnerError(code);
    this.details = options?.details;
  }

  public toOwnerError(): OwnerError {
    return {
      code: this.code,
      message: this.message,
      retryable: this.retryable,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export function defaultRetryableForOwnerError(code: OwnerErrorCode): boolean {
  switch (code) {
    case 'keeper_fill_active':
    case 'human_control_active':
    case 'takeover_already_held':
    case 'rate_limited':
      return true;
    default:
      return false;
  }
}

export function defaultHttpStatusForOwnerError(code: OwnerErrorCode): number {
  switch (code) {
    case 'invalid_input':
      return 400;
    case 'unauthorized':
      return 401;
    case 'forbidden':
      return 403;
    case 'not_found':
    case 'session_not_found':
      return 404;
    case 'session_closed':
    case 'keeper_fill_active':
    case 'human_control_active':
    case 'takeover_already_held':
    case 'already_resolved':
      return 409;
    case 'protocol_version_mismatch':
      return 426;
    case 'rate_limited':
      return 429;
    case 'internal_error':
    default:
      return 500;
  }
}

const UPPERCASE_OWNER_ERROR_MAP: Readonly<Record<string, OwnerErrorCode>> = {
  KEEPER_FILL_ACTIVE: 'keeper_fill_active',
  NON_PREEMPTIBLE_ACTIVE: 'keeper_fill_active',
  HUMAN_CONTROL: 'human_control_active',
  HUMAN_CONTROL_ACTIVE: 'human_control_active',
  TAKEOVER_ALREADY_HELD: 'takeover_already_held',
  ALREADY_RESOLVED: 'already_resolved',
  SESSION_NOT_FOUND: 'session_not_found',
  SESSION_CLOSED: 'session_closed',
  INVALID_INPUT: 'invalid_input',
  NOT_FOUND: 'not_found',
  RATE_LIMITED: 'rate_limited',
  SESSION_POOL_LIMIT: 'rate_limited',
  SESSION_LIMIT_REACHED: 'rate_limited',
  TAB_LIMIT_REACHED: 'rate_limited',
};

export function normalizeOwnerBackendError(err: unknown): OwnerPlaneError {
  if (err instanceof OwnerPlaneError) {
    return err;
  }

  if (typeof err === 'object' && err !== null) {
    const candidate = err as Record<string, unknown>;

    if (typeof candidate.toOwnerError === 'function') {
      try {
        const raw = (candidate.toOwnerError as () => unknown)();
        const parsed = OwnerErrorSchema.safeParse(raw);
        if (parsed.success) {
          return new OwnerPlaneError(parsed.data.code, parsed.data.message, {
            retryable: parsed.data.retryable,
            details: parsed.data.details,
          });
        }
      } catch {
        // Fall through.
      }
    }

    const message =
      err instanceof Error
        ? err.message
        : typeof candidate.message === 'string'
          ? candidate.message
          : String(err);

    const details =
      typeof candidate.details === 'object' &&
      candidate.details !== null &&
      !Array.isArray(candidate.details)
        ? (candidate.details as Record<string, unknown>)
        : undefined;

    const retryable = typeof candidate.retryable === 'boolean' ? candidate.retryable : undefined;

    if (candidate.name === 'SessionPoolLimitError') {
      const reason =
        details?.reason === 'tab_limit_reached' || details?.reason === 'session_limit_reached'
          ? details.reason
          : /tab/i.test(message)
            ? 'tab_limit_reached'
            : 'session_limit_reached';
      return new OwnerPlaneError('rate_limited', message, {
        httpStatus: 429,
        retryable: true,
        details: { ...(details ?? {}), reason },
      });
    }

    if (typeof candidate.code === 'string') {
      const upperCode = candidate.code.toUpperCase();
      if (upperCode === 'TAB_LIMIT_REACHED' || upperCode === 'SESSION_LIMIT_REACHED' || upperCode === 'SESSION_POOL_LIMIT') {
        const reason =
          details?.reason === 'tab_limit_reached' || details?.reason === 'session_limit_reached'
            ? details.reason
            : upperCode === 'TAB_LIMIT_REACHED' || /tab/i.test(message)
              ? 'tab_limit_reached'
              : 'session_limit_reached';
        return new OwnerPlaneError('rate_limited', message, {
          httpStatus: 429,
          retryable: true,
          details: { ...(details ?? {}), reason },
        });
      }
      const direct = OwnerErrorCodeSchema.safeParse(candidate.code);
      if (direct.success) {
        return new OwnerPlaneError(direct.data, message, { retryable, details });
      }
      const mapped = UPPERCASE_OWNER_ERROR_MAP[upperCode];
      if (mapped) {
        return new OwnerPlaneError(mapped, message, { retryable, details });
      }
    }

    if (candidate.name === 'KeeperFillActiveError') {
      return new OwnerPlaneError('keeper_fill_active', message, { retryable: true, details });
    }
    if (candidate.name === 'HumanControlError') {
      return new OwnerPlaneError('human_control_active', message, { retryable: true, details });
    }
  }

  return new OwnerPlaneError('internal_error', err instanceof Error ? err.message : String(err), {
    httpStatus: 500,
  });
}

/**
 * Clean backend contract implemented by `@fish/runtime` (or test mocks) and plugged
 * into `@fish/control-plane`'s Owner Plane server.
 */
export interface OwnerPlaneBackend {
  getInfo(auth: OwnerAuthContext): Promise<OwnerNodeInfo> | OwnerNodeInfo;
  listSessions(
    includeClosed: boolean,
    auth: OwnerAuthContext,
  ): Promise<SessionSummary[]> | SessionSummary[];
  createSession(
    input: OwnerSessionCreateRequest,
    auth: OwnerAuthContext,
  ): Promise<SessionSummary> | SessionSummary;
  closeSession(
    sessionId: SessionId,
    auth: OwnerAuthContext,
  ): Promise<{ sessionId: SessionId; closed: true }> | { sessionId: SessionId; closed: true };
  pauseSession(
    sessionId: SessionId,
    reason: string | undefined,
    auth: OwnerAuthContext,
  ): Promise<SessionSummary> | SessionSummary;
  resumeSession(
    sessionId: SessionId,
    auth: OwnerAuthContext,
  ): Promise<SessionSummary> | SessionSummary;
  listTabs?(
    sessionId: SessionId,
    auth: OwnerAuthContext,
  ): Promise<OwnerTabListResponse> | OwnerTabListResponse;
  openTab?(
    sessionId: SessionId,
    input: OwnerTabCreateRequest,
    auth: OwnerAuthContext,
  ): Promise<OwnerTabCreateResponse> | OwnerTabCreateResponse;
  activateTab?(
    sessionId: SessionId,
    tabId: TabId,
    auth: OwnerAuthContext,
  ): Promise<OwnerTabActivateResponse> | OwnerTabActivateResponse;
  closeTab?(
    sessionId: SessionId,
    tabId: TabId,
    auth: OwnerAuthContext,
  ): Promise<OwnerTabCloseResponse> | OwnerTabCloseResponse;
  navigateSession?(
    sessionId: SessionId,
    input: OwnerNavigateRequest,
    auth: OwnerAuthContext,
  ): Promise<OwnerNavigateResponse> | OwnerNavigateResponse;
  listTlsPins(auth: OwnerAuthContext): Promise<LanTlsPin[]> | LanTlsPin[];
  listPendingTlsApprovals(
    auth: OwnerAuthContext,
  ): Promise<PendingTlsApproval[]> | PendingTlsApproval[];
  decideTlsApproval(
    decision: TlsPinDecision,
    auth: OwnerAuthContext,
  ):
    | Promise<{ approvalId: string; approved: boolean; pin: LanTlsPin | null }>
    | { approvalId: string; approved: boolean; pin: LanTlsPin | null };
  revokeTlsPin(
    origin: HttpsOrigin,
    auth: OwnerAuthContext,
  ): Promise<{ origin: HttpsOrigin; revoked: boolean }> | { origin: HttpsOrigin; revoked: boolean };
  listActivity(
    options: { sessionId?: SessionId; limit: number },
    auth: OwnerAuthContext,
  ): Promise<ActivityEvent[]> | ActivityEvent[];
  autoPairKeeper(auth: OwnerAuthContext): Promise<ConsumerPairStatus> | ConsumerPairStatus;
  clearKeeper(auth: OwnerAuthContext): Promise<ConsumerPairStatus> | ConsumerPairStatus;
  getAdblockStats(auth: OwnerAuthContext): Promise<AdblockStats> | AdblockStats;
  updateAdblockPolicy(
    update: AdblockPolicyUpdate,
    auth: OwnerAuthContext,
  ): Promise<AdblockStats> | AdblockStats;

  /**
   * Optional custom token management overrides (if omitted, `OwnerPlaneServer` manages tokens
   * directly via `ownerTokenStore` and optional `agentTokenStore`).
   */
  listTokens?(auth: OwnerAuthContext): Promise<OwnerTokenInfo[]> | OwnerTokenInfo[];
  createToken?(
    request: OwnerTokenCreateRequest,
    auth: OwnerAuthContext,
  ): Promise<OwnerTokenCreateResponse> | OwnerTokenCreateResponse;
  revokeToken?(
    tokenId: string,
    auth: OwnerAuthContext,
  ): Promise<boolean> | boolean;

  /** Optional persistence hooks fired after default store-backed token create/revoke. */
  onTokenIssued?(info: OwnerTokenInfo): Promise<void> | void;
  onTokenRevoked?(tokenId: string): Promise<void> | void;
}

export interface OwnerTlsConfig {
  /** PEM-encoded server certificate chain (mutually exclusive with `certPath`). */
  cert?: string | Buffer;
  /** PEM-encoded server private key (mutually exclusive with `keyPath`). */
  key?: string | Buffer;
  /** Path to PEM server certificate file (loaded with sensitive-fs checks). */
  certPath?: string;
  /** Path to PEM server private key file (loaded with sensitive-fs checks). */
  keyPath?: string;
  /** Dedicated Owner Client CA PEM (or array of PEMs) for mTLS client verification. */
  clientCa?: string | Buffer | Array<string | Buffer>;
  /** Path to dedicated Owner Client CA PEM file. */
  clientCaCertPath?: string;
  /** Optional allowlist of 64-hex SHA-256 client leaf fingerprints. */
  allowedClientFingerprints?: readonly string[];
  /** Optional allowlist of client certificate subjects (e.g. `CN=owner-workstation`). */
  allowedClientSubjects?: readonly string[];
}

export interface OwnerPlaneServerOptions {
  /** Bind host (default: `127.0.0.1`). Non-loopback binds require explicit `ownerAllowedCidrs`. */
  host?: string;
  /** Listen port (default: `17421`). */
  port?: number;
  /** Mandatory TLS 1.3 certificate, private key, and optional Owner Client CA settings. */
  tls: OwnerTlsConfig;
  ownerTokenStore: OwnerTokenStore;
  /** Optional AgentTokenStore so `GET/POST/DELETE /api/v1/owner/tokens` can also manage `ftk_` tokens. */
  agentTokenStore?: AgentTokenStore;
  backend: OwnerPlaneBackend;
  /** Additional allowed Host header values (e.g. configured LAN IP or DNS name). */
  allowedHosts?: readonly string[];
  /** Explicit CIDR allowlist; REQUIRED whenever binding to a non-loopback address (`0.0.0.0/0` and `::/0` rejected). */
  ownerAllowedCidrs?: readonly string[];
  /** Maximum JSON request body size in bytes (default: 2 MiB). */
  maxBodyBytes?: number;
  /** Maximum concurrent Owner WebSocket connections (default: `8`). */
  maxOwnerWsConnections?: number;
  /** Maximum inbound Owner WS frame payload size in bytes (default: 256 KiB). */
  wsMaxPayloadBytes?: number;
  /** Optional shared or custom per-IP auth failure rate limiter. */
  rateLimiter?: AuthRateLimiter | AuthRateLimiterOptions;
  /** Callback invoked with each authenticated, subprotocol-verified Owner WebSocket. */
  onOwnerWebSocket?: (
    ws: WebSocket,
    auth: OwnerAuthContext,
    req: IncomingMessage,
  ) => void;
}

export interface StartedOwnerPlaneAddress {
  host: string;
  port: number;
  url: string;
  wsUrl: string;
}

export interface OwnerPlaneServer {
  readonly server: https.Server;
  readonly wss: WebSocketServer;
  readonly policy: OwnerHttpSecurityPolicy;
  start(): Promise<StartedOwnerPlaneAddress>;
  stop(): Promise<void>;
  address(): StartedOwnerPlaneAddress | null;
  activeWebSocketCount(): number;
}

class BodyReadError extends Error {
  public readonly statusCode: 400 | 413;
  public readonly errorCode: OwnerErrorCode;

  public constructor(statusCode: 400 | 413, errorCode: OwnerErrorCode, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes: number,
  options?: { allowEmpty?: boolean },
): Promise<unknown> {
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
            'invalid_input',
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
        if (options?.allowEmpty !== false) {
          resolve({});
          return;
        }
        reject(new BodyReadError(400, 'invalid_input', 'Request body is required'));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new BodyReadError(400, 'invalid_input', 'Request body is not valid JSON'));
      }
    });

    req.on('error', (err) => {
      fail(err);
    });

    req.on('aborted', () => {
      fail(new BodyReadError(400, 'invalid_input', 'Request stream aborted'));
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

function sendOwnerError(
  res: ServerResponse,
  statusCode: number,
  error: OwnerError,
  extraHeaders?: Record<string, string>,
): void {
  sendJson(res, statusCode, { ok: false, error }, extraHeaders);
}

function writeRawHttpReject(
  socket: Duplex,
  statusCode: number,
  statusText: string,
  error: OwnerError,
  extraHeaders?: Record<string, string>,
): void {
  const json = JSON.stringify({ ok: false, error });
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

function hasRequestBodyHeaders(req: IncomingMessage): boolean {
  const cl = req.headers['content-length'];
  if (typeof cl === 'string' && cl.trim().length > 0 && cl.trim() !== '0') {
    return true;
  }
  return req.headers['transfer-encoding'] !== undefined;
}

function parseWsSubprotocols(header: string | string[] | undefined): string[] {
  if (header === undefined) {
    return [];
  }
  const rawList = Array.isArray(header) ? header : [header];
  const protocols: string[] = [];
  for (const item of rawList) {
    for (const part of item.split(',')) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        protocols.push(trimmed);
      }
    }
  }
  return protocols;
}

function resolveTlsMaterial(tlsConfig: OwnerTlsConfig): {
  cert: string | Buffer;
  key: string | Buffer;
  ca?: string | Buffer | Array<string | Buffer>;
} {
  const cert =
    tlsConfig.cert !== undefined
      ? tlsConfig.cert
      : tlsConfig.certPath
        ? readSensitiveFileSync(tlsConfig.certPath, { strictPosixPermissions: false })
        : undefined;
  const key =
    tlsConfig.key !== undefined
      ? tlsConfig.key
      : tlsConfig.keyPath
        ? readSensitiveFileSync(tlsConfig.keyPath)
        : undefined;

  if (!cert || !key) {
    throw new Error('Owner Plane requires TLS certificate (cert/certPath) and private key (key/keyPath)');
  }

  const ca =
    tlsConfig.clientCa !== undefined
      ? tlsConfig.clientCa
      : tlsConfig.clientCaCertPath
        ? readSensitiveFileSync(tlsConfig.clientCaCertPath, { strictPosixPermissions: false })
        : undefined;

  return { cert, key, ...(ca !== undefined ? { ca } : {}) };
}

function statusTextForCode(code: number): string {
  switch (code) {
    case 400:
      return 'Bad Request';
    case 401:
      return 'Unauthorized';
    case 403:
      return 'Forbidden';
    case 404:
      return 'Not Found';
    case 426:
      return 'Upgrade Required';
    case 429:
      return 'Too Many Requests';
    case 503:
      return 'Service Unavailable';
    default:
      return 'Error';
  }
}

/**
 * Creates the mandatory TLS 1.3 HTTPS + WSS Owner Plane server (default `127.0.0.1:17421`,
 * opt-in LAN bind with explicit `ownerAllowedCidrs`).
 *
 * Enforces:
 * - TLS 1.3 minimum (`minVersion: 'TLSv1.3'`)
 * - Fail-closed IP/CIDR guard (`!remoteAddress` rejected)
 * - Strict `Origin`, `Sec-Fetch-Site`, `Host`, and zero `?token=` defenses
 * - Mandatory `X-Fish-Protocol: 1` on HTTP (`426 Upgrade Required` on mismatch)
 * - Mandatory `Sec-WebSocket-Protocol: fish-owner.v1` on `/ws/v1/owner` (`426 Upgrade Required` on mismatch)
 * - `OwnerTokenStore` (`fown_` Bearer) and/or dedicated Owner Client CA mTLS (`mtlsOnly` supported)
 * - Per-IP sliding-window auth rate limiting (`429`) and max concurrent Owner WS cap (default `8`)
 * - Exposes ZERO Agent `/mcp` or `/api/v1/tools/*` endpoints (`404`)
 */
export function createOwnerPlaneServer(options: OwnerPlaneServerOptions): OwnerPlaneServer {
  const host = options.host ?? DEFAULT_OWNER_PLANE_HOST;
  const port = options.port ?? DEFAULT_OWNER_PLANE_PORT;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const maxOwnerWsConnections = options.maxOwnerWsConnections ?? DEFAULT_MAX_OWNER_WS_CONNECTIONS;
  const wsMaxPayloadBytes = options.wsMaxPayloadBytes ?? DEFAULT_OWNER_WS_MAX_PAYLOAD_BYTES;

  if (!Number.isInteger(maxOwnerWsConnections) || maxOwnerWsConnections < 1) {
    throw new Error('maxOwnerWsConnections must be a positive integer');
  }

  const tlsMaterial = resolveTlsMaterial(options.tls);
  const clientCaConfigured = tlsMaterial.ca !== undefined;

  const { isLoopbackBind, parsedCidrs } = validateOwnerBindConfiguration({
    host,
    ownerTokenStore: options.ownerTokenStore,
    ownerAllowedCidrs: options.ownerAllowedCidrs,
    hasClientCa: clientCaConfigured,
  });

  const extraHosts = [...(options.allowedHosts ?? [])];
  const normalizedBindHost = normalizeAllowedHost(host);
  if (normalizedBindHost !== '0.0.0.0' && normalizedBindHost !== '::') {
    extraHosts.push(normalizedBindHost);
  }

  const rateLimiter =
    options.rateLimiter instanceof AuthRateLimiter
      ? options.rateLimiter
      : new AuthRateLimiter(options.rateLimiter);

  const policy: OwnerHttpSecurityPolicy = {
    ownerTokenStore: options.ownerTokenStore,
    allowedHosts: buildAllowedHostSet(extraHosts),
    isLoopbackBind,
    ownerAllowedCidrs: parsedCidrs,
    maxBodyBytes,
    rateLimiter,
    clientCaConfigured,
    mtlsPolicy: {
      allowedFingerprints: options.tls.allowedClientFingerprints,
      allowedSubjects: options.tls.allowedClientSubjects,
    },
  };

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: wsMaxPayloadBytes,
    handleProtocols: (protocols) =>
      protocols.has(OWNER_WS_SUBPROTOCOL) ? OWNER_WS_SUBPROTOCOL : false,
  });

  const activeOwnerSockets = new Set<WebSocket>();
  let pendingUpgrades = 0;

  const validateJsonBodyMiddleware = async (
    req: IncomingMessage,
    res: ServerResponse,
    requireContentType: boolean,
  ): Promise<{ ok: true; body: unknown } | { ok: false }> => {
    const hasBody = hasRequestBodyHeaders(req);
    if (requireContentType || hasBody) {
      if (!isJsonContentType(req.headers['content-type'])) {
        sendOwnerError(res, 415, {
          code: 'invalid_input',
          message: 'Content-Type must be application/json',
          retryable: false,
        });
        return { ok: false };
      }
      const lenCheck = checkContentLengthHeader(req.headers['content-length'], policy.maxBodyBytes);
      if (!lenCheck.ok) {
        sendOwnerError(res, lenCheck.statusCode, {
          code: 'invalid_input',
          message: lenCheck.message,
          retryable: false,
        });
        return { ok: false };
      }
    }

    try {
      const body = await readJsonBody(req, policy.maxBodyBytes, {
        allowEmpty: !requireContentType,
      });
      return { ok: true, body };
    } catch (err) {
      if (err instanceof BodyReadError) {
        sendOwnerError(res, err.statusCode, {
          code: err.errorCode,
          message: err.message,
          retryable: false,
        });
        return { ok: false };
      }
      sendOwnerError(res, 400, {
        code: 'invalid_input',
        message: err instanceof Error ? err.message : String(err),
        retryable: false,
      });
      return { ok: false };
    }
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const authResult = authenticateOwnerRequest(req, policy, { requireProtocolHeader: true });
    if (!authResult.ok) {
      const extraHeaders: Record<string, string> = {};
      if (authResult.wwwAuthenticate) {
        extraHeaders['WWW-Authenticate'] = authResult.wwwAuthenticate;
      }
      if (authResult.retryAfterSec !== undefined) {
        extraHeaders['Retry-After'] = String(authResult.retryAfterSec);
      }
      const parsedCode = OwnerErrorCodeSchema.safeParse(authResult.errorCode);
      sendOwnerError(
        res,
        authResult.statusCode,
        {
          code: parsedCode.success ? parsedCode.data : 'forbidden',
          message: authResult.message,
          retryable: authResult.statusCode === 429,
          ...(authResult.details ? { details: authResult.details } : {}),
        },
        extraHeaders,
      );
      return;
    }

    const { auth, url } = authResult;
    const method = (req.method ?? 'GET').toUpperCase();
    const pathname = url.pathname;

    try {
      // 1. GET /api/v1/owner/info
      if (pathname === '/api/v1/owner/info') {
        if (method !== 'GET') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use GET', retryable: false });
          return;
        }
        const info = await options.backend.getInfo(auth);
        sendJson(res, 200, info);
        return;
      }

      // 2. GET /api/v1/owner/sessions & POST /api/v1/owner/sessions
      if (pathname === '/api/v1/owner/sessions') {
        if (method === 'GET') {
          const includeClosed = url.searchParams.get('includeClosed') === 'true';
          const sessions = await options.backend.listSessions(includeClosed, auth);
          sendJson(res, 200, { sessions });
          return;
        }
        if (method === 'POST') {
          const bodyRes = await validateJsonBodyMiddleware(req, res, false);
          if (!bodyRes.ok) {
            return;
          }
          const rawObj =
            typeof bodyRes.body === 'object' && bodyRes.body !== null && !Array.isArray(bodyRes.body)
              ? (bodyRes.body as Record<string, unknown>)
              : null;
          const parsed = OwnerSessionCreateRequestSchema.safeParse(bodyRes.body);
          if (!parsed.success) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: parsed.error.issues
                .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
                .join('; '),
              retryable: false,
              details: { issues: parsed.error.issues },
            });
            return;
          }
          const data = { ...parsed.data };
          const explicitOwnerOnly = rawObj !== null && 'ownerOnly' in rawObj;
          if (data.shareWithAgents && explicitOwnerOnly && data.ownerOnly === true) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: 'Cannot set both ownerOnly: true and shareWithAgents: true',
              retryable: false,
            });
            return;
          }
          if (data.shareWithAgents && !explicitOwnerOnly) {
            data.ownerOnly = false;
          } else if (explicitOwnerOnly && data.ownerOnly === false) {
            data.shareWithAgents = true;
          }

          const session = await options.backend.createSession(data, auth);
          if (session.ownerOnly === true && options.agentTokenStore) {
            options.agentTokenStore.markOwnerOnlySession(session.sessionId, true);
          }
          sendJson(res, 201, { session });
          return;
        }
        sendOwnerError(res, 405, {
          code: 'invalid_input',
          message: 'Use GET or POST',
          retryable: false,
        });
        return;
      }

      // 3. POST /api/v1/owner/sessions/:sessionId/pause
      const pauseMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/pause$/.exec(pathname);
      if (pauseMatch && pauseMatch[1]) {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(decodeURIComponent(pauseMatch[1]));
        if (!sessionIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid sessionId parameter',
            retryable: false,
          });
          return;
        }
        const bodyRes = await validateJsonBodyMiddleware(req, res, false);
        if (!bodyRes.ok) {
          return;
        }
        const parsed = OwnerSessionPauseRequestSchema.safeParse(bodyRes.body);
        if (!parsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: parsed.error.issues.map((i) => i.message).join('; '),
            retryable: false,
          });
          return;
        }
        const session = await options.backend.pauseSession(
          sessionIdParsed.data,
          parsed.data.reason,
          auth,
        );
        sendJson(res, 200, { session });
        return;
      }

      // 4. POST /api/v1/owner/sessions/:sessionId/resume
      const resumeMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/resume$/.exec(pathname);
      if (resumeMatch && resumeMatch[1]) {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(decodeURIComponent(resumeMatch[1]));
        if (!sessionIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid sessionId parameter',
            retryable: false,
          });
          return;
        }
        const session = await options.backend.resumeSession(sessionIdParsed.data, auth);
        sendJson(res, 200, { session });
        return;
      }

      // 4b. POST /api/v1/owner/sessions/:sessionId/tabs/:tabId/activate
      const tabActivateMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/tabs\/([^/]+)\/activate$/.exec(
        pathname,
      );
      if (tabActivateMatch && tabActivateMatch[1] && tabActivateMatch[2]) {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        let rawSessionId: string;
        let rawTabId: string;
        try {
          rawSessionId = decodeURIComponent(tabActivateMatch[1]);
          rawTabId = decodeURIComponent(tabActivateMatch[2]);
        } catch {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Malformed URL-encoded sessionId or tabId parameter',
            retryable: false,
          });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(rawSessionId);
        const tabIdParsed = TabIdSchema.safeParse(rawTabId);
        if (!sessionIdParsed.success || !tabIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: !sessionIdParsed.success ? 'Invalid sessionId parameter' : 'Invalid tabId parameter',
            retryable: false,
          });
          return;
        }
        if (!options.backend.activateTab) {
          sendOwnerError(res, 501, {
            code: 'internal_error',
            message: 'Multi-tab activation is not implemented by this Owner backend',
            retryable: false,
          });
          return;
        }
        const result = await options.backend.activateTab(
          sessionIdParsed.data,
          tabIdParsed.data,
          auth,
        );
        sendJson(res, 200, result);
        return;
      }

      // 4c. DELETE /api/v1/owner/sessions/:sessionId/tabs/:tabId
      const tabItemMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/tabs\/([^/]+)$/.exec(pathname);
      if (tabItemMatch && tabItemMatch[1] && tabItemMatch[2]) {
        if (method !== 'DELETE') {
          sendOwnerError(res, 405, {
            code: 'invalid_input',
            message: 'Use DELETE',
            retryable: false,
          });
          return;
        }
        let rawSessionId: string;
        let rawTabId: string;
        try {
          rawSessionId = decodeURIComponent(tabItemMatch[1]);
          rawTabId = decodeURIComponent(tabItemMatch[2]);
        } catch {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Malformed URL-encoded sessionId or tabId parameter',
            retryable: false,
          });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(rawSessionId);
        const tabIdParsed = TabIdSchema.safeParse(rawTabId);
        if (!sessionIdParsed.success || !tabIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: !sessionIdParsed.success ? 'Invalid sessionId parameter' : 'Invalid tabId parameter',
            retryable: false,
          });
          return;
        }
        if (!options.backend.closeTab) {
          sendOwnerError(res, 501, {
            code: 'internal_error',
            message: 'Multi-tab close is not implemented by this Owner backend',
            retryable: false,
          });
          return;
        }
        const result = await options.backend.closeTab(sessionIdParsed.data, tabIdParsed.data, auth);
        sendJson(res, 200, result);
        return;
      }

      // 4d. GET & POST /api/v1/owner/sessions/:sessionId/tabs
      const tabsCollectionMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/tabs$/.exec(pathname);
      if (tabsCollectionMatch && tabsCollectionMatch[1]) {
        let rawSessionId: string;
        try {
          rawSessionId = decodeURIComponent(tabsCollectionMatch[1]);
        } catch {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Malformed URL-encoded sessionId parameter',
            retryable: false,
          });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(rawSessionId);
        if (!sessionIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid sessionId parameter',
            retryable: false,
          });
          return;
        }
        if (method === 'GET') {
          if (!options.backend.listTabs) {
            sendOwnerError(res, 501, {
              code: 'internal_error',
              message: 'Multi-tab listing is not implemented by this Owner backend',
              retryable: false,
            });
            return;
          }
          const result = await options.backend.listTabs(sessionIdParsed.data, auth);
          sendJson(res, 200, result);
          return;
        }
        if (method === 'POST') {
          if (!options.backend.openTab) {
            sendOwnerError(res, 501, {
              code: 'internal_error',
              message: 'Multi-tab creation is not implemented by this Owner backend',
              retryable: false,
            });
            return;
          }
          const bodyRes = await validateJsonBodyMiddleware(req, res, false);
          if (!bodyRes.ok) {
            return;
          }
          const parsed = OwnerTabCreateRequestSchema.safeParse(bodyRes.body);
          if (!parsed.success) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: parsed.error.issues
                .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
                .join('; '),
              retryable: false,
              details: { issues: parsed.error.issues },
            });
            return;
          }
          const result = await options.backend.openTab(sessionIdParsed.data, parsed.data, auth);
          sendJson(res, 201, result);
          return;
        }
        sendOwnerError(res, 405, {
          code: 'invalid_input',
          message: 'Use GET or POST',
          retryable: false,
        });
        return;
      }

      // 4e. POST /api/v1/owner/sessions/:sessionId/navigate
      const navigateMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)\/navigate$/.exec(pathname);
      if (navigateMatch && navigateMatch[1]) {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        let rawSessionId: string;
        try {
          rawSessionId = decodeURIComponent(navigateMatch[1]);
        } catch {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Malformed URL-encoded sessionId parameter',
            retryable: false,
          });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(rawSessionId);
        if (!sessionIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid sessionId parameter',
            retryable: false,
          });
          return;
        }
        if (!options.backend.navigateSession) {
          sendOwnerError(res, 501, {
            code: 'internal_error',
            message: 'Session navigation is not implemented by this Owner backend',
            retryable: false,
          });
          return;
        }
        const bodyRes = await validateJsonBodyMiddleware(req, res, true);
        if (!bodyRes.ok) {
          return;
        }
        const parsed = OwnerNavigateRequestSchema.safeParse(bodyRes.body);
        if (!parsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: parsed.error.issues
              .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
              .join('; '),
            retryable: false,
            details: { issues: parsed.error.issues },
          });
          return;
        }
        const result = await options.backend.navigateSession(
          sessionIdParsed.data,
          parsed.data,
          auth,
        );
        sendJson(res, 200, result);
        return;
      }

      // 5. DELETE /api/v1/owner/sessions/:sessionId
      const sessionMatch = /^\/api\/v1\/owner\/sessions\/([^/]+)$/.exec(pathname);
      if (sessionMatch && sessionMatch[1]) {
        if (method !== 'DELETE') {
          sendOwnerError(res, 405, {
            code: 'invalid_input',
            message: 'Use DELETE',
            retryable: false,
          });
          return;
        }
        const sessionIdParsed = SessionIdSchema.safeParse(decodeURIComponent(sessionMatch[1]));
        if (!sessionIdParsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid sessionId parameter',
            retryable: false,
          });
          return;
        }
        const closed = await options.backend.closeSession(sessionIdParsed.data, auth);
        if (options.agentTokenStore) {
          options.agentTokenStore.releaseOwnedSession(sessionIdParsed.data);
        }
        sendJson(res, 200, closed);
        return;
      }

      // 6. GET /api/v1/owner/tls/pins & DELETE /api/v1/owner/tls/pins
      if (pathname === '/api/v1/owner/tls/pins') {
        if (method === 'GET') {
          const pins = await options.backend.listTlsPins(auth);
          sendJson(res, 200, { pins });
          return;
        }
        if (method === 'DELETE') {
          const bodyRes = await validateJsonBodyMiddleware(req, res, true);
          if (!bodyRes.ok) {
            return;
          }
          const parsed = RevokeTlsPinBodySchema.safeParse(bodyRes.body);
          if (!parsed.success) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: parsed.error.issues
                .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
                .join('; '),
              retryable: false,
            });
            return;
          }
          const result = await options.backend.revokeTlsPin(parsed.data.origin, auth);
          sendJson(res, 200, result);
          return;
        }
        sendOwnerError(res, 405, {
          code: 'invalid_input',
          message: 'Use GET or DELETE',
          retryable: false,
        });
        return;
      }

      // 7. GET /api/v1/owner/tls/pending
      if (pathname === '/api/v1/owner/tls/pending') {
        if (method !== 'GET') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use GET', retryable: false });
          return;
        }
        const pending = await options.backend.listPendingTlsApprovals(auth);
        sendJson(res, 200, { pending });
        return;
      }

      // 8. POST /api/v1/owner/tls/decide
      if (pathname === '/api/v1/owner/tls/decide') {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const bodyRes = await validateJsonBodyMiddleware(req, res, true);
        if (!bodyRes.ok) {
          return;
        }
        const parsed = TlsPinDecisionSchema.safeParse(bodyRes.body);
        if (!parsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: parsed.error.issues
              .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
              .join('; '),
            retryable: false,
          });
          return;
        }
        const decisionResult = await options.backend.decideTlsApproval(parsed.data, auth);
        sendJson(res, 200, decisionResult);
        return;
      }

      // 9. GET /api/v1/owner/tokens & POST /api/v1/owner/tokens
      if (pathname === '/api/v1/owner/tokens') {
        if (method === 'GET') {
          if (options.backend.listTokens) {
            const tokens = await options.backend.listTokens(auth);
            sendJson(res, 200, { tokens });
            return;
          }
          const tokens: OwnerTokenInfo[] = [
            ...options.ownerTokenStore.listOwnerTokenInfos(),
            ...(options.agentTokenStore ? options.agentTokenStore.listOwnerTokenInfos() : []),
          ];
          sendJson(res, 200, { tokens });
          return;
        }
        if (method === 'POST') {
          const bodyRes = await validateJsonBodyMiddleware(req, res, true);
          if (!bodyRes.ok) {
            return;
          }
          const parsed = OwnerTokenCreateRequestSchema.safeParse(bodyRes.body);
          if (!parsed.success) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: parsed.error.issues
                .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
                .join('; '),
              retryable: false,
            });
            return;
          }
          if (options.backend.createToken) {
            const created = await options.backend.createToken(parsed.data, auth);
            sendJson(res, 201, created);
            return;
          }
          if (parsed.data.kind === 'owner') {
            const issued = options.ownerTokenStore.issueToken({
              label: parsed.data.label,
              ttlSec: parsed.data.ttlSec,
            });
            await options.backend.onTokenIssued?.(issued.info);
            sendJson(res, 201, { token: issued.token, info: issued.info });
            return;
          }
          if (!options.agentTokenStore) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: 'AgentTokenStore is not attached to OwnerPlaneServer',
              retryable: false,
            });
            return;
          }
          const issued = options.agentTokenStore.issueToken({
            agentId: parsed.data.label ?? `agent-${Date.now()}`,
            label: parsed.data.label,
            scopes: parsed.data.scope,
            ttlSec: parsed.data.ttlSec,
          });
          await options.backend.onTokenIssued?.(issued.info);
          sendJson(res, 201, { token: issued.token, info: issued.info });
          return;
        }
        sendOwnerError(res, 405, {
          code: 'invalid_input',
          message: 'Use GET or POST',
          retryable: false,
        });
        return;
      }

      // 10. DELETE /api/v1/owner/tokens/:tokenId
      const tokenMatch = /^\/api\/v1\/owner\/tokens\/([^/]+)$/.exec(pathname);
      if (tokenMatch && tokenMatch[1]) {
        if (method !== 'DELETE') {
          sendOwnerError(res, 405, {
            code: 'invalid_input',
            message: 'Use DELETE',
            retryable: false,
          });
          return;
        }
        const tokenId = decodeURIComponent(tokenMatch[1]).trim();
        if (tokenId.length === 0 || tokenId.length > 128) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: 'Invalid tokenId parameter',
            retryable: false,
          });
          return;
        }
        let revoked: boolean;
        if (options.backend.revokeToken) {
          revoked = await options.backend.revokeToken(tokenId, auth);
        } else {
          revoked =
            options.ownerTokenStore.revokeToken(tokenId) ||
            (options.agentTokenStore ? options.agentTokenStore.revokeToken(tokenId) : false);
          if (revoked) {
            await options.backend.onTokenRevoked?.(tokenId);
          }
        }
        if (!revoked) {
          sendOwnerError(res, 404, {
            code: 'not_found',
            message: `Token "${tokenId}" not found`,
            retryable: false,
          });
          return;
        }
        sendJson(res, 200, { tokenId, revoked: true });
        return;
      }

      // 11. GET /api/v1/owner/activity?sessionId=&limit=200
      if (pathname === '/api/v1/owner/activity') {
        if (method !== 'GET') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use GET', retryable: false });
          return;
        }
        const rawSessionId = url.searchParams.get('sessionId');
        let sessionId: SessionId | undefined;
        if (rawSessionId !== null && rawSessionId.length > 0) {
          const parsedSid = SessionIdSchema.safeParse(rawSessionId);
          if (!parsedSid.success) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: 'Invalid sessionId query parameter',
              retryable: false,
            });
            return;
          }
          sessionId = parsedSid.data;
        }
        const rawLimit = url.searchParams.get('limit');
        let limit = 200;
        if (rawLimit !== null && rawLimit.length > 0) {
          if (!/^\d+$/.test(rawLimit)) {
            sendOwnerError(res, 400, {
              code: 'invalid_input',
              message: 'limit query parameter must be an integer between 1 and 1000',
              retryable: false,
            });
            return;
          }
          limit = Math.min(1000, Math.max(1, Number.parseInt(rawLimit, 10)));
        }
        const events = await options.backend.listActivity({ sessionId, limit }, auth);
        sendJson(res, 200, { events });
        return;
      }

      // 12. POST /api/v1/owner/keeper/auto-pair
      if (pathname === '/api/v1/owner/keeper/auto-pair') {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const status = await options.backend.autoPairKeeper(auth);
        sendJson(res, 200, { status });
        return;
      }

      // 13. POST /api/v1/owner/keeper/clear
      if (pathname === '/api/v1/owner/keeper/clear') {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const status = await options.backend.clearKeeper(auth);
        sendJson(res, 200, { status });
        return;
      }

      // 14. GET /api/v1/owner/adblock/stats
      if (pathname === '/api/v1/owner/adblock/stats') {
        if (method !== 'GET') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use GET', retryable: false });
          return;
        }
        const stats = await options.backend.getAdblockStats(auth);
        sendJson(res, 200, stats);
        return;
      }

      // 15. POST /api/v1/owner/adblock/policy (strict: rejects any unknown list URL fields or invalid domains)
      if (pathname === '/api/v1/owner/adblock/policy') {
        if (method !== 'POST') {
          sendOwnerError(res, 405, { code: 'invalid_input', message: 'Use POST', retryable: false });
          return;
        }
        const bodyRes = await validateJsonBodyMiddleware(req, res, true);
        if (!bodyRes.ok) {
          return;
        }
        const parsed = StrictAdblockPolicyUpdateSchema.safeParse(bodyRes.body);
        if (!parsed.success) {
          sendOwnerError(res, 400, {
            code: 'invalid_input',
            message: parsed.error.issues
              .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
              .join('; '),
            retryable: false,
            details: { issues: parsed.error.issues },
          });
          return;
        }
        const stats = await options.backend.updateAdblockPolicy(parsed.data, auth);
        sendJson(res, 200, stats);
        return;
      }

      // All other routes — including Agent Plane `/mcp` and `/api/v1/tools/*` — return 404.
      sendOwnerError(res, 404, {
        code: 'not_found',
        message: `Unknown Owner Plane route: ${pathname}`,
        retryable: false,
      });
    } catch (err) {
      const ownerErr = normalizeOwnerBackendError(err);
      sendOwnerError(res, ownerErr.httpStatus, ownerErr.toOwnerError());
    }
  };

  const serverOptions: https.ServerOptions = {
    minVersion: 'TLSv1.3',
    cert: tlsMaterial.cert,
    key: tlsMaterial.key,
    ...(tlsMaterial.ca !== undefined
      ? {
          ca: tlsMaterial.ca,
          requestCert: true,
          rejectUnauthorized: options.ownerTokenStore.mtlsOnly,
        }
      : {}),
  };

  const server = https.createServer(serverOptions, (req, res) => {
    void handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendOwnerError(res, 500, {
          code: 'internal_error',
          message: err instanceof Error ? err.message : String(err),
          retryable: false,
        });
      } else {
        res.end();
      }
    });
  });

  // Strict Owner Plane WebSocket upgrade handler on `/ws/v1/owner`.
  server.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    // 1. Fail-closed IP & CIDR guard.
    const ipCheck = checkRemoteIpAllowed(
      req.socket?.remoteAddress,
      policy.isLoopbackBind,
      policy.ownerAllowedCidrs,
    );
    if (!ipCheck.ok) {
      writeRawHttpReject(socket, 403, 'Forbidden', {
        code: 'forbidden',
        message: ipCheck.reason,
        retryable: false,
      });
      return;
    }

    // 2. Host header allowlist.
    const hostHeader = typeof req.headers.host === 'string' ? req.headers.host : undefined;
    if (!isAllowedHostHeader(hostHeader, policy.allowedHosts)) {
      writeRawHttpReject(socket, 403, 'Forbidden', {
        code: 'forbidden',
        message: 'Upgrade Host header is not in the Owner Plane allowlist',
        retryable: false,
      });
      return;
    }

    // 3. Reject Origin & Sec-Fetch-Site headers (anti-CSWSH / anti-browser-pivot).
    if (req.headers.origin !== undefined) {
      writeRawHttpReject(socket, 403, 'Forbidden', {
        code: 'forbidden',
        message: 'WebSocket upgrades carrying an Origin header are rejected by Owner Plane',
        retryable: false,
      });
      return;
    }
    if (req.headers['sec-fetch-site'] !== undefined) {
      writeRawHttpReject(socket, 403, 'Forbidden', {
        code: 'forbidden',
        message: 'WebSocket upgrades carrying a Sec-Fetch-Site header are rejected by Owner Plane',
        retryable: false,
      });
      return;
    }

    // 4. Parse URL & reject `?token=` query params.
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', `https://${hostHeader}`);
    } catch {
      writeRawHttpReject(socket, 400, 'Bad Request', {
        code: 'invalid_input',
        message: 'Malformed upgrade URL',
        retryable: false,
      });
      return;
    }

    if (hasQueryTokenParam(parsedUrl)) {
      writeRawHttpReject(
        socket,
        401,
        'Unauthorized',
        {
          code: 'unauthorized',
          message: 'Query string tokens are forbidden on WebSocket upgrades',
          retryable: false,
        },
        { 'WWW-Authenticate': 'Bearer realm="fish-owner"' },
      );
      return;
    }

    // 5. Route check: ONLY `/ws/v1/owner` is valid on Owner Plane.
    if (parsedUrl.pathname !== '/ws/v1/owner') {
      writeRawHttpReject(socket, 404, 'Not Found', {
        code: 'not_found',
        message: `Unknown Owner WebSocket route: ${parsedUrl.pathname}`,
        retryable: false,
      });
      return;
    }

    // 6. Mandatory `Sec-WebSocket-Protocol: fish-owner.v1` -> `426 Upgrade Required` on mismatch.
    const offeredProtocols = parseWsSubprotocols(req.headers['sec-websocket-protocol']);
    if (!offeredProtocols.includes(OWNER_WS_SUBPROTOCOL)) {
      writeRawHttpReject(socket, 426, 'Upgrade Required', {
        code: 'protocol_version_mismatch',
        message: `Sec-WebSocket-Protocol must include "${OWNER_WS_SUBPROTOCOL}"`,
        retryable: false,
        details: {
          requiredProtocol: OWNER_WS_SUBPROTOCOL,
          supportedMajor: OWNER_PROTOCOL_MAJOR,
          offered: offeredProtocols,
        },
      });
      return;
    }

    // 7. Per-IP sliding-window auth failure rate limiter.
    const rateCheck = policy.rateLimiter.check(ipCheck.canonicalIp);
    if (!rateCheck.allowed) {
      writeRawHttpReject(
        socket,
        429,
        'Too Many Requests',
        {
          code: 'rate_limited',
          message: 'Too many authentication failures; retry later',
          retryable: true,
        },
        { 'Retry-After': String(rateCheck.retryAfterSec) },
      );
      return;
    }

    // 8. Authenticate via mTLS and/or Owner `fown_` Bearer token.
    let verifiedMtlsClient: AuthenticatedMtlsClient | undefined;
    if (policy.clientCaConfigured) {
      const mtlsResult = verifyMtlsClientCertificate(req.socket, policy.mtlsPolicy);
      if (mtlsResult.state === 'rejected') {
        policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
        writeRawHttpReject(socket, 403, 'Forbidden', {
          code: 'forbidden',
          message: mtlsResult.reason,
          retryable: false,
        });
        return;
      }
      if (mtlsResult.state === 'verified') {
        verifiedMtlsClient = mtlsResult.client;
      }
    }

    const mtlsVerified = verifiedMtlsClient !== undefined;
    const authHeaderPresent = req.headers.authorization !== undefined;
    const bearerToken = parseBearerToken(req.headers.authorization);

    if (policy.ownerTokenStore.mtlsOnly && !mtlsVerified) {
      policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
      writeRawHttpReject(socket, 401, 'Unauthorized', {
        code: 'unauthorized',
        message: 'Owner WebSocket requires a verified mTLS client certificate (mtlsOnly mode)',
        retryable: false,
      });
      return;
    }

    let verifiedToken: AuthenticatedOwnerToken | undefined;
    if (authHeaderPresent) {
      if (!bearerToken) {
        policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
        writeRawHttpReject(
          socket,
          401,
          'Unauthorized',
          {
            code: 'unauthorized',
            message: 'Malformed Authorization header; expected Bearer fown_<64-hex>',
            retryable: false,
          },
          { 'WWW-Authenticate': 'Bearer realm="fish-owner"' },
        );
        return;
      }
      const tokenMatch = policy.ownerTokenStore.verifyToken(bearerToken, { mtlsVerified });
      if (!tokenMatch) {
        policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
        writeRawHttpReject(
          socket,
          401,
          'Unauthorized',
          {
            code: 'unauthorized',
            message: 'Invalid, cross-plane, expired, or revoked Owner bearer token',
            retryable: false,
          },
          { 'WWW-Authenticate': 'Bearer realm="fish-owner", error="invalid_token"' },
        );
        return;
      }
      verifiedToken = tokenMatch;
    }

    if (!verifiedMtlsClient && !verifiedToken) {
      policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
      writeRawHttpReject(
        socket,
        401,
        'Unauthorized',
        {
          code: 'unauthorized',
          message: 'Missing Owner authentication for WebSocket upgrade',
          retryable: false,
        },
        { 'WWW-Authenticate': 'Bearer realm="fish-owner"' },
      );
      return;
    }

    // 9. Enforce max concurrent Owner WebSocket cap (default: 8).
    if (activeOwnerSockets.size + pendingUpgrades >= maxOwnerWsConnections) {
      writeRawHttpReject(socket, 429, statusTextForCode(429), {
        code: 'rate_limited',
        message: `Maximum concurrent Owner WebSocket connections (${maxOwnerWsConnections}) reached`,
        retryable: true,
      });
      return;
    }

    const authContext: OwnerAuthContext = {
      method:
        verifiedMtlsClient && verifiedToken
          ? 'mtls+bearer'
          : verifiedMtlsClient
            ? 'mtls'
            : 'bearer',
      remoteAddress: ipCheck.canonicalIp,
      ...(verifiedToken ? { token: verifiedToken } : {}),
      ...(verifiedMtlsClient ? { mtlsClient: verifiedMtlsClient } : {}),
    };

    pendingUpgrades += 1;
    try {
      wss.handleUpgrade(req, socket, head, (ws) => {
        pendingUpgrades = Math.max(0, pendingUpgrades - 1);
        activeOwnerSockets.add(ws);
        ws.once('close', () => {
          activeOwnerSockets.delete(ws);
        });
        options.onOwnerWebSocket?.(ws, authContext, req);
      });
    } catch {
      pendingUpgrades = Math.max(0, pendingUpgrades - 1);
      socket.destroy();
    }
  });

  const formatAddress = (): StartedOwnerPlaneAddress | null => {
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      return null;
    }
    const info = addr as AddressInfo;
    const displayHost = info.address.includes(':') ? `[${info.address}]` : info.address;
    return {
      host: info.address,
      port: info.port,
      url: `https://${displayHost}:${info.port}`,
      wsUrl: `wss://${displayHost}:${info.port}/ws/v1/owner`,
    };
  };

  return {
    server,
    wss,
    policy,
    async start(): Promise<StartedOwnerPlaneAddress> {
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
        throw new Error('Failed to determine bound Owner Plane address');
      }
      return started;
    },

    async stop(): Promise<void> {
      for (const ws of activeOwnerSockets) {
        try {
          ws.close(1001, 'Owner Plane shutting down');
        } catch {
          ws.terminate();
        }
      }
      activeOwnerSockets.clear();

      await new Promise<void>((resolve) => {
        wss.close(() => resolve());
      });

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
    activeWebSocketCount: () => activeOwnerSockets.size,
  };
}
