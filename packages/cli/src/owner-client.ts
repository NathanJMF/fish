import crypto from 'node:crypto';
import fs from 'node:fs';
import type http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { Duplex } from 'node:stream';
import tls from 'node:tls';
import {
  OWNER_PROTOCOL_MAJOR,
  SHA256_HEX_REGEX,
  type OwnerTabListResponse,
  type SessionId,
} from '@fish/protocol';
import type { OwnerCliConfig } from './config.js';

export const DEFAULT_OWNER_REQUEST_TIMEOUT_MS = 30_000;
export const MAX_OWNER_RESPONSE_BYTES = 16 * 1024 * 1024;

export interface OwnerHttpRequestOptions {
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  body?: unknown;
  timeoutMs?: number;
}

export interface OwnerHttpResponse {
  status: number;
  ok: boolean;
  headers: http.IncomingHttpHeaders;
  rawBody: string;
  peerCertSha256?: string;
}

export type OwnerRequestFn = (
  config: OwnerCliConfig,
  req: OwnerHttpRequestOptions,
) => Promise<OwnerHttpResponse>;

export class OwnerTlsPinMismatchError extends Error {
  public readonly expectedSha256: string;
  public readonly actualSha256: string | null;

  public constructor(expectedSha256: string, actualSha256: string | null, detail?: string) {
    super(
      detail ??
        `Owner Plane TLS leaf certificate SHA-256 mismatch (expected ${expectedSha256}, got ${
          actualSha256 ?? 'none'
        })`,
    );
    this.name = 'OwnerTlsPinMismatchError';
    this.expectedSha256 = expectedSha256;
    this.actualSha256 = actualSha256;
  }
}

export function extractLeafCertSha256(cert: tls.PeerCertificate | null | undefined): string | null {
  if (!cert) {
    return null;
  }
  if (Buffer.isBuffer(cert.raw) && cert.raw.length > 0) {
    return crypto.createHash('sha256').update(cert.raw).digest('hex');
  }
  if (typeof cert.fingerprint256 === 'string' && cert.fingerprint256.length > 0) {
    const normalized = cert.fingerprint256.replace(/:/g, '').toLowerCase();
    if (SHA256_HEX_REGEX.test(normalized)) {
      return normalized;
    }
  }
  return null;
}

export function timingSafeSha256Equal(actual: string, expected: string): boolean {
  const a = Buffer.from(actual.toLowerCase(), 'utf8');
  const b = Buffer.from(expected.toLowerCase(), 'utf8');
  if (a.length !== b.length || a.length !== 64) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function resolveSniServername(hostname: string): string | undefined {
  const bare = hostname.replace(/^\[|\]$/g, '');
  return net.isIP(bare) === 0 ? bare : undefined;
}

/**
 * One-shot HTTPS agent that connects with TLS 1.3 and verifies the server's exact leaf
 * certificate SHA-256 fingerprint BEFORE returning the socket to `https.request`.
 *
 * Security invariant:
 * - Never modifies global TLS verification settings.
 * - `rejectUnauthorized: false` is ONLY used here for self-signed leaf pinning and is
 *   strictly paired with a mandatory pre-transmission SHA-256 pin check via `timingSafeEqual`.
 * - If the leaf SHA-256 does not match, the socket is destroyed before any HTTP headers
 *   (including `Authorization: Bearer fown_...`) are ever written to the wire.
 */
class PinnedLeafHttpsAgent extends https.Agent {
  private readonly expectedSha256: string;
  private readonly hostname: string;
  public verifiedPeerSha256: string | undefined;

  public constructor(expectedSha256: string, hostname: string) {
    super({ keepAlive: false });
    this.expectedSha256 = expectedSha256;
    this.hostname = hostname;
  }

  public override createConnection(
    options: https.RequestOptions,
    callback?: (err: Error | null, stream: Duplex) => void,
  ): Duplex | null | undefined {
    const host = (typeof options.host === 'string' && options.host.length > 0
      ? options.host
      : this.hostname
    ).replace(/^\[|\]$/g, '');
    const port = Number(options.port ?? 443);
    const servername = resolveSniServername(this.hostname);

    const tlsSocket = tls.connect({
      host,
      port,
      ...(servername ? { servername } : {}),
      minVersion: 'TLSv1.3',
      rejectUnauthorized: false,
    });

    if (!callback) {
      // Defensive fallback if invoked without callback: still enforce pin on secureConnect.
      tlsSocket.once('secureConnect', () => {
        const peerCert = tlsSocket.getPeerCertificate(false);
        const actualSha256 = extractLeafCertSha256(peerCert);
        const protocol = tlsSocket.getProtocol();
        if (protocol !== 'TLSv1.3') {
          tlsSocket.destroy(
            new OwnerTlsPinMismatchError(
              this.expectedSha256,
              actualSha256,
              `Owner Plane negotiated ${protocol ?? 'unknown'} instead of required TLSv1.3`,
            ),
          );
          return;
        }
        if (!actualSha256 || !timingSafeSha256Equal(actualSha256, this.expectedSha256)) {
          tlsSocket.destroy(new OwnerTlsPinMismatchError(this.expectedSha256, actualSha256));
          return;
        }
        this.verifiedPeerSha256 = actualSha256;
      });
      return tlsSocket;
    }

    let settled = false;
    const finish = (err: Error | null, socket?: tls.TLSSocket): void => {
      if (settled) {
        return;
      }
      settled = true;
      callback(err, (socket ?? tlsSocket) as Duplex);
    };

    tlsSocket.once('error', (err) => {
      finish(err);
    });

    tlsSocket.once('close', () => {
      if (!settled) {
        finish(new Error('TLS connection closed before handshake completed'));
      }
    });

    tlsSocket.once('secureConnect', () => {
      const peerCert = tlsSocket.getPeerCertificate(false);
      const actualSha256 = extractLeafCertSha256(peerCert);
      const protocol = tlsSocket.getProtocol();

      if (protocol !== 'TLSv1.3') {
        const err = new OwnerTlsPinMismatchError(
          this.expectedSha256,
          actualSha256,
          `Owner Plane negotiated ${protocol ?? 'unknown'} instead of required TLSv1.3`,
        );
        tlsSocket.destroy(err);
        finish(err);
        return;
      }

      if (!actualSha256 || !timingSafeSha256Equal(actualSha256, this.expectedSha256)) {
        const err = new OwnerTlsPinMismatchError(this.expectedSha256, actualSha256);
        tlsSocket.destroy(err);
        finish(err);
        return;
      }

      this.verifiedPeerSha256 = actualSha256;
      finish(null, tlsSocket);
    });

    // Return undefined so Node's ClientRequest waits for `callback(err, socket)` before
    // writing any HTTP request bytes (preventing Bearer token transmission on mismatch).
    return undefined;
  }
}

/**
 * Executes an authenticated HTTPS TLS 1.3 request against a Fish Owner Plane endpoint,
 * always sending `X-Fish-Protocol: 1` and `Authorization: Bearer <ownerToken>` with zero
 * browser-origin headers (`Origin` / `Sec-Fetch-Site`).
 */
export async function requestOwnerPlane(
  config: OwnerCliConfig,
  req: OwnerHttpRequestOptions,
): Promise<OwnerHttpResponse> {
  const fullUrl = new URL(req.path, `${config.url}/`);
  if (fullUrl.protocol !== 'https:') {
    throw new Error(`Owner Plane requests require https:// (got ${fullUrl.protocol})`);
  }

  const serializedBody = req.body !== undefined ? JSON.stringify(req.body) : undefined;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${config.token}`,
    'X-Fish-Protocol': String(OWNER_PROTOCOL_MAJOR),
    Accept: 'application/json',
  };
  if (serializedBody !== undefined) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = String(Buffer.byteLength(serializedBody, 'utf8'));
  }

  const hostname = fullUrl.hostname.replace(/^\[|\]$/g, '');
  const port = fullUrl.port ? Number(fullUrl.port) : 443;
  const timeoutMs = req.timeoutMs ?? DEFAULT_OWNER_REQUEST_TIMEOUT_MS;

  let pinnedAgent: PinnedLeafHttpsAgent | undefined;
  let requestOptions: https.RequestOptions;

  if (config.caCertPath) {
    const caPem = fs.readFileSync(config.caCertPath);
    const expectedPin = config.certSha256;
    const servername = resolveSniServername(fullUrl.hostname);

    requestOptions = {
      protocol: 'https:',
      hostname,
      port,
      path: `${fullUrl.pathname}${fullUrl.search}`,
      method: req.method,
      headers,
      agent: false,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: true,
      ca: caPem,
      ...(servername ? { servername } : {}),
      ...(expectedPin
        ? {
            checkServerIdentity: (host: string, cert: tls.PeerCertificate): Error | undefined => {
              const standardErr = tls.checkServerIdentity(host, cert);
              if (standardErr) {
                return standardErr;
              }
              const actualSha256 = extractLeafCertSha256(cert);
              if (!actualSha256 || !timingSafeSha256Equal(actualSha256, expectedPin)) {
                return new OwnerTlsPinMismatchError(expectedPin, actualSha256);
              }
              return undefined;
            },
          }
        : {}),
    };
  } else if (config.certSha256) {
    pinnedAgent = new PinnedLeafHttpsAgent(config.certSha256, fullUrl.hostname);
    requestOptions = {
      protocol: 'https:',
      hostname,
      port,
      path: `${fullUrl.pathname}${fullUrl.search}`,
      method: req.method,
      headers,
      agent: pinnedAgent,
    };
  } else {
    const servername = resolveSniServername(fullUrl.hostname);
    requestOptions = {
      protocol: 'https:',
      hostname,
      port,
      path: `${fullUrl.pathname}${fullUrl.search}`,
      method: req.method,
      headers,
      agent: false,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: true,
      ...(servername ? { servername } : {}),
    };
  }

  return await new Promise<OwnerHttpResponse>((resolve, reject) => {
    let settled = false;
    const done = (err: Error | null, res?: OwnerHttpResponse): void => {
      if (settled) {
        return;
      }
      settled = true;
      if (pinnedAgent) {
        pinnedAgent.destroy();
      }
      if (err) {
        reject(err);
      } else {
        resolve(res!);
      }
    };

    const clientReq = https.request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on('data', (chunk: Buffer | string) => {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
        totalBytes += buf.length;
        if (totalBytes > MAX_OWNER_RESPONSE_BYTES) {
          res.destroy();
          clientReq.destroy();
          done(new Error(`Owner Plane response exceeded ${MAX_OWNER_RESPONSE_BYTES} bytes`));
          return;
        }
        chunks.push(buf);
      });

      res.on('end', () => {
        const status = res.statusCode ?? 0;
        const rawBody = Buffer.concat(chunks).toString('utf8');
        let peerCertSha256 = pinnedAgent?.verifiedPeerSha256;
        if (!peerCertSha256 && res.socket && 'getPeerCertificate' in res.socket) {
          peerCertSha256 =
            extractLeafCertSha256((res.socket as tls.TLSSocket).getPeerCertificate(false)) ??
            undefined;
        }
        done(null, {
          status,
          ok: status >= 200 && status < 300,
          headers: res.headers,
          rawBody,
          ...(peerCertSha256 ? { peerCertSha256 } : {}),
        });
      });

      res.on('error', (err) => {
        done(err);
      });
    });

    clientReq.setTimeout(timeoutMs, () => {
      clientReq.destroy(new Error(`Owner Plane request timed out after ${timeoutMs}ms`));
    });

    clientReq.on('error', (err) => {
      done(err);
    });

    if (serializedBody !== undefined) {
      clientReq.write(serializedBody);
    }
    clientReq.end();
  });
}

/**
 * Lightweight Owner Plane HTTP client helper wrapping `requestOwnerPlane`.
 */
export class OwnerClient {
  private readonly config: OwnerCliConfig;
  private readonly requestImpl: OwnerRequestFn;

  public constructor(config: OwnerCliConfig, requestImpl: OwnerRequestFn = requestOwnerPlane) {
    this.config = config;
    this.requestImpl = requestImpl;
  }

  public async listTabs(sessionId: SessionId): Promise<OwnerTabListResponse> {
    const res = await this.requestImpl(this.config, {
      method: 'GET',
      path: `/api/v1/owner/sessions/${encodeURIComponent(sessionId)}/tabs`,
    });
    const payload = res.rawBody.length > 0 ? (JSON.parse(res.rawBody) as unknown) : {};
    if (!res.ok) {
      const errObj =
        typeof payload === 'object' && payload !== null && 'error' in payload
          ? (payload as { error?: { message?: string } }).error
          : undefined;
      throw new Error(errObj?.message ?? `Owner Plane request failed with HTTP ${res.status}`);
    }
    return payload as OwnerTabListResponse;
  }
}
