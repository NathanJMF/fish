import { execFileSync } from 'node:child_process';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  ConsumerRedeemRequestSchema,
  ConsumerRedeemResponseSchema,
  HttpOriginSchema,
  SecretRefTokenSchema,
  type ConsumerPairStatus,
  type ConsumerPipeTransport,
  type ConsumerRedeemErrorCode,
  type ConsumerRedeemRequest,
  type ConsumerRedeemResponse,
  type HttpOrigin,
  type SecretField,
  type SecretRefToken,
} from '@fish/protocol';

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
const MAX_STATUS_ERROR_CHARS = 240;

const SENSITIVE_TOKEN_PATTERNS: readonly RegExp[] = [
  /\bkpref_[0-9a-fA-F]+\b/g,
  /\bftk_[0-9a-fA-F]+\b/g,
  /\bfown_[0-9a-fA-F]+\b/g,
  /\bkcs_[A-Za-z0-9_-]+\b/g,
  /\bkpsec_[A-Za-z0-9_-]+\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /(?:["'])?\b(consumer_secret|consumerSecret|secret_ref|secretRef|value_b64|value_base64|authorization|password|token)\b(?:["'])?\s*([:=])\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}]+)/gi,
  /(?<![A-Za-z0-9/_\\.-])(?:[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9/_\\.-])/g,
];

/**
 * Scrubs Keeper status / transport error messages so opaque secretRefs, consumer secrets,
 * bearer tokens, and raw credential material can never leak into `keeperStatus.errorMessage`
 * or tool error responses.
 */
export function scrubKeeperStatusMessage(
  raw: string,
  activeSecret?: Buffer | string | null | ReadonlyArray<Buffer | string | null | undefined>,
): string {
  let cleaned = typeof raw === 'string' ? raw : String(raw ?? '');

  const secrets = Array.isArray(activeSecret) ? activeSecret : [activeSecret];
  for (const secretItem of secrets) {
    if (!secretItem) continue;
    const secretText =
      typeof secretItem === 'string' ? secretItem : secretItem.toString('utf8');
    if (secretText.length >= 4) {
      cleaned = cleaned.split(secretText).join('[REDACTED]');
    }
  }

  for (const pattern of SENSITIVE_TOKEN_PATTERNS) {
    cleaned = cleaned.replace(pattern, (...args: unknown[]) => {
      const full = String(args[0] ?? '');
      if (/^Bearer\s+/i.test(full)) {
        return 'Bearer [REDACTED]';
      }
      if (typeof args[1] === 'string' && typeof args[2] === 'string') {
        return `${args[1]}${args[2]}[REDACTED]`;
      }
      return '[REDACTED]';
    });
  }

  cleaned = cleaned.replace(/[\u0000-\u001F\u007F]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length === 0) {
    return 'Keeper operation failed';
  }
  if (cleaned.length > MAX_STATUS_ERROR_CHARS) {
    return `${cleaned.slice(0, MAX_STATUS_ERROR_CHARS - 3)}...`;
  }
  return cleaned;
}

export type KeeperConsumerErrorCode =
  | ConsumerRedeemErrorCode
  | 'unpaired'
  | 'pipe_unreachable'
  | 'protocol_error'
  | 'timeout';

export class KeeperConsumerError extends Error {
  public readonly code: KeeperConsumerErrorCode;
  public readonly toolErrorCode = 'keeper_error' as const;

  constructor(code: KeeperConsumerErrorCode, message: string) {
    super(message);
    this.name = 'KeeperConsumerError';
    this.code = code;
  }
}

export interface RedeemedSecret {
  origin: HttpOrigin;
  vaultId: string;
  entryId: string;
  field: SecretField;
  fieldName?: string;
  /**
   * Decoded secret bytes in RAM. Callers MUST overwrite with `value.fill(0)` inside `finally`.
   */
  value: Buffer;
}

export interface SecretRedeemer {
  redeem(params: { origin: HttpOrigin; secretRef: SecretRefToken }): Promise<RedeemedSecret>;
}

export interface KeeperConsumerClientOptions {
  /** Override Consumer Pipe path (useful for testing with a local named pipe / Unix socket). */
  pipePath?: string;
  /** Windows Owner SID override for `\\.\pipe\keeper-consumer-<SID>`. */
  ownerSid?: string;
  /** Optional initial credentials stored ephemerally in RAM Buffers. */
  consumerId?: string;
  consumerSecret?: string | Uint8Array;
  /** Per-request pipe timeout in milliseconds (default 10000). */
  timeoutMs?: number;
  /** Maximum NDJSON response bytes accepted from pipe (default 1 MiB). */
  maxResponseBytes?: number;
}

export interface PipePathResolveOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  ownerSid?: string;
}

let cachedWindowsSid: string | null = null;

export function resolveWindowsOwnerSid(env: NodeJS.ProcessEnv = process.env): string {
  const envSid = env.KEEPER_OWNER_SID?.trim();
  if (envSid && /^S-\d-\d+(?:-\d+)+$/.test(envSid)) {
    return envSid;
  }
  if (cachedWindowsSid) {
    return cachedWindowsSid;
  }
  try {
    const out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
      encoding: 'utf8',
      timeout: 3000,
      windowsHide: true,
    }).trim();
    const match = out.match(/S-\d-\d+(?:-\d+)+/);
    if (match?.[0]) {
      cachedWindowsSid = match[0];
      return cachedWindowsSid;
    }
  } catch {
    // Fall through to deterministic fallback error
  }
  throw new KeeperConsumerError(
    'pipe_unreachable',
    'Unable to resolve current Windows owner SID for Keeper Pipe',
  );
}

/**
 * Resolves Keeper v0.3.1's default owner-only Consumer Pipe path:
 * - Windows: `\\.\pipe\keeper-consumer-<SID>`
 * - Linux/Unix: `$XDG_RUNTIME_DIR/keeper/consumer.sock`
 */
export function resolveDefaultConsumerPipePath(options?: PipePathResolveOptions): string {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;

  const envOverride = env.KEEPER_CONSUMER_PIPE?.trim();
  if (envOverride && envOverride.length > 0) {
    return envOverride;
  }

  if (platform === 'win32') {
    const sid = options?.ownerSid?.trim() || resolveWindowsOwnerSid(env);
    return `\\\\.\\pipe\\keeper-consumer-${sid}`;
  }

  const xdgRuntimeDir = env.XDG_RUNTIME_DIR?.trim();
  if (xdgRuntimeDir && path.posix.isAbsolute(xdgRuntimeDir)) {
    return path.posix.join(xdgRuntimeDir, 'keeper', 'consumer.sock');
  }

  const uid = typeof process.getuid === 'function' ? String(process.getuid()) : 'user';
  return path.posix.join(os.tmpdir(), `keeper-${uid}`, 'consumer.sock');
}

/**
 * Resolves Keeper's default owner-only Broker Pipe path:
 * - Override: `KEEPER_BROKER_PIPE` environment variable (if non-empty)
 * - Windows: `\\.\pipe\keeper-broker-<SID>`
 * - Linux/Unix: `$XDG_RUNTIME_DIR/keeper/broker.sock` (falling back to `/run/user/<uid>/keeper/broker.sock`)
 */
export function resolveDefaultBrokerPipePath(options?: PipePathResolveOptions): string {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;

  const envOverride = env.KEEPER_BROKER_PIPE?.trim();
  if (envOverride && envOverride.length > 0) {
    return envOverride;
  }

  if (platform === 'win32') {
    const sid = options?.ownerSid?.trim() || resolveWindowsOwnerSid(env);
    return `\\\\.\\pipe\\keeper-broker-${sid}`;
  }

  const xdgRuntimeDir = env.XDG_RUNTIME_DIR?.trim();
  if (xdgRuntimeDir && path.posix.isAbsolute(xdgRuntimeDir)) {
    return path.posix.join(xdgRuntimeDir, 'keeper', 'broker.sock');
  }

  if (typeof process.getuid === 'function') {
    return path.posix.join('/run/user', String(process.getuid()), 'keeper', 'broker.sock');
  }

  return path.posix.join(os.tmpdir(), 'keeper-user', 'broker.sock');
}

function normalizeWireResponse(raw: unknown): unknown {
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    // Support both `@fish/protocol`'s `value_b64` and `value_base64` wire field names
    if (rec.ok === true && rec.value_b64 === undefined && typeof rec.value_base64 === 'string') {
      return {
        ...rec,
        value_b64: rec.value_base64,
      };
    }
  }
  return raw;
}

function decodeBase64StrictToBuffer(b64: string): Buffer {
  return Buffer.from(b64, 'base64');
}

/**
 * Keeper v0.3.1 Consumer Pipe client implementing `@fish/protocol`'s `ConsumerPipeTransport`.
 *
 * Security invariants:
 * - Holds `consumer_id` and `consumer_secret` ephemerally in RAM `Buffer`s only (never written plaintext to disk).
 * - Zeroizes credentials on `clearCredentials()` and process exit.
 * - Zeroizes serialized NDJSON request buffers and inbound socket chunk buffers in `finally`.
 * - Enforces strict `ConsumerRedeemResponseSchema` and origin/consumer_id binding.
 */
export class KeeperConsumerClient implements ConsumerPipeTransport, SecretRedeemer {
  private readonly overridePipePath?: string;
  private readonly ownerSid?: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;

  private consumerIdBuf: Buffer | null = null;
  private consumerSecretBuf: Buffer | null = null;
  private lastCheckedAt: string | null = null;
  private keeperVersion: string | null = null;
  private lastError: string | null = null;
  private exitHandlerRegistered = false;

  private readonly onProcessExit = (): void => {
    this.zeroizeCredentialBuffers();
  };

  constructor(options: KeeperConsumerClientOptions = {}) {
    this.overridePipePath = options.pipePath;
    this.ownerSid = options.ownerSid;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;

    if (options.consumerId !== undefined && options.consumerSecret !== undefined) {
      this.setCredentials(options.consumerId, options.consumerSecret);
    }
  }

  public getPipePath(): string {
    if (this.overridePipePath) {
      return this.overridePipePath;
    }
    return resolveDefaultConsumerPipePath({ ownerSid: this.ownerSid });
  }

  public setCredentials(
    consumerId: string,
    consumerSecret: string | Uint8Array,
    options?: { checkedAt?: string },
  ): void {
    const trimmedId = consumerId.trim();
    if (trimmedId.length === 0 || trimmedId.length > 128 || trimmedId.includes('\0')) {
      throw new KeeperConsumerError(
        'invalid_request',
        'consumer_id must be 1..128 characters with no NUL bytes',
      );
    }

    const secretCopy =
      typeof consumerSecret === 'string'
        ? Buffer.from(consumerSecret, 'utf8')
        : Buffer.from(consumerSecret);

    if (secretCopy.byteLength < 8) {
      secretCopy.fill(0);
      throw new KeeperConsumerError(
        'invalid_request',
        'consumer_secret must be at least 8 bytes',
      );
    }

    this.zeroizeCredentialBuffers();
    this.consumerIdBuf = Buffer.from(trimmedId, 'utf8');
    this.consumerSecretBuf = secretCopy;
    this.lastCheckedAt = options?.checkedAt ?? new Date().toISOString();
    this.lastError = null;

    if (!this.exitHandlerRegistered) {
      process.once('exit', this.onProcessExit);
      this.exitHandlerRegistered = true;
    }
  }

  public recordAutoPairFailure(errorMessage: string, checkedAt?: string): void {
    this.lastCheckedAt = checkedAt ?? new Date().toISOString();
    this.lastError = scrubKeeperStatusMessage(errorMessage, this.consumerSecretBuf);
  }

  public hasCredentials(): boolean {
    return this.consumerIdBuf !== null && this.consumerSecretBuf !== null;
  }

  public getConsumerId(): string | null {
    return this.consumerIdBuf ? this.consumerIdBuf.toString('utf8') : null;
  }

  public clearCredentials(): void {
    this.zeroizeCredentialBuffers();
    this.lastError = null;
    if (this.exitHandlerRegistered) {
      process.off('exit', this.onProcessExit);
      this.exitHandlerRegistered = false;
    }
  }

  public dispose(): void {
    this.clearCredentials();
  }

  public getPairStatus(): ConsumerPairStatus {
    let pipePath: string | null = null;
    try {
      pipePath = this.getPipePath();
    } catch {
      pipePath = null;
    }

    const state = this.hasCredentials() ? 'paired_ram' : 'unpaired';
    return {
      state,
      consumerId: this.getConsumerId(),
      pipePath,
      keychainStorage: 'ram_only',
      keeperVersion: this.keeperVersion,
      lastCheckedAt: this.lastCheckedAt,
      errorMessage: this.lastError,
    };
  }

  /**
   * Implements `ConsumerPipeTransport.redeemSecretRef`.
   */
  public async redeemSecretRef(request: ConsumerRedeemRequest): Promise<ConsumerRedeemResponse> {
    const parsedRequest = ConsumerRedeemRequestSchema.safeParse(request);
    if (!parsedRequest.success) {
      return {
        ok: false,
        error_code: 'invalid_request',
        message: 'Invalid consumer_redeem_secret_ref request payload',
      };
    }

    const req = parsedRequest.data;
    const wirePayload = {
      version: 1,
      op: 'consumer_redeem_secret_ref',
      operation: 'consumer_redeem_secret_ref',
      consumer_id: req.consumer_id,
      consumer_secret: req.consumer_secret,
      origin: req.origin,
      secret_ref: req.secret_ref,
    };

    let rawResponse: unknown;
    try {
      rawResponse = await this.sendNdjsonRequest(wirePayload);
    } catch (err) {
      this.lastCheckedAt = new Date().toISOString();
      const scrubbed = scrubKeeperStatusMessage(
        err instanceof Error ? err.message : 'Keeper Consumer Pipe request failed',
        [req.consumer_secret, req.secret_ref, this.consumerSecretBuf],
      );
      this.lastError = scrubbed;
      throw new KeeperConsumerError(
        err instanceof KeeperConsumerError ? err.code : 'pipe_unreachable',
        scrubbed,
      );
    }
    this.lastCheckedAt = new Date().toISOString();

    const normalized = normalizeWireResponse(rawResponse);
    const validated = ConsumerRedeemResponseSchema.safeParse(normalized);
    if (!validated.success) {
      this.lastError = 'Keeper Consumer Pipe returned malformed response schema';
      throw new KeeperConsumerError(
        'protocol_error',
        'Keeper Consumer Pipe returned invalid ConsumerRedeemResponse payload',
      );
    }

    const response = validated.data;
    if (response.ok) {
      // Fail-closed binding verification
      if (response.origin !== req.origin || response.consumer_id !== req.consumer_id) {
        this.lastError = 'Redeemed secret origin or consumer_id mismatch';
        return {
          ok: false,
          error_code: 'scope_mismatch',
          message: 'Keeper response origin or consumer_id did not match requested scope',
        };
      }
      this.lastError = null;
    } else {
      const scrubbedMessage = scrubKeeperStatusMessage(response.message, [
        req.consumer_secret,
        req.secret_ref,
        this.consumerSecretBuf,
      ]);
      this.lastError = scrubbedMessage;
      return {
        ...response,
        message: scrubbedMessage,
      };
    }

    return response;
  }

  /**
   * High-level redemption using RAM-held consumer credentials, decoding `value_b64` / `value_base64`
   * directly into a caller-owned `Buffer` and zeroizing all intermediate buffers in `finally`.
   */
  public async redeem(params: {
    origin: HttpOrigin;
    secretRef: SecretRefToken;
  }): Promise<RedeemedSecret> {
    if (!this.consumerIdBuf || !this.consumerSecretBuf) {
      throw new KeeperConsumerError(
        'unpaired',
        'KeeperConsumerClient is not paired with consumer credentials',
      );
    }

    const originCheck = HttpOriginSchema.safeParse(params.origin);
    if (!originCheck.success) {
      throw new KeeperConsumerError('invalid_request', 'Invalid canonical http(s) origin');
    }
    const secretRefCheck = SecretRefTokenSchema.safeParse(params.secretRef);
    if (!secretRefCheck.success) {
      throw new KeeperConsumerError('invalid_request', 'Invalid opaque Keeper secret_ref token');
    }

    const response = await this.redeemSecretRef({
      op: 'consumer_redeem_secret_ref',
      consumer_id: this.consumerIdBuf.toString('utf8'),
      consumer_secret: this.consumerSecretBuf.toString('utf8'),
      origin: originCheck.data,
      secret_ref: secretRefCheck.data,
    });

    if (!response.ok) {
      throw new KeeperConsumerError(
        response.error_code,
        scrubKeeperStatusMessage(response.message, this.consumerSecretBuf),
      );
    }

    const valueBuf = decodeBase64StrictToBuffer(response.value_b64);
    const redeemed: RedeemedSecret = {
      origin: response.origin,
      vaultId: response.vault_id,
      entryId: response.entry_id,
      field: response.field,
      value: valueBuf,
    };
    if (response.field_name !== undefined) {
      redeemed.fieldName = response.field_name;
    }
    return redeemed;
  }

  public async ping(): Promise<{ ok: boolean; keeperVersion?: string }> {
    try {
      const raw = await this.sendNdjsonRequest({
        version: 1,
        op: 'consumer_ping',
        operation: 'consumer_ping',
      });
      this.lastCheckedAt = new Date().toISOString();
      if (raw !== null && typeof raw === 'object' && (raw as Record<string, unknown>).ok === true) {
        const version = (raw as Record<string, unknown>).keeper_version;
        const keeperVersion = typeof version === 'string' ? version : undefined;
        if (keeperVersion) {
          this.keeperVersion = keeperVersion;
        }
        this.lastError = null;
        return keeperVersion ? { ok: true, keeperVersion } : { ok: true };
      }
      return { ok: false };
    } catch (err) {
      this.lastCheckedAt = new Date().toISOString();
      this.lastError = scrubKeeperStatusMessage(
        err instanceof Error ? err.message : 'Ping failed',
        this.consumerSecretBuf,
      );
      return { ok: false };
    }
  }

  public toJSON(): Record<string, unknown> {
    return {
      paired: this.hasCredentials(),
      consumerId: this.getConsumerId(),
      keeperVersion: this.keeperVersion,
    };
  }

  public [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `KeeperConsumerClient(paired=${this.hasCredentials()}, consumerId=${this.getConsumerId() ?? 'null'})`;
  }

  private zeroizeCredentialBuffers(): void {
    if (this.consumerIdBuf) {
      this.consumerIdBuf.fill(0);
      this.consumerIdBuf = null;
    }
    if (this.consumerSecretBuf) {
      this.consumerSecretBuf.fill(0);
      this.consumerSecretBuf = null;
    }
  }

  private async sendNdjsonRequest(payload: Record<string, unknown>): Promise<unknown> {
    const pipePath = this.getPipePath();
    const requestBuffer = Buffer.from(`${JSON.stringify(payload)}\n`, 'utf8');
    const chunks: Buffer[] = [];
    let joined: Buffer | null = null;

    try {
      const rawLine = await new Promise<Buffer>((resolve, reject) => {
        let settled = false;
        let totalBytes = 0;

        const finishResolve = (buf: Buffer): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.destroy();
          resolve(buf);
        };

        const finishReject = (err: Error): void => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.destroy();
          reject(err);
        };

        const socket = net.createConnection({ path: pipePath });

        const timer = setTimeout(() => {
          finishReject(
            new KeeperConsumerError(
              'timeout',
              `Keeper Consumer Pipe request timed out after ${this.timeoutMs}ms`,
            ),
          );
        }, this.timeoutMs);

        socket.once('connect', () => {
          socket.write(requestBuffer, (writeErr) => {
            if (writeErr) {
              finishReject(
                new KeeperConsumerError(
                  'pipe_unreachable',
                  `Failed writing to Keeper Consumer Pipe: ${writeErr.message}`,
                ),
              );
            }
          });
        });

        socket.on('data', (chunk: Buffer | string) => {
          const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
          totalBytes += buf.byteLength;
          if (totalBytes > this.maxResponseBytes) {
            chunks.push(buf);
            finishReject(
              new KeeperConsumerError(
                'protocol_error',
                'Keeper Consumer Pipe response exceeded maximum allowed size',
              ),
            );
            return;
          }

          const nlIndex = buf.indexOf(0x0a);
          if (nlIndex !== -1) {
            const sliceBeforeNl = Buffer.from(buf.subarray(0, nlIndex));
            chunks.push(buf);
            const prefixChunks = chunks.slice(0, -1);
            const result = Buffer.concat([...prefixChunks, sliceBeforeNl]);
            sliceBeforeNl.fill(0);
            finishResolve(result);
            return;
          }

          chunks.push(buf);
        });

        socket.once('end', () => {
          if (settled) return;
          if (chunks.length === 0) {
            finishReject(
              new KeeperConsumerError(
                'protocol_error',
                'Keeper Consumer Pipe closed connection without sending a response',
              ),
            );
            return;
          }
          finishResolve(Buffer.concat(chunks));
        });

        socket.once('error', (err: NodeJS.ErrnoException) => {
          finishReject(
            new KeeperConsumerError(
              'pipe_unreachable',
              `Keeper Consumer Pipe connection error (${err.code ?? 'unknown'}): ${err.message}`,
            ),
          );
        });
      });

      joined = rawLine;
      const text = joined.toString('utf8').trim();
      if (text.length === 0) {
        throw new KeeperConsumerError('protocol_error', 'Empty response from Keeper Consumer Pipe');
      }

      try {
        return JSON.parse(text) as unknown;
      } catch {
        throw new KeeperConsumerError(
          'protocol_error',
          'Keeper Consumer Pipe returned non-JSON NDJSON line',
        );
      }
    } finally {
      requestBuffer.fill(0);
      for (const chunk of chunks) {
        chunk.fill(0);
      }
      chunks.length = 0;
      if (joined) {
        joined.fill(0);
        joined = null;
      }
    }
  }
}

/**
 * Adapts any `ConsumerPipeTransport` + credentials into a `SecretRedeemer` for testing or DI.
 */
export function createSecretRedeemerFromTransport(
  transport: ConsumerPipeTransport,
  credentials: { consumerId: string; consumerSecret: string | Uint8Array },
): SecretRedeemer & { zeroize(): void } {
  let idBuf: Buffer | null = Buffer.from(credentials.consumerId.trim(), 'utf8');
  let secretBuf: Buffer | null =
    typeof credentials.consumerSecret === 'string'
      ? Buffer.from(credentials.consumerSecret, 'utf8')
      : Buffer.from(credentials.consumerSecret);

  return {
    async redeem(params: { origin: HttpOrigin; secretRef: SecretRefToken }): Promise<RedeemedSecret> {
      if (!idBuf || !secretBuf) {
        throw new KeeperConsumerError('unpaired', 'Transport redeemer credentials were zeroized');
      }
      const response = await transport.redeemSecretRef({
        op: 'consumer_redeem_secret_ref',
        consumer_id: idBuf.toString('utf8'),
        consumer_secret: secretBuf.toString('utf8'),
        origin: params.origin,
        secret_ref: params.secretRef,
      });
      if (!response.ok) {
        throw new KeeperConsumerError(
          response.error_code,
          scrubKeeperStatusMessage(response.message, [secretBuf, params.secretRef]),
        );
      }
      if (response.origin !== params.origin) {
        throw new KeeperConsumerError(
          'scope_mismatch',
          'Keeper response origin did not match requested origin',
        );
      }
      const redeemed: RedeemedSecret = {
        origin: response.origin,
        vaultId: response.vault_id,
        entryId: response.entry_id,
        field: response.field,
        value: decodeBase64StrictToBuffer(response.value_b64),
      };
      if (response.field_name !== undefined) {
        redeemed.fieldName = response.field_name;
      }
      return redeemed;
    },
    zeroize(): void {
      if (idBuf) {
        idBuf.fill(0);
        idBuf = null;
      }
      if (secretBuf) {
        secretBuf.fill(0);
        secretBuf = null;
      }
    },
  };
}
