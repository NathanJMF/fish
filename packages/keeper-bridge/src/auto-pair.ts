import net from 'node:net';
import {
  resolveDefaultBrokerPipePath,
  type PipePathResolveOptions,
} from './consumer-client.js';

export const DEFAULT_AUTO_PAIR_CONSUMER_ID = 'fish';
export const KEEPER_CONSUMER_ID_ENV_VAR = 'FISH_KEEPER_CONSUMER_ID';
export const DEFAULT_AUTO_PAIR_TIMEOUT_MS = 2_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MiB (matches Keeper RESPONSE_LIMIT)

/**
 * Resolves the default Keeper consumer ID (`FISH_KEEPER_CONSUMER_ID` env override,
 * falling back to `'fish'`). Set `FISH_KEEPER_CONSUMER_ID=fishtank` as a rollback toggle
 * during cutover if needed.
 */
export function resolveDefaultKeeperConsumerId(
  env: NodeJS.ProcessEnv = process.env,
): string {
  const override = env[KEEPER_CONSUMER_ID_ENV_VAR]?.trim();
  if (override && override.length > 0) {
    return override;
  }
  return DEFAULT_AUTO_PAIR_CONSUMER_ID;
}

export interface KeeperAutoPairOptions {
  /** Consumer ID to pair with Keeper (default: `FISH_KEEPER_CONSUMER_ID` or `'fish'`). */
  consumerId?: string;
  /** Executable path to pin in Keeper (default: `process.execPath`). */
  exePath?: string;
  /** Override Keeper Broker Pipe / Unix socket path (useful for testing). */
  brokerPipePath?: string;
  /** Windows Owner SID override for `\\.\pipe\keeper-broker-<SID>`. */
  ownerSid?: string;
  /** Pipe path resolution options (mainly for unit testing). */
  pipeResolveOptions?: PipePathResolveOptions;
  /** Request timeout in milliseconds (default: 2000ms so startup never blocks). */
  timeoutMs?: number;
  /** Maximum NDJSON response bytes accepted from broker pipe (default: 1 MiB). */
  maxResponseBytes?: number;
}

export interface KeeperAutoPairSuccess {
  ok: true;
  consumerId: string;
  /**
   * Ephemeral RAM-only consumer secret returned by Keeper `next_pair_consumer`.
   * Callers MUST store this only in RAM (e.g. `KeeperConsumerClient.setCredentials`)
   * and NEVER write it to disk or logs.
   */
  consumerSecret: string;
  scope: string;
  consumerPipe?: string;
  allowedExePath?: string;
  createdAt?: number;
}

export interface KeeperAutoPairFailure {
  ok: false;
  code: string;
  reason: string;
}

export type KeeperAutoPairResult = KeeperAutoPairSuccess | KeeperAutoPairFailure;

interface NdjsonReadOutcome {
  ok: true;
  line: Buffer;
}

interface NdjsonReadFailure {
  ok: false;
  code: string;
  reason: string;
}

/**
 * Attempts direct, RAM-only autonomous consumer self-pairing against a local Keeper v0.3.2+
 * broker over its local IPC pipe/socket (`next_pair_consumer`) without spawning any shell or CLI.
 *
 * Security & resilience invariants:
 * - Zero secrets are logged or written to disk.
 * - Serialized request buffers and inbound socket chunks are zeroized in `finally`.
 * - Never throws on expected denials (`paused`, `declined`), missing pipe (`ENOENT`/`ECONNREFUSED`),
 *   timeouts, or protocol errors — always returns a structured `{ ok: false, code, reason }` result.
 */
export async function tryAutoPairWithKeeper(
  options?: KeeperAutoPairOptions,
): Promise<KeeperAutoPairResult> {
  const resolvedDefaultConsumerId = resolveDefaultKeeperConsumerId(
    options?.pipeResolveOptions?.env ?? process.env,
  );
  const consumerId = (options?.consumerId ?? resolvedDefaultConsumerId).trim();
  if (consumerId.length === 0 || consumerId.length > 128 || consumerId.includes('\0')) {
    return {
      ok: false,
      code: 'invalid_request',
      reason: 'consumerId must be 1..128 characters with no NUL bytes',
    };
  }

  const exePath = (options?.exePath ?? process.execPath).trim();
  if (exePath.length === 0 || exePath.length > 1024 || exePath.includes('\0')) {
    return {
      ok: false,
      code: 'invalid_request',
      reason: 'exePath must be 1..1024 characters with no NUL bytes',
    };
  }

  const timeoutMs =
    typeof options?.timeoutMs === 'number' &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_AUTO_PAIR_TIMEOUT_MS;

  const maxResponseBytes =
    typeof options?.maxResponseBytes === 'number' &&
    Number.isFinite(options.maxResponseBytes) &&
    options.maxResponseBytes > 0
      ? Math.floor(options.maxResponseBytes)
      : DEFAULT_MAX_RESPONSE_BYTES;

  let pipePath: string;
  try {
    pipePath =
      options?.brokerPipePath?.trim() ||
      resolveDefaultBrokerPipePath({
        ...options?.pipeResolveOptions,
        ownerSid: options?.ownerSid ?? options?.pipeResolveOptions?.ownerSid,
      });
  } catch (err) {
    return {
      ok: false,
      code: 'pipe_unreachable',
      reason: err instanceof Error ? err.message : 'Unable to resolve Keeper broker pipe path',
    };
  }

  const wirePayload = {
    version: 1,
    operation: 'next_pair_consumer',
    consumer_id: consumerId,
    allowed_exe_path: exePath,
  };

  const requestBuffer = Buffer.from(`${JSON.stringify(wirePayload)}\n`, 'utf8');
  const chunks: Buffer[] = [];
  let joined: Buffer | null = null;

  try {
    const readResult = await new Promise<NdjsonReadOutcome | NdjsonReadFailure>((resolve) => {
      let settled = false;
      let totalBytes = 0;
      let socket: net.Socket | null = null;
      let timer: ReturnType<typeof setTimeout> | null = null;

      const finish = (outcome: NdjsonReadOutcome | NdjsonReadFailure): void => {
        if (settled) return;
        settled = true;
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (socket) {
          socket.destroy();
        }
        resolve(outcome);
      };

      try {
        socket = net.createConnection({ path: pipePath });
      } catch (err) {
        const errno = err as NodeJS.ErrnoException;
        finish({
          ok: false,
          code: errno.code ?? 'pipe_unreachable',
          reason: `Keeper broker pipe unavailable (${errno.code ?? 'connect_failed'})`,
        });
        return;
      }

      timer = setTimeout(() => {
        finish({
          ok: false,
          code: 'timeout',
          reason: `Keeper broker auto-pair timed out after ${timeoutMs}ms`,
        });
      }, timeoutMs);

      socket.once('connect', () => {
        if (!socket || settled) return;
        socket.write(requestBuffer, (writeErr) => {
          if (writeErr) {
            const errno = writeErr as NodeJS.ErrnoException;
            finish({
              ok: false,
              code: errno.code ?? 'pipe_unreachable',
              reason: `Failed writing to Keeper broker pipe (${errno.code ?? 'write_error'})`,
            });
          }
        });
      });

      socket.on('data', (chunk: Buffer | string) => {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
        totalBytes += buf.byteLength;
        if (totalBytes > maxResponseBytes) {
          chunks.push(buf);
          finish({
            ok: false,
            code: 'protocol_error',
            reason: 'Keeper broker response exceeded maximum allowed size',
          });
          return;
        }

        const nlIndex = buf.indexOf(0x0a);
        if (nlIndex !== -1) {
          const sliceBeforeNl = Buffer.from(buf.subarray(0, nlIndex));
          chunks.push(buf);
          const prefixChunks = chunks.slice(0, -1);
          const line = Buffer.concat([...prefixChunks, sliceBeforeNl]);
          sliceBeforeNl.fill(0);
          finish({ ok: true, line });
          return;
        }

        chunks.push(buf);
      });

      socket.once('end', () => {
        if (settled) return;
        if (chunks.length === 0) {
          finish({
            ok: false,
            code: 'protocol_error',
            reason: 'Keeper broker closed connection without sending a response',
          });
          return;
        }
        finish({ ok: true, line: Buffer.concat(chunks) });
      });

      socket.once('error', (err: NodeJS.ErrnoException) => {
        finish({
          ok: false,
          code: err.code ?? 'pipe_unreachable',
          reason: `Keeper broker pipe unavailable (${err.code ?? 'unknown'})`,
        });
      });
    });

    if (!readResult.ok) {
      return readResult;
    }

    joined = readResult.line;
    const text = joined.toString('utf8').trim();
    if (text.length === 0) {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Empty response from Keeper broker pipe',
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Keeper broker returned non-JSON NDJSON line',
      };
    }

    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Keeper broker returned non-object JSON payload',
      };
    }

    const rec = parsed as Record<string, unknown>;

    // Standard Keeper ProtocolError envelope: {"error": "paused" | "declined" | ..., "detail"?: "..."}
    if (typeof rec.error === 'string' && rec.error.trim().length > 0) {
      const code = rec.error.trim();
      const detail =
        typeof rec.detail === 'string' && rec.detail.trim().length > 0
          ? rec.detail.trim()
          : typeof rec.message === 'string' && rec.message.trim().length > 0
            ? rec.message.trim()
            : `Keeper broker returned "${code}"`;
      return {
        ok: false,
        code,
        reason: detail,
      };
    }

    // Defensive handling for {"ok": false, "error_code": ..., "message": ...}
    if (rec.ok === false) {
      const code =
        typeof rec.error_code === 'string' && rec.error_code.trim().length > 0
          ? rec.error_code.trim()
          : 'broker_error';
      const detail =
        typeof rec.message === 'string' && rec.message.trim().length > 0
          ? rec.message.trim()
          : typeof rec.detail === 'string' && rec.detail.trim().length > 0
            ? rec.detail.trim()
            : `Keeper broker returned "${code}"`;
      return {
        ok: false,
        code,
        reason: detail,
      };
    }

    const returnedId = typeof rec.consumer_id === 'string' ? rec.consumer_id.trim() : '';
    const returnedSecret = typeof rec.consumer_secret === 'string' ? rec.consumer_secret : '';

    if (returnedId.length === 0 || returnedId.length > 128 || returnedId.includes('\0')) {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Keeper broker response missing valid consumer_id',
      };
    }

    if (returnedId !== consumerId) {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Keeper broker response consumer_id did not match requested consumer_id',
      };
    }

    if (returnedSecret.length < 8) {
      return {
        ok: false,
        code: 'protocol_error',
        reason: 'Keeper broker response missing valid consumer_secret',
      };
    }

    const scope =
      typeof rec.scope === 'string' && rec.scope.trim().length > 0
        ? rec.scope.trim()
        : 'autonomous_only';

    const result: KeeperAutoPairSuccess = {
      ok: true,
      consumerId: returnedId,
      consumerSecret: returnedSecret,
      scope,
    };

    if (typeof rec.consumer_pipe === 'string' && rec.consumer_pipe.trim().length > 0) {
      result.consumerPipe = rec.consumer_pipe.trim();
    }
    if (typeof rec.allowed_exe_path === 'string' && rec.allowed_exe_path.trim().length > 0) {
      result.allowedExePath = rec.allowed_exe_path.trim();
    }
    if (typeof rec.created_at === 'number' && Number.isFinite(rec.created_at)) {
      result.createdAt = rec.created_at;
    }

    return result;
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
