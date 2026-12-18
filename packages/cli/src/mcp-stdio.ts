import readline from 'node:readline';
import type { Readable, Writable } from 'node:stream';

export interface McpStdioBridgeOptions {
  url: string;
  token: string;
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  fetchImpl?: typeof fetch;
}

function writeLine(stream: Writable, payload: unknown): void {
  stream.write(`${JSON.stringify(payload)}\n`);
}

function extractRpcId(parsed: unknown): string | number | null | undefined {
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return undefined;
  }
  const id = (parsed as Record<string, unknown>).id;
  if (typeof id === 'string' || typeof id === 'number' || id === null) {
    return id;
  }
  return undefined;
}

/**
 * Thin Node `stdio` JSON-RPC bridge (`fish mcp`):
 * reads newline-delimited JSON-RPC messages from `stdin`, forwards each to
 * Fish Agent Plane `POST /mcp` with `Authorization: Bearer <token>`,
 * and writes JSON-RPC responses back to `stdout`.
 */
export async function runMcpStdioBridge(options: McpStdioBridgeOptions): Promise<void> {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const endpoint = `${options.url.replace(/\/+$/, '')}/mcp`;

  const rl = readline.createInterface({
    input: stdin,
    crlfDelay: Infinity,
  });

  // Chain line processing sequentially so responses match request order and drain cleanly on EOF.
  let queue: Promise<void> = Promise.resolve();

  const processLine = async (rawLine: string): Promise<void> => {
    const line = rawLine.trim();
    if (line.length === 0) {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (err) {
      writeLine(stdout, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${err instanceof Error ? err.message : String(err)}`,
        },
      });
      return;
    }

    const rpcId = extractRpcId(parsed);

    try {
      const response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${options.token}`,
        },
        body: JSON.stringify(parsed),
      });

      if (response.status === 202) {
        // Notification accepted; MCP expects no stdout reply.
        return;
      }

      const text = await response.text();
      if (text.trim().length === 0) {
        if (rpcId !== undefined) {
          writeLine(stdout, {
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: -32000,
              message: `Agent Plane returned empty body with HTTP ${response.status}`,
            },
          });
        }
        return;
      }

      let responseJson: unknown;
      try {
        responseJson = JSON.parse(text);
      } catch {
        if (rpcId !== undefined) {
          writeLine(stdout, {
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: -32000,
              message: `Agent Plane returned non-JSON response (HTTP ${response.status})`,
            },
          });
        }
        stderr.write(`[fish mcp] Non-JSON response (HTTP ${response.status}): ${text}\n`);
        return;
      }

      // If Agent Plane returned a valid JSON-RPC envelope (200 or 403 scope error), pass through.
      if (
        typeof responseJson === 'object' &&
        responseJson !== null &&
        (responseJson as Record<string, unknown>).jsonrpc === '2.0'
      ) {
        writeLine(stdout, responseJson);
        return;
      }

      // Wrap HTTP-level error (e.g. 401 Unauthorized) into a clean JSON-RPC error frame.
      const errMsg =
        typeof responseJson === 'object' &&
        responseJson !== null &&
        'error' in responseJson &&
        typeof (responseJson as { error?: { message?: unknown } }).error?.message === 'string'
          ? (responseJson as { error: { message: string } }).error.message
          : `Agent Plane HTTP ${response.status}`;

      if (rpcId !== undefined) {
        writeLine(stdout, {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: response.status === 401 ? -32001 : response.status === 403 ? -32003 : -32000,
            message: errMsg,
            data: { httpStatus: response.status },
          },
        });
      } else {
        stderr.write(`[fish mcp] HTTP ${response.status}: ${errMsg}\n`);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      stderr.write(`[fish mcp] Transport error: ${message}\n`);
      if (rpcId !== undefined) {
        writeLine(stdout, {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32000,
            message: `Failed to reach Fish Agent Plane at ${endpoint}: ${message}`,
          },
        });
      }
    }
  };

  rl.on('line', (line) => {
    queue = queue.then(() => processLine(line));
  });

  await new Promise<void>((resolve, reject) => {
    rl.once('close', () => resolve());
    stdin.once('error', reject);
  });

  await queue;
}
