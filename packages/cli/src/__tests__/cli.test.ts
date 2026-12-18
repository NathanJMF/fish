import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  CliUsageError,
  OwnerClient,
  OwnerTlsPinMismatchError,
  parseCliArgs,
  requestOwnerPlane,
  resolveCliConfig,
  resolveOwnerCliConfig,
  runCli,
  runMcpStdioBridge,
} from '../index.js';

function createBufferStream(): { stream: PassThrough; readText: () => string } {
  const stream = new PassThrough();
  const chunks: Buffer[] = [];
  stream.on('data', (chunk: Buffer | string) => {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  });
  return {
    stream,
    readText: () => Buffer.concat(chunks).toString('utf8'),
  };
}

// --- Pure-Node ECDSA P-256 self-signed X.509 v3 certificate generator for real TLS 1.3 tests ---

function derLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derWrap(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derWrap(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derWrap(0x31, Buffer.concat(items));
}

function derInteger(bytes: Buffer): Buffer {
  let buf = bytes;
  while (buf.length > 1 && buf[0] === 0x00 && (buf[1]! & 0x80) === 0) {
    buf = buf.subarray(1);
  }
  if ((buf[0]! & 0x80) !== 0) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derWrap(0x02, buf);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    const enc: number[] = [val & 0x7f];
    val >>>= 7;
    while (val > 0) {
      enc.unshift((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    out.push(...enc);
  }
  return derWrap(0x06, Buffer.from(out));
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number): string => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derWrap(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derBitString(bytes: Buffer): Buffer {
  return derWrap(0x03, Buffer.concat([Buffer.from([0x00]), bytes]));
}

interface GeneratedSelfSignedCert {
  certPem: string;
  keyPem: string;
  sha256: string;
}

function generateSelfSignedCert(commonName: string): GeneratedSelfSignedCert {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0]! & 0x7f) | 0x01;

  const ecdsaWithSha256 = derSequence([derOid('1.2.840.10045.4.3.2')]);
  const name = derSequence([
    derSet([derSequence([derOid('2.5.4.3'), derWrap(0x0c, Buffer.from(commonName, 'utf8'))])]),
  ]);

  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + 7 * 24 * 3600 * 1000);

  const basicConstraintsExt = derSequence([
    derOid('2.5.29.19'),
    Buffer.from([0x01, 0x01, 0xff]), // critical = TRUE
    derWrap(0x04, derSequence([Buffer.from([0x01, 0x01, 0xff])])), // cA = TRUE
  ]);

  const sanValue = derSequence([
    derWrap(0x82, Buffer.from('localhost', 'ascii')),
    derWrap(0x87, Buffer.from([127, 0, 0, 1])),
  ]);
  const sanExt = derSequence([derOid('2.5.29.17'), derWrap(0x04, sanValue)]);

  const extensions = derWrap(0xa3, derSequence([basicConstraintsExt, sanExt]));

  const tbs = derSequence([
    derWrap(0xa0, derInteger(Buffer.from([2]))), // v3
    derInteger(serialBytes),
    ecdsaWithSha256,
    name,
    derSequence([derUtcTime(notBefore), derUtcTime(notAfter)]),
    name,
    spkiDer,
    extensions,
  ]);

  const signature = crypto.sign('sha256', tbs, privateKey);
  const certDer = derSequence([tbs, ecdsaWithSha256, derBitString(signature)]);
  const b64 = certDer.toString('base64').replace(/(.{64})/g, '$1\n').trimEnd();
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;

  const x509 = new crypto.X509Certificate(certPem);
  const sha256 = x509.fingerprint256.replace(/:/g, '').toLowerCase();

  return { certPem, keyPem, sha256 };
}

describe('@fish/cli argument parsing & config resolution', () => {
  it('parses all compact Agent Plane commands, aliases, and flags', () => {
    expect(
      parseCliArgs(['open', 'https://example.com', '--label', 'docs', '--width', '1280', '--height', '800']),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_open',
      args: {
        url: 'https://example.com',
        label: 'docs',
        viewport: { width: 1280, height: 800 },
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['--json', 'list', '--all'])).toEqual({
      kind: 'tool',
      toolName: 'browser_list',
      args: { includeClosed: true },
      jsonOutput: true,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['close', 'sess_1'])).toEqual({
      kind: 'tool',
      toolName: 'browser_close',
      args: { sessionId: 'sess_1' },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs([
        'navigate',
        'sess_1',
        'https://192.0.2.10',
        '--wait',
        'networkidle',
        '--timeout',
        '15000',
      ]),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_navigate',
      args: {
        sessionId: 'sess_1',
        url: 'https://192.0.2.10',
        waitUntil: 'networkidle',
        timeoutMs: 15000,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['goto', 'sess_1', 'https://router.example.local'])).toEqual({
      kind: 'tool',
      toolName: 'browser_navigate',
      args: {
        sessionId: 'sess_1',
        url: 'https://router.example.local',
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs(['snapshot', 'sess_1', '--interactive', '--max-chars', '8000', '--no-iframes']),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_snapshot',
      args: {
        sessionId: 'sess_1',
        interactiveOnly: true,
        includeIframes: false,
        maxChars: 8000,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['snap', 'sess_1', '-i'])).toEqual({
      kind: 'tool',
      toolName: 'browser_snapshot',
      args: {
        sessionId: 'sess_1',
        interactiveOnly: true,
        includeIframes: true,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs(['click', 'sess_1', '@e4', '--epoch', '3', '--button', 'right', '--count', '2']),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_click',
      args: {
        sessionId: 'sess_1',
        ref: '@e4',
        epoch: 3,
        button: 'right',
        clickCount: 2,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs(['type', 'sess_1', '@e2', 'hello', 'world', '--clear', '--submit', '--epoch', '5']),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_type',
      args: {
        sessionId: 'sess_1',
        ref: '@e2',
        text: 'hello world',
        clear: true,
        submit: true,
        epoch: 5,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs(['press', 'sess_1', 'Enter', '--ref', '@e2', '--mod', 'Control', '--mod', 'Shift']),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_press',
      args: {
        sessionId: 'sess_1',
        key: 'Enter',
        ref: '@e2',
        modifiers: ['Control', 'Shift'],
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs([
        'screenshot',
        'sess_1',
        '--out',
        'shot.png',
        '--full-page',
        '--annotated',
        '--format',
        'png',
      ]),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_screenshot',
      args: {
        sessionId: 'sess_1',
        fullPage: true,
        annotated: true,
        format: 'png',
      },
      jsonOutput: false,
      urlOverride: undefined,
      outFile: 'shot.png',
    });

    const refToken = `kpref_${'c'.repeat(64)}`;
    expect(
      parseCliArgs([
        'fill-secret',
        'sess_1',
        '@e1',
        refToken,
        '--submit-ref',
        '@e2',
        '--field',
        'password',
        '--epoch',
        '7',
      ]),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_fill_secret',
      args: {
        sessionId: 'sess_1',
        ref: '@e1',
        secretRef: refToken,
        clear: true,
        submitRef: '@e2',
        expectedField: 'password',
        epoch: 7,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(
      parseCliArgs([
        'ask-human',
        'sess_1',
        'Please',
        'approve',
        'TLS',
        'pin',
        '--reason',
        'tls_pin',
        '--timeout',
        '60000',
      ]),
    ).toEqual({
      kind: 'tool',
      toolName: 'browser_ask_human',
      args: {
        sessionId: 'sess_1',
        message: 'Please approve TLS pin',
        reason: 'tls_pin',
        timeoutMs: 60000,
      },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['--url', 'http://127.0.0.1:17420', 'mcp'])).toEqual({
      kind: 'mcp',
      urlOverride: 'http://127.0.0.1:17420',
    });

    expect(parseCliArgs(['tabs', 'sess_1'])).toEqual({
      kind: 'tool',
      toolName: 'browser_tabs',
      args: { sessionId: 'sess_1' },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['tab-new', 'sess_1', 'https://example.com/2', '--no-activate', '--json'])).toEqual({
      kind: 'tool',
      toolName: 'browser_tab_new',
      args: { sessionId: 'sess_1', url: 'https://example.com/2', activate: false },
      jsonOutput: true,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['tab-new', 'sess_1'])).toEqual({
      kind: 'tool',
      toolName: 'browser_tab_new',
      args: { sessionId: 'sess_1' },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['tab-switch', 'sess_1', 'tab_abc'])).toEqual({
      kind: 'tool',
      toolName: 'browser_tab_switch',
      args: { sessionId: 'sess_1', tabId: 'tab_abc' },
      jsonOutput: false,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['tab-close', 'sess_1', 'tab_abc', '--json'])).toEqual({
      kind: 'tool',
      toolName: 'browser_tab_close',
      args: { sessionId: 'sess_1', tabId: 'tab_abc' },
      jsonOutput: true,
      urlOverride: undefined,
    });

    expect(parseCliArgs(['session', 'tabs', 'sess_1', '--json'])).toMatchObject({
      kind: 'owner',
      action: { op: 'session_tabs', sessionId: 'sess_1' },
      jsonOutput: true,
    });
  });

  it('parses all Owner Plane admin subcommands and flags', () => {
    expect(parseCliArgs(['status', '--json'])).toMatchObject({
      kind: 'owner',
      action: { op: 'status' },
      jsonOutput: true,
    });

    expect(parseCliArgs(['node', 'info'])).toMatchObject({
      kind: 'owner',
      action: { op: 'node_info' },
      jsonOutput: false,
    });

    expect(parseCliArgs(['token', 'list', '--json'])).toMatchObject({
      kind: 'owner',
      action: { op: 'token_list' },
      jsonOutput: true,
    });

    expect(
      parseCliArgs([
        'token',
        'create',
        '--kind',
        'agent',
        '--label',
        'worker-a',
        '--allow-keeper-fill',
        '--allow-lan-targets',
        '--allow-file-upload',
        '--ttl',
        '3600',
      ]),
    ).toMatchObject({
      kind: 'owner',
      action: {
        op: 'token_create',
        body: {
          kind: 'agent',
          label: 'worker-a',
          ttlSec: 3600,
          scope: {
            allowKeeperFill: true,
            allowLanTargets: true,
            allowFileUpload: true,
          },
        },
      },
    });

    expect(parseCliArgs(['token', 'create', '--kind', 'owner', '--label', 'dash'])).toMatchObject({
      kind: 'owner',
      action: {
        op: 'token_create',
        body: {
          kind: 'owner',
          label: 'dash',
        },
      },
    });

    expect(parseCliArgs(['token', 'revoke', 'tok_123'])).toMatchObject({
      kind: 'owner',
      action: { op: 'token_revoke', tokenId: 'tok_123' },
    });

    expect(parseCliArgs(['adblock', 'stats'])).toMatchObject({
      kind: 'owner',
      action: { op: 'adblock_stats' },
    });

    expect(parseCliArgs(['adblock', 'enable'])).toMatchObject({
      kind: 'owner',
      action: { op: 'adblock_policy', body: { enabled: true } },
    });

    expect(parseCliArgs(['adblock', 'disable'])).toMatchObject({
      kind: 'owner',
      action: { op: 'adblock_policy', body: { enabled: false } },
    });

    expect(parseCliArgs(['adblock', 'bypass', 'example.com', '.docs.example.com'])).toMatchObject({
      kind: 'owner',
      action: {
        op: 'adblock_policy',
        body: { bypassDomains: ['example.com', '.docs.example.com'] },
      },
    });

    expect(parseCliArgs(['session', 'pause', 'sess_1', '--reason', 'manual'])).toMatchObject({
      kind: 'owner',
      action: { op: 'session_pause', sessionId: 'sess_1', reason: 'manual' },
    });

    expect(parseCliArgs(['session', 'resume', 'sess_1'])).toMatchObject({
      kind: 'owner',
      action: { op: 'session_resume', sessionId: 'sess_1' },
    });

    expect(parseCliArgs(['tls', 'pins', '--json'])).toMatchObject({
      kind: 'owner',
      action: { op: 'tls_pins' },
      jsonOutput: true,
    });

    expect(parseCliArgs(['tls', 'revoke', 'https://10.10.0.1'])).toMatchObject({
      kind: 'owner',
      action: { op: 'tls_revoke', origin: 'https://10.10.0.1' },
    });
  });

  it('rejects invalid commands, MCP-only tools, and invalid owner flags', () => {
    expect(() => parseCliArgs(['unknown-cmd'])).toThrow(CliUsageError);
    // The 6 intentionally MCP-only tools must not exist as CLI subcommands
    for (const mcpOnly of ['select', 'scroll', 'wait', 'evaluate', 'handle-dialog', 'upload-file']) {
      expect(() => parseCliArgs([mcpOnly, 'sess_1'])).toThrow(CliUsageError);
    }
    expect(() => parseCliArgs(['click', 'sess_1'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['open', '--width', '1280'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['fill-secret', 'sess_1', '@e1'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['token', 'create', '--kind', 'owner', '--allow-keeper-fill'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['adblock', 'bypass', 'https://evil.example/list.txt'])).toThrow(
      CliUsageError,
    );
    expect(() => parseCliArgs(['session', 'pause', '../bad'])).toThrow(CliUsageError);
    expect(() => parseCliArgs(['tls', 'revoke', 'http://10.10.0.1'])).toThrow(CliUsageError);
  });

  it('resolves Agent Plane and Owner Plane config with runtime.json local pin auto-detection', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-cli-cfg-'));
    const tokenFile = path.join(tmpDir, 'token');
    const ownerTokenFile = path.join(tmpDir, 'owner-token');
    const runtimeFile = path.join(tmpDir, 'runtime.json');
    const samplePin = 'a'.repeat(64);
    const agentTok = `ftk_${'1'.repeat(64)}`;
    const ownerTok = `fown_${'2'.repeat(64)}`;

    fs.writeFileSync(tokenFile, `${agentTok}\n`, { mode: 0o600 });
    fs.writeFileSync(ownerTokenFile, `${ownerTok}\n`, { mode: 0o600 });
    fs.writeFileSync(
      runtimeFile,
      JSON.stringify({
        nodeId: 'node-example-01',
        ownerUrl: 'https://127.0.0.1:17421',
        certSha256: samplePin,
        pid: 12345,
      }),
      { mode: 0o600 },
    );

    try {
      expect(resolveCliConfig({ env: {}, tokenFilePath: tokenFile })).toEqual({
        url: 'http://127.0.0.1:17420',
        token: agentTok,
      });

      expect(
        resolveCliConfig({
          env: {
            FISH_URL: 'http://127.0.0.1:19999/',
            FISH_TOKEN: `ftk_${'3'.repeat(64)}`,
          },
          tokenFilePath: tokenFile,
        }),
      ).toEqual({
        url: 'http://127.0.0.1:19999',
        token: `ftk_${'3'.repeat(64)}`,
      });

      // Local loopback auto-detects certSha256 from runtime.json
      expect(
        resolveOwnerCliConfig({
          env: {},
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: runtimeFile,
        }),
      ).toEqual({
        url: 'https://127.0.0.1:17421',
        token: ownerTok,
        certSha256: samplePin,
      });

      // Loopback alias matching runtime port also inherits certSha256
      expect(
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'https://localhost:17421' },
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: runtimeFile,
        }),
      ).toEqual({
        url: 'https://localhost:17421',
        token: ownerTok,
        certSha256: samplePin,
      });

      // Different loopback port must NOT inherit runtime.json certSha256
      expect(
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'https://127.0.0.1:19999' },
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: runtimeFile,
        }),
      ).toEqual({
        url: 'https://127.0.0.1:19999',
        token: ownerTok,
      });

      // Remote Owner URL must NOT inherit local runtime.json certSha256
      expect(
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'https://192.0.2.10:17421' },
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: runtimeFile,
        }),
      ).toEqual({
        url: 'https://192.0.2.10:17421',
        token: ownerTok,
      });

      // Local runtime.json bound to a LAN IP auto-attaches certSha256 when target matches exact origin
      const lanRuntimeFile = path.join(tmpDir, 'runtime-lan.json');
      fs.writeFileSync(
        lanRuntimeFile,
        JSON.stringify({
          nodeId: 'node-lan-01',
          ownerUrl: 'https://10.10.0.5:17421',
          certSha256: samplePin,
          pid: 12346,
        }),
        { mode: 0o600 },
      );
      expect(
        resolveOwnerCliConfig({
          env: {},
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: lanRuntimeFile,
        }),
      ).toEqual({
        url: 'https://10.10.0.5:17421',
        token: ownerTok,
        certSha256: samplePin,
      });
      expect(
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'https://10.10.0.5:17421' },
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: lanRuntimeFile,
        }),
      ).toEqual({
        url: 'https://10.10.0.5:17421',
        token: ownerTok,
        certSha256: samplePin,
      });
      expect(
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'https://10.10.0.99:17421' },
          ownerTokenFilePath: ownerTokenFile,
          runtimeFilePath: lanRuntimeFile,
        }),
      ).toEqual({
        url: 'https://10.10.0.99:17421',
        token: ownerTok,
      });

      // Owner Plane rejects plain http://
      expect(() =>
        resolveOwnerCliConfig({
          env: { FISH_OWNER_URL: 'http://127.0.0.1:17421', FISH_OWNER_TOKEN: ownerTok },
          runtimeFilePath: path.join(tmpDir, 'missing.json'),
        }),
      ).toThrow(/https:\/\//);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('@fish/cli live Agent Plane HTTP & stdio MCP bridge', () => {
  const expectedToken = `ftk_${'a'.repeat(64)}`;
  let server: http.Server;
  let baseUrl: string;
  let receivedRequests: Array<{
    method: string;
    url: string;
    auth: string | undefined;
    body: unknown;
  }>;

  beforeEach(async () => {
    receivedRequests = [];
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const body = raw.length > 0 ? (JSON.parse(raw) as unknown) : {};
        receivedRequests.push({
          method: req.method ?? 'GET',
          url: req.url ?? '/',
          auth: req.headers.authorization,
          body,
        });

        if (req.headers.authorization !== `Bearer ${expectedToken}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: false,
              error: { code: 'invalid_bearer_token', message: 'Unauthorized' },
            }),
          );
          return;
        }

        if (req.url === '/mcp' && req.method === 'POST') {
          const msg = body as { id?: number | string | null; method?: string };
          if (msg.id === undefined) {
            res.writeHead(202);
            res.end();
            return;
          }
          if (msg.method === 'initialize') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                jsonrpc: '2.0',
                id: msg.id,
                result: {
                  protocolVersion: '2025-03-26',
                  capabilities: { tools: { listChanged: false } },
                  serverInfo: { name: 'mock-fish', version: '0.2.0' },
                },
              }),
            );
            return;
          }
          if (msg.method === 'tools/list') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                jsonrpc: '2.0',
                id: msg.id,
                result: { tools: [{ name: 'browser_open', inputSchema: { type: 'object' } }] },
              }),
            );
            return;
          }
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              error: { code: -32003, message: 'Scope denied' },
            }),
          );
          return;
        }

        if (req.url === '/api/v1/tools/browser_navigate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              result: {
                sessionId: 'sess_1',
                url: 'https://192.0.2.10/',
                title: 'Example Router',
                status: 200,
                state: 'idle',
                needsHumanReason: null,
                ariaEpoch: 2,
                controlEpoch: 0,
              },
            }),
          );
          return;
        }

        if (req.url === '/api/v1/tools/browser_snapshot') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              result: {
                sessionId: 'sess_1',
                url: 'https://192.0.2.10/',
                title: 'Example Router',
                ariaEpoch: 4,
                controlEpoch: 0,
                secretTainted: false,
                truncated: false,
                yaml: '- textbox "Password" [ref=@e1]\n',
              },
            }),
          );
          return;
        }

        if (req.url === '/api/v1/tools/browser_screenshot') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              result: {
                sessionId: 'sess_1',
                mimeType: 'image/png',
                dataBase64: Buffer.from('fakepngbytes').toString('base64'),
                width: 640,
                height: 480,
                annotated: true,
                redacted: true,
                ariaEpoch: 4,
                controlEpoch: 0,
              },
            }),
          );
          return;
        }

        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: { code: 'not_found', message: 'Not found' } }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  });

  it('invokes Agent Plane REST tools with Bearer auth and handles navigate, snapshot, and screenshot', async () => {
    const navOut = createBufferStream();
    const navErr = createBufferStream();
    const navCode = await runCli(['navigate', 'sess_1', 'https://192.0.2.10/'], {
      env: { FISH_URL: baseUrl, FISH_TOKEN: expectedToken },
      stdout: navOut.stream,
      stderr: navErr.stream,
    });
    expect(navCode).toBe(0);
    expect(navErr.readText()).toBe('');
    expect(navOut.readText()).toContain('sess_1 status=200 state=idle epoch=2');

    const snapOut = createBufferStream();
    const snapErr = createBufferStream();
    const snapCode = await runCli(['snapshot', 'sess_1', '--interactive'], {
      env: { FISH_URL: baseUrl, FISH_TOKEN: expectedToken },
      stdout: snapOut.stream,
      stderr: snapErr.stream,
    });
    expect(snapCode).toBe(0);
    expect(snapErr.readText()).toBe('');
    expect(snapOut.readText()).toContain('# sess_1 epoch=4');
    expect(snapOut.readText()).toContain('[ref=@e1]');
    expect(receivedRequests[0]?.auth).toBe(`Bearer ${expectedToken}`);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-shot-test-'));
    const outPath = path.join(tmpDir, 'out.png');
    const shotOut = createBufferStream();
    const shotErr = createBufferStream();
    try {
      const shotCode = await runCli(['screenshot', 'sess_1', '--annotated', '--out', outPath], {
        env: { FISH_URL: baseUrl, FISH_TOKEN: expectedToken },
        stdout: shotOut.stream,
        stderr: shotErr.stream,
      });
      expect(shotCode).toBe(0);
      expect(shotOut.readText()).toContain('640x480 image/png');
      expect(fs.readFileSync(outPath, 'utf8')).toBe('fakepngbytes');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('forwards newline-delimited JSON-RPC over stdio MCP bridge with Bearer auth', async () => {
    const stdin = new PassThrough();
    const stdout = createBufferStream();
    const stderr = createBufferStream();

    const bridgePromise = runMcpStdioBridge({
      url: baseUrl,
      token: expectedToken,
      stdin,
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    stdin.write(
      `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })}\n`,
    );
    stdin.write(
      `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`,
    );
    stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    stdin.write(
      `${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'browser_fill_secret' } })}\n`,
    );
    stdin.write('{not valid json\n');
    stdin.end();

    await bridgePromise;

    const lines = stdout
      .readText()
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    expect(lines).toHaveLength(4);
    expect(lines[0]).toMatchObject({
      jsonrpc: '2.0',
      id: 1,
      result: { protocolVersion: '2025-03-26', serverInfo: { name: 'mock-fish' } },
    });
    expect(lines[1]).toMatchObject({
      jsonrpc: '2.0',
      id: 2,
      result: { tools: [{ name: 'browser_open' }] },
    });
    expect(lines[2]).toMatchObject({
      jsonrpc: '2.0',
      id: 3,
      error: { code: -32003, message: 'Scope denied' },
    });
    expect(lines[3]).toMatchObject({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700 },
    });

    expect(receivedRequests).toHaveLength(4);
    for (const req of receivedRequests) {
      expect(req.url).toBe('/mcp');
      expect(req.auth).toBe(`Bearer ${expectedToken}`);
    }
  });

  it('wraps HTTP 401 auth errors cleanly on stdio MCP bridge', async () => {
    const stdin = new PassThrough();
    const stdout = createBufferStream();
    const stderr = createBufferStream();

    const bridgePromise = runMcpStdioBridge({
      url: baseUrl,
      token: 'wrong_token_value',
      stdin,
      stdout: stdout.stream,
      stderr: stderr.stream,
    });

    stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping' })}\n`);
    stdin.end();

    await bridgePromise;

    const parsed = JSON.parse(stdout.readText().trim()) as {
      id: number;
      error: { code: number; message: string };
    };
    expect(parsed.id).toBe(9);
    expect(parsed.error.code).toBe(-32001);
    expect(parsed.error.message).toContain('Unauthorized');
  });
});

describe('@fish/cli live Owner Plane TLS 1.3 admin commands & leaf SHA-256 pinning', () => {
  const ownerToken = `fown_${'b'.repeat(64)}`;
  const serverCert = generateSelfSignedCert('localhost');
  const otherCert = generateSelfSignedCert('other.example.local');

  let httpsServer: https.Server;
  let ownerBaseUrl: string;
  let tmpDir: string;
  let ownerTokenFile: string;
  let runtimeFile: string;
  let caCertFile: string;
  let ownerRequests: Array<{
    method: string;
    url: string;
    auth: string | undefined;
    protocolHeader: string | string[] | undefined;
    origin: string | undefined;
    secFetchSite: string | string[] | undefined;
    body: unknown;
  }>;

  let adblockEnabled = true;
  let adblockBypass: string[] = ['docs.example.com'];

  beforeEach(async () => {
    ownerRequests = [];
    adblockEnabled = true;
    adblockBypass = ['docs.example.com'];

    httpsServer = https.createServer(
      {
        cert: serverCert.certPem,
        key: serverCert.keyPem,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const body = raw.length > 0 ? (JSON.parse(raw) as Record<string, unknown>) : {};
          ownerRequests.push({
            method: req.method ?? 'GET',
            url: req.url ?? '/',
            auth: req.headers.authorization,
            protocolHeader: req.headers['x-fish-protocol'],
            origin: req.headers.origin,
            secFetchSite: req.headers['sec-fetch-site'],
            body,
          });

          if (req.headers['x-fish-protocol'] !== '1') {
            res.writeHead(426, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: false,
                error: { code: 'protocol_version_mismatch', message: 'Expected X-Fish-Protocol: 1' },
              }),
            );
            return;
          }

          if (req.headers.authorization !== `Bearer ${ownerToken}`) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: false,
                error: { code: 'unauthorized', message: 'Invalid owner token' },
              }),
            );
            return;
          }

          if (req.method === 'GET' && req.url === '/api/v1/owner/info') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                nodeId: 'node-example-01',
                nodeName: 'Example Worker Node',
                fishVersion: '0.2.0',
                protocolMajor: 1,
                protocolMinor: 0,
                capabilities: ['binary_frames_v1', 'adblock_v1'],
                hostname: 'worker-01.example.local',
                platform: 'linux',
                arch: 'x64',
                keeperStatus: {
                  state: 'paired_ram',
                  consumerId: 'fish',
                  pipePath: '/run/user/1000/keeper/consumer.sock',
                  keychainStorage: 'ram_only',
                  keeperVersion: '0.3.1',
                  lastCheckedAt: '2026-12-18T00:00:00.000Z',
                  errorMessage: null,
                },
                trustedLanCidrs: ['10.10.0.0/24'],
                adblock: {
                  enabled: adblockEnabled,
                  status: adblockEnabled ? 'ready' : 'disabled',
                  totalBlocked: 15,
                  malwareBlocked: 3,
                  adsBlocked: 12,
                  malwareRuleCount: 150000,
                  adsRuleCount: 85000,
                  lastRefreshedAt: '2026-12-18T00:00:00.000Z',
                  bypassDomains: adblockBypass,
                  allowMalwareDomains: [],
                },
                uptimeSec: 720,
                activeSessions: 2,
                maxSessions: 16,
              }),
            );
            return;
          }

          if (req.method === 'GET' && req.url === '/api/v1/owner/tokens') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                tokens: [
                  {
                    tokenId: 'tok_agent_1',
                    kind: 'agent',
                    label: 'ci-runner',
                    scope: {
                      allowKeeperFill: true,
                      allowLanTargets: true,
                      allowFileUpload: false,
                    },
                    createdAt: '2026-12-18T00:00:00.000Z',
                    expiresAt: null,
                    lastUsedAt: null,
                    revoked: false,
                  },
                ],
              }),
            );
            return;
          }

          if (req.method === 'POST' && req.url === '/api/v1/owner/tokens') {
            const kind = body.kind === 'owner' ? 'owner' : 'agent';
            const prefix = kind === 'owner' ? 'fown_' : 'ftk_';
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                token: `${prefix}${'d'.repeat(64)}`,
                info: {
                  tokenId: 'tok_new_99',
                  kind,
                  label: typeof body.label === 'string' ? body.label : undefined,
                  scope: body.scope,
                  createdAt: '2026-12-18T00:05:00.000Z',
                  expiresAt: null,
                  lastUsedAt: null,
                  revoked: false,
                },
              }),
            );
            return;
          }

          if (req.method === 'DELETE' && req.url === '/api/v1/owner/tokens/tok_agent_1') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ revoked: true, tokenId: 'tok_agent_1' }));
            return;
          }

          if (req.method === 'GET' && req.url === '/api/v1/owner/adblock/stats') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                enabled: adblockEnabled,
                status: adblockEnabled ? 'ready' : 'disabled',
                totalBlocked: 15,
                malwareBlocked: 3,
                adsBlocked: 12,
                malwareRuleCount: 150000,
                adsRuleCount: 85000,
                lastRefreshedAt: '2026-12-18T00:00:00.000Z',
                bypassDomains: adblockBypass,
                allowMalwareDomains: [],
              }),
            );
            return;
          }

          if (req.method === 'POST' && req.url === '/api/v1/owner/adblock/policy') {
            if (typeof body.enabled === 'boolean') {
              adblockEnabled = body.enabled;
            }
            if (Array.isArray(body.bypassDomains)) {
              adblockBypass = body.bypassDomains as string[];
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                enabled: adblockEnabled,
                status: adblockEnabled ? 'ready' : 'disabled',
                totalBlocked: 15,
                malwareBlocked: 3,
                adsBlocked: 12,
                malwareRuleCount: 150000,
                adsRuleCount: 85000,
                lastRefreshedAt: '2026-12-18T00:00:00.000Z',
                bypassDomains: adblockBypass,
                allowMalwareDomains: [],
              }),
            );
            return;
          }

          if (req.method === 'POST' && req.url === '/api/v1/owner/sessions/sess_1/pause') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                session: {
                  sessionId: 'sess_1',
                  title: 'Example Router',
                  url: 'https://192.0.2.10/',
                  origin: 'https://192.0.2.10',
                  state: 'paused',
                  needsHumanReason: null,
                  needsHumanMessage: null,
                  secretTainted: false,
                  controlEpoch: 3,
                  ariaEpoch: 5,
                  parentSessionId: null,
                  createdAt: '2026-12-18T00:00:00.000Z',
                  updatedAt: '2026-12-18T00:01:00.000Z',
                  pauseReason: typeof body.reason === 'string' ? body.reason : 'owner_paused',
                },
              }),
            );
            return;
          }

          if (req.method === 'POST' && req.url === '/api/v1/owner/sessions/sess_1/resume') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                session: {
                  sessionId: 'sess_1',
                  title: 'Example Router',
                  url: 'https://192.0.2.10/',
                  origin: 'https://192.0.2.10',
                  state: 'idle',
                  needsHumanReason: null,
                  needsHumanMessage: null,
                  secretTainted: false,
                  controlEpoch: 4,
                  ariaEpoch: 6,
                  parentSessionId: null,
                  createdAt: '2026-12-18T00:00:00.000Z',
                  updatedAt: '2026-12-18T00:02:00.000Z',
                  pauseReason: null,
                },
              }),
            );
            return;
          }

          if (req.method === 'GET' && req.url === '/api/v1/owner/tls/pins') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                pins: [
                  {
                    origin: 'https://10.10.0.1',
                    leafSha256: 'e'.repeat(64),
                    scope: 'persistent',
                    resolvedPrivateIp: '10.10.0.1',
                    createdAt: '2026-12-18T00:00:00.000Z',
                    expiresAt: '2027-01-10T00:00:00.000Z',
                  },
                ],
              }),
            );
            return;
          }

          if (req.method === 'DELETE' && req.url === '/api/v1/owner/tls/pins') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ revoked: true, origin: body.origin }));
            return;
          }

          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: { code: 'not_found', message: 'Not found' } }));
        });
      },
    );

    await new Promise<void>((resolve) => httpsServer.listen(0, '127.0.0.1', resolve));
    const addr = httpsServer.address() as AddressInfo;
    ownerBaseUrl = `https://127.0.0.1:${addr.port}`;

    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-owner-cli-test-'));
    ownerTokenFile = path.join(tmpDir, 'owner-token');
    runtimeFile = path.join(tmpDir, 'runtime.json');
    caCertFile = path.join(tmpDir, 'ca.pem');

    fs.writeFileSync(ownerTokenFile, `${ownerToken}\n`, { mode: 0o600 });
    fs.writeFileSync(
      runtimeFile,
      JSON.stringify({
        nodeId: 'node-example-01',
        ownerUrl: ownerBaseUrl,
        certSha256: serverCert.sha256,
        pid: process.pid,
      }),
      { mode: 0o600 },
    );
    fs.writeFileSync(caCertFile, serverCert.certPem, { mode: 0o600 });
  });

  afterEach(async () => {
    await new Promise<void>((resolve, reject) =>
      httpsServer.close((err) => (err ? reject(err) : resolve())),
    );
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function runOwnerCmd(
    args: string[],
    env: NodeJS.ProcessEnv = {},
  ): Promise<{ code: number; stdout: string; stderr: string }> {
    const out = createBufferStream();
    const err = createBufferStream();
    const code = await runCli(args, {
      env,
      ownerTokenFilePath: ownerTokenFile,
      runtimeFilePath: runtimeFile,
      stdout: out.stream,
      stderr: err.stream,
    });
    return { code, stdout: out.readText(), stderr: err.readText() };
  }

  it('executes status, node info, token, adblock, session, and tls commands over TLS 1.3 with runtime.json SHA-256 pin', async () => {
    // 1. fish status & fish status --json
    const statusRes = await runOwnerCmd(['status']);
    expect(statusRes.code).toBe(0);
    expect(statusRes.stderr).toBe('');
    expect(statusRes.stdout).toContain('node=node-example-01');
    expect(statusRes.stdout).toContain('version=0.2.0');
    expect(statusRes.stdout).toContain('sessions=2/16');
    expect(statusRes.stdout).toContain('keeper=paired_ram');
    expect(statusRes.stdout).toContain('blocked=15(malware=3,ads=12)');

    const nodeInfoJson = await runOwnerCmd(['node', 'info', '--json']);
    expect(nodeInfoJson.code).toBe(0);
    expect(JSON.parse(nodeInfoJson.stdout)).toMatchObject({
      nodeId: 'node-example-01',
      fishVersion: '0.2.0',
    });

    // 2. fish token list / create / revoke
    const tokList = await runOwnerCmd(['token', 'list']);
    expect(tokList.code).toBe(0);
    expect(tokList.stdout).toContain('tok_agent_1');
    expect(tokList.stdout).toContain('scopes=keeper,lan');

    const tokCreate = await runOwnerCmd([
      'token',
      'create',
      '--kind',
      'agent',
      '--label',
      'worker-1',
      '--allow-keeper-fill',
      '--allow-lan-targets',
    ]);
    expect(tokCreate.code).toBe(0);
    expect(tokCreate.stdout).toContain('created tok_new_99 kind=agent');
    expect(tokCreate.stdout).toContain(`token=ftk_${'d'.repeat(64)}`);

    const tokRevoke = await runOwnerCmd(['token', 'revoke', 'tok_agent_1']);
    expect(tokRevoke.code).toBe(0);
    expect(tokRevoke.stdout.trim()).toBe('revoked tok_agent_1');

    // 3. fish adblock stats / disable / enable / bypass
    const abStats = await runOwnerCmd(['adblock', 'stats']);
    expect(abStats.code).toBe(0);
    expect(abStats.stdout).toContain('adblock enabled=true status=ready total=15 malware=3 ads=12');

    const abDisable = await runOwnerCmd(['adblock', 'disable']);
    expect(abDisable.code).toBe(0);
    expect(abDisable.stdout).toContain('adblock enabled=false status=disabled');

    const abEnable = await runOwnerCmd(['adblock', 'enable']);
    expect(abEnable.code).toBe(0);
    expect(abEnable.stdout).toContain('adblock enabled=true status=ready');

    const abBypass = await runOwnerCmd(['adblock', 'bypass', 'example.com', '.sub.example.org']);
    expect(abBypass.code).toBe(0);
    expect(abBypass.stdout).toContain('bypass=example.com,.sub.example.org');

    // 4. fish session pause / resume
    const pauseRes = await runOwnerCmd(['session', 'pause', 'sess_1', '--reason', 'maintenance']);
    expect(pauseRes.code).toBe(0);
    expect(pauseRes.stdout).toContain('sess_1 state=paused controlEpoch=3 ariaEpoch=5');
    expect(pauseRes.stdout).toContain('reason="maintenance"');

    const resumeRes = await runOwnerCmd(['session', 'resume', 'sess_1']);
    expect(resumeRes.code).toBe(0);
    expect(resumeRes.stdout).toContain('sess_1 state=idle controlEpoch=4 ariaEpoch=6');

    // 5. fish tls pins / revoke
    const tlsPins = await runOwnerCmd(['tls', 'pins']);
    expect(tlsPins.code).toBe(0);
    expect(tlsPins.stdout).toContain('https://10.10.0.1');
    expect(tlsPins.stdout).toContain('persistent');

    const tlsRevoke = await runOwnerCmd(['tls', 'revoke', 'https://10.10.0.1']);
    expect(tlsRevoke.code).toBe(0);
    expect(tlsRevoke.stdout.trim()).toBe('revoked tls pin https://10.10.0.1');

    // Verify protocol headers and zero browser Origin/Sec-Fetch-Site headers on every request
    expect(ownerRequests.length).toBeGreaterThanOrEqual(12);
    for (const req of ownerRequests) {
      expect(req.protocolHeader).toBe('1');
      expect(req.auth).toBe(`Bearer ${ownerToken}`);
      expect(req.origin).toBeUndefined();
      expect(req.secFetchSite).toBeUndefined();
    }
  });

  it('rejects TLS leaf SHA-256 pin mismatch BEFORE transmitting Bearer token over the wire', async () => {
    await expect(
      requestOwnerPlane(
        {
          url: ownerBaseUrl,
          token: ownerToken,
          certSha256: otherCert.sha256,
        },
        { method: 'GET', path: '/api/v1/owner/info' },
      ),
    ).rejects.toThrow(OwnerTlsPinMismatchError);

    // Crucial security invariant: server never received any HTTP request or Authorization header!
    expect(ownerRequests).toHaveLength(0);

    // Also verify CLI exits with code 1 and clear error message on mismatch
    const mismatchRes = await runOwnerCmd(['status'], {
      FISH_OWNER_URL: ownerBaseUrl,
      FISH_OWNER_TOKEN: ownerToken,
      FISH_OWNER_CERT_SHA256: otherCert.sha256,
    });
    expect(mismatchRes.code).toBe(1);
    expect(mismatchRes.stderr).toContain('SHA-256 mismatch');
    expect(ownerRequests).toHaveLength(0);
  });

  it('verifies Owner Plane via FISH_OWNER_CA_CERT (and combined CA + leaf pin)', async () => {
    const caRes = await runOwnerCmd(['status'], {
      FISH_OWNER_URL: ownerBaseUrl,
      FISH_OWNER_TOKEN: ownerToken,
      FISH_OWNER_CA_CERT: caCertFile,
    });
    expect(caRes.code).toBe(0);
    expect(caRes.stdout).toContain('node=node-example-01');

    // Combined CA + matching leaf SHA-256 pin succeeds
    const combinedOk = await runOwnerCmd(['status'], {
      FISH_OWNER_URL: ownerBaseUrl,
      FISH_OWNER_TOKEN: ownerToken,
      FISH_OWNER_CA_CERT: caCertFile,
      FISH_OWNER_CERT_SHA256: serverCert.sha256,
    });
    expect(combinedOk.code).toBe(0);

    // Combined CA + mismatched leaf SHA-256 pin fails closed
    const beforeCount = ownerRequests.length;
    const combinedBad = await runOwnerCmd(['status'], {
      FISH_OWNER_URL: ownerBaseUrl,
      FISH_OWNER_TOKEN: ownerToken,
      FISH_OWNER_CA_CERT: caCertFile,
      FISH_OWNER_CERT_SHA256: otherCert.sha256,
    });
    expect(combinedBad.code).toBe(1);
    expect(combinedBad.stderr).toContain('SHA-256 mismatch');
    expect(ownerRequests.length).toBe(beforeCount);
  });

  it('fails closed on self-signed Owner cert when neither CA cert nor SHA-256 pin is configured', async () => {
    const out = createBufferStream();
    const err = createBufferStream();
    const code = await runCli(['status'], {
      env: {
        FISH_OWNER_URL: ownerBaseUrl,
        FISH_OWNER_TOKEN: ownerToken,
      },
      ownerTokenFilePath: ownerTokenFile,
      runtimeFilePath: path.join(tmpDir, 'nonexistent-runtime.json'),
      stdout: out.stream,
      stderr: err.stream,
    });

    expect(code).toBe(1);
    expect(err.readText()).toContain('failed to contact Fish Owner Plane');
    expect(ownerRequests).toHaveLength(0);
  });

  it('executes Agent Plane tabs/tab-new/tab-switch/tab-close and Owner Plane session tabs + OwnerClient.listTabs', async () => {
    const nowIso = new Date().toISOString();
    const tab1 = {
      tabId: 'tab_a1',
      index: 0,
      title: 'Home',
      url: 'https://example.com/',
      origin: 'https://example.com',
      active: true,
      loading: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    const tab2 = {
      tabId: 'tab_b2',
      index: 1,
      title: 'Docs',
      url: 'https://example.com/docs',
      origin: 'https://example.com',
      active: false,
      loading: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const calls: Array<{ url: string; body: unknown }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      calls.push({ url, body });

      if (url.endsWith('/api/v1/tools/browser_tabs')) {
        return new Response(
          JSON.stringify({ ok: true, result: { sessionId: 'sess_1', activeTabId: 'tab_a1', tabs: [tab1, tab2] } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/tools/browser_tab_new')) {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: 'sess_1', tab: tab2, activeTabId: 'tab_a1', tabs: [tab1, tab2], ariaEpoch: 2, controlEpoch: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/tools/browser_tab_switch')) {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: 'sess_1', tab: { ...tab2, active: true }, activeTabId: 'tab_b2', tabs: [tab1, { ...tab2, active: true }], ariaEpoch: 3, controlEpoch: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/tools/browser_tab_close')) {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: 'sess_1', closedTabId: 'tab_b2', activeTabId: 'tab_a1', tabs: [tab1], ariaEpoch: 4, controlEpoch: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ ok: false, error: { code: 'not_found', message: 'nope' } }), { status: 404 });
    };

    const env = { FISH_URL: 'http://127.0.0.1:17420', FISH_TOKEN: `ftk_${'a'.repeat(64)}` };

    const outTabs = createBufferStream();
    expect(await runCli(['tabs', 'sess_1'], { env, fetchImpl: mockFetch, stdout: outTabs.stream, stderr: createBufferStream().stream })).toBe(0);
    expect(outTabs.readText()).toContain('*[0] tab_a1');
    expect(outTabs.readText()).toContain(' [1] tab_b2');

    const outNew = createBufferStream();
    expect(await runCli(['tab-new', 'sess_1', 'https://example.com/docs', '--no-activate'], { env, fetchImpl: mockFetch, stdout: outNew.stream, stderr: createBufferStream().stream })).toBe(0);
    expect(outNew.readText()).toContain('tab=tab_b2');

    const outSwitch = createBufferStream();
    expect(await runCli(['tab-switch', 'sess_1', 'tab_b2'], { env, fetchImpl: mockFetch, stdout: outSwitch.stream, stderr: createBufferStream().stream })).toBe(0);
    expect(outSwitch.readText()).toContain('active=tab_b2');

    const outClose = createBufferStream();
    expect(await runCli(['tab-close', 'sess_1', 'tab_b2', '--json'], { env, fetchImpl: mockFetch, stdout: outClose.stream, stderr: createBufferStream().stream })).toBe(0);
    expect(JSON.parse(outClose.readText())).toMatchObject({ closedTabId: 'tab_b2', activeTabId: 'tab_a1' });

    // Owner Plane `fish session tabs <sessionId>` & `OwnerClient.listTabs`
    const mockOwnerReq = async (_cfg: unknown, req: { method: string; path: string }) => {
      expect(req.method).toBe('GET');
      expect(req.path).toBe('/api/v1/owner/sessions/sess_1/tabs');
      return {
        status: 200,
        ok: true,
        headers: {},
        rawBody: JSON.stringify({ tabs: [tab1, tab2], activeTabId: 'tab_a1', controlEpoch: 1 }),
      };
    };

    const outOwnerTabs = createBufferStream();
    expect(
      await runCli(['session', 'tabs', 'sess_1'], {
        env: { FISH_OWNER_URL: 'https://127.0.0.1:17421', FISH_OWNER_TOKEN: `fown_${'b'.repeat(64)}` },
        ownerRequestImpl: mockOwnerReq,
        stdout: outOwnerTabs.stream,
        stderr: createBufferStream().stream,
      }),
    ).toBe(0);
    expect(outOwnerTabs.readText()).toContain('*[0] tab_a1');

    const ownerClient = new OwnerClient(
      { url: 'https://127.0.0.1:17421', token: `fown_${'b'.repeat(64)}` },
      mockOwnerReq,
    );
    const listed = await ownerClient.listTabs('sess_1');
    expect(listed.activeTabId).toBe('tab_a1');
    expect(listed.tabs).toHaveLength(2);
  });
});
