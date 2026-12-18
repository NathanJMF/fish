import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { HttpOrigin, SecretRefToken } from '@fish/protocol';
import {
  DEFAULT_AUTO_PAIR_CONSUMER_ID,
  KEEPER_CONSUMER_ID_ENV_VAR,
  KeeperConsumerClient,
  resolveDefaultBrokerPipePath,
  resolveDefaultKeeperConsumerId,
  tryAutoPairWithKeeper,
} from '../index.js';

function makePipePath(prefix: string): string {
  const suffix = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  return process.platform === 'win32'
    ? `\\\\.\\pipe\\${prefix}-${suffix}`
    : path.join(os.tmpdir(), `${prefix}-${suffix}.sock`);
}

function makeSecretRef(seedHex: string): SecretRefToken {
  const digest = crypto.createHash('sha256').update(seedHex).digest('hex');
  return `kpref_${digest}`;
}

type BrokerHandler = (
  req: Record<string, unknown>,
  socket: net.Socket,
) => void | Promise<void>;

class MockKeeperBrokerServer {
  public readonly pipePath: string;
  public readonly receivedRequests: Array<Record<string, unknown>> = [];
  private readonly server: net.Server;
  private handler: BrokerHandler;

  constructor(initialHandler: BrokerHandler) {
    this.pipePath = makePipePath('fish-keeper-broker-test');
    this.handler = initialHandler;

    this.server = net.createServer((socket) => {
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        const parsed = JSON.parse(line) as Record<string, unknown>;
        this.receivedRequests.push(parsed);
        void this.handler(parsed, socket);
      });
    });
  }

  public setHandler(handler: BrokerHandler): void {
    this.handler = handler;
  }

  public async start(): Promise<void> {
    if (process.platform !== 'win32' && fs.existsSync(this.pipePath)) {
      fs.unlinkSync(this.pipePath);
    }
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.pipePath, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
  }

  public async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
    if (process.platform !== 'win32' && fs.existsSync(this.pipePath)) {
      try {
        fs.unlinkSync(this.pipePath);
      } catch {
        // ignore cleanup errors
      }
    }
  }
}

class MockConsumerPipeServer {
  public readonly pipePath: string;
  private readonly server: net.Server;
  private expectedConsumerId = '';
  private expectedSecret = '';
  private readonly secrets = new Map<
    string,
    { origin: HttpOrigin; value: string; vaultId: string; entryId: string }
  >();

  constructor() {
    this.pipePath = makePipePath('fish-keeper-consumer-autopair-test');
    this.server = net.createServer((socket) => {
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        this.handleLine(socket, line);
      });
    });
  }

  public setExpectedConsumer(consumerId: string, consumerSecret: string): void {
    this.expectedConsumerId = consumerId;
    this.expectedSecret = consumerSecret;
  }

  public registerSecret(
    secretRef: SecretRefToken,
    entry: { origin: HttpOrigin; value: string; vaultId: string; entryId: string },
  ): void {
    this.secrets.set(secretRef, entry);
  }

  public async start(): Promise<void> {
    if (process.platform !== 'win32' && fs.existsSync(this.pipePath)) {
      fs.unlinkSync(this.pipePath);
    }
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.pipePath, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
  }

  public async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
    if (process.platform !== 'win32' && fs.existsSync(this.pipePath)) {
      try {
        fs.unlinkSync(this.pipePath);
      } catch {
        // ignore cleanup errors
      }
    }
  }

  private handleLine(socket: net.Socket, line: string): void {
    const req = JSON.parse(line) as Record<string, unknown>;
    const op = req.op ?? req.operation;

    if (op === 'consumer_ping') {
      socket.end(`${JSON.stringify({ ok: true, keeper_version: '0.3.2' })}\n`);
      return;
    }

    if (op === 'consumer_redeem_secret_ref') {
      if (
        req.consumer_id !== this.expectedConsumerId ||
        req.consumer_secret !== this.expectedSecret
      ) {
        socket.end(
          `${JSON.stringify({
            ok: false,
            error_code: 'unauthorized',
            message: 'Invalid consumer credentials',
          })}\n`,
        );
        return;
      }

      const secretRef = String(req.secret_ref ?? '');
      const stored = this.secrets.get(secretRef);
      if (!stored) {
        socket.end(
          `${JSON.stringify({
            ok: false,
            error_code: 'not_found',
            message: 'Unknown secret_ref',
          })}\n`,
        );
        return;
      }
      if (stored.origin !== req.origin) {
        socket.end(
          `${JSON.stringify({
            ok: false,
            error_code: 'scope_mismatch',
            message: 'Origin mismatch',
          })}\n`,
        );
        return;
      }

      this.secrets.delete(secretRef);
      socket.end(
        `${JSON.stringify({
          ok: true,
          consumer_id: this.expectedConsumerId,
          origin: stored.origin,
          vault_id: stored.vaultId,
          entry_id: stored.entryId,
          field: 'password',
          value_b64: Buffer.from(stored.value, 'utf8').toString('base64'),
        })}\n`,
      );
      return;
    }

    socket.end(
      `${JSON.stringify({
        ok: false,
        error_code: 'invalid_request',
        message: 'Unsupported op',
      })}\n`,
    );
  }
}

describe('Keeper v0.3.2 autonomous consumer auto-pair', () => {
  const consumerServer = new MockConsumerPipeServer();
  const brokerServer = new MockKeeperBrokerServer((_req, socket) => {
    socket.end(`${JSON.stringify({ error: 'declined', detail: 'unconfigured' })}\n`);
  });

  beforeAll(async () => {
    await consumerServer.start();
    await brokerServer.start();
  });

  afterAll(async () => {
    await brokerServer.close();
    await consumerServer.close();
  });

  describe('default consumerId & FISH_KEEPER_CONSUMER_ID override', () => {
    it('defaults consumerId to "fish" and honors FISH_KEEPER_CONSUMER_ID rollback override', () => {
      expect(DEFAULT_AUTO_PAIR_CONSUMER_ID).toBe('fish');
      expect(KEEPER_CONSUMER_ID_ENV_VAR).toBe('FISH_KEEPER_CONSUMER_ID');
      expect(resolveDefaultKeeperConsumerId({})).toBe('fish');
      expect(resolveDefaultKeeperConsumerId({ FISH_KEEPER_CONSUMER_ID: '   ' })).toBe('fish');
      expect(resolveDefaultKeeperConsumerId({ FISH_KEEPER_CONSUMER_ID: 'fishtank' })).toBe(
        'fishtank',
      );
      expect(resolveDefaultKeeperConsumerId({ FISH_KEEPER_CONSUMER_ID: 'fish-worker-01' })).toBe(
        'fish-worker-01',
      );
    });

    it('uses default consumerId="fish" when omitted and FISH_KEEPER_CONSUMER_ID when set in env', async () => {
      const generatedSecret = crypto.randomBytes(32).toString('hex');
      brokerServer.receivedRequests.length = 0;
      brokerServer.setHandler((req, socket) => {
        socket.end(
          `${JSON.stringify({
            consumer_id: req.consumer_id,
            consumer_secret: generatedSecret,
            allowed_exe_path: req.allowed_exe_path,
            scope: 'autonomous_only',
            consumer_pipe: consumerServer.pipePath,
          })}\n`,
        );
      });

      const defaultRes = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        pipeResolveOptions: { env: {} },
      });
      expect(defaultRes.ok).toBe(true);
      if (defaultRes.ok) {
        expect(defaultRes.consumerId).toBe('fish');
      }
      expect(brokerServer.receivedRequests[0]?.['consumer_id']).toBe('fish');

      const rollbackRes = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        pipeResolveOptions: { env: { FISH_KEEPER_CONSUMER_ID: 'fishtank' } },
      });
      expect(rollbackRes.ok).toBe(true);
      if (rollbackRes.ok) {
        expect(rollbackRes.consumerId).toBe('fishtank');
      }
      expect(brokerServer.receivedRequests[1]?.['consumer_id']).toBe('fishtank');
    });
  });

  describe('resolveDefaultBrokerPipePath', () => {
    it('resolves Windows named pipe using ownerSid or KEEPER_OWNER_SID env', () => {
      expect(
        resolveDefaultBrokerPipePath({
          platform: 'win32',
          ownerSid: 'S-1-5-21-1000-2000-3000-1001',
          env: {},
        }),
      ).toBe('\\\\.\\pipe\\keeper-broker-S-1-5-21-1000-2000-3000-1001');

      expect(
        resolveDefaultBrokerPipePath({
          platform: 'win32',
          env: { KEEPER_OWNER_SID: 'S-1-5-21-9999-8888-7777-1002' },
        }),
      ).toBe('\\\\.\\pipe\\keeper-broker-S-1-5-21-9999-8888-7777-1002');
    });

    it('resolves Linux Unix domain socket via XDG_RUNTIME_DIR', () => {
      expect(
        resolveDefaultBrokerPipePath({
          platform: 'linux',
          env: { XDG_RUNTIME_DIR: '/run/user/1000' },
        }),
      ).toBe('/run/user/1000/keeper/broker.sock');
    });

    it('respects KEEPER_BROKER_PIPE environment override on both Windows and Linux', () => {
      expect(
        resolveDefaultBrokerPipePath({
          platform: 'win32',
          env: { KEEPER_BROKER_PIPE: '\\\\.\\pipe\\custom-keeper-broker' },
        }),
      ).toBe('\\\\.\\pipe\\custom-keeper-broker');

      expect(
        resolveDefaultBrokerPipePath({
          platform: 'linux',
          env: {
            KEEPER_BROKER_PIPE: '/tmp/custom-keeper/broker.sock',
            XDG_RUNTIME_DIR: '/run/user/1000',
          },
        }),
      ).toBe('/tmp/custom-keeper/broker.sock');
    });
  });

  describe('tryAutoPairWithKeeper', () => {
    it('auto-pairs over direct IPC, sets RAM credentials, and succeeds with ping() + redeemSecretRef()', async () => {
      const generatedSecret = crypto.randomBytes(32).toString('hex');
      const exePath =
        process.platform === 'win32'
          ? 'C:\\Program Files\\fish-runtime\\fish-runtime.exe'
          : '/opt/fish-runtime/fish-runtime';
      const createdAt = 1_766_000_000;

      brokerServer.receivedRequests.length = 0;
      brokerServer.setHandler((req, socket) => {
        if (req.operation === 'next_pair_consumer') {
          consumerServer.setExpectedConsumer(String(req.consumer_id), generatedSecret);
          socket.end(
            `${JSON.stringify({
              consumer_id: req.consumer_id,
              consumer_secret: generatedSecret,
              allowed_exe_path: req.allowed_exe_path,
              scope: 'autonomous_only',
              consumer_pipe: consumerServer.pipePath,
              created_at: createdAt,
            })}\n`,
          );
          return;
        }
        socket.end(`${JSON.stringify({ error: 'invalid_request' })}\n`);
      });

      const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

      try {
        const res = await tryAutoPairWithKeeper({
          consumerId: 'fish',
          exePath,
          brokerPipePath: brokerServer.pipePath,
          timeoutMs: 2_000,
        });

        expect(brokerServer.receivedRequests).toHaveLength(1);
        expect(brokerServer.receivedRequests[0]).toEqual({
          version: 1,
          operation: 'next_pair_consumer',
          consumer_id: 'fish',
          allowed_exe_path: exePath,
        });

        expect(res).toEqual({
          ok: true,
          consumerId: 'fish',
          consumerSecret: generatedSecret,
          scope: 'autonomous_only',
          consumerPipe: consumerServer.pipePath,
          allowedExePath: exePath,
          createdAt,
        });

        expect(logSpy).not.toHaveBeenCalled();
        expect(warnSpy).not.toHaveBeenCalled();
        expect(errSpy).not.toHaveBeenCalled();

        if (!res.ok) {
          throw new Error('Expected auto-pair success');
        }

        const client = new KeeperConsumerClient({ pipePath: consumerServer.pipePath });
        client.setCredentials(res.consumerId, res.consumerSecret);

        expect(client.getPairStatus()).toMatchObject({
          state: 'paired_ram',
          consumerId: 'fish',
          keychainStorage: 'ram_only',
        });

        const pingRes = await client.ping();
        expect(pingRes).toEqual({ ok: true, keeperVersion: '0.3.2' });

        const secretRef = makeSecretRef('autopair-e2e-1');
        const vaultId = '11111111-1111-4111-8111-111111111111';
        const entryId = '22222222-2222-4222-8222-222222222222';
        consumerServer.registerSecret(secretRef, {
          origin: 'https://192.0.2.1',
          value: 'Autonomous!Pass#2026',
          vaultId,
          entryId,
        });

        const redeemed = await client.redeemSecretRef({
          op: 'consumer_redeem_secret_ref',
          consumer_id: res.consumerId,
          consumer_secret: res.consumerSecret,
          origin: 'https://192.0.2.1',
          secret_ref: secretRef,
        });
        expect(redeemed.ok).toBe(true);
        if (redeemed.ok) {
          expect(Buffer.from(redeemed.value_b64, 'base64').toString('utf8')).toBe(
            'Autonomous!Pass#2026',
          );
        }

        client.clearCredentials();
        expect(client.hasCredentials()).toBe(false);
        expect(client.getPairStatus().state).toBe('unpaired');
      } finally {
        logSpy.mockRestore();
        warnSpy.mockRestore();
        errSpy.mockRestore();
      }
    });

    it('gracefully returns { ok: false, code: "declined" } when Keeper has no unlocked autonomous vault', async () => {
      brokerServer.setHandler((_req, socket) => {
        socket.end(
          `${JSON.stringify({
            error: 'declined',
            detail:
              'Autonomous consumer pairing requires at least one unlocked vault in Autonomous Sandbox Mode.',
          })}\n`,
        );
      });

      const res = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        timeoutMs: 1_000,
      });

      expect(res).toEqual({
        ok: false,
        code: 'declined',
        reason:
          'Autonomous consumer pairing requires at least one unlocked vault in Autonomous Sandbox Mode.',
      });
    });

    it('gracefully returns { ok: false, code: "paused" } when Keeper agent access is paused', async () => {
      brokerServer.setHandler((_req, socket) => {
        socket.end(
          `${JSON.stringify({
            error: 'paused',
            detail: 'Agent access is paused.',
          })}\n`,
        );
      });

      const res = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        timeoutMs: 1_000,
      });

      expect(res).toEqual({
        ok: false,
        code: 'paused',
        reason: 'Agent access is paused.',
      });
    });

    it('gracefully returns { ok: false, code: "timeout" } without throwing when broker hangs', async () => {
      const openSockets: net.Socket[] = [];
      brokerServer.setHandler((_req, socket) => {
        openSockets.push(socket);
      });

      const started = Date.now();
      const res = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        timeoutMs: 150,
      });
      const elapsed = Date.now() - started;

      for (const s of openSockets) {
        s.destroy();
      }

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe('timeout');
        expect(res.reason).toContain('150ms');
      }
      expect(elapsed).toBeLessThan(1_500);
    });

    it('gracefully returns { ok: false } on missing broker pipe without throwing', async () => {
      const missingPath = makePipePath('fish-keeper-nonexistent-broker');
      const res = await tryAutoPairWithKeeper({
        brokerPipePath: missingPath,
        timeoutMs: 500,
      });

      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(['ENOENT', 'ECONNREFUSED', 'pipe_unreachable']).toContain(res.code);
      }
    });

    it('rejects malformed or mismatched broker responses cleanly without leaking raw payload', async () => {
      const secretLookingGarbage = 'RAW_LEAK_SENSITIVE_TOKEN_9876543210';
      brokerServer.setHandler((_req, socket) => {
        socket.end(`not-valid-json-${secretLookingGarbage}\n`);
      });

      const badJson = await tryAutoPairWithKeeper({
        brokerPipePath: brokerServer.pipePath,
        timeoutMs: 1_000,
      });
      expect(badJson.ok).toBe(false);
      if (!badJson.ok) {
        expect(badJson.code).toBe('protocol_error');
        expect(badJson.reason).not.toContain(secretLookingGarbage);
      }

      brokerServer.setHandler((_req, socket) => {
        socket.end(
          `${JSON.stringify({
            consumer_id: 'wrong-consumer',
            consumer_secret: 'a'.repeat(64),
          })}\n`,
        );
      });

      const mismatched = await tryAutoPairWithKeeper({
        consumerId: 'fish',
        brokerPipePath: brokerServer.pipePath,
        timeoutMs: 1_000,
      });
      expect(mismatched.ok).toBe(false);
      if (!mismatched.ok) {
        expect(mismatched.code).toBe('protocol_error');
      }
    });

    it('rejects invalid consumerId or exePath before connecting', async () => {
      const badId = await tryAutoPairWithKeeper({
        consumerId: 'bad\0id',
        brokerPipePath: brokerServer.pipePath,
      });
      expect(badId.ok).toBe(false);
      if (!badId.ok) {
        expect(badId.code).toBe('invalid_request');
      }

      const badExe = await tryAutoPairWithKeeper({
        exePath: '',
        brokerPipePath: brokerServer.pipePath,
      });
      expect(badExe.ok).toBe(false);
      if (!badExe.ok) {
        expect(badExe.code).toBe('invalid_request');
      }
    });
  });
});
