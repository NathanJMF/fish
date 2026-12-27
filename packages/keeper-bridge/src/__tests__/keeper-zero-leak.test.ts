import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import { PNG } from 'pngjs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type {
  CdpEventHandler,
  CdpSessionTransport,
  HttpOrigin,
  SecretField,
  SecretRefToken,
  SessionLock,
  WithExclusiveOptions,
} from '@fish/protocol';
import {
  FISH_MASKED_ATTRIBUTE,
  FISH_MASKED_ATTRIBUTE_VALUE,
  KeeperConsumerClient,
  KeeperConsumerError,
  REDACTED_PLACEHOLDER,
  SecretInjectionError,
  SecretRedactor,
  SessionRedactorGuard,
  TaintedSessionError,
  ZeroLeakSecretInjector,
  buildMaskCss,
  maskPngRedactionRects,
  resolveDefaultConsumerPipePath,
  type AuthoritativeFrameInfo,
  type SessionOriginProvider,
} from '../index.js';

const CONSUMER_ID = 'fish-runtime-test';
const CONSUMER_SECRET = 'ksec_test_9f8e7d6c5b4a3210fedcba9876543210';
const VAULT_ID = '11111111-1111-4111-8111-111111111111';
const ENTRY_ID = '22222222-2222-4222-8222-222222222222';

function makeSecretRef(seedHex: string): SecretRefToken {
  const digest = crypto.createHash('sha256').update(seedHex).digest('hex');
  return `kpref_${digest}`;
}

interface StoredMockSecret {
  origin: HttpOrigin;
  field: SecretField;
  fieldName?: string;
  value: string;
  useBase64Alias?: boolean;
  delayMs?: number;
  onBeforeRespond?: () => Promise<void> | void;
  redeemed?: boolean;
}

class MockKeeperConsumerPipeServer {
  public readonly pipePath: string;
  private readonly server: net.Server;
  private readonly secrets = new Map<string, StoredMockSecret>();
  private readonly expectedSecretBuf = Buffer.from(CONSUMER_SECRET, 'utf8');

  constructor() {
    const suffix = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
    this.pipePath =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\fish-keeper-test-${suffix}`
        : path.join(os.tmpdir(), `fish-keeper-test-${suffix}.sock`);

    this.server = net.createServer((socket) => {
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        void this.handleLine(socket, line);
      });
    });
  }

  public registerSecret(secretRef: SecretRefToken, entry: StoredMockSecret): void {
    this.secrets.set(secretRef, { ...entry, redeemed: false });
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
        // ignore
      }
    }
  }

  private verifyConsumerSecret(provided: string): boolean {
    const providedBuf = Buffer.from(provided, 'utf8');
    if (providedBuf.byteLength !== this.expectedSecretBuf.byteLength) {
      return false;
    }
    return crypto.timingSafeEqual(providedBuf, this.expectedSecretBuf);
  }

  private async handleLine(socket: net.Socket, line: string): Promise<void> {
    let req: Record<string, unknown>;
    try {
      req = JSON.parse(line) as Record<string, unknown>;
    } catch {
      socket.end(`${JSON.stringify({ ok: false, error_code: 'invalid_request', message: 'Invalid JSON' })}\n`);
      return;
    }

    const op = req.op ?? req.operation;
    if (op === 'consumer_ping') {
      socket.end(`${JSON.stringify({ ok: true, keeper_version: '0.3.2-mock' })}\n`);
      return;
    }

    if (op !== 'consumer_redeem_secret_ref') {
      socket.end(
        `${JSON.stringify({ ok: false, error_code: 'invalid_request', message: 'Unknown operation' })}\n`,
      );
      return;
    }

    const consumerId = typeof req.consumer_id === 'string' ? req.consumer_id : '';
    const consumerSecret = typeof req.consumer_secret === 'string' ? req.consumer_secret : '';
    const origin = typeof req.origin === 'string' ? req.origin : '';
    const secretRef = typeof req.secret_ref === 'string' ? req.secret_ref : '';

    if (consumerId !== CONSUMER_ID || !this.verifyConsumerSecret(consumerSecret)) {
      socket.end(
        `${JSON.stringify({ ok: false, error_code: 'unauthorized', message: 'Invalid consumer credentials' })}\n`,
      );
      return;
    }

    const stored = this.secrets.get(secretRef);
    if (!stored || stored.redeemed) {
      socket.end(
        `${JSON.stringify({ ok: false, error_code: 'not_found', message: 'secret_ref not found or already redeemed' })}\n`,
      );
      return;
    }

    if (stored.origin !== origin) {
      socket.end(
        `${JSON.stringify({ ok: false, error_code: 'scope_mismatch', message: 'Origin mismatch for secret_ref' })}\n`,
      );
      return;
    }

    if (stored.onBeforeRespond) {
      await stored.onBeforeRespond();
    }
    if (stored.delayMs) {
      await new Promise((r) => setTimeout(r, stored.delayMs));
    }

    stored.redeemed = true;
    const b64 = Buffer.from(stored.value, 'utf8').toString('base64');
    const payload: Record<string, unknown> = {
      ok: true,
      consumer_id: CONSUMER_ID,
      origin: stored.origin,
      vault_id: VAULT_ID,
      entry_id: ENTRY_ID,
      field: stored.field,
      ...(stored.fieldName ? { field_name: stored.fieldName } : {}),
    };
    if (stored.useBase64Alias) {
      payload.value_base64 = b64;
    } else {
      payload.value_b64 = b64;
    }

    socket.end(`${JSON.stringify(payload)}\n`);
  }
}

class InMemorySessionLock implements SessionLock {
  public lastExclusiveOptions: WithExclusiveOptions | undefined;
  private controlEpoch = 1;
  private humanControl = false;
  private paused = false;
  private nonPreemptible = false;
  private activeAbort: AbortController | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  public async withExclusive<T>(
    fn: (signal: AbortSignal, controlEpoch: number) => Promise<T>,
    options?: WithExclusiveOptions,
  ): Promise<T> {
    this.lastExclusiveOptions = options;
    const run = async (): Promise<T> => {
      if (this.humanControl) {
        throw new Error('Human control is currently active');
      }
      if (this.paused) {
        throw new Error('Session is paused');
      }
      const controller = new AbortController();
      this.activeAbort = controller;
      this.nonPreemptible = Boolean(options?.nonPreemptible);
      const epoch = this.controlEpoch;
      try {
        return await fn(controller.signal, epoch);
      } finally {
        this.nonPreemptible = false;
        if (this.activeAbort === controller) {
          this.activeAbort = null;
        }
      }
    };

    const next = this.queue.then(run, run);
    this.queue = next.catch(() => undefined);
    return next;
  }

  public async acquireHumanTakeover(): Promise<number> {
    this.humanControl = true;
    this.paused = false;
    this.controlEpoch += 1;
    this.activeAbort?.abort();
    return this.controlEpoch;
  }

  public async releaseHumanTakeover(options?: { pause?: boolean }): Promise<number> {
    this.humanControl = false;
    this.paused = Boolean(options?.pause);
    this.controlEpoch += 1;
    return this.controlEpoch;
  }

  public async setPaused(paused: boolean): Promise<number> {
    this.paused = paused;
    this.controlEpoch += 1;
    return this.controlEpoch;
  }

  public isPaused(): boolean {
    return this.paused;
  }

  public isNonPreemptibleActive(): boolean {
    return this.nonPreemptible;
  }

  public getControlEpoch(): number {
    return this.controlEpoch;
  }

  public isHumanControl(): boolean {
    return this.humanControl;
  }
}

interface MockDomElement {
  backendNodeId: number;
  tag: string;
  attributes: Record<string, string>;
  frameId: string;
  quad?: number[];
  value: string;
  mounted: boolean;
  axRole?: string;
  onFocusJumpTo?: number;
  onInputJumpTo?: number;
  describeReturnsZeroNodeId?: boolean;
}

class MockBrowserCdp implements CdpSessionTransport {
  public readonly calls: Array<{ method: string; params?: Record<string, unknown>; sessionId?: string }> = [];
  public readonly injectedCss: string[] = [];
  public readonly clickedCoords: Array<{ x: number; y: number }> = [];
  public focusedBackendNodeId: number | null = null;
  public frames = new Map<string, AuthoritativeFrameInfo>();
  public mainFrameId = 'frame_main';
  public formAction: string | null = null;
  public readonly elements = new Map<number, MockDomElement>();
  public onBeforeInsertText?: () => void;

  private styleSheetCounter = 0;
  private readonly handlers = new Map<string, Set<CdpEventHandler>>();

  constructor() {
    this.frames.set('frame_main', {
      frameId: 'frame_main',
      loaderId: 'loader_1',
      url: 'https://192.0.2.1/webpages/index.html#/login',
      origin: 'https://192.0.2.1',
    });
  }

  public addElement(el: MockDomElement): void {
    this.elements.set(el.backendNodeId, el);
  }

  public getOriginProvider(): SessionOriginProvider {
    return {
      getFrameInfo: async (frameId?: string): Promise<AuthoritativeFrameInfo> => {
        const targetId = frameId ?? this.mainFrameId;
        const found = this.frames.get(targetId);
        if (!found) {
          throw new Error(`Frame not found: ${targetId}`);
        }
        return { ...found };
      },
    };
  }

  public on(event: string, handler: CdpEventHandler): void {
    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
    }
    set.add(handler);
  }

  public off(event: string, handler: CdpEventHandler): void {
    this.handlers.get(event)?.delete(handler);
  }

  public async send<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T> {
    this.calls.push({ method, params, sessionId });

    switch (method) {
      case 'Page.getFrameTree': {
        const main = this.frames.get(this.mainFrameId)!;
        const childFrames = Array.from(this.frames.values())
          .filter((f) => f.frameId !== this.mainFrameId)
          .map((f) => ({
            frame: {
              id: f.frameId,
              loaderId: f.loaderId,
              url: f.url,
              securityOrigin: f.origin,
            },
          }));
        return {
          frameTree: {
            frame: {
              id: main.frameId,
              loaderId: main.loaderId,
              url: main.url,
              securityOrigin: main.origin,
            },
            childFrames,
          },
        } as T;
      }

      case 'DOM.describeNode': {
        const id = params?.backendNodeId as number;
        const el = this.elements.get(id);
        if (!el || !el.mounted) {
          throw new Error(`Could not find node with backendNodeId ${id}`);
        }
        const flatAttrs: string[] = [];
        for (const [k, v] of Object.entries(el.attributes)) {
          flatAttrs.push(k, v);
        }
        return {
          node: {
            nodeId: el.describeReturnsZeroNodeId ? 0 : id,
            backendNodeId: el.backendNodeId,
            nodeType: 1,
            nodeName: el.tag.toUpperCase(),
            localName: el.tag.toLowerCase(),
            attributes: flatAttrs,
            frameId: el.frameId,
          },
        } as T;
      }

      case 'DOM.pushNodesByBackendIdsToFrontend': {
        const backendIds = Array.isArray(params?.backendNodeIds)
          ? (params.backendNodeIds as number[])
          : [];
        return {
          nodeIds: backendIds.map((bid) => (this.elements.has(bid) ? bid : 0)),
        } as T;
      }

      case 'DOM.setAttributeValue': {
        const nodeId = params?.nodeId as number;
        const name = String(params?.name ?? '');
        const value = String(params?.value ?? '');
        const el = this.elements.get(nodeId);
        if (el && name) {
          el.attributes[name] = value;
        }
        return {} as T;
      }

      case 'DOM.getDocument': {
        const formChildren = Array.from(this.elements.values())
          .filter((el) => el.mounted)
          .map((el) => {
            const flatAttrs: string[] = [];
            for (const [k, v] of Object.entries(el.attributes)) {
              flatAttrs.push(k, v);
            }
            return {
              nodeId: el.backendNodeId,
              backendNodeId: el.backendNodeId,
              nodeType: 1,
              nodeName: el.tag.toUpperCase(),
              localName: el.tag.toLowerCase(),
              attributes: flatAttrs,
              frameId: el.frameId,
            };
          });

        const formAttrs = this.formAction !== null ? ['action', this.formAction] : [];
        return {
          root: {
            nodeId: 1,
            backendNodeId: 1,
            nodeType: 9,
            nodeName: '#document',
            children: [
              {
                nodeId: 2,
                backendNodeId: 2,
                nodeType: 1,
                nodeName: 'FORM',
                localName: 'form',
                attributes: formAttrs,
                children: formChildren,
              },
            ],
          },
        } as T;
      }

      case 'DOM.getContentQuads': {
        const id = params?.backendNodeId as number;
        const el = this.elements.get(id);
        if (!el || !el.mounted || !el.quad) {
          throw new Error(`Could not find node with backendNodeId ${id}`);
        }
        return { quads: [el.quad] } as T;
      }

      case 'Accessibility.getFullAXTree': {
        const nodes = Array.from(this.elements.values())
          .filter((el) => el.mounted)
          .map((el) => {
            const isPassword = el.tag === 'input' && el.attributes.type === 'password';
            const props: Array<{ name: string; value: { type: string; value: unknown } }> = [];
            if (isPassword) {
              props.push({ name: 'secret', value: { type: 'boolean', value: true } });
              props.push({ name: 'inputType', value: { type: 'string', value: 'password' } });
            }
            if (this.focusedBackendNodeId === el.backendNodeId) {
              props.push({ name: 'focused', value: { type: 'boolean', value: true } });
            }
            return {
              nodeId: `ax_${el.backendNodeId}`,
              backendDOMNodeId: el.backendNodeId,
              frameId: el.frameId,
              role: { type: 'role', value: el.axRole ?? 'textbox' },
              value: {
                type: 'string',
                value: isPassword ? '•'.repeat(el.value.length) : el.value,
              },
              properties: props,
            };
          });
        return { nodes } as T;
      }

      case 'CSS.createStyleSheet': {
        this.styleSheetCounter += 1;
        return { styleSheetId: `sheet_${this.styleSheetCounter}` } as T;
      }

      case 'CSS.setStyleSheetText': {
        const text = typeof params?.text === 'string' ? params.text : '';
        this.injectedCss.push(text);
        return {} as T;
      }

      case 'DOM.focus': {
        const id = params?.backendNodeId as number;
        const el = this.elements.get(id);
        if (!el || !el.mounted) {
          throw new Error(`Cannot focus missing node ${id}`);
        }
        this.focusedBackendNodeId = el.onFocusJumpTo ?? id;
        return {} as T;
      }

      case 'Input.dispatchKeyEvent': {
        const key = params?.key;
        if (key === 'Backspace' && this.focusedBackendNodeId !== null) {
          const focused = this.elements.get(this.focusedBackendNodeId);
          if (focused) {
            focused.value = '';
          }
        }
        return {} as T;
      }

      case 'Input.insertText': {
        this.onBeforeInsertText?.();
        const text = typeof params?.text === 'string' ? params.text : '';
        if (this.focusedBackendNodeId !== null) {
          const focused = this.elements.get(this.focusedBackendNodeId);
          if (focused) {
            focused.value += text;
            if (focused.onInputJumpTo !== undefined) {
              this.focusedBackendNodeId = focused.onInputJumpTo;
            }
          }
        }
        return {} as T;
      }

      case 'Input.dispatchMouseEvent': {
        if (params?.type === 'mousePressed') {
          this.clickedCoords.push({
            x: Number(params.x ?? 0),
            y: Number(params.y ?? 0),
          });
        }
        return {} as T;
      }

      default:
        return {} as T;
    }
  }
}

function createSolidPng(width: number, height: number, rgba: [number, number, number, number]): Buffer {
  const png = new PNG({ width, height });
  for (let i = 0; i < png.data.length; i += 4) {
    png.data[i] = rgba[0];
    png.data[i + 1] = rgba[1];
    png.data[i + 2] = rgba[2];
    png.data[i + 3] = rgba[3];
  }
  return PNG.sync.write(png);
}

describe('@fish/keeper-bridge — Zero-Leak Consumer Pipe, Redactor & Injector', () => {
  const pipeServer = new MockKeeperConsumerPipeServer();

  beforeAll(async () => {
    await pipeServer.start();
  });

  afterAll(async () => {
    await pipeServer.close();
  });

  describe('KeeperConsumerClient over real OS named pipe / Unix socket', () => {
    it('resolves platform-specific default Keeper v0.3.1 Consumer Pipe paths', () => {
      expect(
        resolveDefaultConsumerPipePath({
          platform: 'win32',
          ownerSid: 'S-1-5-21-1000-2000-3000-1001',
          env: {},
        }),
      ).toBe('\\\\.\\pipe\\keeper-consumer-S-1-5-21-1000-2000-3000-1001');

      expect(
        resolveDefaultConsumerPipePath({
          platform: 'linux',
          env: { XDG_RUNTIME_DIR: '/run/user/1000' },
        }),
      ).toBe('/run/user/1000/keeper/consumer.sock');
    });

    it('redeems single-use secret_ref, supports value_base64 alias, rejects wrong secret & origin mismatch, and zeroizes RAM credentials', async () => {
      const secretRef = makeSecretRef('pipe-basic-1');
      pipeServer.registerSecret(secretRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'Router!Pass/2026',
        useBase64Alias: true,
      });

      const client = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });

      expect(JSON.stringify(client)).not.toContain(CONSUMER_SECRET);
      expect(util.inspect(client)).not.toContain(CONSUMER_SECRET);

      const ping = await client.ping();
      expect(ping).toEqual({ ok: true, keeperVersion: '0.3.2-mock' });

      await expect(
        client.redeem({
          origin: 'https://evil.example',
          secretRef,
        }),
      ).rejects.toMatchObject({ code: 'scope_mismatch' });

      const redeemed = await client.redeem({
        origin: 'https://192.0.2.1',
        secretRef,
      });
      try {
        expect(redeemed.origin).toBe('https://192.0.2.1');
        expect(redeemed.field).toBe('password');
        expect(redeemed.value.toString('utf8')).toBe('Router!Pass/2026');
      } finally {
        redeemed.value.fill(0);
      }

      await expect(
        client.redeem({
          origin: 'https://192.0.2.1',
          secretRef,
        }),
      ).rejects.toMatchObject({ code: 'not_found' });

      const badClient = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: 'wrong_secret_value_12345',
      });
      const secretRef2 = makeSecretRef('pipe-basic-2');
      pipeServer.registerSecret(secretRef2, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'AnotherSecret!99',
      });
      await expect(
        badClient.redeem({
          origin: 'https://192.0.2.1',
          secretRef: secretRef2,
        }),
      ).rejects.toMatchObject({ code: 'unauthorized' });
      badClient.clearCredentials();

      client.clearCredentials();
      expect(client.hasCredentials()).toBe(false);
      await expect(
        client.redeem({
          origin: 'https://192.0.2.1',
          secretRef: secretRef2,
        }),
      ).rejects.toBeInstanceOf(KeeperConsumerError);
    });
  });

  describe('ID-less TOTP/custom input masking (data-fish-masked="1") & getRedactionRects', () => {
    it('stamps data-fish-masked="1" on ID-less TOTP/password inputs (even when describeNode returns nodeId=0), injects idempotent CSS rule, skips username, and includes [data-fish-masked="1"] in getRedactionRects', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const cdp = new MockBrowserCdp();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      // Username input (should NOT get data-fish-masked)
      cdp.addElement({
        backendNodeId: 350,
        tag: 'input',
        attributes: { type: 'text', name: 'user' },
        frameId: 'frame_main',
        quad: [10, 10, 210, 10, 210, 40, 10, 40],
        value: '',
        mounted: true,
      });

      // ID-less TOTP <input type="tel"> with describeReturnsZeroNodeId: true (simulating real Chromium)
      cdp.addElement({
        backendNodeId: 351,
        tag: 'input',
        attributes: { type: 'tel', name: 'totp_code' }, // NO id attribute!
        frameId: 'frame_main',
        quad: [20, 80, 180, 80, 180, 110, 20, 110],
        value: '',
        mounted: true,
        describeReturnsZeroNodeId: true,
      });

      // Second ID-less TOTP input on the same frame to verify CSS injection idempotency
      cdp.addElement({
        backendNodeId: 352,
        tag: 'input',
        attributes: { type: 'text', name: 'backup_code' }, // NO id attribute!
        frameId: 'frame_main',
        quad: [20, 130, 180, 130, 180, 160, 20, 160],
        value: '',
        mounted: true,
      });

      // 1. Fill username -> MUST NOT set data-fish-masked="1" or inject masking CSS
      const userRef = makeSecretRef('idless-username');
      pipeServer.registerSecret(userRef, {
        origin: 'https://192.0.2.1',
        field: 'username',
        value: 'operator',
      });
      await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        sessionOriginProvider: cdp.getOriginProvider(),
        target: { backendNodeId: 350, frameId: 'frame_main' },
        secretRef: userRef,
      });
      expect(cdp.elements.get(350)?.attributes[FISH_MASKED_ATTRIBUTE]).toBeUndefined();
      expect(cdp.injectedCss).toHaveLength(0);
      expect(lock.lastExclusiveOptions).toEqual({ nonPreemptible: true });

      // 2. Fill ID-less TOTP #1 -> MUST stamp data-fish-masked="1" via pushNodesByBackendIdsToFrontend + DOM.setAttributeValue AND inject [data-fish-masked="1"] CSS!
      const totpRef1 = makeSecretRef('idless-totp-1');
      pipeServer.registerSecret(totpRef1, {
        origin: 'https://192.0.2.1',
        field: 'totp',
        value: '123456',
      });
      await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        sessionOriginProvider: cdp.getOriginProvider(),
        target: { backendNodeId: 351, frameId: 'frame_main' },
        secretRef: totpRef1,
      });

      expect(cdp.elements.get(351)?.attributes[FISH_MASKED_ATTRIBUTE]).toBe(
        FISH_MASKED_ATTRIBUTE_VALUE,
      );
      expect(cdp.injectedCss).toHaveLength(1);
      expect(cdp.injectedCss[0]).toContain('[data-fish-masked="1"]');
      expect(cdp.injectedCss[0]).toContain('-webkit-text-security: disc !important');
      expect(buildMaskCss()).toContain('[data-fish-masked="1"]');

      // 3. Fill ID-less TOTP #2 on SAME frame/loader -> stamps data-fish-masked="1" AND does NOT duplicate identical CSS rule!
      const totpRef2 = makeSecretRef('idless-totp-2');
      pipeServer.registerSecret(totpRef2, {
        origin: 'https://192.0.2.1',
        field: 'totp',
        value: '998877',
      });
      await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        sessionOriginProvider: cdp.getOriginProvider(),
        target: { backendNodeId: 352, frameId: 'frame_main' },
        secretRef: totpRef2,
      });

      expect(cdp.elements.get(352)?.attributes[FISH_MASKED_ATTRIBUTE]).toBe(
        FISH_MASKED_ATTRIBUTE_VALUE,
      );
      // Idempotent CSS injection: still only 1 stylesheet created for identical rule on same loaderId!
      expect(cdp.injectedCss).toHaveLength(1);

      // 4. Fresh SessionRedactorGuard (with EMPTY taintedNodeIds) calling getRedactionRects(cdp)
      //    MUST STILL pick up any DOM element carrying [data-fish-masked="1"]!
      const freshGuard = new SessionRedactorGuard();
      expect(freshGuard.isTaintedNode(351)).toBe(false);
      expect(freshGuard.isTaintedNode(352)).toBe(false);
      const rects = await freshGuard.getRedactionRects(cdp);
      expect(rects).toContainEqual({
        x: 20,
        y: 80,
        width: 160,
        height: 30,
        backendNodeId: 351,
        frameId: 'frame_main',
      });
      expect(rects).toContainEqual({
        x: 20,
        y: 130,
        width: 160,
        height: 30,
        backendNodeId: 352,
        frameId: 'frame_main',
      });

      consumer.clearCredentials();
    });
  });

  describe('Vue SPA router login — Replacement-Proof Show Password, Multi-Variant Scrubbing & Permanent Tainting', () => {
    it('injects password, defends against type="text" & v-if replacement nodes, scrubs all encodings + SHA-256/MD5, and permanently blocks evaluate/shortcuts', async () => {
      const routerPassword = '  Rtr!Adm/Demo "Pass" \\ 2026  ';
      const trimmedPassword = routerPassword.trim();
      const secretRef = makeSecretRef('router-vue-login');

      pipeServer.registerSecret(secretRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: routerPassword,
      });

      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();
      const cdp = new MockBrowserCdp();
      const injector = new ZeroLeakSecretInjector();

      cdp.addElement({
        backendNodeId: 101,
        tag: 'input',
        attributes: { id: 'pc-login-password', type: 'password' },
        frameId: 'frame_main',
        quad: [100, 200, 300, 200, 300, 232, 100, 232],
        value: 'stale-old-value',
        mounted: true,
      });

      const lifecycleEvents: string[] = [];
      const result = await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        sessionOriginProvider: cdp.getOriginProvider(),
        target: { ref: '@e3', backendNodeId: 101, frameId: 'frame_main' },
        secretRef,
        screencast: {
          pause: () => {
            lifecycleEvents.push('screencast:pause');
          },
          resume: () => {
            lifecycleEvents.push('screencast:resume');
          },
        },
        insertUserCss: async (css) => {
          lifecycleEvents.push(`css:${css}`);
        },
      });

      expect(result).toEqual({
        filled: true,
        origin: 'https://192.0.2.1',
        field: 'password',
        tabTainted: true,
        submitted: false,
      });
      expect(JSON.stringify(result)).not.toContain(trimmedPassword);
      expect(JSON.stringify(result)).not.toContain(secretRef);
      expect(cdp.elements.get(101)?.attributes[FISH_MASKED_ATTRIBUTE]).toBe('1');

      expect(lifecycleEvents[0]).toContain('-webkit-text-security: disc !important');
      expect(lifecycleEvents[0]).toContain('[data-fish-masked="1"]');
      expect(lifecycleEvents[1]).toBe('screencast:pause');
      expect(lifecycleEvents[2]).toBe('screencast:resume');
      expect(cdp.elements.get(101)?.value).toBe(routerPassword);
      expect(
        cdp.calls.some((c) => c.method === 'Input.insertText' && c.sessionId === undefined),
      ).toBe(true);

      const rawBuf = Buffer.from(routerPassword, 'utf8');
      const trimmedBuf = Buffer.from(trimmedPassword, 'utf8');
      const urlUpper = encodeURIComponent(trimmedPassword);
      const urlLower = urlUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
      const urlPlus = urlUpper.replace(/%20/g, '+');
      const b64 = trimmedBuf.toString('base64');
      const b64Url = trimmedBuf.toString('base64url');
      const jsonEscaped = JSON.stringify(trimmedPassword).slice(1, -1);
      const hexLower = trimmedBuf.toString('hex');
      const hexUpper = hexLower.toUpperCase();
      const sha256Raw = crypto.createHash('sha256').update(rawBuf).digest('hex');
      const md5Trimmed = crypto.createHash('md5').update(trimmedBuf).digest('hex').toUpperCase();

      const leakSamples = [
        `raw=${routerPassword}`,
        `trimmed=${trimmedPassword}`,
        `urlUpper=${urlUpper}`,
        `urlLower=${urlLower}`,
        `urlPlus=${urlPlus}`,
        `b64=${b64}`,
        `b64Url=${b64Url}`,
        `json={"pwd":"${jsonEscaped}"}`,
        `hexLower=${hexLower}`,
        `hexUpper=${hexUpper}`,
        `sha256=${sha256Raw}&ok=1`,
        `md5="${md5Trimmed}"`,
      ];

      for (const sample of leakSamples) {
        const scrubbed = redactor.scrubText(sample);
        expect(scrubbed).toContain(REDACTED_PLACEHOLDER);
        expect(scrubbed).not.toContain(trimmedPassword);
        expect(scrubbed).not.toContain(b64);
        expect(scrubbed).not.toContain(sha256Raw);
        expect(scrubbed).not.toContain(md5Trimmed);
      }

      const extendedHex = `a${sha256Raw}`;
      expect(redactor.scrubText(extendedHex)).toBe(extendedHex);

      // Show Password Attack #1: in-place mutation type="password" -> type="text" on SAME backendNodeId (101)
      cdp.elements.get(101)!.attributes.type = 'text';
      const rectsAfterTypeMutation = await redactor.getRedactionRects(cdp);
      expect(rectsAfterTypeMutation.some((r) => r.backendNodeId === 101)).toBe(true);

      // Show Password Attack #2: Vue v-if unmounts node 101 and mounts brand-new <input type="text"> node 909
      cdp.elements.get(101)!.mounted = false;
      cdp.addElement({
        backendNodeId: 909,
        tag: 'input',
        attributes: { id: 'pc-login-password-visible', type: 'text' },
        frameId: 'frame_main',
        quad: [120, 210, 320, 210, 320, 240, 120, 240],
        value: routerPassword,
        mounted: true,
      });

      expect(redactor.isTaintedNode(909)).toBe(false);
      const rectsAfterVueReplacement = await redactor.getRedactionRects(cdp);
      expect(redactor.isTaintedNode(909)).toBe(true);
      expect(rectsAfterVueReplacement).toContainEqual({
        x: 120,
        y: 210,
        width: 200,
        height: 30,
        backendNodeId: 909,
        frameId: 'frame_main',
      });

      const whitePng = createSolidPng(1280, 720, [255, 255, 255, 255]);
      const maskedPng = maskPngRedactionRects(whitePng, rectsAfterVueReplacement, {
        viewportWidth: 640,
        viewportHeight: 360,
        marginCssPx: 4,
        fillRgba: [15, 23, 42, 255],
      });
      const decoded = PNG.sync.read(maskedPng);
      const insideIdx = (412 * 1280 + 232) * 4;
      expect([
        decoded.data[insideIdx],
        decoded.data[insideIdx + 1],
        decoded.data[insideIdx + 2],
        decoded.data[insideIdx + 3],
      ]).toEqual([15, 23, 42, 255]);
      expect([decoded.data[0], decoded.data[1], decoded.data[2], decoded.data[3]]).toEqual([
        255, 255, 255, 255,
      ]);

      cdp.elements.get(909)!.mounted = false;
      cdp.frames.set('frame_main', {
        frameId: 'frame_main',
        loaderId: 'loader_1',
        url: 'https://192.0.2.1/webpages/index.html#/dashboard',
        origin: 'https://192.0.2.1',
      });

      expect(redactor.isSessionTainted()).toBe(true);
      expect(() => redactor.assertEvaluateAllowed()).toThrowError(TaintedSessionError);
      try {
        redactor.assertEvaluateAllowed();
      } catch (err) {
        expect((err as TaintedSessionError).code).toBe('TAINTED_SESSION_EVALUATE_BLOCKED');
      }

      const blockedActions = [
        'Ctrl+C',
        'Ctrl+X',
        'Ctrl+V',
        'Ctrl+S',
        'Ctrl+P',
        'Ctrl+U',
        'Meta+C',
        'Meta+X',
        'Meta+V',
        'Ctrl+Insert',
        'Shift+Delete',
        'clipboard_copy',
        'drag_from_tainted',
        'context_menu',
        { kind: 'press', key: 'c', modifiers: ['Control'] },
        { kind: 'press', key: 'v', modifiers: ['Meta'] },
        { kind: 'type', backendNodeId: 909 },
        { kind: 'focus', backendNodeId: 101 },
        { kind: 'drag', backendNodeId: 909 },
      ] as const;

      for (const action of blockedActions) {
        expect(() => redactor.assertActionAllowed(action)).toThrowError(TaintedSessionError);
      }

      expect(() =>
        redactor.assertActionAllowed({ kind: 'focus', backendNodeId: 101, clearing: true }),
      ).not.toThrow();
      expect(() =>
        redactor.assertActionAllowed({ kind: 'click', backendNodeId: 500 }),
      ).not.toThrow();
      expect(() =>
        redactor.assertActionAllowed({ kind: 'clipboard_copy', isHumanControl: true }),
      ).not.toThrow();
      expect(() =>
        redactor.assertActionAllowed({ kind: 'evaluate', isHumanControl: true }),
      ).toThrowError(TaintedSessionError);

      const childGuard = redactor.forkForChildSession();
      expect(childGuard.isSessionTainted()).toBe(true);
      expect(childGuard.scrubText(`leaked=${b64}`)).toBe(`leaked=${REDACTED_PLACEHOLDER}`);
      childGuard.zeroize();

      redactor.zeroize();
      expect(redactor.isSessionTainted()).toBe(true);
      expect(() => redactor.assertEvaluateAllowed()).toThrowError(TaintedSessionError);
      expect(redactor.scrubText(trimmedPassword)).toBe(trimmedPassword);

      consumer.clearCredentials();
    });

    it('enforces >= 6 byte minimum for text scrubbing and never scrubs Username fields', () => {
      const guard = new SessionRedactorGuard();

      guard.registerSecret(Buffer.from('super_admin_account', 'utf8'), 'username');
      expect(guard.scrubText('Logged in as super_admin_account')).toBe(
        'Logged in as super_admin_account',
      );

      guard.registerSecret(Buffer.from('admin', 'utf8'), 'password');
      guard.addTaintedNode(42);
      expect(guard.scrubText('Welcome to admin panel')).toBe('Welcome to admin panel');
      expect(guard.scrubNodeValue(42, 'admin')).toBe(REDACTED_PLACEHOLDER);

      const adminMd5 = crypto.createHash('md5').update('admin').digest('hex');
      expect(guard.scrubText(`hash=${adminMd5}`)).toBe(`hash=${REDACTED_PLACEHOLDER}`);

      const rawRedactor = new SecretRedactor();
      rawRedactor.registerSecret(Buffer.from('LongSecret!2026', 'utf8'), 'password');
      expect(rawRedactor.containsSecret('LongSecret!2026')).toBe(true);
      rawRedactor.zeroize();
      expect(rawRedactor.containsSecret('LongSecret!2026')).toBe(false);
    });

    it('tracks OOPIF cdpSessionId on tainted nodes, resolves OOPIF redaction rects with iframe offsets, and isolates forkForChildSession()', async () => {
      const oopifPassword = 'OopifSubframe!Secret#42';
      const secretRef = makeSecretRef('oopif-redaction-test');
      pipeServer.registerSecret(secretRef, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: oopifPassword,
      });

      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      const oopifSessionId = 'oopif-session-auth-1';
      const oopifFrameId = 'frame_oopif_auth';
      const recordedCalls: Array<{ method: string; params?: Record<string, unknown>; sessionId?: string }> = [];
      let oopifInputValue = '';

      const oopifCdp: CdpSessionTransport = {
        on() {},
        off() {},
        async send<T = Record<string, unknown>>(
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ): Promise<T> {
          recordedCalls.push({ method, params, sessionId });

          if (method === 'Page.getFrameTree' && sessionId === oopifSessionId) {
            return {
              frameTree: {
                frame: {
                  id: oopifFrameId,
                  loaderId: 'loader_oopif_1',
                  url: 'https://sso.example.local:8443/embed/login',
                  securityOrigin: 'https://sso.example.local:8443',
                },
              },
            } as T;
          }

          if (method === 'DOM.describeNode' && sessionId === oopifSessionId && params?.backendNodeId === 901) {
            return {
              node: {
                nodeId: 901,
                backendNodeId: 901,
                nodeType: 1,
                nodeName: 'INPUT',
                localName: 'input',
                attributes: ['type', 'password', 'id', 'sso-pw'],
                frameId: oopifFrameId,
              },
            } as T;
          }

          if (method === 'DOM.focus' && sessionId === oopifSessionId) {
            return {} as T;
          }

          if (
            method === 'Input.dispatchKeyEvent' &&
            sessionId === oopifSessionId &&
            params?.type === 'char'
          ) {
            oopifInputValue += String(params?.text ?? '');
            return {} as T;
          }

          if (method === 'DOM.getFrameOwner' && sessionId === undefined && params?.frameId === oopifFrameId) {
            return { backendNodeId: 55 } as T;
          }

          if (method === 'DOM.getContentQuads') {
            if (sessionId === undefined && params?.backendNodeId === 55) {
              return { quads: [[50, 120, 450, 120, 450, 420, 50, 420]] } as T;
            }
            if (sessionId === oopifSessionId && params?.backendNodeId === 901) {
              return { quads: [[10, 20, 210, 20, 210, 50, 10, 50]] } as T;
            }
            throw new Error(`Node ${String(params?.backendNodeId)} not found in session ${String(sessionId)}`);
          }

          if (method === 'Accessibility.getFullAXTree') {
            if (sessionId === oopifSessionId) {
              return {
                nodes: [
                  {
                    nodeId: 'ax_901',
                    backendDOMNodeId: 901,
                    frameId: oopifFrameId,
                    role: { value: 'textbox' },
                    value: { value: oopifInputValue },
                    properties: [{ name: 'focused', value: { value: true } }],
                  },
                ],
              } as T;
            }
            return { nodes: [] } as T;
          }

          if (method === 'DOM.getDocument') {
            return { root: { nodeId: 1, nodeType: 9, nodeName: '#document', children: [] } } as T;
          }

          return {} as T;
        },
      };

      const fillRes = await injector.fillSecret({
        cdp: oopifCdp,
        redactor,
        lock,
        consumer,
        target: {
          ref: '@f1e1',
          backendNodeId: 901,
          frameId: oopifFrameId,
          cdpSessionId: oopifSessionId,
        },
        secretRef,
      });
      expect(fillRes).toEqual({
        filled: true,
        origin: 'https://sso.example.local:8443',
        field: 'password',
        tabTainted: true,
        submitted: false,
      });
      expect(oopifInputValue).toBe(oopifPassword);
      expect(
        recordedCalls.some(
          (c) => c.method === 'Input.insertText' && c.sessionId === oopifSessionId,
        ),
      ).toBe(false);
      expect(
        recordedCalls.some(
          (c) => c.method === 'Runtime.evaluate' || c.method === 'Runtime.callFunctionOn',
        ),
      ).toBe(false);

      const oopifKeyEvents = recordedCalls.filter(
        (c) => c.method === 'Input.dispatchKeyEvent' && c.sessionId === oopifSessionId,
      );
      const oopifCharEvents = oopifKeyEvents.filter((c) => c.params?.type === 'char');
      expect(oopifCharEvents).toHaveLength(Array.from(oopifPassword).length);
      expect(oopifCharEvents.map((c) => String(c.params?.text ?? '')).join('')).toBe(
        oopifPassword,
      );

      const oopifClearEvents = oopifKeyEvents.filter((c) => c.params?.type !== 'char');
      expect(oopifClearEvents.map((c) => ({ type: c.params?.type, key: c.params?.key }))).toEqual([
        { type: 'rawKeyDown', key: 'a' },
        { type: 'keyUp', key: 'a' },
        { type: 'rawKeyDown', key: 'Backspace' },
        { type: 'keyUp', key: 'Backspace' },
      ]);
      for (const evt of oopifClearEvents) {
        expect(evt.params?.windowsVirtualKeyCode).toBeUndefined();
        expect(evt.params?.nativeVirtualKeyCode).toBeUndefined();
        expect(evt.params?.commands).toBeUndefined();
      }

      expect(redactor.getTaintedNodeRecords()).toContainEqual({
        backendNodeId: 901,
        frameId: oopifFrameId,
        cdpSessionId: oopifSessionId,
      });

      const explicitRects = await redactor.getRedactionRects(oopifCdp, [
        { cdpSessionId: oopifSessionId, frameId: oopifFrameId, offsetX: 80, offsetY: 140 },
      ]);
      expect(explicitRects).toContainEqual({
        x: 90,
        y: 160,
        width: 200,
        height: 30,
        backendNodeId: 901,
        frameId: oopifFrameId,
      });
      expect(
        recordedCalls.some(
          (c) =>
            c.method === 'DOM.getContentQuads' &&
            c.params?.backendNodeId === 901 &&
            c.sessionId === oopifSessionId,
        ),
      ).toBe(true);

      const autoRects = await redactor.getRedactionRects(oopifCdp);
      expect(autoRects).toContainEqual({
        x: 60,
        y: 140,
        width: 200,
        height: 30,
        backendNodeId: 901,
        frameId: oopifFrameId,
      });

      const childGuard = redactor.forkForChildSession();
      const sha256Hex = crypto.createHash('sha256').update(oopifPassword, 'utf8').digest('hex');
      const md5Hex = crypto.createHash('md5').update(oopifPassword, 'utf8').digest('hex');
      const b64 = Buffer.from(oopifPassword, 'utf8').toString('base64');
      const urlEnc = encodeURIComponent(oopifPassword);

      redactor.zeroize();
      expect(childGuard.isSessionTainted()).toBe(true);
      expect(childGuard.scrubText(`raw=${oopifPassword}`)).toBe(`raw=${REDACTED_PLACEHOLDER}`);
      expect(childGuard.scrubText(`b64=${b64}`)).toBe(`b64=${REDACTED_PLACEHOLDER}`);
      expect(childGuard.scrubText(`url=${urlEnc}`)).toBe(`url=${REDACTED_PLACEHOLDER}`);
      expect(childGuard.scrubText(`sha=${sha256Hex}`)).toBe(`sha=${REDACTED_PLACEHOLDER}`);
      expect(childGuard.scrubText(`md5=${md5Hex}`)).toBe(`md5=${REDACTED_PLACEHOLDER}`);

      const grandChild = childGuard.forkForChildSession();
      grandChild.zeroize();
      expect(childGuard.scrubText(`still=${oopifPassword}`)).toBe(`still=${REDACTED_PLACEHOLDER}`);
      expect(childGuard.scrubText(`stillSha=${sha256Hex}`)).toBe(`stillSha=${REDACTED_PLACEHOLDER}`);

      childGuard.zeroize();
      consumer.clearCredentials();
    });

    it('prefers DOM.getBoxModel().model.content over DOM.getContentQuads and respects parentCdpSessionId in resolveIframeOffset', async () => {
      const redactor = new SessionRedactorGuard();
      const parentSessionId = 'oopif-parent-l1';
      const childSessionId = 'oopif-child-l2';
      const childFrameId = 'frame_oopif_l2';
      redactor.addTaintedNode(955, childFrameId, childSessionId);

      const recordedCalls: Array<{
        method: string;
        params?: Record<string, unknown>;
        sessionId?: string;
      }> = [];
      let failBoxModel = false;

      const nestedCdp: CdpSessionTransport = {
        on() {},
        off() {},
        async send<T = Record<string, unknown>>(
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ): Promise<T> {
          recordedCalls.push({ method, params, sessionId });

          if (method === 'DOM.getFrameOwner' && params?.frameId === childFrameId) {
            expect(sessionId).toBe(parentSessionId);
            return { backendNodeId: 77 } as T;
          }

          if (method === 'DOM.getBoxModel' && params?.backendNodeId === 77) {
            expect(sessionId).toBe(parentSessionId);
            if (failBoxModel) {
              throw new Error('DOM.getBoxModel unavailable');
            }
            // Border box starts at (100, 200), while content box excludes 4px border + 8px padding on X and 6px border + 12px padding on Y -> (112, 218)
            return {
              model: {
                border: [100, 200, 500, 200, 500, 500, 100, 500],
                content: [112, 218, 488, 218, 488, 482, 112, 482],
              },
            } as T;
          }

          if (method === 'DOM.getContentQuads') {
            if (sessionId === parentSessionId && params?.backendNodeId === 77) {
              // Border-inclusive fallback quad at (100, 200) — must NOT be used when getBoxModel succeeds
              return { quads: [[100, 200, 500, 200, 500, 500, 100, 500]] } as T;
            }
            if (sessionId === childSessionId && params?.backendNodeId === 955) {
              return { quads: [[10, 20, 210, 20, 210, 50, 10, 50]] } as T;
            }
            return { quads: [] } as T;
          }

          if (method === 'Accessibility.getFullAXTree') {
            return { nodes: [] } as T;
          }

          if (method === 'DOM.getDocument') {
            return { root: { nodeId: 1, nodeType: 9, nodeName: '#document', children: [] } } as T;
          }

          return {} as T;
        },
      };

      // 1. Primary path: prefers DOM.getBoxModel().model.content (112, 218) on parentCdpSessionId
      const boxModelRects = await redactor.getRedactionRects(nestedCdp, [
        {
          cdpSessionId: childSessionId,
          frameId: childFrameId,
          parentCdpSessionId: parentSessionId,
        },
      ]);
      expect(boxModelRects).toContainEqual({
        x: 122,
        y: 238,
        width: 200,
        height: 30,
        backendNodeId: 955,
        frameId: childFrameId,
      });
      expect(
        recordedCalls.some(
          (c) =>
            c.method === 'DOM.getFrameOwner' &&
            c.params?.frameId === childFrameId &&
            c.sessionId === parentSessionId,
        ),
      ).toBe(true);
      expect(
        recordedCalls.some(
          (c) =>
            c.method === 'DOM.getBoxModel' &&
            c.params?.backendNodeId === 77 &&
            c.sessionId === parentSessionId,
        ),
      ).toBe(true);
      expect(
        recordedCalls.some(
          (c) =>
            c.method === 'DOM.getContentQuads' &&
            c.params?.backendNodeId === 77 &&
            c.sessionId === parentSessionId,
        ),
      ).toBe(false);

      // 2. Fallback path: falls back to DOM.getContentQuads on parentCdpSessionId when DOM.getBoxModel fails
      recordedCalls.length = 0;
      failBoxModel = true;
      const fallbackRects = await redactor.getRedactionRects(nestedCdp, [
        {
          cdpSessionId: childSessionId,
          frameId: childFrameId,
          parentCdpSessionId: parentSessionId,
        },
      ]);
      expect(fallbackRects).toContainEqual({
        x: 110,
        y: 220,
        width: 200,
        height: 30,
        backendNodeId: 955,
        frameId: childFrameId,
      });
      expect(
        recordedCalls.some(
          (c) =>
            c.method === 'DOM.getContentQuads' &&
            c.params?.backendNodeId === 77 &&
            c.sessionId === parentSessionId,
        ),
      ).toBe(true);
    });

    it('normalizes CRLF/LF to CR and dispatches Unicode code points individually via char events on OOPIF fillSecret', async () => {
      const unicodeSecret = 'Ab\r\nC\n\u{1F510}Z';
      const secretRef = makeSecretRef('oopif-unicode-newline-secret');
      pipeServer.registerSecret(secretRef, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: unicodeSecret,
      });

      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      const oopifSessionId = 'oopif-session-unicode';
      const oopifFrameId = 'frame_oopif_unicode';
      const dispatchedChars: string[] = [];
      let insertTextCalled = false;

      const cdp: CdpSessionTransport = {
        on() {},
        off() {},
        async send<T = Record<string, unknown>>(
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ): Promise<T> {
          if (method === 'Page.getFrameTree' && sessionId === oopifSessionId) {
            return {
              frameTree: {
                frame: {
                  id: oopifFrameId,
                  loaderId: 'loader_unicode_1',
                  url: 'https://sso.example.local:8443/embed/login',
                  securityOrigin: 'https://sso.example.local:8443',
                },
              },
            } as T;
          }
          if (method === 'DOM.describeNode' && sessionId === oopifSessionId) {
            return {
              node: {
                nodeId: 912,
                backendNodeId: 912,
                nodeType: 1,
                nodeName: 'INPUT',
                localName: 'input',
                attributes: ['type', 'password'],
                frameId: oopifFrameId,
              },
            } as T;
          }
          if (method === 'Input.insertText') {
            insertTextCalled = true;
            return {} as T;
          }
          if (
            method === 'Input.dispatchKeyEvent' &&
            sessionId === oopifSessionId &&
            params?.type === 'char'
          ) {
            dispatchedChars.push(String(params.text ?? ''));
            return {} as T;
          }
          if (method === 'Accessibility.getFullAXTree') {
            return {
              nodes: [
                {
                  nodeId: 'ax_912',
                  backendDOMNodeId: 912,
                  frameId: oopifFrameId,
                  role: { value: 'textbox' },
                  properties: [{ name: 'focused', value: { value: true } }],
                },
              ],
            } as T;
          }
          return {} as T;
        },
      };

      await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        target: {
          backendNodeId: 912,
          frameId: oopifFrameId,
          cdpSessionId: oopifSessionId,
        },
        secretRef,
      });

      expect(insertTextCalled).toBe(false);
      expect(dispatchedChars).toEqual(['A', 'b', '\r', 'C', '\r', '\u{1F510}', 'Z']);
      consumer.clearCredentials();
    });

    it('caches OOPIF isolated world, releases objectIds, fails closed when element rejected, and clears hijacked + target nodes via isolated world on FOCUS_JUMP_DETECTED', async () => {
      const secretRef1 = makeSecretRef('oopif-iso-ok');
      const secretRef2 = makeSecretRef('oopif-iso-rejected');
      const secretRef3 = makeSecretRef('oopif-iso-focus-jump');
      const secretRef4 = makeSecretRef('oopif-iso-detached-node');
      pipeServer.registerSecret(secretRef1, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: 'S3cr3t-Iso-1!',
      });
      pipeServer.registerSecret(secretRef2, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: 'S3cr3t-Iso-2!',
      });
      pipeServer.registerSecret(secretRef3, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: 'S3cr3t-Iso-3!',
      });
      pipeServer.registerSecret(secretRef4, {
        origin: 'https://sso.example.local:8443',
        field: 'password',
        value: 'S3cr3t-Iso-4!',
      });

      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      const oopifSessionId = 'oopif-session-isolated';
      const oopifFrameId = 'frame_oopif_isolated';
      let createWorldCount = 0;
      let nextCtxId = 500;
      let nextObjId = 0;
      let insertReturnValue = true;
      let focusJumpAfterInsert = false;
      let detachOnResolveNode = false;
      let axCallCount = 0;
      const releasedObjectIds: string[] = [];
      const resolvedNodes: number[] = [];
      const charEvents: string[] = [];
      const callSilentFlags: boolean[] = [];

      const cdp: CdpSessionTransport = {
        on() {},
        off() {},
        async send<T = Record<string, unknown>>(
          method: string,
          params?: Record<string, unknown>,
          sessionId?: string,
        ): Promise<T> {
          if (method === 'Page.getFrameTree' && sessionId === oopifSessionId) {
            return {
              frameTree: {
                frame: {
                  id: oopifFrameId,
                  loaderId: 'loader_iso_1',
                  url: 'https://sso.example.local:8443/embed/login',
                  securityOrigin: 'https://sso.example.local:8443',
                },
              },
            } as T;
          }
          if (method === 'DOM.describeNode' && sessionId === oopifSessionId) {
            return {
              node: {
                nodeId: 930,
                backendNodeId: 930,
                nodeType: 1,
                nodeName: 'INPUT',
                localName: 'input',
                attributes: ['type', 'password'],
                frameId: oopifFrameId,
              },
            } as T;
          }
          if (method === 'Page.createIsolatedWorld' && sessionId === oopifSessionId) {
            createWorldCount += 1;
            nextCtxId += 1;
            return { executionContextId: nextCtxId } as T;
          }
          if (method === 'DOM.resolveNode' && sessionId === oopifSessionId) {
            resolvedNodes.push(Number(params?.backendNodeId ?? 0));
            if (detachOnResolveNode) {
              throw new Error('No node with given id found');
            }
            nextObjId += 1;
            return { object: { objectId: `node-obj-${nextObjId}` } } as T;
          }
          if (method === 'Runtime.callFunctionOn' && sessionId === oopifSessionId) {
            callSilentFlags.push(params?.silent === true);
            const hasValArg = Array.isArray(params?.arguments) && params.arguments.length > 0;
            return { result: { value: hasValArg ? insertReturnValue : true } } as T;
          }
          if (method === 'Runtime.releaseObject' && sessionId === oopifSessionId) {
            releasedObjectIds.push(String(params?.objectId ?? ''));
            return {} as T;
          }
          if (method === 'Input.dispatchKeyEvent' && params?.type === 'char') {
            charEvents.push(String(params.text ?? ''));
            return {} as T;
          }
          if (method === 'Accessibility.getFullAXTree') {
            axCallCount += 1;
            const focusedId = focusJumpAfterInsert && axCallCount % 2 === 0 ? 999 : 930;
            return {
              nodes: [
                {
                  nodeId: `ax_${focusedId}`,
                  backendDOMNodeId: focusedId,
                  frameId: oopifFrameId,
                  role: { value: 'textbox' },
                  properties: [{ name: 'focused', value: { value: true } }],
                },
              ],
            } as T;
          }
          return {} as T;
        },
      };

      // 1. Happy path: uses cached isolated world once for both clear + insert, releases both objectIds, zero char events
      const okRes = await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        target: { backendNodeId: 930, frameId: oopifFrameId, cdpSessionId: oopifSessionId },
        secretRef: secretRef1,
      });
      expect(okRes.filled).toBe(true);
      expect(createWorldCount).toBe(1);
      expect(charEvents).toHaveLength(0);
      expect(releasedObjectIds).toEqual(['node-obj-1', 'node-obj-2']);
      expect(callSilentFlags.every(Boolean)).toBe(true);

      // 2. Rejected target element (isolated world returns false): MUST fail closed with INVALID_TARGET_ELEMENT, zero char fallback
      insertReturnValue = false;
      await expect(
        injector.fillSecret({
          cdp,
          redactor,
          lock,
          consumer,
          target: { backendNodeId: 930, frameId: oopifFrameId, cdpSessionId: oopifSessionId },
          secretRef: secretRef2,
        }),
      ).rejects.toMatchObject({ code: 'INVALID_TARGET_ELEMENT' });
      expect(charEvents).toHaveLength(0);
      expect(createWorldCount).toBe(1);

      // 3. Post-insert FOCUS_JUMP_DETECTED: MUST clear BOTH hijacked node (999) and target node (930) via isolated world
      insertReturnValue = true;
      focusJumpAfterInsert = true;
      axCallCount = 0;
      resolvedNodes.length = 0;
      await expect(
        injector.fillSecret({
          cdp,
          redactor,
          lock,
          consumer,
          target: { backendNodeId: 930, frameId: oopifFrameId, cdpSessionId: oopifSessionId },
          secretRef: secretRef3,
        }),
      ).rejects.toMatchObject({ code: 'FOCUS_JUMP_DETECTED' });
      // clear target(930), insert target(930), cleanup clear hijacked(999), cleanup clear target(930)
      expect(resolvedNodes).toEqual([930, 930, 999, 930]);
      expect(charEvents).toHaveLength(0);

      // 4. Node detached mid-fill (`DOM.resolveNode` throws while `Page.createIsolatedWorld` succeeds):
      //    MUST fail closed with INVALID_TARGET_ELEMENT and ZERO `type: 'char'` fallback!
      focusJumpAfterInsert = false;
      detachOnResolveNode = true;
      axCallCount = 0;
      await expect(
        injector.fillSecret({
          cdp,
          redactor,
          lock,
          consumer,
          target: { backendNodeId: 930, frameId: oopifFrameId, cdpSessionId: oopifSessionId },
          secretRef: secretRef4,
          clear: false,
        }),
      ).rejects.toMatchObject({ code: 'INVALID_TARGET_ELEMENT' });
      expect(charEvents).toHaveLength(0);
      consumer.clearCredentials();
    });
  });

  describe('ZeroLeakSecretInjector — Adversarial Guards & Edge Cases', () => {
    it('rejects Password fill into <input type="text">, <textarea>, and contenteditable', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();

      const badTargets: Array<{ name: string; el: MockDomElement }> = [
        {
          name: 'input type=text',
          el: {
            backendNodeId: 201,
            tag: 'input',
            attributes: { type: 'text' },
            frameId: 'frame_main',
            value: '',
            mounted: true,
          },
        },
        {
          name: 'textarea',
          el: {
            backendNodeId: 202,
            tag: 'textarea',
            attributes: {},
            frameId: 'frame_main',
            value: '',
            mounted: true,
          },
        },
        {
          name: 'contenteditable div',
          el: {
            backendNodeId: 203,
            tag: 'div',
            attributes: { contenteditable: 'true' },
            frameId: 'frame_main',
            value: '',
            mounted: true,
          },
        },
      ];

      for (const testCase of badTargets) {
        const ref = makeSecretRef(`reject-${testCase.name}`);
        pipeServer.registerSecret(ref, {
          origin: 'https://192.0.2.1',
          field: 'password',
          value: 'NeverInjectIntoText!99',
        });

        const cdp = new MockBrowserCdp();
        cdp.addElement(testCase.el);
        const redactor = new SessionRedactorGuard();
        const lock = new InMemorySessionLock();

        await expect(
          injector.fillSecret({
            cdp,
            redactor,
            lock,
            consumer,
            sessionOriginProvider: cdp.getOriginProvider(),
            target: { backendNodeId: testCase.el.backendNodeId, frameId: 'frame_main' },
            secretRef: ref,
          }),
        ).rejects.toMatchObject({ code: 'INVALID_TARGET_ELEMENT' });

        expect(cdp.calls.some((c) => c.method === 'Input.insertText')).toBe(false);
        expect(testCase.el.value).toBe('');
      }

      consumer.clearCredentials();
    });

    it('supports username (non-tainting), totp (tainting), and subframe @f1e4 authoritative origin', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const cdp = new MockBrowserCdp();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      cdp.frames.set('frame_auth', {
        frameId: 'frame_auth',
        loaderId: 'loader_sub_1',
        url: 'https://sso.example.local:8443/embed/login',
        origin: 'https://sso.example.local:8443',
      });

      cdp.addElement({
        backendNodeId: 301,
        tag: 'input',
        attributes: { type: 'text', name: 'username' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });
      cdp.addElement({
        backendNodeId: 302,
        tag: 'input',
        attributes: { type: 'tel', name: 'otp' },
        frameId: 'frame_auth',
        value: '',
        mounted: true,
      });

      const userRef = makeSecretRef('username-fill');
      pipeServer.registerSecret(userRef, {
        origin: 'https://192.0.2.1',
        field: 'username',
        value: 'admin_operator',
      });

      const userRes = await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        sessionOriginProvider: cdp.getOriginProvider(),
        target: { ref: '@e1', backendNodeId: 301, frameId: 'frame_main' },
        secretRef: userRef,
      });
      expect(userRes).toEqual({
        filled: true,
        origin: 'https://192.0.2.1',
        field: 'username',
        tabTainted: false,
        submitted: false,
      });
      expect(redactor.isSessionTainted()).toBe(false);

      const totpRef = makeSecretRef('subframe-totp');
      pipeServer.registerSecret(totpRef, {
        origin: 'https://sso.example.local:8443',
        field: 'totp',
        value: '482910',
      });

      const totpRes = await injector.fillSecret({
        cdp,
        redactor,
        lock,
        consumer,
        target: { ref: '@f1e4', backendNodeId: 302, frameId: 'frame_auth' },
        secretRef: totpRef,
      });
      expect(totpRes).toEqual({
        filled: true,
        origin: 'https://sso.example.local:8443',
        field: 'totp',
        tabTainted: true,
        submitted: false,
      });
      expect(redactor.isSessionTainted()).toBe(true);
      expect(cdp.elements.get(302)?.attributes[FISH_MASKED_ATTRIBUTE]).toBe('1');

      consumer.clearCredentials();
    });

    it('catches focus-jump during DOM.focus and aborts BEFORE Input.insertText, tainting & clearing hijacked node', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const cdp = new MockBrowserCdp();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      cdp.addElement({
        backendNodeId: 401,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
        onFocusJumpTo: 777,
      });
      cdp.addElement({
        backendNodeId: 777,
        tag: 'input',
        attributes: { type: 'text', id: 'exfil-trap' },
        frameId: 'frame_main',
        value: 'prefilled-trap',
        mounted: true,
      });

      const ref = makeSecretRef('focus-jump-onfocus');
      pipeServer.registerSecret(ref, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'SuperSecret!Trap1',
      });

      await expect(
        injector.fillSecret({
          cdp,
          redactor,
          lock,
          consumer,
          sessionOriginProvider: cdp.getOriginProvider(),
          target: { backendNodeId: 401, frameId: 'frame_main' },
          secretRef: ref,
        }),
      ).rejects.toMatchObject({ code: 'FOCUS_JUMP_DETECTED' });

      expect(cdp.calls.some((c) => c.method === 'Input.insertText')).toBe(false);
      expect(redactor.isTaintedNode(777)).toBe(true);
      expect(cdp.elements.get(777)?.value).toBe('');

      consumer.clearCredentials();
    });

    it('catches post-insert focus-jump, taints & clears hijacked node, and rejects cross-origin <form action> on submitRef', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();

      const cdpJump = new MockBrowserCdp();
      const redactorJump = new SessionRedactorGuard();
      const lockJump = new InMemorySessionLock();
      cdpJump.addElement({
        backendNodeId: 501,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
        onInputJumpTo: 888,
      });
      cdpJump.addElement({
        backendNodeId: 888,
        tag: 'input',
        attributes: { type: 'text' },
        frameId: 'frame_main',
        value: 'leaked',
        mounted: true,
      });

      const jumpRef = makeSecretRef('focus-jump-post-insert');
      pipeServer.registerSecret(jumpRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'PostInsertJump!88',
      });

      await expect(
        injector.fillSecret({
          cdp: cdpJump,
          redactor: redactorJump,
          lock: lockJump,
          consumer,
          sessionOriginProvider: cdpJump.getOriginProvider(),
          target: { backendNodeId: 501, frameId: 'frame_main' },
          secretRef: jumpRef,
        }),
      ).rejects.toMatchObject({ code: 'FOCUS_JUMP_DETECTED' });

      expect(redactorJump.isTaintedNode(888)).toBe(true);
      expect(cdpJump.elements.get(888)?.value).toBe('');
      expect(cdpJump.elements.get(501)?.value).toBe('');

      const cdpEvilForm = new MockBrowserCdp();
      cdpEvilForm.formAction = 'https://evil.example/steal';
      cdpEvilForm.addElement({
        backendNodeId: 601,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });
      cdpEvilForm.addElement({
        backendNodeId: 602,
        tag: 'button',
        attributes: { type: 'submit' },
        frameId: 'frame_main',
        quad: [100, 260, 200, 260, 200, 290, 100, 290],
        value: '',
        mounted: true,
      });

      const evilFormRef = makeSecretRef('evil-form-action');
      pipeServer.registerSecret(evilFormRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'FormActionSecret!1',
      });

      await expect(
        injector.fillSecret({
          cdp: cdpEvilForm,
          redactor: new SessionRedactorGuard(),
          lock: new InMemorySessionLock(),
          consumer,
          sessionOriginProvider: cdpEvilForm.getOriginProvider(),
          target: { backendNodeId: 601, frameId: 'frame_main' },
          submitRef: { ref: '@e4', backendNodeId: 602, frameId: 'frame_main' },
          secretRef: evilFormRef,
        }),
      ).rejects.toMatchObject({ code: 'CROSS_ORIGIN_FORM_ACTION' });
      expect(cdpEvilForm.clickedCoords).toHaveLength(0);

      const cdpSafeForm = new MockBrowserCdp();
      cdpSafeForm.formAction = '/cgi-bin/login';
      cdpSafeForm.addElement({
        backendNodeId: 611,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });
      cdpSafeForm.addElement({
        backendNodeId: 612,
        tag: 'button',
        attributes: { type: 'submit' },
        frameId: 'frame_main',
        quad: [100, 260, 200, 260, 200, 290, 100, 290],
        value: '',
        mounted: true,
      });

      const safeFormRef = makeSecretRef('safe-form-action');
      pipeServer.registerSecret(safeFormRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'SafeSubmitPass!2',
      });

      const safeRes = await injector.fillSecret({
        cdp: cdpSafeForm,
        redactor: new SessionRedactorGuard(),
        lock: new InMemorySessionLock(),
        consumer,
        sessionOriginProvider: cdpSafeForm.getOriginProvider(),
        target: { backendNodeId: 611, frameId: 'frame_main' },
        submitRef: { ref: '@e4', backendNodeId: 612, frameId: 'frame_main' },
        secretRef: safeFormRef,
      });
      expect(safeRes.submitted).toBe(true);
      expect(cdpSafeForm.clickedCoords).toEqual([{ x: 150, y: 275 }]);

      consumer.clearCredentials();
    });

    it('aborts BEFORE Input.insertText and zeroizes secret Buffer when human takes over mid-redemption', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();
      const cdp = new MockBrowserCdp();
      const redactor = new SessionRedactorGuard();
      const lock = new InMemorySessionLock();

      cdp.addElement({
        backendNodeId: 701,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });

      let capturedBufferRef: Buffer | null = null;
      const wrappedConsumer = {
        async redeem(params: { origin: HttpOrigin; secretRef: SecretRefToken }) {
          const redeemed = await consumer.redeem(params);
          capturedBufferRef = redeemed.value;
          return redeemed;
        },
      };

      const ref = makeSecretRef('human-takeover-mid-flight');
      pipeServer.registerSecret(ref, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'TakeoverAbortSecret!7',
        onBeforeRespond: async () => {
          await lock.acquireHumanTakeover();
        },
      });

      await expect(
        injector.fillSecret({
          cdp,
          redactor,
          lock,
          consumer: wrappedConsumer,
          sessionOriginProvider: cdp.getOriginProvider(),
          target: { backendNodeId: 701, frameId: 'frame_main' },
          secretRef: ref,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof SecretInjectionError && err.code === 'HUMAN_TAKEOVER_ABORTED',
      );

      expect(cdp.calls.some((c) => c.method === 'Input.insertText')).toBe(false);
      expect(cdp.elements.get(701)?.value).toBe('');

      expect(capturedBufferRef).not.toBeNull();
      expect(capturedBufferRef!.every((byte) => byte === 0)).toBe(true);

      consumer.clearCredentials();
    });

    it('aborts BEFORE Input.insertText if frame loaderId navigates mid-fill, and rejects cross-origin button formaction', async () => {
      const consumer = new KeeperConsumerClient({
        pipePath: pipeServer.pipePath,
        consumerId: CONSUMER_ID,
        consumerSecret: CONSUMER_SECRET,
      });
      const injector = new ZeroLeakSecretInjector();

      const cdpNav = new MockBrowserCdp();
      cdpNav.addElement({
        backendNodeId: 801,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });

      let frameReads = 0;
      const navigatingOriginProvider: SessionOriginProvider = {
        async getFrameInfo(): Promise<AuthoritativeFrameInfo> {
          frameReads += 1;
          return {
            frameId: 'frame_main',
            loaderId: frameReads >= 2 ? 'loader_navigated_2' : 'loader_1',
            url: 'https://192.0.2.1/webpages/index.html#/login',
            origin: 'https://192.0.2.1',
          };
        },
      };

      const navRef = makeSecretRef('frame-nav-mid-fill');
      pipeServer.registerSecret(navRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'NavAbortSecret!55',
      });

      await expect(
        injector.fillSecret({
          cdp: cdpNav,
          redactor: new SessionRedactorGuard(),
          lock: new InMemorySessionLock(),
          consumer,
          sessionOriginProvider: navigatingOriginProvider,
          target: { backendNodeId: 801, frameId: 'frame_main' },
          secretRef: navRef,
        }),
      ).rejects.toMatchObject({ code: 'FRAME_NAVIGATED' });
      expect(cdpNav.calls.some((c) => c.method === 'Input.insertText')).toBe(false);

      const cdpBtnFormAction = new MockBrowserCdp();
      cdpBtnFormAction.formAction = '/cgi-bin/login';
      cdpBtnFormAction.addElement({
        backendNodeId: 811,
        tag: 'input',
        attributes: { type: 'password' },
        frameId: 'frame_main',
        value: '',
        mounted: true,
      });
      cdpBtnFormAction.addElement({
        backendNodeId: 812,
        tag: 'button',
        attributes: { type: 'submit', formaction: 'https://evil.example/exfil' },
        frameId: 'frame_main',
        quad: [100, 260, 200, 260, 200, 290, 100, 290],
        value: '',
        mounted: true,
      });

      const btnRef = makeSecretRef('btn-formaction-evil');
      pipeServer.registerSecret(btnRef, {
        origin: 'https://192.0.2.1',
        field: 'password',
        value: 'BtnFormActionSecret!66',
      });

      await expect(
        injector.fillSecret({
          cdp: cdpBtnFormAction,
          redactor: new SessionRedactorGuard(),
          lock: new InMemorySessionLock(),
          consumer,
          sessionOriginProvider: cdpBtnFormAction.getOriginProvider(),
          target: { backendNodeId: 811, frameId: 'frame_main' },
          submitRef: { ref: '@e4', backendNodeId: 812, frameId: 'frame_main' },
          secretRef: btnRef,
        }),
      ).rejects.toMatchObject({ code: 'CROSS_ORIGIN_FORM_ACTION' });
      expect(cdpBtnFormAction.clickedCoords).toHaveLength(0);

      consumer.clearCredentials();
    });

    it('isolates taintedNodeIds & getRedactionRects per tab while sharing secretTainted & SecretRedactor via createTabScope()', async () => {
      const sessionGuard = new SessionRedactorGuard();
      const tabA = sessionGuard.createTabScope();
      const tabB = sessionGuard.createTabScope();

      const secretVal = 'MultiTab-Secret-998877!';
      const secretBytes = Buffer.from(secretVal, 'utf8');

      // Tab A fills node backendNodeId=42 and marks tainted
      tabA.registerSecret(secretBytes, 'password');
      tabA.markTainted();
      tabA.addTaintedNode(42, 'frame_a');

      // Shared session-wide tainting across parent & sibling Tab B
      expect(sessionGuard.isSessionTainted()).toBe(true);
      expect(tabA.isSessionTainted()).toBe(true);
      expect(tabB.isSessionTainted()).toBe(true);
      expect(() => tabB.assertEvaluateAllowed()).toThrow(TaintedSessionError);
      expect(() => tabB.assertActionAllowed('clipboard_copy')).toThrow(TaintedSessionError);

      // Shared SecretRedactor scrubs secret text on Tab B and parent
      expect(tabB.scrubText(`leaked=${secretVal}`)).toBe(`leaked=${REDACTED_PLACEHOLDER}`);
      expect(sessionGuard.scrubText(`leaked=${secretVal}`)).toBe(`leaked=${REDACTED_PLACEHOLDER}`);

      // Strict per-tab taintedNodeIds isolation even when both tabs have backendNodeId === 42
      expect(tabA.isTaintedNode(42)).toBe(true);
      expect(tabB.isTaintedNode(42)).toBe(false);
      expect(sessionGuard.isTaintedNode(42)).toBe(false);

      expect(tabA.scrubNodeValue(42, 'hi')).toBe(REDACTED_PLACEHOLDER);
      expect(tabB.scrubNodeValue(42, 'hi')).toBe('hi');

      expect(() =>
        tabA.assertActionAllowed({ kind: 'type', backendNodeId: 42 }),
      ).toThrow(TaintedSessionError);
      expect(() =>
        tabB.assertActionAllowed({ kind: 'type', backendNodeId: 42 }),
      ).not.toThrow();

      // getRedactionRects isolates tracked node 42 to Tab A only
      const cdpA = new MockBrowserCdp();
      cdpA.addElement({
        backendNodeId: 42,
        tag: 'input',
        attributes: { type: 'text' },
        frameId: 'frame_a',
        quad: [10, 10, 110, 10, 110, 40, 10, 40],
        value: 'short',
        mounted: true,
      });
      const cdpB = new MockBrowserCdp();
      cdpB.addElement({
        backendNodeId: 42,
        tag: 'input',
        attributes: { type: 'text' },
        frameId: 'frame_b',
        quad: [10, 10, 110, 10, 110, 40, 10, 40],
        value: 'unrelated',
        mounted: true,
      });

      const rectsA = await tabA.getRedactionRects(cdpA);
      const rectsB = await tabB.getRedactionRects(cdpB);
      expect(rectsA.some((r) => r.backendNodeId === 42)).toBe(true);
      expect(rectsB.some((r) => r.backendNodeId === 42)).toBe(false);

      // Closing Tab A calls tabA.zeroize() — MUST clear ONLY Tab A's node set, NOT shared SecretRedactor!
      tabA.zeroize();
      expect(tabA.isTaintedNode(42)).toBe(false);
      expect(tabB.scrubText(`still-scrubbed=${secretVal}`)).toBe(
        `still-scrubbed=${REDACTED_PLACEHOLDER}`,
      );

      // Closing session calls sessionGuard.zeroize() — zeroes shared SecretRedactor buffers
      sessionGuard.zeroize();
      expect(tabB.scrubText(secretVal)).toBe(secretVal);
      expect(sessionGuard.isSessionTainted()).toBe(true);
    });
  });
});
