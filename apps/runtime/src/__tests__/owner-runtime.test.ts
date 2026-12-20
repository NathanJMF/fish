import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  OWNER_PROTOCOL_HEADER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_WS_SUBPROTOCOL,
  decodeBinaryFrame,
} from '@fish/protocol';
import { WebSocket } from 'ws';
import {
  DiscoveryAnnouncer,
  MAX_OWNER_CERT_VALIDITY_DAYS,
  computeCertSha256,
  createFishRuntime,
  ensureOwnerTlsIdentity,
  generateSelfSignedOwnerCert,
  loadFishConfig,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowOptions,
  type ResolvedHost,
  type SessionFactory,
  type SessionLike,
  type WebContentsDebuggerLike,
  type WebContentsLike,
  type WebFrameMainLike,
} from '../index.js';

// ============================================================================
// Minimal Headless Electron Mock Harness for Owner Runtime Integration Tests
// ============================================================================

class MockDebugger extends EventEmitter implements WebContentsDebuggerLike {
  attached = false;
  readonly commands: Array<{
    method: string;
    params: Record<string, unknown>;
    sessionId?: string;
  }> = [];
  commandHandler?: (
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ) => unknown;

  attach(): void {
    this.attached = true;
  }

  detach(): void {
    this.attached = false;
  }

  isAttached(): boolean {
    return this.attached;
  }

  async sendCommand<T = Record<string, unknown>>(
    method: string,
    commandParams: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    this.commands.push({ method, params: commandParams, sessionId });
    if (this.commandHandler) {
      return (await this.commandHandler(method, commandParams, sessionId)) as T;
    }
    if (method === 'Page.captureScreenshot') {
      return {
        data: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]).toString('base64'),
      } as T;
    }
    return {} as T;
  }

  emitCdpEvent(
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): void {
    this.emit('message', { preventDefault() {} }, method, params, sessionId);
  }
}

class MockSession extends EventEmitter implements SessionLike {
  readonly webRequest = {
    onBeforeRequest: () => undefined,
    onResponseStarted: () => undefined,
  };
  setCertificateVerifyProc(): void {}
  async resolveHost(): Promise<ResolvedHost> {
    return { endpoints: [] };
  }
  async closeAllConnections(): Promise<void> {}
  async clearAuthCache(): Promise<void> {}
  async clearStorageData(): Promise<void> {}
  setPermissionRequestHandler(): void {}
  setPermissionCheckHandler(): void {}
}

class MockWebContents extends EventEmitter implements WebContentsLike {
  readonly id: number;
  readonly mainFrame: WebFrameMainLike;
  readonly session: MockSession;
  readonly debugger = new MockDebugger();
  destroyed = false;
  url = 'https://app.example.com/';
  title = 'Example App';
  painting = false;
  frameRate = 1;
  readonly loadedUrls: string[] = [];

  constructor(id: number, session: MockSession) {
    super();
    this.id = id;
    this.session = session;
    this.mainFrame = { url: this.url, top: null };
  }

  isDestroyed(): boolean {
    return this.destroyed;
  }
  getURL(): string {
    return this.url;
  }
  getTitle(): string {
    return this.title;
  }
  async loadURL(url: string): Promise<void> {
    this.url = url;
    this.loadedUrls.push(url);
  }
  stop(): void {}
  focus(): void {}
  close(): void {
    this.destroyed = true;
    this.emit('destroyed');
  }
  startPainting(): void {
    this.painting = true;
  }
  stopPainting(): void {
    this.painting = false;
  }
  isPainting(): boolean {
    return this.painting;
  }
  setFrameRate(fps: number): void {
    this.frameRate = fps;
  }
  getFrameRate(): number {
    return this.frameRate;
  }
  setWindowOpenHandler(): void {}
  setWebRTCIPHandlingPolicy(): void {}
}

class MockHeadlessWindow implements HeadlessBrowserWindowLike {
  readonly webContents: MockWebContents;
  width: number;
  height: number;
  destroyed = false;

  constructor(wc: MockWebContents, options: HeadlessWindowOptions) {
    this.webContents = wc;
    this.width = options.width;
    this.height = options.height;
  }

  setContentSize(width: number, height: number): void {
    this.width = width;
    this.height = height;
  }
  getContentSize(): [number, number] {
    return [this.width, this.height];
  }
  isDestroyed(): boolean {
    return this.destroyed;
  }
  destroy(): void {
    this.destroyed = true;
    this.webContents.close();
  }
  close(): void {
    this.destroy();
  }
}

function createRuntimeHarness() {
  let nextId = 1;
  const windows: MockHeadlessWindow[] = [];

  const sessionFactory: SessionFactory = {
    fromPartition: () => new MockSession(),
  };

  const createHeadlessWindow = (options: HeadlessWindowOptions): MockHeadlessWindow => {
    const wc = new MockWebContents(nextId++, options.webPreferences.session as MockSession);
    const win = new MockHeadlessWindow(wc, options);
    windows.push(win);
    return win;
  };

  return { sessionFactory, createHeadlessWindow, windows };
}

function httpsJsonRequest(options: {
  url: string;
  method?: string;
  token: string;
  body?: unknown;
  expectedSha256?: string;
}): Promise<{ statusCode: number; tlsProtocol: string | null; peerSha256: string | null; body: unknown }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(options.url);
    const bodyStr = options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const req = https.request(
      parsed,
      {
        method: options.method ?? 'GET',
        rejectUnauthorized: false,
        headers: {
          Authorization: `Bearer ${options.token}`,
          [OWNER_PROTOCOL_HEADER]: String(OWNER_PROTOCOL_MAJOR),
          ...(bodyStr !== undefined
            ? {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(bodyStr, 'utf8'),
              }
            : {}),
        },
      },
      (res) => {
        const socket = res.socket as import('node:tls').TLSSocket;
        const tlsProtocol = typeof socket.getProtocol === 'function' ? socket.getProtocol() : null;
        const peerCert = typeof socket.getPeerCertificate === 'function' ? socket.getPeerCertificate() : null;
        const peerSha256 = peerCert?.raw
          ? crypto.createHash('sha256').update(peerCert.raw).digest('hex')
          : null;

        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: unknown = null;
          try {
            json = text.length > 0 ? JSON.parse(text) : null;
          } catch {
            json = text;
          }
          resolve({
            statusCode: res.statusCode ?? 0,
            tlsProtocol,
            peerSha256,
            body: json,
          });
        });
      },
    );
    req.on('error', reject);
    if (bodyStr !== undefined) {
      req.write(bodyStr);
    }
    req.end();
  });
}

function connectOwnerWs(wsUrl: string, token: string): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl, [OWNER_WS_SUBPROTOCOL], {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
      },
    });
    ws.binaryType = 'arraybuffer';
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
}

function waitForJsonMessage(
  ws: WebSocket,
  predicate: (msg: Record<string, unknown>) => boolean,
  timeoutMs = 3_000,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.off('message', onMsg);
      reject(new Error('Timed out waiting for WS JSON message'));
    }, timeoutMs);

    const onMsg = (data: WebSocket.RawData, isBinary: boolean) => {
      if (isBinary) return;
      const parsed = JSON.parse(data.toString()) as Record<string, unknown>;
      if (predicate(parsed)) {
        clearTimeout(timer);
        ws.off('message', onMsg);
        resolve(parsed);
      }
    };
    ws.on('message', onMsg);
  });
}

function waitForBinaryMessage(ws: WebSocket, timeoutMs = 3_000): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.off('message', onMsg);
      reject(new Error('Timed out waiting for WS binary frame'));
    }, timeoutMs);

    const onMsg = (data: WebSocket.RawData, isBinary: boolean) => {
      if (!isBinary) return;
      clearTimeout(timer);
      ws.off('message', onMsg);
      if (data instanceof ArrayBuffer) {
        resolve(data);
      } else if (Buffer.isBuffer(data)) {
        const copy = new Uint8Array(data.byteLength);
        copy.set(data);
        resolve(copy.buffer);
      } else {
        const joined = Buffer.concat(data as Buffer[]);
        const copy = new Uint8Array(joined.byteLength);
        copy.set(joined);
        resolve(copy.buffer);
      }
    };
    ws.on('message', onMsg);
  });
}

// ============================================================================
// Tests
// ============================================================================

describe('Fish Owner Runtime — Pure-TS TLS 1.3, OwnerWsHub & OwnerTakeoverManager', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  describe('1. Pure-TS ECDSA P-256 Owner TLS Identity (zero external openssl)', () => {
    it('generates valid <=365d ECDSA P-256 cert with DNS+IPv4+IPv6 SANs, persists via owner-only ACL, and regenerates when bind IP changes', () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-tls-id-'));
      try {
        const generated = generateSelfSignedOwnerCert({
          commonName: 'worker-node-01',
          sanDns: ['worker.example.local'],
          sanIps: ['10.10.0.5'],
          validityDays: 999, // clamped to <= 365d!
        });

        const x509 = new crypto.X509Certificate(generated.certPem);
        expect(x509.verify(x509.publicKey)).toBe(true);
        expect(x509.ca).toBe(false);
        expect(x509.checkPrivateKey(crypto.createPrivateKey(generated.keyPem))).toBe(true);
        expect(x509.checkHost('localhost')).toBe('localhost');
        expect(x509.checkHost('worker.example.local')).toBe('worker.example.local');
        expect(x509.checkIP('127.0.0.1')).toBe('127.0.0.1');
        expect(x509.checkIP('::1')).toBe('::1');
        expect(x509.checkIP('10.10.0.5')).toBe('10.10.0.5');

        const durationDays =
          (Date.parse(x509.validTo) - Date.parse(x509.validFrom)) / (24 * 60 * 60 * 1000);
        expect(durationDays).toBeLessThanOrEqual(MAX_OWNER_CERT_VALIDITY_DAYS + 1);
        expect(generated.certSha256).toBe(computeCertSha256(generated.certPem));

        // First boot generates and persists
        const id1 = ensureOwnerTlsIdentity({
          fishDir: tmpDir,
          nodeId: 'worker-node-01',
          ownerHost: '127.0.0.1',
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(id1.generated).toBe(true);
        expect(fs.existsSync(id1.certPath)).toBe(true);
        expect(fs.existsSync(id1.keyPath)).toBe(true);

        // Second boot reuses exact existing cert
        const id2 = ensureOwnerTlsIdentity({
          fishDir: tmpDir,
          nodeId: 'worker-node-01',
          ownerHost: '127.0.0.1',
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(id2.generated).toBe(false);
        expect(id2.certSha256).toBe(id1.certSha256);

        // New bind IP missing from SAN triggers automatic regeneration!
        const id3 = ensureOwnerTlsIdentity({
          fishDir: tmpDir,
          nodeId: 'worker-node-01',
          ownerHost: '10.10.0.9',
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        expect(id3.generated).toBe(true);
        expect(id3.certSha256).not.toBe(id1.certSha256);
        expect(new crypto.X509Certificate(id3.certPem).checkIP('10.10.0.9')).toBe('10.10.0.9');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('2. Live TLS 1.3 Owner Plane, OwnerWsHub & Streaming Backpressure', () => {
    it('completes real TLS 1.3 HTTPS+WSS handshake, enforces 5s hello timeout & major version mismatch, streams binary frames with cumulative-ACK credits, and paints cached static tiles instantly', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-rt-live-'));
      const harness = createRuntimeHarness();
      const baseCfg = loadFishConfig({
        env: {},
        homeDir: tmpDir,
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      // Bind ephemeral OS-assigned ports (0) on loopback for collision-free test execution.
      const runtime = createFishRuntime({
        config: {
          ...baseCfg,
          agentPort: 0,
          ownerPort: 0,
        },
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        helloTimeoutMs: 120,
        metricsIntervalMs: 0,
        persistRuntimeFiles: true,
        sensitiveFsOptions: { skipWindowsAcl: true },
        argv: ['electron', 'dist/app.js'],
      });

      const started = await runtime.start();
      try {
        expect(started.localOwnerToken).toMatch(/^fown_[0-9a-f]{64}$/);
        expect(started.runtimeJsonPath).not.toBeNull();
        const rtJson = JSON.parse(fs.readFileSync(started.runtimeJsonPath!, 'utf8')) as Record<
          string,
          unknown
        >;
        expect(rtJson.certSha256).toBe(started.certSha256);
        expect(rtJson.ownerUrl).toBe(started.ownerAddress.url);
        expect(rtJson.token).toBeUndefined();

        // 1. Real TLS 1.3 HTTPS GET /api/v1/owner/info
        const infoRes = await httpsJsonRequest({
          url: `${started.ownerAddress.url}/api/v1/owner/info`,
          token: started.localOwnerToken!,
        });
        expect(infoRes.statusCode).toBe(200);
        expect(infoRes.tlsProtocol).toBe('TLSv1.3');
        expect(infoRes.peerSha256).toBe(started.certSha256);
        expect((infoRes.body as { protocolMajor: number }).protocolMajor).toBe(1);

        // 2. WS hello timeout -> closes with 4008 hello_timeout
        const slowWs = await connectOwnerWs(started.ownerAddress.wsUrl, started.localOwnerToken!);
        const slowClose = await new Promise<{ code: number; reason: string }>((resolve) => {
          slowWs.once('close', (code, reason) => resolve({ code, reason: reason.toString() }));
        });
        expect(slowClose).toEqual({ code: 4008, reason: 'hello_timeout' });

        // 3. WS protocolMajor mismatch -> closes with 4002 protocol_version_mismatch
        const badVerWs = await connectOwnerWs(started.ownerAddress.wsUrl, started.localOwnerToken!);
        const badVerCloseP = new Promise<{ code: number; reason: string }>((resolve) => {
          badVerWs.once('close', (code, reason) => resolve({ code, reason: reason.toString() }));
        });
        badVerWs.send(
          JSON.stringify({
            type: 'hello',
            clientId: 'bad-ver',
            clientName: 'Bad',
            clientVersion: '9.0.0',
            protocolMajor: 9,
            protocolMinor: 0,
          }),
        );
        expect(await badVerCloseP).toEqual({ code: 4002, reason: 'protocol_version_mismatch' });

        // 4. Create a session and connect two Owner WS clients
        const managed = await runtime.sessionManager.openSession({
          sessionId: 'stream_sess_1',
          url: 'https://app.example.com/',
        });
        const wc = managed.window.webContents as MockWebContents;

        const ws1 = await connectOwnerWs(started.ownerAddress.wsUrl, started.localOwnerToken!);
        const welcome1P = waitForJsonMessage(ws1, (m) => m.type === 'welcome');
        ws1.send(
          JSON.stringify({
            type: 'hello',
            clientId: 'owner-1',
            clientName: 'Dashboard 1',
            clientVersion: '0.2.0',
            protocolMajor: 1,
            protocolMinor: 0,
          }),
        );
        const welcome1 = await welcome1P;
        expect((welcome1.sessions as unknown[]).length).toBe(1);

        // Subscribe client 1 to `thumb` (credit window = 1) -> immediately receives crisp initial frame!
        const initialBinP = waitForBinaryMessage(ws1);
        ws1.send(
          JSON.stringify({
            type: 'stream.subscribe',
            subscriptions: { stream_sess_1: 'thumb' },
          }),
        );
        const initialDecoded = decodeBinaryFrame(await initialBinP);
        expect(initialDecoded.sessionId).toBe('stream_sess_1');
        expect(initialDecoded.immediateCapture).toBe(true);
        expect(initialDecoded.seq).toBe(1);
        expect(runtime.screencastManager.getStatus('stream_sess_1')?.effectiveTier).toBe('thumb');

        // Emit frame 1 -> delivered as valid binary frame ("FT" v1 JPEG)!
        const bin1P = waitForBinaryMessage(ws1);
        const jpeg1 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x01, 0x02, 0x03]);
        wc.debugger.emitCdpEvent('Page.screencastFrame', {
          data: jpeg1.toString('base64'),
          sessionId: 101,
          metadata: { deviceWidth: 1280, deviceHeight: 800 },
        });
        const decoded1 = decodeBinaryFrame(await bin1P);
        expect(decoded1.sessionId).toBe('stream_sess_1');
        expect(decoded1.seq).toBe(2);
        expect(decoded1.jpegBytes[0]).toBe(0xff);
        expect(decoded1.jpegBytes[1]).toBe(0xd8);

        // Without ACK, thumb credit window (1) drops frame 2 for ws1!
        let unexpectedFrames = 0;
        const countBin = (_d: WebSocket.RawData, isBin: boolean) => {
          if (isBin) unexpectedFrames += 1;
        };
        ws1.on('message', countBin);
        const jpeg2 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x04, 0x05, 0x06]);
        wc.debugger.emitCdpEvent('Page.screencastFrame', {
          data: jpeg2.toString('base64'),
          sessionId: 102,
          metadata: { deviceWidth: 1280, deviceHeight: 800 },
        });
        await new Promise((r) => setTimeout(r, 40));
        expect(unexpectedFrames).toBe(0);
        ws1.off('message', countBin);

        // Send cumulative stream.ack -> frame 3 now flows!
        ws1.send(JSON.stringify({ type: 'stream.ack', sessionId: 'stream_sess_1', seq: decoded1.seq }));
        await new Promise((r) => setTimeout(r, 20));
        const bin3P = waitForBinaryMessage(ws1);
        const jpeg3 = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x07, 0x08, 0x09]);
        wc.debugger.emitCdpEvent('Page.screencastFrame', {
          data: jpeg3.toString('base64'),
          sessionId: 103,
          metadata: { deviceWidth: 1280, deviceHeight: 800 },
        });
        const decoded3 = decodeBinaryFrame(await bin3P);
        expect(decoded3.seq).toBe(3);

        // Client 2 connects & subscribes to `takeover` -> instant static tile paint from lastCleanFrame cache + max(tier) upgrades to `takeover`!
        const ws2 = await connectOwnerWs(started.ownerAddress.wsUrl, started.localOwnerToken!);
        const welcome2P = waitForJsonMessage(ws2, (m) => m.type === 'welcome');
        ws2.send(
          JSON.stringify({
            type: 'hello',
            clientId: 'owner-2',
            clientName: 'Dashboard 2',
            clientVersion: '0.2.0',
            protocolMajor: 1,
            protocolMinor: 0,
          }),
        );
        await welcome2P;

        const cachedBinP = waitForBinaryMessage(ws2);
        ws2.send(
          JSON.stringify({
            type: 'stream.subscribe',
            subscriptions: { stream_sess_1: 'takeover' },
          }),
        );
        const cachedDecoded = decodeBinaryFrame(await cachedBinP);
        expect(cachedDecoded.immediateCapture).toBe(true);
        expect(cachedDecoded.takeoverTier).toBe(true);
        expect(runtime.screencastManager.getStatus('stream_sess_1')?.effectiveTier).toBe('takeover');

        // Client 2 disconnects -> max(tier) drops back to `thumb`; Client 1 disconnects -> drops to `none`!
        ws2.close();
        await new Promise((r) => setTimeout(r, 40));
        expect(runtime.screencastManager.getStatus('stream_sess_1')?.effectiveTier).toBe('thumb');

        ws1.close();
        await new Promise((r) => setTimeout(r, 40));
        expect(runtime.screencastManager.getStatus('stream_sess_1')?.effectiveTier).toBe('none');
      } finally {
        await runtime.stop();
        expect(fs.existsSync(started.runtimeJsonPath!)).toBe(false);
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('drops non-immediate frames when ws.bufferedAmount > 2 MiB and closes wedged sockets saturated > 15s', () => {
      let currentNow = 1_000_000;
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-backpressure-'));
      const harness = createRuntimeHarness();
      try {
        const runtime = createFishRuntime({
          config: loadFishConfig({
            env: {},
            homeDir: tmpDir,
            sensitiveFsOptions: { skipWindowsAcl: true },
          }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          now: () => currentNow,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        const sentPayloads: unknown[] = [];
        let closedCode: number | null = null;
        const fakeWs = Object.assign(new EventEmitter(), {
          readyState: WebSocket.OPEN as number,
          bufferedAmount: 3 * 1024 * 1024, // > 2 MiB saturated!
          send: (data: unknown) => {
            sentPayloads.push(data);
          },
          close: (code?: number) => {
            closedCode = code ?? 1000;
            fakeWs.readyState = WebSocket.CLOSED;
          },
        });

        runtime.wsHub.handleConnection(fakeWs as unknown as WebSocket, {
          method: 'bearer',
          remoteAddress: '127.0.0.1',
          token: { tokenId: 'otok_1' },
        });
        fakeWs.emit(
          'message',
          JSON.stringify({
            type: 'hello',
            clientId: 'slow-client',
            clientName: 'Slow',
            clientVersion: '0.2.0',
            protocolMajor: 1,
            protocolMinor: 0,
          }),
          false,
        );
        fakeWs.emit(
          'message',
          JSON.stringify({
            type: 'stream.subscribe',
            subscriptions: { s_bp: 'watch' },
          }),
          false,
        );

        const countBefore = sentPayloads.length;
        const sampleJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xaa, 0xbb]);

        // Non-immediate frame dropped while bufferedAmount > 2 MiB
        runtime.wsHub.deliverFrame({
          sessionId: 's_bp',
          frame: sampleJpeg,
          mimeType: 'image/jpeg',
          timestamp: currentNow,
          immediateCapture: false,
          tier: 'watch',
          viewportWidth: 1280,
          viewportHeight: 800,
        });
        expect(sentPayloads.length).toBe(countBefore);
        expect(closedCode).toBeNull();

        // Advance > 15s while still saturated -> socket closed with 4009!
        currentNow += 16_000;
        runtime.wsHub.deliverFrame({
          sessionId: 's_bp',
          frame: sampleJpeg,
          mimeType: 'image/jpeg',
          timestamp: currentNow,
          immediateCapture: false,
          tier: 'watch',
          viewportWidth: 1280,
          viewportHeight: 800,
        });
        expect(closedCode).toBe(4009);

        runtime.wsHub.dispose();
        runtime.takeoverManager.dispose();
        runtime.screencastManager.dispose();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('3. OwnerTakeoverManager — 45s Grace Fail-Closed Pause, keeper_fill Non-Preemption, Force Transfer & Dual-Bucket Input', () => {
    it('enforces 45s disconnect grace -> atomic releaseHumanTakeover({ pause: true }) -> fail-closed paused -> POST /resume resolves parked browser_ask_human waiter', async () => {
      vi.useFakeTimers();
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-grace-'));
      const harness = createRuntimeHarness();
      const clipboardClears: string[] = [];

      try {
        const runtime = createFishRuntime({
          config: loadFishConfig({
            env: {},
            homeDir: tmpDir,
            sensitiveFsOptions: { skipWindowsAcl: true },
          }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          takeoverDisconnectGraceMs: 45_000,
          takeoverLeaseDurationMs: 30_000,
          onClearClipboardIfTainted: (sid) => {
            clipboardClears.push(sid);
          },
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        const managed = await runtime.sessionManager.openSession({
          sessionId: 'grace_sess',
          viewport: { width: 1024, height: 768 },
        });
        managed.redactor.markTainted();
        const wc = managed.window.webContents as MockWebContents;

        // Start a parked browser_ask_human waiter
        const waiterResolutions: Array<{ resolved: boolean; humanNote: string | null }> = [];
        runtime.sessionManager.registerHumanWaiter('grace_sess', (res) =>
          waiterResolutions.push(res),
        );

        // Acquire takeover & hold a key + resize viewport
        const takeoverId = 'takeover_high_entropy_0123456789abcdef';
        const acquired = await runtime.takeoverManager.acquire({
          sessionId: 'grace_sess',
          clientId: 'owner-a',
          clientName: 'Owner A',
          takeoverId,
        });
        expect(managed.state).toBe('human_control');

        runtime.takeoverManager.handleInput({
          sessionId: 'grace_sess',
          clientId: 'owner-a',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          event: { kind: 'viewport', width: 1440, height: 900 },
        });
        runtime.takeoverManager.handleInput({
          sessionId: 'grace_sess',
          clientId: 'owner-a',
          leaseId: acquired.leaseId,
          controlEpoch: acquired.controlEpoch,
          event: { kind: 'key', action: 'keyDown', key: 'Shift', code: 'ShiftLeft', modifiers: 8 },
        });
        await vi.advanceTimersByTimeAsync(10);
        expect(managed.viewport).toEqual({ width: 1440, height: 900 });

        // Disconnect client -> enters grace_disconnected
        runtime.takeoverManager.handleClientDisconnect('owner-a');
        expect(runtime.takeoverManager.getTakeoverState('grace_sess').status).toBe(
          'grace_disconnected',
        );

        // Test 1: Reconnect within 45s with matching takeoverId rotates leaseId & cancels grace timer!
        await vi.advanceTimersByTimeAsync(20_000);
        const reconnected = await runtime.takeoverManager.acquire({
          sessionId: 'grace_sess',
          clientId: 'owner-a-reconnected',
          clientName: 'Owner A',
          takeoverId,
        });
        expect(reconnected.leaseId).not.toBe(acquired.leaseId);
        expect(runtime.takeoverManager.getTakeoverState('grace_sess').status).toBe('active');

        // Test 2: Disconnect again and let FULL 45s grace expire -> fail-closed paused!
        const ariaEpochBeforeExpiry = managed.ariaEpoch;
        runtime.takeoverManager.handleClientDisconnect('owner-a-reconnected');
        await vi.advanceTimersByTimeAsync(45_001);

        expect(managed.state).toBe('paused');
        expect(managed.pauseReason).toBe('takeover_disconnect_grace_expired');
        expect(managed.lock.isHumanControl()).toBe(false);
        expect(managed.lock.isPaused()).toBe(true);
        // Pre-takeover viewport restored, clipboard cleared, ariaEpoch bumped, held Shift released!
        expect(managed.viewport).toEqual({ width: 1024, height: 768 });
        expect(clipboardClears).toEqual(['grace_sess']);
        expect(managed.ariaEpoch).toBeGreaterThan(ariaEpochBeforeExpiry);
        expect(
          wc.debugger.commands.some(
            (c) => c.method === 'Input.dispatchKeyEvent' && c.params.type === 'keyUp',
          ),
        ).toBe(true);
        // browser_ask_human waiter stays PARKED on disconnect grace expiry!
        expect(waiterResolutions).toHaveLength(0);

        // Agent tools fail closed with session_paused while paused
        await expect(managed.lock.withExclusive(async () => 'nope')).rejects.toMatchObject({
          code: 'session_paused',
        });

        // Owner resumes via POST /resume -> transitions paused -> idle, bumps ariaEpoch, resolves parked waiter!
        const resumedSummary = await runtime.sessionManager.resumeSession('grace_sess');
        expect(resumedSummary.state).toBe('idle');
        expect(resumedSummary.pauseReason).toBeNull();
        expect(waiterResolutions).toEqual([{ resolved: true, humanNote: null }]);
        // Idempotent resume returns idle without error
        const resumedAgain = await runtime.sessionManager.resumeSession('grace_sess');
        expect(resumedAgain.state).toBe('idle');

        await runtime.stop();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('rejects pause and takeover.acquire with 409 keeper_fill_active during nonPreemptible keeper_fill, and supports force: true transfer & scrubbed release', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-keeper-lock-'));
      const harness = createRuntimeHarness();

      try {
        const runtime = createFishRuntime({
          config: loadFishConfig({
            env: {},
            homeDir: tmpDir,
            sensitiveFsOptions: { skipWindowsAcl: true },
          }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        const managed = await runtime.sessionManager.openSession({ sessionId: 'kf_sess' });
        managed.redactor.markTainted();
        managed.redactor.registerSecret(Buffer.from('VaultPass9876!'), 'password');

        let releaseKeeperFill!: () => void;
        let markEntered!: () => void;
        const entered = new Promise<void>((r) => {
          markEntered = r;
        });
        const fillPromise = managed.lock.withExclusive(
          async () => {
            managed.state = 'keeper_fill';
            markEntered();
            await new Promise<void>((r) => {
              releaseKeeperFill = r;
            });
            managed.state = 'idle';
          },
          { nonPreemptible: true },
        );
        await entered;

        // Both pauseSession AND takeover.acquire MUST reject with 409 keeper_fill_active!
        await expect(runtime.sessionManager.pauseSession('kf_sess')).rejects.toMatchObject({
          code: 'keeper_fill_active',
          httpStatus: 409,
        });
        await expect(
          runtime.takeoverManager.acquire({
            sessionId: 'kf_sess',
            clientId: 'owner-1',
            clientName: 'Owner 1',
            takeoverId: 'takeover_id_0123456789abcdef',
          }),
        ).rejects.toMatchObject({
          code: 'keeper_fill_active',
          httpStatus: 409,
        });

        releaseKeeperFill();
        await fillPromise;

        // Acquire by owner-1, reject non-force owner-2, then force: true transfer to owner-2
        const acq1 = await runtime.takeoverManager.acquire({
          sessionId: 'kf_sess',
          clientId: 'owner-1',
          clientName: 'Owner 1',
          takeoverId: 'takeover_owner_1_0123456789',
        });

        await expect(
          runtime.takeoverManager.acquire({
            sessionId: 'kf_sess',
            clientId: 'owner-2',
            clientName: 'Owner 2',
            takeoverId: 'takeover_owner_2_0123456789',
          }),
        ).rejects.toMatchObject({ code: 'takeover_already_held', httpStatus: 409 });

        const acq2 = await runtime.takeoverManager.acquire({
          sessionId: 'kf_sess',
          clientId: 'owner-2',
          clientName: 'Owner 2',
          takeoverId: 'takeover_owner_2_0123456789',
          force: true,
        });
        expect(acq2.leaseId).not.toBe(acq1.leaseId);
        expect(acq2.controlEpoch).toBeGreaterThan(acq1.controlEpoch);

        // Release with humanNote containing secret -> scrubbed before resolving browser_ask_human waiter!
        const waiterResolutions: Array<{ resolved: boolean; humanNote: string | null }> = [];
        runtime.sessionManager.registerHumanWaiter('kf_sess', (r) => waiterResolutions.push(r));

        await runtime.takeoverManager.release({
          sessionId: 'kf_sess',
          clientId: 'owner-2',
          leaseId: acq2.leaseId,
          humanNote: 'Logged in using VaultPass9876! successfully',
        });
        expect(managed.state).toBe('idle');
        expect(waiterResolutions).toEqual([
          { resolved: true, humanNote: 'Logged in using [REDACTED:keeper] successfully' },
        ]);

        // Dual-bucket input test: rapid mouseMoved burst never drops discrete mousePressed/mouseReleased
        const acq3 = await runtime.takeoverManager.acquire({
          sessionId: 'kf_sess',
          clientId: 'owner-2',
          clientName: 'Owner 2',
          takeoverId: 'takeover_owner_2_0123456789',
        });
        const wc = managed.window.webContents as MockWebContents;
        wc.debugger.commands.length = 0;

        for (let i = 0; i < 10; i += 1) {
          runtime.takeoverManager.handleInput({
            sessionId: 'kf_sess',
            clientId: 'owner-2',
            leaseId: acq3.leaseId,
            controlEpoch: acq3.controlEpoch,
            event: { kind: 'mouse', action: 'mouseMoved', x: i * 10, y: i * 5, modifiers: 0 },
          });
        }
        runtime.takeoverManager.handleInput({
          sessionId: 'kf_sess',
          clientId: 'owner-2',
          leaseId: acq3.leaseId,
          controlEpoch: acq3.controlEpoch,
          event: { kind: 'mouse', action: 'mousePressed', x: 100, y: 50, button: 'left', modifiers: 0 },
        });
        runtime.takeoverManager.handleInput({
          sessionId: 'kf_sess',
          clientId: 'owner-2',
          leaseId: acq3.leaseId,
          controlEpoch: acq3.controlEpoch,
          event: { kind: 'mouse', action: 'mouseReleased', x: 100, y: 50, button: 'left', modifiers: 0 },
        });
        await new Promise((r) => setTimeout(r, 40));

        const mouseTypes = wc.debugger.commands
          .filter((c) => c.method === 'Input.dispatchMouseEvent')
          .map((c) => c.params.type);
        expect(mouseTypes).toContain('mousePressed');
        expect(mouseTypes).toContain('mouseReleased');

        // Idempotent decideTlsApproval rejects unknown/duplicate approval with 409 already_resolved
        await expect(
          runtime.sessionManager.decideTlsApproval({
            approvalId: 'tls_nonexistent',
            approved: true,
            scope: 'session',
          }),
        ).rejects.toMatchObject({ code: 'already_resolved', httpStatus: 409 });

        await runtime.stop();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('emits strictly non-secret payloads in opt-in DiscoveryAnnouncer', async () => {
      const sentBodies: string[] = [];
      const announcer = new DiscoveryAnnouncer({
        config: {
          enabled: true,
          registryUrl: 'https://registry.example.local/api/v1/nodes/announce',
          intervalMs: 30_000,
        },
        getPayload: () => ({
          nodeId: 'worker-01',
          nodeName: 'Worker 01',
          ownerUrl: 'https://10.10.0.5:17421',
          certSha256: 'a'.repeat(64),
          fishVersion: '0.2.0',
          protocolMajor: 1,
          protocolMinor: 0,
          capabilities: ['stream.binary.v1'],
          hostname: 'worker-01',
          platform: 'linux',
          arch: 'x64',
          activeSessions: 2,
          maxSessions: 16,
          timestamp: new Date().toISOString(),
        }),
        sendRequest: async (_url, bodyJson) => {
          sentBodies.push(bodyJson);
          return 200;
        },
      });

      expect(await announcer.announceOnce()).toBe(true);
      expect(sentBodies).toHaveLength(1);
      expect(sentBodies[0]).not.toMatch(/fown_|ftk_|secret|password|token/i);
      const parsed = JSON.parse(sentBodies[0]!) as Record<string, unknown>;
      expect(parsed.nodeId).toBe('worker-01');
      expect(parsed.ownerUrl).toBe('https://10.10.0.5:17421');
    });

    it('rejects concurrent acquire() with 409 takeover_already_held while release() async teardown is in releasing state', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-release-race-'));
      const harness = createRuntimeHarness();
      let unblockClipboardClear!: () => void;
      let markClipboardEntered!: () => void;
      const clipboardEntered = new Promise<void>((r) => {
        markClipboardEntered = r;
      });

      try {
        const runtime = createFishRuntime({
          config: loadFishConfig({
            env: {},
            homeDir: tmpDir,
            sensitiveFsOptions: { skipWindowsAcl: true },
          }),
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          persistRuntimeFiles: false,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
          onClearClipboardIfTainted: async () => {
            markClipboardEntered();
            await new Promise<void>((r) => {
              unblockClipboardClear = r;
            });
          },
        });

        const managed = await runtime.sessionManager.openSession({ sessionId: 'race_sess' });
        managed.redactor.markTainted();

        const acq1 = await runtime.takeoverManager.acquire({
          sessionId: 'race_sess',
          clientId: 'owner-1',
          clientName: 'Owner 1',
          takeoverId: 'takeover_race_0123456789abcdef',
        });

        // Start release() and pause inside async clipboard clear while status === 'releasing'
        const releasePromise = runtime.takeoverManager.release({
          sessionId: 'race_sess',
          clientId: 'owner-1',
          leaseId: acq1.leaseId,
        });
        await clipboardEntered;

        // Concurrent acquire (both normal AND force: true) MUST reject with 409 retryable takeover_already_held!
        await expect(
          runtime.takeoverManager.acquire({
            sessionId: 'race_sess',
            clientId: 'owner-2',
            clientName: 'Owner 2',
            takeoverId: 'takeover_race_2_0123456789abcd',
          }),
        ).rejects.toMatchObject({
          code: 'takeover_already_held',
          httpStatus: 409,
          retryable: true,
        });
        await expect(
          runtime.takeoverManager.acquire({
            sessionId: 'race_sess',
            clientId: 'owner-2',
            clientName: 'Owner 2',
            takeoverId: 'takeover_race_2_0123456789abcd',
            force: true,
          }),
        ).rejects.toMatchObject({
          code: 'takeover_already_held',
          httpStatus: 409,
          retryable: true,
        });

        // Finish release -> now acquire succeeds cleanly!
        unblockClipboardClear();
        await releasePromise;

        const acq2 = await runtime.takeoverManager.acquire({
          sessionId: 'race_sess',
          clientId: 'owner-2',
          clientName: 'Owner 2',
          takeoverId: 'takeover_race_2_0123456789abcd',
        });
        expect(acq2.controlEpoch).toBeGreaterThan(acq1.controlEpoch);

        await runtime.stop();
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('supports atomic takeover.release { pause: true } over Owner WS leaving session paused and humanWaiters parked', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-release-pause-'));
      const harness = createRuntimeHarness();
      const baseCfg = loadFishConfig({
        env: {},
        homeDir: tmpDir,
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      const runtime = createFishRuntime({
        config: {
          ...baseCfg,
          agentPort: 0,
          ownerPort: 0,
        },
        sessionFactory: harness.sessionFactory,
        createHeadlessWindow: harness.createHeadlessWindow,
        persistRuntimeFiles: false,
        metricsIntervalMs: 0,
        argv: ['electron', 'dist/app.js'],
        sensitiveFsOptions: { skipWindowsAcl: true },
      });

      const started = await runtime.start();
      try {
        const managed = await runtime.sessionManager.openSession({ sessionId: 'pause_rel_sess' });
        const waiterResolutions: Array<{ resolved: boolean; humanNote: string | null }> = [];
        runtime.sessionManager.registerHumanWaiter('pause_rel_sess', (r) =>
          waiterResolutions.push(r),
        );

        const ws = await connectOwnerWs(started.ownerAddress.wsUrl, started.localOwnerToken!);
        const welcomeP = waitForJsonMessage(ws, (m) => m.type === 'welcome');
        ws.send(
          JSON.stringify({
            type: 'hello',
            clientId: 'owner-pause',
            clientName: 'Owner Pause',
            clientVersion: '0.2.0',
            protocolMajor: 1,
            protocolMinor: 0,
          }),
        );
        await welcomeP;

        const acquiredP = waitForJsonMessage(ws, (m) => m.type === 'takeover.acquired');
        ws.send(
          JSON.stringify({
            type: 'takeover.acquire',
            sessionId: 'pause_rel_sess',
            takeoverId: 'takeover_pause_0123456789abcdef',
          }),
        );
        const acquired = await acquiredP;
        expect(managed.state).toBe('human_control');

        const releasedP = waitForJsonMessage(ws, (m) => m.type === 'takeover.released');
        ws.send(
          JSON.stringify({
            type: 'takeover.release',
            sessionId: 'pause_rel_sess',
            leaseId: acquired.leaseId,
            pause: true,
          }),
        );
        await releasedP;

        // Session MUST be paused atomically with humanWaiters still parked!
        expect(managed.state).toBe('paused');
        expect(managed.pauseReason).toBe('owner_paused');
        expect(managed.lock.isPaused()).toBe(true);
        expect(managed.lock.isHumanControl()).toBe(false);
        expect(waiterResolutions).toHaveLength(0);
        expect(
          runtime
            .getRecentActivity({ sessionId: 'pause_rel_sess' })
            .some((e) => e.kind === 'session_paused'),
        ).toBe(true);

        // Agent tools fail closed while paused
        await expect(managed.lock.withExclusive(async () => 'blocked')).rejects.toMatchObject({
          code: 'session_paused',
        });

        ws.close();
      } finally {
        await runtime.stop();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    it('populates Owner Plane allowedHosts, TLS SANs, and loopback runtime.json URL for wildcard 0.0.0.0 bind and wires adblock autoRefresh timer', async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fish-wildcard-bind-'));
      const harness = createRuntimeHarness();

      const ifaceSpy = vi.spyOn(os, 'networkInterfaces').mockReturnValue({
        eth0: [
          {
            address: '10.10.0.42',
            netmask: '255.255.255.0',
            family: 'IPv4',
            mac: '00:00:00:00:00:00',
            internal: false,
            cidr: '10.10.0.42/24',
          },
        ],
        lo: [
          {
            address: '127.0.0.1',
            netmask: '255.0.0.0',
            family: 'IPv4',
            mac: '00:00:00:00:00:00',
            internal: true,
            cidr: '127.0.0.1/8',
          },
        ],
      });

      try {
        const baseCfg = loadFishConfig({
          env: {},
          homeDir: tmpDir,
          sensitiveFsOptions: { skipWindowsAcl: true },
        });
        const mockRefresher = {
          isRefreshing: vi.fn(() => false),
          refresh: vi.fn(async () => ({
            refreshedAt: new Date().toISOString(),
            malwareRuleCount: 1,
            adsRuleCount: 1,
            malwareBytes: 10,
            adsBytes: 10,
            cacheDir: tmpDir,
          })),
        };

        const runtime = createFishRuntime({
          config: {
            ...baseCfg,
            agentPort: 0,
            ownerHost: '0.0.0.0',
            ownerPort: 0,
            ownerAllowedCidrs: ['10.10.0.0/24'],
            adblock: {
              ...baseCfg.adblock,
              autoRefresh: true,
            },
            discovery: {
              enabled: true,
              registryUrl: 'https://registry.example.local/api/v1/nodes/announce',
              announceHost: 'worker-01.example.local',
              intervalMs: 60_000,
            },
          },
          sessionFactory: harness.sessionFactory,
          createHeadlessWindow: harness.createHeadlessWindow,
          adblockRefresher: mockRefresher as unknown as import('@fish/adblock').AdblockRefresher,
          adblockAutoRefreshIntervalMs: 30,
          persistRuntimeFiles: true,
          metricsIntervalMs: 0,
          argv: ['electron', 'dist/app.js'],
          sensitiveFsOptions: { skipWindowsAcl: true },
        });

        // 1. TLS certificate SANs include non-internal NIC IP, os.hostname(), and announceHost!
        const x509 = new crypto.X509Certificate(runtime.ownerTlsIdentity.certPem);
        expect(x509.checkIP('10.10.0.42')).toBe('10.10.0.42');
        expect(x509.checkHost('worker-01.example.local')).toBe('worker-01.example.local');
        const localHostname = os.hostname().trim().toLowerCase();
        if (localHostname && /^[a-z0-9._-]+$/.test(localHostname)) {
          expect(x509.checkHost(localHostname)).toBe(localHostname);
        }

        // 2. Owner Plane allowedHosts includes non-internal NIC IP, os.hostname(), and announceHost!
        expect(runtime.ownerServer.policy.allowedHosts.has('10.10.0.42')).toBe(true);
        expect(runtime.ownerServer.policy.allowedHosts.has('worker-01.example.local')).toBe(true);
        if (localHostname && /^[a-z0-9._-]+$/.test(localHostname)) {
          expect(runtime.ownerServer.policy.allowedHosts.has(localHostname)).toBe(true);
        }

        const started = await runtime.start();
        try {
          // 3. runtime.json MUST write https://127.0.0.1:<port> (NOT https://0.0.0.0:<port>)!
          const rtJson = JSON.parse(
            fs.readFileSync(started.runtimeJsonPath!, 'utf8'),
          ) as Record<string, unknown>;
          expect(rtJson.ownerUrl).toBe(`https://127.0.0.1:${started.ownerAddress.port}`);
          expect(rtJson.certSha256).toBe(started.certSha256);

          // 4. adblock.autoRefresh timer triggers periodic refresh and clears cleanly on stop()!
          await new Promise((r) => setTimeout(r, 75));
          expect(mockRefresher.refresh).toHaveBeenCalled();
        } finally {
          await runtime.stop();
        }

        const callsAtStop = mockRefresher.refresh.mock.calls.length;
        await new Promise((r) => setTimeout(r, 75));
        expect(mockRefresher.refresh.mock.calls.length).toBe(callsAtStop);
      } finally {
        ifaceSpy.mockRestore();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });
});
