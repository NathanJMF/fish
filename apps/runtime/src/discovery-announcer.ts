import http from 'node:http';
import https from 'node:https';
import type { FishDiscoveryConfig, Sha256Hex } from '@fish/protocol';

/**
 * Strictly non-secret Layer 3 node presence announcement payload.
 * Security invariant: NEVER includes `fown_` or `ftk_` tokens or any credentials.
 */
export interface DiscoveryAnnouncementPayload {
  readonly nodeId: string;
  readonly nodeName: string;
  readonly ownerUrl: string;
  readonly certSha256: Sha256Hex;
  readonly fishVersion: string;
  readonly protocolMajor: number;
  readonly protocolMinor: number;
  readonly capabilities: readonly string[];
  readonly hostname: string;
  readonly platform: string;
  readonly arch: string;
  readonly activeSessions: number;
  readonly maxSessions: number;
  readonly timestamp: string;
}

export interface DiscoveryAnnouncerOptions {
  readonly config: FishDiscoveryConfig;
  readonly getPayload: () => DiscoveryAnnouncementPayload;
  readonly requestTimeoutMs?: number;
  readonly onError?: (err: Error) => void;
  readonly onAnnounced?: (payload: DiscoveryAnnouncementPayload, statusCode: number) => void;
  /** Optional custom HTTP dispatcher for deterministic unit testing. */
  readonly sendRequest?: (
    url: string,
    bodyJson: string,
    timeoutMs: number,
  ) => Promise<number>;
}

function defaultSendPostJson(
  targetUrl: string,
  bodyJson: string,
  timeoutMs: number,
): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const transport = parsed.protocol === 'https:' ? https : http;
    const bodyBytes = Buffer.from(bodyJson, 'utf8');

    const req = transport.request(
      parsed,
      {
        method: 'POST',
        timeout: timeoutMs,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': bodyBytes.byteLength,
          'User-Agent': 'fish-runtime-discovery/1',
        },
      },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Discovery announcement timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => {
      reject(err);
    });

    req.end(bodyBytes);
  });
}

/**
 * Opt-in Layer 3 non-secret HTTP/HTTPS discovery announcer for ephemeral Fish nodes.
 * Disabled by default (`config.discovery.enabled !== true`).
 */
export class DiscoveryAnnouncer {
  private readonly config: FishDiscoveryConfig;
  private readonly getPayload: () => DiscoveryAnnouncementPayload;
  private readonly requestTimeoutMs: number;
  private readonly onError?: (err: Error) => void;
  private readonly onAnnounced?: (
    payload: DiscoveryAnnouncementPayload,
    statusCode: number,
  ) => void;
  private readonly sendRequest: (
    url: string,
    bodyJson: string,
    timeoutMs: number,
  ) => Promise<number>;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;

  constructor(options: DiscoveryAnnouncerOptions) {
    this.config = options.config;
    this.getPayload = options.getPayload;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
    this.onError = options.onError;
    this.onAnnounced = options.onAnnounced;
    this.sendRequest = options.sendRequest ?? defaultSendPostJson;
  }

  public isRunning(): boolean {
    return this.running;
  }

  public start(): void {
    if (this.running || !this.config.enabled || !this.config.registryUrl) {
      return;
    }
    this.running = true;
    void this.announceOnce();
    this.timer = setInterval(() => {
      void this.announceOnce();
    }, this.config.intervalMs);
    this.timer.unref?.();
  }

  public stop(): void {
    this.running = false;
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public async announceOnce(): Promise<boolean> {
    if (!this.config.enabled || !this.config.registryUrl) {
      return false;
    }
    const payload = this.getPayload();
    try {
      const status = await this.sendRequest(
        this.config.registryUrl,
        JSON.stringify(payload),
        this.requestTimeoutMs,
      );
      this.onAnnounced?.(payload, status);
      return status >= 200 && status < 300;
    } catch (err) {
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
      return false;
    }
  }
}
