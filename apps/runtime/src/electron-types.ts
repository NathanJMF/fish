import type { CdpEventHandler, CdpSessionTransport } from '@fish/protocol';

/**
 * Minimal Electron 35.7.5 headless adapter interfaces for `@fish/runtime`.
 *
 * Keeping the Electron runtime behind these narrow interfaces lets `@fish/runtime`
 * compile strictly under TypeScript and execute full security & lifecycle tests
 * under Vitest without requiring a live Electron display server, while `app.ts`
 * supplies the concrete Electron 35.7.5 Candidate B (native offscreen rendering)
 * `BrowserWindow` implementation.
 */

export interface ElectronEventLike {
  preventDefault(): void;
}

/**
 * Mirrors Electron's `Certificate` structure.
 * Note: `data` is the PEM-encoded X.509 certificate string.
 */
export interface Certificate {
  data: string;
  issuerName?: string;
  subjectName?: string;
  serialNumber?: string;
  validStart?: number;
  validExpiry?: number;
  fingerprint?: string;
}

/**
 * Mirrors Electron's `session.setCertificateVerifyProc` request payload.
 */
export interface CertificateVerifyProcRequest {
  hostname: string;
  certificate: Certificate;
  validatedCertificate?: Certificate;
  verificationResult: string;
  errorCode: number;
  isIssuedByKnownRoot?: boolean;
  /**
   * Optional correlation hints used in unit tests or wrappers when
   * `onBeforeRequest` correlation is supplied directly.
   */
  url?: string;
  isMainFrame?: boolean;
}

export interface WebRequestFilter {
  urls: string[];
}

export type ResourceType =
  | 'mainFrame'
  | 'subFrame'
  | 'stylesheet'
  | 'script'
  | 'image'
  | 'font'
  | 'object'
  | 'xhr'
  | 'ping'
  | 'cspReport'
  | 'media'
  | 'webSocket'
  | 'other'
  | (string & {});

export interface WebFrameMainLike {
  readonly routingId?: number;
  readonly frameTreeNodeId?: number;
  readonly url: string;
  readonly parent?: WebFrameMainLike | null;
  readonly top?: WebFrameMainLike | null;
}

export interface OnBeforeRequestListenerDetails {
  id: number;
  url: string;
  method: string;
  webContentsId?: number;
  webContents?: WebContentsLike;
  resourceType: ResourceType;
  referrer?: string;
  initiator?: string;
  timestamp: number;
  frame?: WebFrameMainLike;
}

export interface OnBeforeRequestResponse {
  cancel?: boolean;
  redirectURL?: string;
}

export interface OnResponseStartedListenerDetails {
  id: number;
  url: string;
  method: string;
  webContentsId?: number;
  resourceType: ResourceType;
  statusCode: number;
  statusLine: string;
  ip?: string;
  fromCache: boolean;
  responseHeaders?: Record<string, string[]>;
  timestamp: number;
}

export interface WebRequestLike {
  onBeforeRequest(
    filter: WebRequestFilter | null,
    listener:
      | ((
          details: OnBeforeRequestListenerDetails,
          callback: (response: OnBeforeRequestResponse) => void,
        ) => void)
      | null,
  ): void;
  onResponseStarted(
    filter: WebRequestFilter | null,
    listener: ((details: OnResponseStartedListenerDetails) => void) | null,
  ): void;
}

export interface ResolvedHostEndpoint {
  address: string;
  family?: 'ipv4' | 'ipv6' | 'unspecified';
}

export interface ResolvedHost {
  endpoints: ResolvedHostEndpoint[];
}

export interface DownloadItemLike {
  getFilename(): string;
  getURL(): string;
  getTotalBytes(): number;
  getReceivedBytes(): number;
  getMimeType?(): string;
  setSavePath(savePath: string): void;
  cancel(): void;
  on(
    event: 'updated',
    listener: (event: ElectronEventLike, state: 'progressing' | 'interrupted') => void,
  ): void;
  on(
    event: 'done',
    listener: (event: ElectronEventLike, state: 'completed' | 'cancelled' | 'interrupted') => void,
  ): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
}

export interface SessionLike {
  readonly webRequest: WebRequestLike;
  setCertificateVerifyProc(
    proc:
      | ((
          request: CertificateVerifyProcRequest,
          callback: (verificationResult: number) => void,
        ) => void)
      | null,
  ): void;
  resolveHost(host: string, options?: Record<string, unknown>): Promise<ResolvedHost>;
  clearHostResolverCache?(): Promise<void>;
  closeAllConnections(): Promise<void>;
  clearAuthCache(): Promise<void>;
  clearStorageData(options?: Record<string, unknown>): Promise<void>;
  setPermissionRequestHandler(
    handler:
      | ((
          webContents: WebContentsLike,
          permission: string,
          callback: (granted: boolean) => void,
          details?: Record<string, unknown>,
        ) => void)
      | null,
  ): void;
  setPermissionCheckHandler?(
    handler:
      | ((
          webContents: WebContentsLike | null,
          permission: string,
          requestingOrigin: string,
          details?: Record<string, unknown>,
        ) => boolean)
      | null,
  ): void;
  on(
    event: 'will-download',
    listener: (
      event: ElectronEventLike,
      item: DownloadItemLike,
      webContents: WebContentsLike,
    ) => void,
  ): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
  off?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export interface SessionFactory {
  fromPartition(partition: string, options?: { cache?: boolean }): SessionLike;
}

export interface WebContentsDebuggerLike {
  attach(protocolVersion?: string): void;
  detach(): void;
  isAttached(): boolean;
  sendCommand<T = Record<string, unknown>>(
    method: string,
    commandParams?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T>;
  on(
    event: 'message',
    listener: (
      event: ElectronEventLike,
      method: string,
      params: Record<string, unknown>,
      sessionId?: string,
    ) => void,
  ): void;
  on(event: 'detach', listener: (event: ElectronEventLike, reason: string) => void): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
  off?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export interface WindowOpenHandlerDetails {
  url: string;
  frameName: string;
  features: string;
  disposition:
    | 'default'
    | 'foreground-tab'
    | 'background-tab'
    | 'new-window'
    | 'save-to-disk'
    | 'other';
  referrer?: {
    url: string;
    policy: string;
  };
}

export type WindowOpenHandlerResponse =
  | { action: 'deny' }
  | { action: 'allow'; overrideBrowserWindowOptions?: Record<string, unknown> };

export interface InputEventLike {
  type: string;
  key: string;
  code?: string;
  control?: boolean;
  meta?: boolean;
  alt?: boolean;
  shift?: boolean;
}

export interface AuthInfoLike {
  isProxy: boolean;
  scheme: string;
  host: string;
  port: number;
  realm: string;
}

export type WebRTCIPHandlingPolicy =
  | 'default'
  | 'default_public_interface_only'
  | 'default_public_and_private_interfaces'
  | 'disable_non_proxied_udp';

export interface WebContentsLike {
  readonly id: number;
  readonly mainFrame: WebFrameMainLike;
  readonly session: SessionLike;
  readonly debugger: WebContentsDebuggerLike;
  isDestroyed(): boolean;
  getURL(): string;
  getTitle(): string;
  loadURL(url: string, options?: Record<string, unknown>): Promise<void>;
  reload?(): void;
  goBack?(): void;
  goForward?(): void;
  canGoBack?(): boolean;
  canGoForward?(): boolean;
  navigationHistory?: {
    canGoBack(): boolean;
    canGoForward(): boolean;
    goBack?(): void;
    goForward?(): void;
  };
  stop?(): void;
  focus(): void;
  close(opts?: { waitForBeforeUnload?: boolean }): void;
  insertCSS?(css: string, options?: { cssOrigin?: 'user' | 'author' }): Promise<string>;
  /** Wave 0B Candidate B Native Offscreen Rendering controls */
  startPainting?(): void;
  stopPainting?(): void;
  isPainting?(): boolean;
  setFrameRate?(fps: number): void;
  getFrameRate?(): number;
  invalidate?(): void;
  setWindowOpenHandler(
    handler: (details: WindowOpenHandlerDetails) => WindowOpenHandlerResponse,
  ): void;
  setWebRTCIPHandlingPolicy?(policy: WebRTCIPHandlingPolicy): void;
  on(
    event: 'certificate-error',
    listener: (
      event: ElectronEventLike,
      url: string,
      error: string,
      certificate: Certificate,
      callback: (isTrusted: boolean) => void,
      isMainFrame?: boolean,
    ) => void,
  ): void;
  on(
    event: 'login',
    listener: (
      event: ElectronEventLike,
      request: { url?: string },
      authInfo: AuthInfoLike,
      callback: (username?: string, password?: string) => void,
    ) => void,
  ): void;
  on(event: 'will-prevent-unload', listener: (event: ElectronEventLike) => void): void;
  on(
    event: 'before-input-event',
    listener: (event: ElectronEventLike, input: InputEventLike) => void,
  ): void;
  on(event: 'context-menu', listener: (event: ElectronEventLike) => void): void;
  on(event: 'cursor-changed', listener: (event: ElectronEventLike, type: string) => void): void;
  on(event: 'did-navigate', listener: (event: ElectronEventLike, url: string) => void): void;
  on(
    event: 'did-navigate-in-page',
    listener: (event: ElectronEventLike, url: string) => void,
  ): void;
  on(event: 'did-start-loading', listener: () => void): void;
  on(event: 'did-stop-loading', listener: () => void): void;
  on(
    event: 'page-title-updated',
    listener: (event: ElectronEventLike, title: string, explicitSet?: boolean) => void,
  ): void;
  on(
    event: 'did-fail-load',
    listener: (
      event: ElectronEventLike,
      errorCode: number,
      errorDescription: string,
      validatedURL: string,
      isMainFrame: boolean,
    ) => void,
  ): void;
  on(event: 'destroyed', listener: () => void): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
  off?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

/**
 * Wave 0B Candidate B headless webPreferences enforced on every Fish browser session.
 * Partition is ALWAYS RAM-only (`fish-<sessionId>`, NEVER `persist:...`).
 */
export interface HeadlessAgentWebPreferences {
  session: SessionLike;
  partition: string;
  offscreen: true;
  sandbox: true;
  contextIsolation: true;
  nodeIntegration: false;
  preload?: undefined;
  backgroundThrottling: false;
  webSecurity: true;
  allowRunningInsecureContent: false;
  devTools: false;
}

export interface HeadlessWindowOptions {
  show: false;
  width: number;
  height: number;
  useContentSize: true;
  frame: false;
  thickFrame: false;
  enableLargerThanScreen: true;
  webPreferences: HeadlessAgentWebPreferences;
}

export interface CandidateBWindowConstructorOptions {
  show: false;
  width: number;
  height: number;
  useContentSize: true;
  frame: false;
  thickFrame: false;
  enableLargerThanScreen: true;
  webPreferences: {
    offscreen: true;
    sandbox: true;
    contextIsolation: true;
    nodeIntegration: false;
    webSecurity: true;
    allowRunningInsecureContent: false;
    devTools: false;
    backgroundThrottling: false;
    session: SessionLike;
  };
}

/**
 * Builds the exact Electron Candidate B offscreen `BrowserWindow` constructor options.
 * Sets `frame: false`, `thickFrame: false`, and `enableLargerThanScreen: true` so Win32
 * never applies window chrome or taskbar `WorkingArea` clamping to offscreen headless windows.
 */
export function buildCandidateBWindowOptions(
  options: HeadlessWindowOptions,
): CandidateBWindowConstructorOptions {
  return {
    show: false,
    width: options.width,
    height: options.height,
    useContentSize: true,
    frame: false,
    thickFrame: false,
    enableLargerThanScreen: true,
    webPreferences: {
      offscreen: true,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: false,
      backgroundThrottling: false,
      session: options.webPreferences.session,
    },
  };
}

export interface HeadlessBrowserWindowLike {
  readonly webContents: WebContentsLike;
  setContentSize(width: number, height: number): void;
  getContentSize(): [number, number];
  isDestroyed(): boolean;
  destroy(): void;
  close(): void;
}

export type HeadlessWindowFactory = (options: HeadlessWindowOptions) => HeadlessBrowserWindowLike;

/**
 * Adapts an Electron `WebContentsDebuggerLike` (`1.3`) to `@fish/protocol`'s
 * `CdpSessionTransport` interface so screencast, browser-engine, and keeper-bridge
 * share a single in-process CDP boundary with zero TCP ports.
 */
export function createDebuggerCdpTransport(
  dbg: WebContentsDebuggerLike,
): CdpSessionTransport & { dispose(): void } {
  const listeners = new Map<string, Set<CdpEventHandler>>();

  const onMessage = (
    _event: ElectronEventLike,
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): void => {
    const handlers = listeners.get(method);
    if (!handlers || handlers.size === 0) {
      return;
    }
    for (const handler of Array.from(handlers)) {
      handler(params, sessionId);
    }
  };

  dbg.on('message', onMessage);

  return {
    send<T = Record<string, unknown>>(
      method: string,
      params?: Record<string, unknown>,
      sessionId?: string,
    ): Promise<T> {
      return dbg.sendCommand<T>(method, params ?? {}, sessionId);
    },
    on(event: string, handler: CdpEventHandler): void {
      let set = listeners.get(event);
      if (!set) {
        set = new Set();
        listeners.set(event, set);
      }
      set.add(handler);
    },
    off(event: string, handler: CdpEventHandler): void {
      const set = listeners.get(event);
      if (!set) {
        return;
      }
      set.delete(handler);
      if (set.size === 0) {
        listeners.delete(event);
      }
    },
    dispose(): void {
      listeners.clear();
      if (dbg.off) {
        dbg.off('message', onMessage as (...args: unknown[]) => void);
      } else if (dbg.removeListener) {
        dbg.removeListener('message', onMessage as (...args: unknown[]) => void);
      }
    },
  };
}
