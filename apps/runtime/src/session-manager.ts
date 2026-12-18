import crypto from 'node:crypto';
import path from 'node:path';
import type { FishAdblockEngine } from '@fish/adblock';
import {
  AriaSnapshotEngine,
  SessionLockImpl,
} from '@fish/browser-engine';
import { OwnerPlaneError } from '@fish/control-plane';
import { SessionRedactorGuard } from '@fish/keeper-bridge';
import {
  SessionIdSchema,
  SessionSummarySchema,
  isAllowedNavigationUrl,
  type ActivityEvent,
  type ActivityEventKind,
  type CdpSessionTransport,
  type LanTlsPin,
  type NeedsHumanReason,
  type PendingAuthSummary,
  type PendingDialogSummary,
  type PendingTlsApproval,
  type RedactorGuard,
  type SessionId,
  type SessionState,
  type SessionSummary,
  type TakeoverFileChooserOpenedPayload,
  type TlsPinDecision,
  type Viewport,
} from '@fish/protocol';
import {
  assertSafeProcessArgv,
  parseTrustedLanCidrs,
} from './config.js';
import {
  createDebuggerCdpTransport,
  type AuthInfoLike,
  type DownloadItemLike,
  type ElectronEventLike,
  type HeadlessAgentWebPreferences,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowFactory,
  type InputEventLike,
  type SessionFactory,
  type SessionLike,
  type WebContentsLike,
} from './electron-types.js';
import { IDLE_OSR_FRAME_RATE, type ScreencastManager } from './screencast.js';
import {
  LanTlsPinStore,
  PendingNavigationTracker,
  classifyLanTarget,
  collectLocalControlHosts,
  compileOnBeforeRequestSecurityGuard,
  createCertificateErrorHandler,
  createCertificateVerifyProc,
  createOnResponseStartedGuard,
  isVerifiedLanTarget,
  type DnsRebindingEvent,
  type LanClassificationOptions,
  type TlsSecurityBlockEvent,
  type TrustedLanCidrAuditEvent,
} from './tls-policy.js';

export const MAX_TOTAL_SESSIONS = 16;
export const MAX_CHILD_POPUPS_PER_PARENT = 2;
export const DEFAULT_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MiB

export class SessionPoolLimitError extends Error {
  readonly code = 'session_pool_limit';

  constructor(message: string) {
    super(message);
    this.name = 'SessionPoolLimitError';
  }
}

export interface PendingJavaScriptDialog {
  type: 'alert' | 'confirm' | 'prompt' | 'beforeunload';
  message: string;
  url: string;
  defaultPrompt?: string;
}

export interface PendingHttpAuthChallenge {
  authInfo: AuthInfoLike;
  url: string;
  callback: (username?: string, password?: string) => void;
}

export interface DownloadRecord {
  sessionId: SessionId;
  filename: string;
  savePath: string;
  url: string;
  totalBytes: number;
  cancelled: boolean;
  reason?: string;
}

export interface LastMainFrameBlockReason {
  url: string;
  reason: 'security_block' | 'adblock_malware';
  timestamp: number;
}

export interface HumanWaiterResolution {
  resolved: boolean;
  humanNote: string | null;
}

export interface ManagedAgentSession {
  readonly sessionId: SessionId;
  readonly partition: string;
  readonly window: HeadlessBrowserWindowLike;
  readonly session: SessionLike;
  readonly cdp: CdpSessionTransport & { dispose(): void };
  readonly lock: SessionLockImpl;
  readonly snapshotEngine: AriaSnapshotEngine;
  readonly redactor: RedactorGuard;
  readonly parentSessionId: SessionId | null;
  readonly childSessionIds: Set<SessionId>;
  readonly createdAt: string;
  readonly allowLanTargets: boolean;
  readonly ownerOnly: boolean;
  viewport: Viewport;
  updatedAt: string;
  label?: string;
  state: SessionState;
  needsHumanReason: NeedsHumanReason | null;
  needsHumanMessage: string | null;
  pauseReason: string | null;
  ariaEpoch: number;
  adblockBlockedCount: number;
  lastMainFrameBlockReason: LastMainFrameBlockReason | null;
  pendingDialog: PendingJavaScriptDialog | null;
  pendingAuth: PendingHttpAuthChallenge | null;
  detachTlsStore: () => void;
}

export interface OpenSessionOptions {
  sessionId?: SessionId;
  url?: string;
  label?: string;
  viewport?: Viewport;
  allowLanTargets?: boolean;
  ownerOnly?: boolean;
  parentSessionId?: SessionId;
  inheritedRedactor?: RedactorGuard;
}

export interface TlsResolvedEvent {
  approvalId: string;
  sessionId: SessionId;
  approved: boolean;
  pin: LanTlsPin | null;
}

export interface SessionManagerOptions {
  sessionFactory: SessionFactory;
  createHeadlessWindow: HeadlessWindowFactory;
  pinStore?: LanTlsPinStore;
  screencastManager?: ScreencastManager;
  adblockEngine?: FishAdblockEngine;
  blockedControlPorts?: readonly number[];
  blockedControlHosts?: readonly string[];
  controlPlanePort?: number;
  controlPlaneHosts?: readonly string[];
  lanClassification?: LanClassificationOptions;
  trustedLanCidrs?: readonly string[];
  quarantineRootDir?: string;
  maxDownloadBytes?: number;
  maxTotalSessions?: number;
  maxChildPopupsPerParent?: number;
  argv?: readonly string[];
  createRedactorGuard?: (parent?: RedactorGuard) => RedactorGuard;
  onActivityEvent?: (event: ActivityEvent) => void;
  onSessionUpdated?: (summary: SessionSummary) => void;
  onPendingTlsApproval?: (approval: PendingTlsApproval) => void;
  onTlsResolved?: (event: TlsResolvedEvent) => void;
  onTrustedLanCidrAccepted?: (event: TrustedLanCidrAuditEvent) => void;
  onSecurityBlock?: (sessionId: SessionId, event: TlsSecurityBlockEvent) => void;
  onDnsRebindingDetected?: (sessionId: SessionId, event: DnsRebindingEvent) => void;
  onSessionClosed?: (sessionId: SessionId) => void;
  onDownload?: (record: DownloadRecord) => void;
  onDialogOpened?: (sessionId: SessionId, dialog: PendingDialogSummary) => void;
  onDialogClosed?: (sessionId: SessionId, accepted?: boolean) => void;
  onAuth401Pending?: (sessionId: SessionId, auth: PendingAuthSummary) => void;
  onAuth401Resolved?: (sessionId: SessionId, cancelled: boolean) => void;
  onCursorChanged?: (sessionId: SessionId, cursor: string) => void;
  onFileChooserOpened?: (payload: TakeoverFileChooserOpenedPayload) => void;
  now?: () => number;
}

const DENIED_PERMISSIONS: ReadonlySet<string> = new Set([
  'clipboard-read',
  'clipboard-sanitized-write',
  'clipboard-write',
  'notifications',
  'geolocation',
  'media',
  'mediaKeySystem',
  'midi',
  'midiSysex',
  'pointerLock',
  'fullscreen',
  'openExternal',
  'window-management',
  'hid',
  'serial',
  'usb',
]);

function sanitizeDownloadFilename(rawName: string): string {
  const base = path.basename(rawName.replaceAll('\0', '').replaceAll('\\', '/'));
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  if (cleaned.length === 0 || cleaned === '.' || cleaned === '..') {
    return `download_${crypto.randomBytes(4).toString('hex')}.bin`;
  }
  return cleaned.slice(0, 180);
}

export function isBlockedTaintedShortcut(input: InputEventLike): boolean {
  if (input.type !== 'keyDown' && input.type !== 'rawKeyDown') {
    return false;
  }
  const rawKey = input.key.trim().toLowerCase();
  const key = rawKey === 'ins' ? 'insert' : rawKey === 'del' ? 'delete' : rawKey;

  if (input.control) {
    if (
      key === 'c' ||
      key === 'x' ||
      key === 'v' ||
      key === 's' ||
      key === 'p' ||
      key === 'u' ||
      key === 'insert'
    ) {
      return true;
    }
  }
  if (input.meta) {
    if (
      key === 'c' ||
      key === 'x' ||
      key === 'v' ||
      key === 's' ||
      key === 'p' ||
      key === 'u'
    ) {
      return true;
    }
  }
  if (input.shift && (key === 'insert' || key === 'delete')) {
    return true;
  }
  return false;
}

function extractOriginOrNull(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Manages the isolated headless Electron 35.7.5 (Wave 0B Candidate B offscreen `BrowserWindow`)
 * session pool for Fish.
 */
export class SessionManager {
  private readonly sessionFactory: SessionFactory;
  private readonly createHeadlessWindow: HeadlessWindowFactory;
  private readonly pinStore: LanTlsPinStore;
  private readonly screencastManager?: ScreencastManager;
  private readonly adblockEngine?: FishAdblockEngine;
  private readonly blockedControlPorts: readonly number[];
  private readonly blockedControlHosts: readonly string[];
  private readonly lanClassification?: LanClassificationOptions;
  private readonly trustedLanCidrs: readonly string[];
  private readonly quarantineRootDir: string;
  private readonly maxDownloadBytes: number;
  private readonly maxTotalSessions: number;
  private readonly maxChildPopupsPerParent: number;
  private readonly createRedactorGuard: (parent?: RedactorGuard) => RedactorGuard;
  private readonly onActivityEvent?: (event: ActivityEvent) => void;
  private readonly onSessionUpdated?: (summary: SessionSummary) => void;
  private readonly onPendingTlsApproval?: (approval: PendingTlsApproval) => void;
  private readonly onTlsResolved?: (event: TlsResolvedEvent) => void;
  private readonly onTrustedLanCidrAccepted?: (event: TrustedLanCidrAuditEvent) => void;
  private readonly onSecurityBlock?: (sessionId: SessionId, event: TlsSecurityBlockEvent) => void;
  private readonly onDnsRebindingDetected?: (sessionId: SessionId, event: DnsRebindingEvent) => void;
  private readonly onSessionClosed?: (sessionId: SessionId) => void;
  private readonly onDownload?: (record: DownloadRecord) => void;
  private readonly onDialogOpened?: (sessionId: SessionId, dialog: PendingDialogSummary) => void;
  private readonly onDialogClosed?: (sessionId: SessionId, accepted?: boolean) => void;
  private readonly onAuth401Pending?: (sessionId: SessionId, auth: PendingAuthSummary) => void;
  private readonly onAuth401Resolved?: (sessionId: SessionId, cancelled: boolean) => void;
  private readonly onCursorChanged?: (sessionId: SessionId, cursor: string) => void;
  private readonly onFileChooserOpened?: (payload: TakeoverFileChooserOpenedPayload) => void;
  private readonly now: () => number;

  private readonly sessions = new Map<SessionId, ManagedAgentSession>();
  private readonly closedSummaries = new Map<SessionId, SessionSummary>();
  private readonly webContentsToSessionId = new Map<number, SessionId>();
  private readonly navigationTrackers = new Map<SessionId, PendingNavigationTracker>();
  private readonly humanWaiters = new Map<
    SessionId,
    Array<(res: HumanWaiterResolution) => void>
  >();

  constructor(options: SessionManagerOptions) {
    assertSafeProcessArgv(options.argv ?? process.argv);

    this.sessionFactory = options.sessionFactory;
    this.createHeadlessWindow = options.createHeadlessWindow;
    this.pinStore = options.pinStore ?? new LanTlsPinStore();
    this.screencastManager = options.screencastManager;
    this.adblockEngine = options.adblockEngine;

    const mergedPorts = new Set<number>(options.blockedControlPorts ?? []);
    if (options.controlPlanePort !== undefined && options.controlPlanePort > 0) {
      mergedPorts.add(options.controlPlanePort);
    }
    this.blockedControlPorts = Array.from(mergedPorts);

    this.blockedControlHosts = collectLocalControlHosts([
      ...(options.blockedControlHosts ?? []),
      ...(options.controlPlaneHosts ?? []),
    ]);

    this.lanClassification = options.lanClassification;
    // Validate eagerly so invalid/non-RFC1918 CIDRs fail closed at initialization.
    this.trustedLanCidrs = parseTrustedLanCidrs(options.trustedLanCidrs ?? []).map(
      (entry) => entry.cidr,
    );
    this.quarantineRootDir =
      options.quarantineRootDir ?? path.join(process.cwd(), '.fish-downloads');
    this.maxDownloadBytes = options.maxDownloadBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES;
    this.maxTotalSessions = options.maxTotalSessions ?? MAX_TOTAL_SESSIONS;
    this.maxChildPopupsPerParent = options.maxChildPopupsPerParent ?? MAX_CHILD_POPUPS_PER_PARENT;
    this.createRedactorGuard =
      options.createRedactorGuard ??
      ((parent) => {
        if (parent instanceof SessionRedactorGuard) {
          return parent.forkForChildSession();
        }
        const guard = new SessionRedactorGuard();
        if (parent?.isSessionTainted()) {
          guard.markTainted();
        }
        return guard;
      });
    this.onActivityEvent = options.onActivityEvent;
    this.onSessionUpdated = options.onSessionUpdated;
    this.onPendingTlsApproval = options.onPendingTlsApproval;
    this.onTlsResolved = options.onTlsResolved;
    this.onTrustedLanCidrAccepted = options.onTrustedLanCidrAccepted;
    this.onSecurityBlock = options.onSecurityBlock;
    this.onDnsRebindingDetected = options.onDnsRebindingDetected;
    this.onSessionClosed = options.onSessionClosed;
    this.onDownload = options.onDownload;
    this.onDialogOpened = options.onDialogOpened;
    this.onDialogClosed = options.onDialogClosed;
    this.onAuth401Pending = options.onAuth401Pending;
    this.onAuth401Resolved = options.onAuth401Resolved;
    this.onCursorChanged = options.onCursorChanged;
    this.onFileChooserOpened = options.onFileChooserOpened;
    this.now = options.now ?? (() => Date.now());
  }

  public getPinStore(): LanTlsPinStore {
    return this.pinStore;
  }

  public getTrustedLanCidrs(): readonly string[] {
    return [...this.trustedLanCidrs];
  }

  public getMaxTotalSessions(): number {
    return this.maxTotalSessions;
  }

  public getActiveSessionCount(): number {
    return this.sessions.size;
  }

  public getSession(sessionId: SessionId): ManagedAgentSession | undefined {
    return this.sessions.get(sessionId);
  }

  public getSessionLock(sessionId: SessionId): SessionLockImpl | undefined {
    return this.sessions.get(sessionId)?.lock;
  }

  public getSessionViewport(sessionId: SessionId): Viewport | undefined {
    const vp = this.sessions.get(sessionId)?.viewport;
    return vp ? { width: vp.width, height: vp.height } : undefined;
  }

  public isOwnerOnlySession(sessionId: SessionId): boolean {
    const active = this.sessions.get(sessionId);
    if (active) {
      return active.ownerOnly;
    }
    return this.closedSummaries.get(sessionId)?.ownerOnly === true;
  }

  public getSessionSummary(sessionId: SessionId): SessionSummary | null {
    const active = this.sessions.get(sessionId);
    if (active) {
      return this.toSummary(active);
    }
    return this.closedSummaries.get(sessionId) ?? null;
  }

  /**
   * Single source of truth mutator for `ariaEpoch` across `ManagedAgentSession` and its
   * eagerly created `AriaSnapshotEngine`.
   */
  public bumpAriaEpoch(sessionId: SessionId): number {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return 0;
    }
    const next = managed.snapshotEngine.bumpEpoch();
    managed.ariaEpoch = next;
    managed.updatedAt = new Date(this.now()).toISOString();
    return next;
  }

  public syncAriaEpochFromSnapshotEngine(sessionId: SessionId): number {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return 0;
    }
    managed.ariaEpoch = managed.snapshotEngine.getEpoch();
    managed.updatedAt = new Date(this.now()).toISOString();
    return managed.ariaEpoch;
  }

  public resizeSession(sessionId: SessionId, viewport: Viewport): Viewport | null {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return null;
    }
    const width = Math.max(320, Math.min(3840, Math.round(viewport.width)));
    const height = Math.max(240, Math.min(2160, Math.round(viewport.height)));
    managed.viewport = { width, height };
    if (!managed.window.isDestroyed()) {
      managed.window.setContentSize(width, height);
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    return { width, height };
  }

  public notifySessionUpdated(sessionId: SessionId): void {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return;
    }
    this.onSessionUpdated?.(this.toSummary(managed));
  }

  public emitSessionActivity(
    sessionId: SessionId,
    kind: ActivityEventKind,
    summary: string,
    details?: Record<string, unknown>,
  ): void {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return;
    }
    this.emitActivity(managed, kind, summary, details);
  }

  public registerHumanWaiter(
    sessionId: SessionId,
    cb: (res: HumanWaiterResolution) => void,
  ): void {
    const list = this.humanWaiters.get(sessionId) ?? [];
    list.push(cb);
    this.humanWaiters.set(sessionId, list);
  }

  public unregisterHumanWaiter(
    sessionId: SessionId,
    cb: (res: HumanWaiterResolution) => void,
  ): void {
    const list = this.humanWaiters.get(sessionId);
    if (!list) {
      return;
    }
    const idx = list.indexOf(cb);
    if (idx !== -1) {
      list.splice(idx, 1);
    }
    if (list.length === 0) {
      this.humanWaiters.delete(sessionId);
    }
  }

  public resolveHumanWaiters(
    sessionId: SessionId,
    resolved: boolean,
    humanNote: string | null = null,
  ): void {
    const list = this.humanWaiters.get(sessionId);
    if (!list || list.length === 0) {
      return;
    }
    this.humanWaiters.delete(sessionId);
    for (const cb of list) {
      try {
        cb({ resolved, humanNote });
      } catch {
        // Never allow waiter callback failures to disrupt state transitions.
      }
    }
  }

  public listSessions(includeClosed = false): SessionSummary[] {
    const active = Array.from(this.sessions.values()).map((s) => this.toSummary(s));
    if (!includeClosed) {
      return active;
    }
    return [...active, ...Array.from(this.closedSummaries.values())];
  }

  public toSummary(session: ManagedAgentSession): SessionSummary {
    const wc = session.window.webContents;
    const rawUrl = wc.isDestroyed() ? '' : wc.getURL();
    const rawTitle = wc.isDestroyed() ? '' : wc.getTitle();
    const origin = extractOriginOrNull(rawUrl);

    const pendingDialog: PendingDialogSummary | null = session.pendingDialog
      ? {
          type: session.pendingDialog.type,
          message: session.redactor.scrubText(session.pendingDialog.message),
          ...(session.pendingDialog.defaultPrompt !== undefined
            ? { defaultPrompt: session.redactor.scrubText(session.pendingDialog.defaultPrompt) }
            : {}),
        }
      : null;

    const pendingAuth: PendingAuthSummary | null = session.pendingAuth
      ? {
          host: session.pendingAuth.authInfo.host,
          port: session.pendingAuth.authInfo.port,
          realm: session.redactor.scrubText(session.pendingAuth.authInfo.realm),
          scheme: session.pendingAuth.authInfo.scheme,
          url: session.redactor.scrubText(session.pendingAuth.url),
        }
      : null;

    return SessionSummarySchema.parse({
      sessionId: session.sessionId,
      title: session.redactor.scrubText(rawTitle),
      url: session.redactor.scrubText(rawUrl),
      origin: origin ? session.redactor.scrubText(origin) : null,
      state: session.state,
      needsHumanReason: session.needsHumanReason,
      needsHumanMessage: session.needsHumanMessage
        ? session.redactor.scrubText(session.needsHumanMessage)
        : null,
      secretTainted: session.redactor.isSessionTainted(),
      controlEpoch: session.lock.getControlEpoch(),
      ariaEpoch: session.ariaEpoch,
      parentSessionId: session.parentSessionId,
      createdAt: session.createdAt,
      updatedAt: session.updatedAt,
      label: session.label,
      adblockBlockedCount: session.adblockBlockedCount,
      pauseReason: session.pauseReason,
      ownerOnly: session.ownerOnly,
      pendingDialog,
      pendingAuth,
    });
  }

  public async openSession(options: OpenSessionOptions = {}): Promise<ManagedAgentSession> {
    if (this.sessions.size >= this.maxTotalSessions) {
      throw new SessionPoolLimitError(
        `Maximum active session cap (${this.maxTotalSessions}) reached`,
      );
    }

    let parent: ManagedAgentSession | undefined;
    if (options.parentSessionId) {
      parent = this.sessions.get(options.parentSessionId);
      if (!parent) {
        throw new Error(`Parent session '${options.parentSessionId}' not found`);
      }
      if (parent.childSessionIds.size >= this.maxChildPopupsPerParent) {
        throw new SessionPoolLimitError(
          `Parent session '${parent.sessionId}' reached max child popup cap (${this.maxChildPopupsPerParent})`,
        );
      }
    }

    const initialUrl = options.url ?? 'about:blank';
    if (!isAllowedNavigationUrl(initialUrl)) {
      throw new Error(`Disallowed navigation URL scheme: '${initialUrl}'`);
    }

    const sessionId = SessionIdSchema.parse(
      options.sessionId ?? `s_${crypto.randomBytes(6).toString('hex')}`,
    );
    if (this.sessions.has(sessionId)) {
      throw new Error(`Session '${sessionId}' already exists`);
    }

    // Isolated RAM-only partition (`fish-<sessionId>`, NEVER `persist:...`).
    const partition = `fish-${sessionId}`;
    const electronSession = this.sessionFactory.fromPartition(partition, { cache: false });
    const viewport = this.resolveInitialViewport(options.viewport);

    const webPreferences: HeadlessAgentWebPreferences = {
      session: electronSession,
      partition,
      offscreen: true,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      preload: undefined,
      backgroundThrottling: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: false,
    };

    // Wave 0B Candidate B: headless Native Offscreen Rendering BrowserWindow initialized idle.
    const win = this.createHeadlessWindow({
      show: false,
      width: viewport.width,
      height: viewport.height,
      useContentSize: true,
      webPreferences,
    });
    const wc = win.webContents;
    wc.stopPainting?.();
    wc.setFrameRate?.(IDLE_OSR_FRAME_RATE);

    // Attach in-process CDP debugger (`1.3`, zero TCP ports).
    wc.debugger.attach('1.3');
    const cdp = createDebuggerCdpTransport(wc.debugger);

    this.applyWebRtcPolicy(wc, initialUrl);

    // Fail-closed permission handlers (deny clipboard, geolocation, media, notifications, etc.).
    electronSession.setPermissionRequestHandler((_wc, permission, callback) => {
      if (DENIED_PERMISSIONS.has(permission)) {
        callback(false);
        return;
      }
      callback(false);
    });
    electronSession.setPermissionCheckHandler?.(() => false);

    const redactor = this.createRedactorGuard(options.inheritedRedactor ?? parent?.redactor);
    if (parent?.redactor.isSessionTainted()) {
      redactor.markTainted();
    }

    const lock = new SessionLockImpl();
    const snapshotEngine = new AriaSnapshotEngine(cdp, redactor);
    const createdAt = new Date(this.now()).toISOString();
    const ownerOnly = options.ownerOnly ?? parent?.ownerOnly ?? false;

    const managed: ManagedAgentSession = {
      sessionId,
      partition,
      window: win,
      session: electronSession,
      cdp,
      lock,
      snapshotEngine,
      redactor,
      parentSessionId: parent?.sessionId ?? null,
      childSessionIds: new Set(),
      createdAt,
      allowLanTargets: options.allowLanTargets ?? parent?.allowLanTargets ?? true,
      ownerOnly,
      viewport,
      updatedAt: createdAt,
      label: options.label,
      state: 'idle',
      needsHumanReason: null,
      needsHumanMessage: null,
      pauseReason: null,
      ariaEpoch: 0,
      adblockBlockedCount: 0,
      lastMainFrameBlockReason: null,
      pendingDialog: null,
      pendingAuth: null,
      detachTlsStore: () => undefined,
    };

    this.sessions.set(sessionId, managed);
    this.webContentsToSessionId.set(wc.id, sessionId);
    if (parent) {
      parent.childSessionIds.add(sessionId);
    }

    this.wireNetworkAndTlsGuards(managed);

    // Electron 35+ constructs offscreen WebContents without a renderer process until the
    // first navigation (`wc.getURL() === ''`). Bootstrap `about:blank` BEFORE CDP enable commands.
    if (!wc.isDestroyed()) {
      try {
        await wc.loadURL('about:blank');
      } catch {
        // Ignore transient bootstrap errors if WebContents remains usable.
      }
    }
    if (wc.isDestroyed()) {
      await this.closeSession(sessionId).catch(() => undefined);
      throw new Error(`Session '${sessionId}' WebContents was destroyed during initialization`);
    }

    this.wireWebContentsEvents(managed);

    // Always keep file chooser interception enabled in headless mode so OS dialogs never hang.
    if (!wc.isDestroyed()) {
      await Promise.allSettled([
        cdp.send('Page.enable'),
        cdp.send('Log.enable'),
        cdp.send('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: false,
          flatten: true,
        }),
        cdp.send('Page.setInterceptFileChooserDialog', { enabled: true }),
      ]);
    }

    this.screencastManager?.registerSession(sessionId, cdp, {
      webContents: wc,
      initialTier: 'none',
      getViewport: () => ({ ...managed.viewport }),
    });

    this.emitActivity(managed, 'session_opened', `Opened session ${sessionId}`);

    if (initialUrl !== 'about:blank') {
      try {
        await wc.loadURL(initialUrl);
      } catch (err) {
        if (managed.state === 'needs_human') {
          managed.ariaEpoch = managed.snapshotEngine.getEpoch();
          this.onSessionUpdated?.(this.toSummary(managed));
          return managed;
        }
        await this.closeSession(sessionId).catch(() => undefined);
        throw err;
      }
    }

    managed.ariaEpoch = managed.snapshotEngine.getEpoch();
    this.onSessionUpdated?.(this.toSummary(managed));
    return managed;
  }

  /**
   * Pauses an active session fail-closed (`POST /api/v1/owner/sessions/:id/pause`).
   * Rejects `409 keeper_fill_active` or `409 human_control_active`; aborts in-flight `working` tools.
   */
  public async pauseSession(sessionId: SessionId, reason?: string): Promise<SessionSummary> {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      if (this.closedSummaries.has(sessionId)) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }

    if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
      throw new OwnerPlaneError(
        'keeper_fill_active',
        `Cannot pause session '${sessionId}' while keeper_fill is active`,
      );
    }

    if (managed.lock.isHumanControl() || managed.state === 'human_control') {
      throw new OwnerPlaneError(
        'human_control_active',
        `Cannot pause session '${sessionId}' while human control is active`,
      );
    }

    if (managed.state === 'paused' && managed.lock.isPaused()) {
      return this.toSummary(managed);
    }

    await managed.lock.setPaused(true);
    managed.state = 'paused';
    managed.pauseReason = reason ? managed.redactor.scrubText(reason).slice(0, 500) : null;
    managed.updatedAt = new Date(this.now()).toISOString();

    this.emitActivity(
      managed,
      'session_paused',
      managed.pauseReason
        ? `Session ${sessionId} paused: ${managed.pauseReason}`
        : `Session ${sessionId} paused by owner`,
      managed.pauseReason ? { reason: managed.pauseReason } : undefined,
    );
    const summary = this.toSummary(managed);
    this.onSessionUpdated?.(summary);
    return summary;
  }

  /**
   * Resumes a paused (or needs_human) session (`POST /api/v1/owner/sessions/:id/resume`).
   * Idempotent `200` if already `idle`; rejects `409` if `human_control` or `keeper_fill`.
   * Calls `lock.setPaused(false)`, bumps `ariaEpoch`, resolves active `browser_ask_human` waiters.
   */
  public async resumeSession(sessionId: SessionId): Promise<SessionSummary> {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      if (this.closedSummaries.has(sessionId)) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }

    if (managed.lock.isNonPreemptibleActive() || managed.state === 'keeper_fill') {
      throw new OwnerPlaneError(
        'keeper_fill_active',
        `Cannot resume session '${sessionId}' while keeper_fill is active`,
      );
    }

    if (managed.lock.isHumanControl() || managed.state === 'human_control') {
      throw new OwnerPlaneError(
        'human_control_active',
        `Cannot resume session '${sessionId}' while human control is active`,
      );
    }

    if (managed.state === 'idle' && !managed.lock.isPaused()) {
      return this.toSummary(managed);
    }

    await managed.lock.setPaused(false);
    this.bumpAriaEpoch(sessionId);
    managed.state = 'idle';
    managed.pauseReason = null;
    managed.needsHumanReason = null;
    managed.needsHumanMessage = null;
    managed.updatedAt = new Date(this.now()).toISOString();

    this.resolveHumanWaiters(sessionId, true, null);

    this.emitActivity(managed, 'session_resumed', `Session ${sessionId} resumed by owner`);
    const summary = this.toSummary(managed);
    this.onSessionUpdated?.(summary);
    return summary;
  }

  /**
   * Idempotent LAN TLS approval decision (`POST /api/v1/owner/tls/decide`).
   * - Rejects with `409 already_resolved` if the approval was already decided or purged.
   * - Broadcasts `tls.resolved`.
   * - Transitions `state -> 'idle'` ONLY if currently `needs_human(tls_pin)`.
   * - Reloads approved URL inside `lock.withExclusive` (skips reload if `human_control` or `paused`).
   */
  public async decideTlsApproval(
    decision: TlsPinDecision,
  ): Promise<{ approvalId: string; approved: boolean; pin: LanTlsPin | null }> {
    const existing = this.pinStore.getPendingApproval(decision.approvalId);
    if (!existing) {
      throw new OwnerPlaneError(
        'already_resolved',
        `TLS approval '${decision.approvalId}' has already been resolved or expired`,
      );
    }

    const { approval, pin } = await this.pinStore.resolvePendingApproval(decision);
    this.onTlsResolved?.({
      approvalId: approval.approvalId,
      sessionId: approval.sessionId,
      approved: decision.approved,
      pin,
    });

    const managed = this.sessions.get(approval.sessionId);
    if (managed) {
      this.emitActivity(
        managed,
        'tls_pin_resolved',
        decision.approved
          ? `Approved LAN TLS pin for ${approval.origin} (${decision.scope})`
          : `Rejected LAN TLS certificate for ${approval.origin}`,
        {
          approvalId: approval.approvalId,
          origin: approval.origin,
          approved: decision.approved,
          scope: decision.scope,
          leafSha256: approval.leafSha256,
        },
      );

      if (managed.state === 'needs_human' && managed.needsHumanReason === 'tls_pin') {
        managed.state = 'idle';
        managed.needsHumanReason = null;
        managed.needsHumanMessage = null;
        managed.updatedAt = new Date(this.now()).toISOString();
        this.onSessionUpdated?.(this.toSummary(managed));
        if (decision.approved) {
          this.resolveHumanWaiters(managed.sessionId, true, null);
        }
      }

      if (
        decision.approved &&
        !managed.lock.isHumanControl() &&
        !managed.lock.isPaused() &&
        !managed.window.webContents.isDestroyed()
      ) {
        try {
          await managed.lock.withExclusive(async () => {
            if (!managed.window.webContents.isDestroyed()) {
              await managed.window.webContents.loadURL(approval.url);
            }
          });
        } catch {
          // Reload is best-effort if session changed state or failed again.
        }
      }
    }

    return {
      approvalId: approval.approvalId,
      approved: decision.approved,
      pin,
    };
  }

  /**
   * Resolves an intercepted JavaScript dialog (`alert`, `confirm`, `prompt`, `beforeunload`).
   */
  public async handleDialog(
    sessionId: SessionId,
    accept: boolean,
    promptText?: string,
  ): Promise<{
    handled: boolean;
    dialogType: PendingJavaScriptDialog['type'] | null;
    message: string | null;
  }> {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }
    const pending = managed.pendingDialog;
    if (!pending) {
      return { handled: false, dialogType: null, message: null };
    }

    const params: Record<string, unknown> = { accept };
    if (promptText !== undefined) {
      params.promptText = promptText;
    }
    await managed.cdp.send('Page.handleJavaScriptDialog', params);
    managed.pendingDialog = null;
    this.bumpAriaEpoch(sessionId);

    this.onDialogClosed?.(sessionId, accept);
    this.onSessionUpdated?.(this.toSummary(managed));

    return {
      handled: true,
      dialogType: pending.type,
      message: managed.redactor.scrubText(pending.message),
    };
  }

  /**
   * Responds to a pending HTTP 401/407 authentication challenge without logging credentials.
   * Zeroizes transient credential buffers immediately, permanently sets `secretTainted: true`,
   * resolves `needs_human(auth_401)` & `humanWaiters`, and broadcasts `auth401.resolved`.
   */
  public respondAuth401(sessionId: SessionId, username: string, password: string): boolean {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }
    const pending = managed.pendingAuth;
    if (!pending) {
      return false;
    }

    managed.pendingAuth = null;
    const passBuf = Buffer.from(password, 'utf8');
    try {
      managed.redactor.markTainted();
      if (passBuf.byteLength > 0) {
        managed.redactor.registerSecret(passBuf, 'password');
      }
      pending.callback(username, password);
    } finally {
      passBuf.fill(0);
    }

    if (managed.state === 'needs_human' && managed.needsHumanReason === 'auth_401') {
      managed.state = 'idle';
      managed.needsHumanReason = null;
      managed.needsHumanMessage = null;
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    this.resolveHumanWaiters(sessionId, true, null);
    this.onAuth401Resolved?.(sessionId, false);
    this.onSessionUpdated?.(this.toSummary(managed));
    return true;
  }

  /**
   * Cancels a pending HTTP 401/407 authentication challenge cleanly.
   */
  public cancelAuth401(sessionId: SessionId): boolean {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }
    const pending = managed.pendingAuth;
    if (!pending) {
      return false;
    }

    managed.pendingAuth = null;
    try {
      pending.callback();
    } catch {
      // Ignore callback errors.
    }

    if (managed.state === 'needs_human' && managed.needsHumanReason === 'auth_401') {
      managed.state = 'idle';
      managed.needsHumanReason = null;
      managed.needsHumanMessage = null;
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    this.onAuth401Resolved?.(sessionId, true);
    this.onSessionUpdated?.(this.toSummary(managed));
    return true;
  }

  /**
   * Explicit, deterministic session teardown:
   * 1. Purge pending TLS approvals for `sessionId` (broadcasting `tls.resolved`).
   * 2. Clear `PendingNavigationTracker` state for `wc.id`.
   * 3. Cancel pending HTTP 401 auth & resolve human waiters (`resolved: false`).
   * 4. Unregister screencast (zeroizing `lastCleanFrame`) & detach TLS store + CDP debugger.
   * 5. Clear storage data, auth cache, and close all connections.
   * 6. Destroy headless `BrowserWindow` & zeroize `RedactorGuard` secret buffers.
   */
  public async closeSession(sessionId: SessionId): Promise<boolean> {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return false;
    }

    const wc = managed.window.webContents;

    this.sessions.delete(sessionId);
    this.webContentsToSessionId.delete(wc.id);
    this.navigationTrackers.get(sessionId)?.clearWebContents(wc.id);
    this.navigationTrackers.delete(sessionId);

    // Purge pending TLS approvals belonging to this closed session and notify owners.
    const purgedApprovals = this.pinStore.purgePendingApprovalsForSession(sessionId);
    for (const approval of purgedApprovals) {
      this.onTlsResolved?.({
        approvalId: approval.approvalId,
        sessionId: approval.sessionId,
        approved: false,
        pin: null,
      });
    }

    if (managed.parentSessionId) {
      const parent = this.sessions.get(managed.parentSessionId);
      parent?.childSessionIds.delete(sessionId);
    }

    if (managed.pendingAuth) {
      try {
        managed.pendingAuth.callback();
      } catch {
        // Ignore callback errors during teardown.
      }
      managed.pendingAuth = null;
      this.onAuth401Resolved?.(sessionId, true);
    }

    this.resolveHumanWaiters(sessionId, false, null);

    managed.state = 'closed';
    managed.pauseReason = null;
    managed.needsHumanReason = null;
    managed.needsHumanMessage = null;
    managed.pendingDialog = null;
    managed.updatedAt = new Date(this.now()).toISOString();

    this.screencastManager?.unregisterSession(sessionId);
    managed.detachTlsStore();
    managed.snapshotEngine.dispose();
    managed.cdp.dispose();

    try {
      if (wc.debugger.isAttached()) {
        wc.debugger.detach();
      }
    } catch {
      // Ignore detach errors if renderer already exited.
    }

    await Promise.allSettled([
      managed.session.clearStorageData(),
      managed.session.clearAuthCache(),
      managed.session.closeAllConnections(),
    ]);

    try {
      if (!wc.isDestroyed()) {
        wc.close({ waitForBeforeUnload: false });
      }
    } catch {
      // Ignore if already destroyed.
    }

    try {
      if (!managed.window.isDestroyed()) {
        managed.window.destroy();
      }
    } catch {
      // Ignore if already destroyed.
    }

    managed.redactor.zeroize();

    this.closedSummaries.set(
      sessionId,
      SessionSummarySchema.parse({
        sessionId: managed.sessionId,
        title: '',
        url: '',
        origin: null,
        state: 'closed',
        needsHumanReason: null,
        needsHumanMessage: null,
        secretTainted: managed.redactor.isSessionTainted(),
        controlEpoch: managed.lock.getControlEpoch(),
        ariaEpoch: managed.ariaEpoch,
        parentSessionId: managed.parentSessionId,
        createdAt: managed.createdAt,
        updatedAt: managed.updatedAt,
        label: managed.label,
        adblockBlockedCount: managed.adblockBlockedCount,
        pauseReason: null,
        ownerOnly: managed.ownerOnly,
        pendingDialog: null,
        pendingAuth: null,
      }),
    );

    this.onSessionClosed?.(sessionId);
    this.emitActivity(managed, 'session_closed', `Closed session ${sessionId}`);
    return true;
  }

  public async closeAllSessions(): Promise<void> {
    const ids = Array.from(this.sessions.keys());
    await Promise.allSettled(ids.map((id) => this.closeSession(id)));
  }

  private resolveInitialViewport(requested?: Viewport): Viewport {
    if (
      requested &&
      Number.isFinite(requested.width) &&
      Number.isFinite(requested.height) &&
      requested.width > 0 &&
      requested.height > 0
    ) {
      return {
        width: Math.max(320, Math.min(3840, Math.round(requested.width))),
        height: Math.max(240, Math.min(2160, Math.round(requested.height))),
      };
    }
    return { width: 1280, height: 800 };
  }

  private applyWebRtcPolicy(wc: WebContentsLike, rawUrl: string): void {
    if (!wc.setWebRTCIPHandlingPolicy) {
      return;
    }
    if (rawUrl === 'about:blank' || rawUrl === '') {
      wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
      return;
    }
    try {
      const parsed = new URL(rawUrl);
      const cls = classifyLanTarget(parsed.hostname, this.lanClassification);
      if (!cls.eligible) {
        wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
      }
    } catch {
      wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
    }
  }

  private wireNetworkAndTlsGuards(managed: ManagedAgentSession): void {
    const { session, sessionId, window: win } = managed;
    const tracker = new PendingNavigationTracker({
      deferPrivateCommitUntilDidNavigate: true,
    });
    this.navigationTrackers.set(sessionId, tracker);

    const stage1Guard = compileOnBeforeRequestSecurityGuard({
      pinStore: this.pinStore,
      navigationTracker: tracker,
      allowLanTargets: managed.allowLanTargets,
      blockedControlPorts: this.blockedControlPorts,
      blockedControlHosts: this.blockedControlHosts,
      classification: this.lanClassification,
      now: this.now,
      onSecurityBlock: (event) => {
        if (event.resourceType === 'mainFrame') {
          managed.lastMainFrameBlockReason = {
            url: event.url,
            reason: 'security_block',
            timestamp: this.now(),
          };
        }
        const scrubbedEvent: TlsSecurityBlockEvent = {
          ...event,
          url: managed.redactor.scrubText(event.url),
          initiator:
            event.initiator !== undefined
              ? managed.redactor.scrubText(event.initiator)
              : undefined,
        };
        this.onSecurityBlock?.(sessionId, scrubbedEvent);
        this.emitActivity(
          managed,
          'security_block',
          `Blocked ${scrubbedEvent.reason} request to ${scrubbedEvent.url}`,
          {
            reason: scrubbedEvent.reason,
            url: scrubbedEvent.url,
            resourceType: scrubbedEvent.resourceType,
          },
        );
      },
    });

    // Unified Single-Dispatcher `onBeforeRequest` (Stages 1 -> 2 -> 3 -> 4).
    // Registers EXACTLY ONE `session.webRequest.onBeforeRequest` listener per session!
    session.webRequest.onBeforeRequest({ urls: ['<all_urls>'] }, (details, callback) => {
      // Stage 1: Immutable Security Guards
      const stage1 = stage1Guard.evaluateStage1(details);
      if (stage1.action === 'cancel') {
        callback({ cancel: true });
        return;
      }
      if (stage1.action === 'allow_immediately') {
        callback({});
        return;
      }

      // Stage 2: Synchronous O(1) verified-LAN bypass (literal private/loopback IP or already-verified pin/CIDR ONLY)
      const verifiedLan = isVerifiedLanTarget(
        details.url,
        stage1.targetUrl.origin,
        stage1.targetUrl.hostname,
        this.pinStore,
        tracker,
      );

      // Stage 3: Dual pre-serialized binary `@fish/adblock` matcher (< 0.2 ms sync)
      if (!verifiedLan && this.adblockEngine) {
        const nonOpaqueInitiator =
          details.initiator && details.initiator !== 'null' ? details.initiator : undefined;
        const nonOpaqueReferrer =
          details.referrer && details.referrer !== 'null' ? details.referrer : undefined;
        const sourceUrl =
          nonOpaqueInitiator ||
          nonOpaqueReferrer ||
          tracker.getMainFrameOrigin(details.webContentsId);

        const decision = this.adblockEngine.evaluateRequest({
          url: details.url,
          sourceUrl,
          resourceType: details.resourceType,
          isVerifiedLan: false,
        });

        if (decision.blocked) {
          managed.adblockBlockedCount += 1;
          managed.updatedAt = new Date(this.now()).toISOString();
          if (stage1.isMainFrame && decision.category === 'malware') {
            managed.lastMainFrameBlockReason = {
              url: details.url,
              reason: 'adblock_malware',
              timestamp: this.now(),
            };
          }
          const scrubbedUrl = managed.redactor.scrubText(details.url);
          this.emitActivity(
            managed,
            'adblock_blocked',
            `Blocked ${decision.category ?? 'adblock'} ${details.resourceType} request to ${scrubbedUrl}`,
            {
              category: decision.category,
              resourceType: details.resourceType,
              url: scrubbedUrl,
              ...(decision.filter ? { filter: decision.filter } : {}),
            },
          );
          callback({ cancel: true });
          return;
        }
      }

      // Stage 4: PendingNavigationTracker correlation ONLY for allowed requests
      stage1Guard.recordAllowedRequest(details, stage1);
      callback({});
    });

    const onResponseStarted = createOnResponseStartedGuard({
      session,
      pinStore: this.pinStore,
      navigationTracker: tracker,
      allowLanTargets: managed.allowLanTargets,
      trustedLanCidrs: this.trustedLanCidrs,
      blockedControlPorts: this.blockedControlPorts,
      blockedControlHosts: this.blockedControlHosts,
      classification: this.lanClassification,
      getWebContents: () => win.webContents,
      onDnsRebindingDetected: (event) => {
        const scrubbedEvent: DnsRebindingEvent = {
          ...event,
          url: managed.redactor.scrubText(event.url),
        };
        this.onDnsRebindingDetected?.(sessionId, scrubbedEvent);
        this.emitActivity(
          managed,
          'security_block',
          `DNS rebinding blocked for ${scrubbedEvent.origin} (resolved ${scrubbedEvent.ip})`,
          { origin: scrubbedEvent.origin, url: scrubbedEvent.url, ip: scrubbedEvent.ip },
        );
      },
    });

    const verifyOptions = {
      sessionId,
      session,
      pinStore: this.pinStore,
      navigationTracker: tracker,
      allowLanTargets: managed.allowLanTargets,
      trustedLanCidrs: this.trustedLanCidrs,
      classification: this.lanClassification,
      useCertErrorDeferral: true,
      now: this.now,
      onTrustedLanCidrAccepted: (event: TrustedLanCidrAuditEvent) => {
        const scrubbedEvent: TrustedLanCidrAuditEvent = {
          ...event,
          url: managed.redactor.scrubText(event.url),
        };
        this.onTrustedLanCidrAccepted?.(scrubbedEvent);
        this.emitActivity(
          managed,
          'lan_trusted_cidr',
          `Auto-trusted LAN certificate for ${scrubbedEvent.origin} via CIDR ${scrubbedEvent.matchedCidr}`,
          {
            origin: scrubbedEvent.origin,
            resolvedPrivateIp: scrubbedEvent.resolvedPrivateIp,
            matchedCidr: scrubbedEvent.matchedCidr,
            leafSha256: scrubbedEvent.leafSha256,
            errorCode: scrubbedEvent.errorCode,
            isMainFrame: scrubbedEvent.isMainFrame,
          },
        );
      },
      onPendingTlsApproval: (approval: PendingTlsApproval) => {
        managed.state = 'needs_human';
        managed.needsHumanReason = 'tls_pin';
        managed.needsHumanMessage = `Untrusted LAN certificate for ${approval.origin} (sha256: ${approval.leafSha256})`;
        managed.updatedAt = new Date(this.now()).toISOString();
        this.onPendingTlsApproval?.(approval);
        this.onSessionUpdated?.(this.toSummary(managed));
        this.emitActivity(
          managed,
          'tls_pin_requested',
          `Pending LAN TLS approval for ${approval.origin}`,
          { origin: approval.origin, leafSha256: approval.leafSha256 },
        );
      },
      onPinMismatch: (info: {
        sessionId: SessionId;
        origin: string;
        expectedSha256: string;
        actualSha256: string;
      }) => {
        this.emitActivity(
          managed,
          'security_block',
          `TLS pin mismatch for ${info.origin}`,
          {
            origin: info.origin,
            expectedSha256: info.expectedSha256,
            actualSha256: info.actualSha256,
          },
        );
      },
      onDnsRebindingDetected: (event: DnsRebindingEvent) => {
        const scrubbedEvent: DnsRebindingEvent = {
          ...event,
          url: managed.redactor.scrubText(event.url),
        };
        this.onDnsRebindingDetected?.(sessionId, scrubbedEvent);
        this.emitActivity(
          managed,
          'security_block',
          `DNS rebinding detected during TLS verification for ${scrubbedEvent.origin}`,
          { origin: scrubbedEvent.origin, ip: scrubbedEvent.ip },
        );
      },
    };

    const verifyProc = createCertificateVerifyProc(verifyOptions);
    const certErrorHandler = createCertificateErrorHandler(verifyOptions);

    session.webRequest.onResponseStarted({ urls: ['<all_urls>'] }, onResponseStarted);
    session.setCertificateVerifyProc(verifyProc);
    managed.window.webContents.on('certificate-error', certErrorHandler);
    managed.detachTlsStore();
    managed.detachTlsStore = this.pinStore.attachSession(session, () => {
      session.setCertificateVerifyProc(verifyProc);
    });
  }

  private wireWebContentsEvents(managed: ManagedAgentSession): void {
    const wc = managed.window.webContents;

    // 1. Managed popup tabs with adblock pre-filter & ownerOnly + secretTainted inheritance.
    wc.setWindowOpenHandler((details) => {
      if (!isAllowedNavigationUrl(details.url)) {
        this.emitActivity(
          managed,
          'security_block',
          `Blocked popup with disallowed URL scheme: ${details.url}`,
        );
        return { action: 'deny' };
      }

      if (this.adblockEngine && details.url !== 'about:blank') {
        let verifiedLan = false;
        const tracker = this.navigationTrackers.get(managed.sessionId);
        try {
          const parsed = new URL(details.url);
          if (tracker) {
            verifiedLan = isVerifiedLanTarget(
              details.url,
              parsed.origin,
              parsed.hostname,
              this.pinStore,
              tracker,
            );
          }
        } catch {
          verifiedLan = false;
        }

        const decision = this.adblockEngine.evaluatePopup(
          details.url,
          wc.getURL(),
          verifiedLan,
        );
        if (decision.blocked) {
          managed.adblockBlockedCount += 1;
          managed.updatedAt = new Date(this.now()).toISOString();
          this.emitActivity(
            managed,
            'adblock_blocked',
            `Blocked ${decision.category ?? 'adblock'} popup to ${details.url}`,
            {
              category: decision.category,
              resourceType: 'popup',
              url: details.url,
              ...(decision.filter ? { filter: decision.filter } : {}),
            },
          );
          return { action: 'deny' };
        }
      }

      void this.openSession({
        url: details.url,
        parentSessionId: managed.sessionId,
        inheritedRedactor: managed.redactor,
        viewport: managed.viewport,
        allowLanTargets: managed.allowLanTargets,
        ownerOnly: managed.ownerOnly,
        label: `Popup from ${managed.sessionId}`,
      })
        .then((child) => {
          this.emitActivity(
            managed,
            'popup_opened',
            `Opened managed child popup ${child.sessionId} for ${details.url}`,
            { childSessionId: child.sessionId, url: details.url, ownerOnly: child.ownerOnly },
          );
        })
        .catch((err) => {
          this.emitActivity(
            managed,
            'security_block',
            `Denied popup ${details.url}: ${err instanceof Error ? err.message : String(err)}`,
          );
        });

      // Always deny Electron's unmanaged window creation.
      return { action: 'deny' };
    });

    // 2. HTTP 401 Basic/Digest auth interception (`auth_401`).
    wc.on(
      'login',
      (
        event: ElectronEventLike,
        request: { url?: string },
        authInfo: AuthInfoLike,
        callback: (username?: string, password?: string) => void,
      ) => {
        event.preventDefault();
        const authUrl = request?.url ?? wc.getURL();
        managed.pendingAuth = {
          authInfo,
          url: authUrl,
          callback,
        };
        managed.state = 'needs_human';
        managed.needsHumanReason = 'auth_401';
        managed.needsHumanMessage = `HTTP ${authInfo.scheme} authentication required for ${authInfo.host}:${authInfo.port}`;
        managed.updatedAt = new Date(this.now()).toISOString();

        const scrubbedAuth: PendingAuthSummary = {
          host: authInfo.host,
          port: authInfo.port,
          realm: managed.redactor.scrubText(authInfo.realm),
          scheme: authInfo.scheme,
          url: managed.redactor.scrubText(authUrl),
        };
        this.onAuth401Pending?.(managed.sessionId, scrubbedAuth);
        this.onSessionUpdated?.(this.toSummary(managed));
        this.emitActivity(
          managed,
          'needs_human',
          managed.needsHumanMessage,
          { reason: 'auth_401', host: authInfo.host, port: authInfo.port, realm: authInfo.realm },
        );
      },
    );

    // 3. `will-prevent-unload` interception so rogue beforeunload handlers cannot freeze teardown.
    wc.on('will-prevent-unload', (event: ElectronEventLike) => {
      event.preventDefault();
      this.emitActivity(
        managed,
        'dialog',
        'Intercepted beforeunload prompt automatically',
        { dialogType: 'beforeunload' },
      );
    });

    // 4. CDP `Page.javascriptDialogOpening` / `Page.javascriptDialogClosed` interception.
    managed.cdp.on('Page.javascriptDialogOpening', (params) => {
      const type = String(params.type ?? 'alert') as PendingJavaScriptDialog['type'];
      const message = String(params.message ?? '');
      const url = String(params.url ?? wc.getURL());
      const defaultPrompt =
        typeof params.defaultPrompt === 'string' ? params.defaultPrompt : undefined;
      managed.pendingDialog = { type, message, url, defaultPrompt };
      managed.updatedAt = new Date(this.now()).toISOString();

      const scrubbedDialog: PendingDialogSummary = {
        type,
        message: managed.redactor.scrubText(message),
        ...(defaultPrompt !== undefined
          ? { defaultPrompt: managed.redactor.scrubText(defaultPrompt) }
          : {}),
      };
      this.onDialogOpened?.(managed.sessionId, scrubbedDialog);
      this.onSessionUpdated?.(this.toSummary(managed));
      this.emitActivity(
        managed,
        'dialog',
        `JavaScript ${type} dialog opened: ${scrubbedDialog.message}`,
        { dialogType: type, url },
      );
    });

    managed.cdp.on('Page.javascriptDialogClosed', (params) => {
      managed.pendingDialog = null;
      managed.updatedAt = new Date(this.now()).toISOString();
      const accepted = typeof params.result === 'boolean' ? params.result : undefined;
      this.onDialogClosed?.(managed.sessionId, accepted);
      this.onSessionUpdated?.(this.toSummary(managed));
    });

    // 5. Always-intercepted headless file chooser event forwarding.
    managed.cdp.on('Page.fileChooserOpened', (params) => {
      const mode = params.mode === 'selectMultiple' ? 'selectMultiple' : 'selectSingle';
      const payload: TakeoverFileChooserOpenedPayload = {
        sessionId: managed.sessionId,
        mode,
        ...(typeof params.frameId === 'string' ? { frameId: params.frameId } : {}),
        ...(typeof params.backendNodeId === 'number'
          ? { backendNodeId: params.backendNodeId }
          : {}),
      };
      this.onFileChooserOpened?.(payload);
    });

    // 6. Cursor sync for remote TakeoverCanvas.
    wc.on('cursor-changed', (_event: ElectronEventLike, cursorType: string) => {
      if (typeof cursorType === 'string' && cursorType.length > 0) {
        this.onCursorChanged?.(managed.sessionId, cursorType);
      }
    });

    // 7. Quarantined per-session downloads with size cap.
    managed.session.on('will-download', (_event: ElectronEventLike, item: DownloadItemLike) => {
      this.navigationTrackers.get(managed.sessionId)?.clearProvisionalPrivateMainFrame(wc.id);
      const safeName = sanitizeDownloadFilename(item.getFilename());
      const savePath = path.join(this.quarantineRootDir, managed.sessionId, safeName);
      const totalBytes = item.getTotalBytes();

      if (totalBytes > this.maxDownloadBytes) {
        item.cancel();
        const record: DownloadRecord = {
          sessionId: managed.sessionId,
          filename: safeName,
          savePath,
          url: item.getURL(),
          totalBytes,
          cancelled: true,
          reason: `Download size ${totalBytes} exceeds cap ${this.maxDownloadBytes}`,
        };
        this.onDownload?.(record);
        this.emitActivity(managed, 'download', record.reason!, {
          filename: safeName,
          cancelled: true,
        });
        return;
      }

      item.setSavePath(savePath);
      let cancelledByCap = false;
      item.on('updated', () => {
        if (!cancelledByCap && item.getReceivedBytes() > this.maxDownloadBytes) {
          cancelledByCap = true;
          item.cancel();
          const record: DownloadRecord = {
            sessionId: managed.sessionId,
            filename: safeName,
            savePath,
            url: item.getURL(),
            totalBytes: item.getReceivedBytes(),
            cancelled: true,
            reason: `Streaming download exceeded cap ${this.maxDownloadBytes}`,
          };
          this.onDownload?.(record);
          this.emitActivity(managed, 'download', record.reason!, {
            filename: safeName,
            cancelled: true,
          });
        }
      });

      this.onDownload?.({
        sessionId: managed.sessionId,
        filename: safeName,
        savePath,
        url: item.getURL(),
        totalBytes,
        cancelled: false,
      });
      this.emitActivity(managed, 'download', `Quarantined download ${safeName}`, {
        filename: safeName,
        savePath,
        totalBytes,
      });
    });

    // 8. Clipboard / exfiltration keyboard & context-menu lockdown on tainted sessions outside Human Control.
    wc.on('before-input-event', (event: ElectronEventLike, input: InputEventLike) => {
      if (
        managed.redactor.isSessionTainted() &&
        !managed.lock.isHumanControl() &&
        isBlockedTaintedShortcut(input)
      ) {
        event.preventDefault();
        this.emitActivity(
          managed,
          'security_block',
          `Blocked tainted shortcut key '${input.key}' outside Human Control`,
        );
      }
    });

    wc.on('context-menu', (event: ElectronEventLike) => {
      if (managed.redactor.isSessionTainted() && !managed.lock.isHumanControl()) {
        event.preventDefault();
        this.emitActivity(
          managed,
          'security_block',
          'Blocked context-menu on tainted session outside Human Control',
        );
      }
    });

    // 9. Keep WebRTC policy and committed mainFrame navigation state updated.
    wc.on(
      'did-fail-load',
      (
        _event: unknown,
        _errorCode: unknown,
        _errorDescription: unknown,
        _validatedURL: unknown,
        isMainFrame?: unknown,
      ) => {
        if (isMainFrame !== false) {
          this.navigationTrackers.get(managed.sessionId)?.clearProvisionalPrivateMainFrame(wc.id);
        }
      },
    );

    wc.on('did-navigate', (_event: ElectronEventLike, url: string) => {
      this.navigationTrackers.get(managed.sessionId)?.confirmMainFrameNavigation(wc.id, url);
      this.applyWebRtcPolicy(wc, url);
      this.bumpAriaEpoch(managed.sessionId);
      this.onSessionUpdated?.(this.toSummary(managed));
      this.emitActivity(managed, 'navigation', `Navigated to ${url}`, { url });
    });
  }

  private scrubActivityValue(redactor: RedactorGuard, value: unknown): unknown {
    if (typeof value === 'string') {
      return redactor.scrubText(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.scrubActivityValue(redactor, item));
    }
    if (value !== null && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
        out[key] = this.scrubActivityValue(redactor, entry);
      }
      return out;
    }
    return value;
  }

  private emitActivity(
    managed: ManagedAgentSession,
    kind: ActivityEventKind,
    summary: string,
    details?: Record<string, unknown>,
  ): void {
    if (!this.onActivityEvent) {
      return;
    }
    const scrubbedDetails = details
      ? (this.scrubActivityValue(managed.redactor, details) as Record<string, unknown>)
      : undefined;
    this.onActivityEvent({
      id: `evt_${crypto.randomBytes(6).toString('hex')}`,
      sessionId: managed.sessionId,
      timestamp: new Date(this.now()).toISOString(),
      kind,
      summary: managed.redactor.scrubText(summary),
      controlEpoch: managed.lock.getControlEpoch(),
      details: scrubbedDetails,
    });
  }
}
