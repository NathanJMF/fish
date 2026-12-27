import crypto from 'node:crypto';
import path from 'node:path';
import type { FishAdblockEngine } from '@fish/adblock';
import {
  AriaSnapshotEngine,
  OopifTargetRegistry,
  SessionLockImpl,
  type BrowserActionDriver,
  type EpochSource,
} from '@fish/browser-engine';
import { OwnerPlaneError } from '@fish/control-plane';
import { SessionRedactorGuard } from '@fish/keeper-bridge';
import {
  AllowedNavigationUrlSchema,
  SessionIdSchema,
  SessionSummarySchema,
  TabIdSchema,
  TabSummarySchema,
  isAllowedNavigationUrl,
  type ActivityEvent,
  type ActivityEventKind,
  type CdpSessionTransport,
  type LanTlsPin,
  type NeedsHumanReason,
  type OwnerNavigateRequest,
  type OwnerNavigateResponse,
  type OwnerTabActivateResponse,
  type OwnerTabCloseResponse,
  type OwnerTabCreateResponse,
  type OwnerTabListResponse,
  type PendingAuthSummary,
  type PendingDialogSummary,
  type PendingTlsApproval,
  type RedactorGuard,
  type SessionId,
  type SessionState,
  type SessionSummary,
  type TabId,
  type TabSummary,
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
  isInitiatorPublicOrigin,
  isTargetPrivateOrLan,
  isVerifiedLanTarget,
  type CertificateVerifyProcOptions,
  type DnsRebindingEvent,
  type LanClassificationOptions,
  type TlsSecurityBlockEvent,
  type TrustedLanCidrAuditEvent,
} from './tls-policy.js';

export const MAX_TOTAL_SESSIONS = 16;
export const MAX_TABS_PER_SESSION = 12;
export const MAX_TOTAL_TABS = 48;
export const MAX_CHILD_POPUPS_PER_PARENT = 2;
export const DEFAULT_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MiB
export const SESSION_UPDATE_DEBOUNCE_MS = 75;
const VIEWPORT_OVERRIDE_TIMEOUT_MS = 2_000;
const MAX_VIEWPORT_SYNC_ATTEMPTS = 8;

/**
 * Simple FIFO async mutex for per-session structural tab serialization.
 * Lock ordering invariant: `SessionLockImpl` (outer) -> `managed.tabMutex` (inner).
 * `tabMutex` is NEVER held across untrusted `wc.loadURL(url)` network waits.
 */
export class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.chain;
    let release!: () => void;
    this.chain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

export class SessionPoolLimitError extends Error {
  readonly code = 'session_pool_limit';
  readonly details: { reason: 'tab_limit_reached' | 'session_limit_reached' };

  constructor(
    message: string,
    reason: 'tab_limit_reached' | 'session_limit_reached' = 'session_limit_reached',
  ) {
    super(message);
    this.name = 'SessionPoolLimitError';
    this.details = { reason };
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

export interface ManagedTab {
  readonly tabId: TabId;
  readonly window: HeadlessBrowserWindowLike;
  readonly webContentsId: number;
  readonly cdp: CdpSessionTransport & { dispose(): void };
  readonly oopifRegistry: OopifTargetRegistry;
  readonly snapshotEngine: AriaSnapshotEngine;
  readonly tabRedactor: RedactorGuard;
  driver: BrowserActionDriver | null;
  url: string;
  title: string;
  origin: string | null;
  loading: boolean;
  canGoBack: boolean;
  canGoForward: boolean;
  readonly createdAt: string;
  updatedAt: string;
  pendingDialog: PendingJavaScriptDialog | null;
  pendingAuth: PendingHttpAuthChallenge | null;
  lastMainFrameBlockReason: LastMainFrameBlockReason | null;
  closing: boolean;
  readonly cleanupFns: Array<() => void>;
}

export interface ManagedAgentSession {
  readonly sessionId: SessionId;
  readonly partition: string;
  readonly session: SessionLike;
  readonly lock: SessionLockImpl;
  readonly tabMutex: AsyncMutex;
  readonly redactor: RedactorGuard;
  readonly epochSource: EpochSource;
  readonly tabs: ManagedTab[];
  activeTabId: TabId;
  readonly tabByWebContentsId: Map<number, ManagedTab>;
  pendingTabOpens: number;
  closed: boolean;
  readonly detachSessionListeners: Array<() => void>;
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
  adblockBlockedCount: number;
  detachTlsStore: () => void;

  // Compatibility getters delegating to the active tab / shared monotonic epochSource
  readonly window: HeadlessBrowserWindowLike;
  readonly cdp: CdpSessionTransport & { dispose(): void };
  readonly activeTabOopifRegistry: OopifTargetRegistry;
  readonly snapshotEngine: AriaSnapshotEngine;
  readonly activeTabRedactor: RedactorGuard;
  ariaEpoch: number;
  lastMainFrameBlockReason: LastMainFrameBlockReason | null;
  pendingDialog: PendingJavaScriptDialog | null;
  pendingAuth: PendingHttpAuthChallenge | null;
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

export interface OpenTabOptions {
  url?: string;
  activate?: boolean;
  isPopup?: boolean;
  preReservedSlot?: boolean;
  bypassCap?: boolean;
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
  maxTabsPerSession?: number;
  maxTotalTabs?: number;
  maxChildPopupsPerParent?: number;
  argv?: readonly string[];
  createRedactorGuard?: (parent?: RedactorGuard) => RedactorGuard;
  onActivityEvent?: (event: ActivityEvent) => void;
  onSessionUpdated?: (summary: SessionSummary) => void;
  onActiveTabChanged?: (sessionId: SessionId, tab: ManagedTab) => Promise<void> | void;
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

function createMonotonicEpochSource(): EpochSource {
  let epoch = 0;
  return {
    getEpoch: () => epoch,
    nextEpoch: () => {
      epoch += 1;
      return epoch;
    },
  };
}

function createTabRedactorScope(parent: RedactorGuard): RedactorGuard {
  if (typeof parent.createTabScope === 'function') {
    return parent.createTabScope();
  }
  const tabNodes = new Set<number>();
  type RedactorGuardWithOptionalOopif = RedactorGuard & {
    getRedactionRects(
      cdp: CdpSessionTransport,
      oopifSessions?: readonly unknown[],
    ): ReturnType<RedactorGuard['getRedactionRects']>;
  };
  return {
    isSessionTainted: () => parent.isSessionTainted(),
    markTainted: () => parent.markTainted(),
    registerSecret: (bytes, field) => parent.registerSecret(bytes, field),
    isTaintedNode: (id) => tabNodes.has(id),
    addTaintedNode: (id, frameId, cdpSessionId) => {
      if (Number.isInteger(id) && id > 0) {
        tabNodes.add(id);
        parent.addTaintedNode(id, frameId, cdpSessionId);
      }
    },
    scrubText: (text) => parent.scrubText(text),
    assertEvaluateAllowed: () => parent.assertEvaluateAllowed(),
    assertActionAllowed: (action) => parent.assertActionAllowed(action),
    getRedactionRects: ((
      cdp: CdpSessionTransport,
      oopifSessions?: readonly unknown[],
    ) =>
      oopifSessions !== undefined
        ? (parent as RedactorGuardWithOptionalOopif).getRedactionRects(cdp, oopifSessions)
        : parent.getRedactionRects(cdp)) as RedactorGuard['getRedactionRects'],
    zeroize: () => {
      tabNodes.clear();
    },
  };
}

function readCanGoBack(wc: WebContentsLike): boolean {
  if (wc.isDestroyed()) {
    return false;
  }
  if (wc.navigationHistory && typeof wc.navigationHistory.canGoBack === 'function') {
    return wc.navigationHistory.canGoBack();
  }
  return typeof wc.canGoBack === 'function' ? wc.canGoBack() : false;
}

function readCanGoForward(wc: WebContentsLike): boolean {
  if (wc.isDestroyed()) {
    return false;
  }
  if (wc.navigationHistory && typeof wc.navigationHistory.canGoForward === 'function') {
    return wc.navigationHistory.canGoForward();
  }
  return typeof wc.canGoForward === 'function' ? wc.canGoForward() : false;
}

function attachRemovableListener(
  emitter: {
    on(event: string, listener: (...args: unknown[]) => void): void;
    off?(event: string, listener: (...args: unknown[]) => void): void;
    removeListener?(event: string, listener: (...args: unknown[]) => void): void;
  },
  event: string,
  listener: (...args: never[]) => void,
  cleanupFns: Array<() => void>,
): void {
  const fn = listener as unknown as (...args: unknown[]) => void;
  emitter.on(event, fn);
  cleanupFns.push(() => {
    if (typeof emitter.off === 'function') {
      emitter.off(event, fn);
    } else if (typeof emitter.removeListener === 'function') {
      emitter.removeListener(event, fn);
    }
  });
}

/**
 * Manages the isolated headless Electron 35.7.5 (Wave 0B Candidate B offscreen `BrowserWindow`)
 * multi-tab session pool for Fish.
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
  private readonly maxTabsPerSession: number;
  private readonly maxTotalTabs: number;
  private readonly maxChildPopupsPerParent: number;
  private readonly createRedactorGuard: (parent?: RedactorGuard) => RedactorGuard;
  private readonly onActivityEvent?: (event: ActivityEvent) => void;
  private readonly onSessionUpdated?: (summary: SessionSummary) => void;
  private readonly onActiveTabChanged?: (sessionId: SessionId, tab: ManagedTab) => Promise<void> | void;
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
  private readonly sessionVerifyOptions = new Map<SessionId, CertificateVerifyProcOptions>();
  private readonly updateDebounceTimers = new Map<SessionId, ReturnType<typeof setTimeout>>();
  private readonly viewportGenerations = new Map<SessionId, number>();
  private readonly humanWaiters = new Map<
    SessionId,
    Array<(res: HumanWaiterResolution) => void>
  >();
  private globalPendingTabOpens = 0;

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
    this.maxTabsPerSession = options.maxTabsPerSession ?? MAX_TABS_PER_SESSION;
    this.maxTotalTabs = options.maxTotalTabs ?? MAX_TOTAL_TABS;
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
    this.onActiveTabChanged = options.onActiveTabChanged;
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

  public getMaxTabsPerSession(): number {
    return this.maxTabsPerSession;
  }

  public getMaxTotalTabs(): number {
    return this.maxTotalTabs;
  }

  public getActiveSessionCount(): number {
    return this.sessions.size;
  }

  public getTotalTabCount(): number {
    let total = 0;
    for (const s of this.sessions.values()) {
      total += s.tabs.length;
    }
    return total;
  }

  public getSession(sessionId: SessionId): ManagedAgentSession | undefined {
    return this.sessions.get(sessionId);
  }

  public getActiveTab(managed: ManagedAgentSession): ManagedTab {
    const active = managed.tabs.find((t) => t.tabId === managed.activeTabId);
    if (active) {
      return active;
    }
    const first = managed.tabs[0];
    if (!first) {
      throw new OwnerPlaneError('session_closed', `Session '${managed.sessionId}' has no open tabs`);
    }
    return first;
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
   * active tab's `AriaSnapshotEngine` (backed by the session-wide monotonic `epochSource`).
   */
  public bumpAriaEpoch(sessionId: SessionId): number {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return 0;
    }
    const activeTab = managed.tabs.find((t) => t.tabId === managed.activeTabId) ?? managed.tabs[0];
    const next = activeTab ? activeTab.snapshotEngine.bumpEpoch() : managed.epochSource.nextEpoch();
    managed.updatedAt = new Date(this.now()).toISOString();
    return next;
  }

  public syncAriaEpochFromSnapshotEngine(sessionId: SessionId): number {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return 0;
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    return managed.epochSource.getEpoch();
  }

  public async resizeSession(sessionId: SessionId, viewport: Viewport): Promise<Viewport | null> {
    const managed = this.sessions.get(sessionId);
    if (!managed || managed.closed) {
      return null;
    }
    if (!Number.isFinite(viewport.width) || !Number.isFinite(viewport.height)) {
      return { width: managed.viewport.width, height: managed.viewport.height };
    }
    const width = Math.max(320, Math.min(3840, Math.round(viewport.width)));
    const height = Math.max(240, Math.min(2160, Math.round(viewport.height)));
    const generation = this.nextViewportGeneration(sessionId);
    managed.viewport = { width, height };

    const tabsSnapshot = [...managed.tabs];
    for (const tab of tabsSnapshot) {
      if (!tab.closing && !tab.window.isDestroyed()) {
        try {
          tab.window.setContentSize(width, height);
        } catch {
          // Ignore transient window teardown errors during resize.
        }
        tab.oopifRegistry.invalidateGeometryCache();
      }
    }

    const fallbackResults = await Promise.all(
      tabsSnapshot.map(async (tab) => ({
        tab,
        fallback: await this.applyTabViewportOverride(managed, tab, { width, height }, generation),
      })),
    );

    for (const tab of tabsSnapshot) {
      if (!tab.closing) {
        tab.oopifRegistry.invalidateGeometryCache();
      }
    }

    if (managed.closed) {
      return null;
    }

    if (this.getViewportGeneration(sessionId) === generation) {
      const activeEntry = fallbackResults.find((r) => r.tab.tabId === managed.activeTabId);
      const effectiveFallback = activeEntry?.fallback ?? null;
      if (
        effectiveFallback &&
        (effectiveFallback.width !== managed.viewport.width ||
          effectiveFallback.height !== managed.viewport.height)
      ) {
        managed.viewport = effectiveFallback;
      }
      managed.updatedAt = new Date(this.now()).toISOString();
    }

    return { width: managed.viewport.width, height: managed.viewport.height };
  }

  private getViewportGeneration(sessionId: SessionId): number {
    return this.viewportGenerations.get(sessionId) ?? 0;
  }

  private nextViewportGeneration(sessionId: SessionId): number {
    const next = this.getViewportGeneration(sessionId) + 1;
    this.viewportGenerations.set(sessionId, next);
    return next;
  }

  private async applyTabViewportOverride(
    managed: ManagedAgentSession,
    tab: ManagedTab,
    requested: Viewport,
    generation: number,
  ): Promise<Viewport | null> {
    if (
      managed.closed ||
      tab.closing ||
      tab.window.isDestroyed() ||
      tab.window.webContents.isDestroyed()
    ) {
      return null;
    }

    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    try {
      const overridePromise = tab.cdp.send('Emulation.setDeviceMetricsOverride', {
        width: requested.width,
        height: requested.height,
        deviceScaleFactor: 1,
        mobile: false,
      });
      // Prevent late unhandledRejection if timeoutPromise wins the race first.
      void overridePromise.catch(() => undefined);
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(new Error('Emulation.setDeviceMetricsOverride timed out'));
        }, VIEWPORT_OVERRIDE_TIMEOUT_MS);
        timeoutHandle.unref?.();
      });
      await Promise.race([overridePromise, timeoutPromise]);
      return null;
    } catch {
      if (
        managed.closed ||
        tab.closing ||
        tab.window.isDestroyed() ||
        this.getViewportGeneration(managed.sessionId) !== generation
      ) {
        return null;
      }
      let contentSize: [number, number] | undefined;
      try {
        contentSize =
          typeof tab.window.getContentSize === 'function' ? tab.window.getContentSize() : undefined;
      } catch {
        return null;
      }
      if (Array.isArray(contentSize) && contentSize.length >= 2) {
        const rawW = contentSize[0];
        const rawH = contentSize[1];
        if (
          typeof rawW === 'number' &&
          Number.isFinite(rawW) &&
          rawW > 0 &&
          typeof rawH === 'number' &&
          Number.isFinite(rawH) &&
          rawH > 0
        ) {
          return {
            width: Math.round(rawW),
            height: Math.round(rawH),
          };
        }
      }
      return null;
    } finally {
      if (timeoutHandle !== undefined) {
        clearTimeout(timeoutHandle);
      }
    }
  }

  public notifySessionUpdated(sessionId: SessionId): void {
    this.cancelDebouncedSessionUpdate(sessionId);
    const managed = this.sessions.get(sessionId);
    if (!managed || managed.closed) {
      return;
    }
    this.onSessionUpdated?.(this.toSummary(managed));
  }

  private scheduleDebouncedSessionUpdate(sessionId: SessionId): void {
    const managed = this.sessions.get(sessionId);
    if (!managed || managed.closed) {
      return;
    }
    if (this.updateDebounceTimers.has(sessionId)) {
      return;
    }
    const timer = setTimeout(() => {
      this.updateDebounceTimers.delete(sessionId);
      const current = this.sessions.get(sessionId);
      if (!current || current.closed) {
        return;
      }
      this.onSessionUpdated?.(this.toSummary(current));
    }, SESSION_UPDATE_DEBOUNCE_MS);
    timer.unref?.();
    this.updateDebounceTimers.set(sessionId, timer);
  }

  private cancelDebouncedSessionUpdate(sessionId: SessionId): void {
    const existing = this.updateDebounceTimers.get(sessionId);
    if (existing !== undefined) {
      clearTimeout(existing);
      this.updateDebounceTimers.delete(sessionId);
    }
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

  public listTabs(sessionId: SessionId): OwnerTabListResponse {
    const managed = this.requireOpenSession(sessionId);
    return {
      tabs: this.buildTabSummaries(managed),
      activeTabId: managed.activeTabId,
      controlEpoch: managed.lock.getControlEpoch(),
    };
  }

  public toTabSummary(managed: ManagedAgentSession, tab: ManagedTab, index: number): TabSummary {
    const wc = tab.window.webContents;
    const rawUrl = wc.isDestroyed() ? tab.url : wc.getURL() || tab.url;
    const rawTitle = wc.isDestroyed() ? tab.title : wc.getTitle() || tab.title;
    const origin = extractOriginOrNull(rawUrl);

    return TabSummarySchema.parse({
      tabId: tab.tabId,
      index,
      title: managed.redactor.scrubText(rawTitle),
      url: managed.redactor.scrubText(rawUrl),
      origin: origin ? managed.redactor.scrubText(origin) : null,
      active: tab.tabId === managed.activeTabId,
      loading: tab.loading,
      canGoBack: wc.isDestroyed() ? false : readCanGoBack(wc),
      canGoForward: wc.isDestroyed() ? false : readCanGoForward(wc),
      createdAt: tab.createdAt,
      updatedAt: tab.updatedAt,
    });
  }

  public buildTabSummaries(managed: ManagedAgentSession): TabSummary[] {
    return managed.tabs.map((tab, index) => this.toTabSummary(managed, tab, index));
  }

  public toSummary(session: ManagedAgentSession): SessionSummary {
    const activeTab = session.tabs.find((t) => t.tabId === session.activeTabId) ?? session.tabs[0];
    const wc = activeTab?.window.webContents;
    const rawUrl = wc && !wc.isDestroyed() ? wc.getURL() : activeTab?.url ?? '';
    const rawTitle = wc && !wc.isDestroyed() ? wc.getTitle() : activeTab?.title ?? '';
    const origin = extractOriginOrNull(rawUrl);

    const activePendingDialog = activeTab?.pendingDialog ?? null;
    const pendingDialog: PendingDialogSummary | null = activePendingDialog
      ? {
          type: activePendingDialog.type,
          message: session.redactor.scrubText(activePendingDialog.message),
          ...(activePendingDialog.defaultPrompt !== undefined
            ? { defaultPrompt: session.redactor.scrubText(activePendingDialog.defaultPrompt) }
            : {}),
        }
      : null;

    const activePendingAuth = activeTab?.pendingAuth ?? null;
    const pendingAuth: PendingAuthSummary | null = activePendingAuth
      ? {
          host: activePendingAuth.authInfo.host,
          port: activePendingAuth.authInfo.port,
          realm: session.redactor.scrubText(activePendingAuth.authInfo.realm),
          scheme: activePendingAuth.authInfo.scheme,
          url: session.redactor.scrubText(activePendingAuth.url),
        }
      : null;

    const tabs = session.closed ? [] : this.buildTabSummaries(session);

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
      ariaEpoch: session.epochSource.getEpoch(),
      parentSessionId: session.parentSessionId,
      createdAt: session.createdAt,
      updatedAt: session.updatedAt,
      label: session.label,
      adblockBlockedCount: session.adblockBlockedCount,
      pauseReason: session.pauseReason,
      ownerOnly: session.ownerOnly,
      pendingDialog,
      pendingAuth,
      ...(session.closed || !activeTab ? {} : { activeTabId: activeTab.tabId }),
      tabs,
    });
  }

  public async openSession(options: OpenSessionOptions = {}): Promise<ManagedAgentSession> {
    if (this.sessions.size >= this.maxTotalSessions) {
      throw new SessionPoolLimitError(
        `Maximum active session cap (${this.maxTotalSessions}) reached`,
        'session_limit_reached',
      );
    }

    if (this.getTotalTabCount() + this.globalPendingTabOpens >= this.maxTotalTabs) {
      throw new SessionPoolLimitError(
        `Maximum total open tab cap (${this.maxTotalTabs}) reached`,
        'tab_limit_reached',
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
          'session_limit_reached',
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
    const tabMutex = new AsyncMutex();
    const epochSource = createMonotonicEpochSource();
    const createdAt = new Date(this.now()).toISOString();
    const ownerOnly = options.ownerOnly ?? parent?.ownerOnly ?? false;
    const allowLanTargets = options.allowLanTargets ?? parent?.allowLanTargets ?? true;

    let fallbackTab: ManagedTab | null = null;
    const managedTabs: ManagedTab[] = [];
    const tabByWebContentsId = new Map<number, ManagedTab>();

    const resolveActiveTabOrFallback = (): ManagedTab => {
      const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
      if (active) {
        fallbackTab = active;
        return active;
      }
      if (fallbackTab) {
        return fallbackTab;
      }
      throw new Error(`Session '${sessionId}' has no initialized tabs`);
    };

    const managed = {
      sessionId,
      partition,
      session: electronSession,
      lock,
      tabMutex,
      redactor,
      epochSource,
      tabs: managedTabs,
      activeTabId: '' as TabId,
      tabByWebContentsId,
      pendingTabOpens: 0,
      closed: false,
      detachSessionListeners: [] as Array<() => void>,
      parentSessionId: parent?.sessionId ?? null,
      childSessionIds: new Set<SessionId>(),
      createdAt,
      allowLanTargets,
      ownerOnly,
      viewport,
      updatedAt: createdAt,
      label: options.label,
      state: 'idle' as SessionState,
      needsHumanReason: null as NeedsHumanReason | null,
      needsHumanMessage: null as string | null,
      pauseReason: null as string | null,
      adblockBlockedCount: 0,
      detachTlsStore: () => undefined,
      get window(): HeadlessBrowserWindowLike {
        return resolveActiveTabOrFallback().window;
      },
      get cdp(): CdpSessionTransport & { dispose(): void } {
        return resolveActiveTabOrFallback().cdp;
      },
      get activeTabOopifRegistry(): OopifTargetRegistry {
        return resolveActiveTabOrFallback().oopifRegistry;
      },
      get snapshotEngine(): AriaSnapshotEngine {
        return resolveActiveTabOrFallback().snapshotEngine;
      },
      get activeTabRedactor(): RedactorGuard {
        return resolveActiveTabOrFallback().tabRedactor;
      },
      get ariaEpoch(): number {
        return epochSource.getEpoch();
      },
      set ariaEpoch(_val: number) {
        // Backed monotonically by epochSource; assignment kept for compatibility.
      },
      get lastMainFrameBlockReason(): LastMainFrameBlockReason | null {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        return active ? active.lastMainFrameBlockReason : null;
      },
      set lastMainFrameBlockReason(val: LastMainFrameBlockReason | null) {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        if (active) {
          active.lastMainFrameBlockReason = val;
        }
      },
      get pendingDialog(): PendingJavaScriptDialog | null {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        return active ? active.pendingDialog : null;
      },
      set pendingDialog(val: PendingJavaScriptDialog | null) {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        if (active) {
          active.pendingDialog = val;
        }
      },
      get pendingAuth(): PendingHttpAuthChallenge | null {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        return active ? active.pendingAuth : null;
      },
      set pendingAuth(val: PendingHttpAuthChallenge | null) {
        const active = managedTabs.find((t) => t.tabId === managed.activeTabId) ?? managedTabs[0];
        if (active) {
          active.pendingAuth = val;
        }
      },
    } as ManagedAgentSession;

    this.sessions.set(sessionId, managed);
    if (parent) {
      parent.childSessionIds.add(sessionId);
    }

    // Wire session-level hooks ONCE before creating the initial tab.
    this.wireNetworkAndTlsGuards(managed);

    let initialTab: ManagedTab;
    try {
      initialTab = await this.createAndBootstrapTab(managed, initialUrl, {
        syncSessionViewportOnFallback: true,
      });
    } catch (err) {
      await this.closeSession(sessionId).catch(() => undefined);
      throw err;
    }

    fallbackTab = initialTab;
    managed.tabs.push(initialTab);
    managed.activeTabId = initialTab.tabId;
    managed.tabByWebContentsId.set(initialTab.webContentsId, initialTab);
    this.webContentsToSessionId.set(initialTab.webContentsId, sessionId);

    this.screencastManager?.registerSession(sessionId, initialTab.cdp, {
      webContents: initialTab.window.webContents,
      initialTier: 'none',
      getViewport: () => ({ ...managed.viewport }),
    });

    this.emitActivity(managed, 'session_opened', `Opened session ${sessionId}`);

    if (initialUrl !== 'about:blank') {
      const wasNeedsHuman = managed.state === 'needs_human';
      try {
        await initialTab.window.webContents.loadURL(initialUrl);
      } catch (err) {
        const keepAlive =
          initialTab.lastMainFrameBlockReason === null &&
          (initialTab.pendingAuth !== null ||
            this.pinStore.hasPendingApprovalsForTab(sessionId, initialTab.tabId) ||
            (!wasNeedsHuman && managed.state === 'needs_human'));
        if (keepAlive) {
          this.refreshTabMetadata(managed, initialTab);
          this.notifySessionUpdated(sessionId);
          return managed;
        }
        await this.closeSession(sessionId).catch(() => undefined);
        throw err;
      }
    }

    this.refreshTabMetadata(managed, initialTab);
    this.notifySessionUpdated(sessionId);
    return managed;
  }

  /**
   * Opens a new tab inside an existing session (sharing the RAM-only Electron partition,
   * adblock rules, TLS pin store, and session-wide `secretTainted` state).
   *
   * Lock invariant: acquires ONLY `managed.tabMutex` for structural creation/activation,
   * and executes untrusted `wc.loadURL(url)` strictly OUTSIDE `managed.tabMutex`.
   */
  public async openTab(
    sessionId: SessionId,
    options: OpenTabOptions = {},
  ): Promise<OwnerTabCreateResponse> {
    const preReservedSlot = options.preReservedSlot === true;
    const bypassCap = options.bypassCap === true;
    const activate = options.activate !== false;
    const targetUrl = options.url ?? 'about:blank';

    const managed = this.sessions.get(sessionId);
    if (!managed || managed.closed) {
      if (preReservedSlot) {
        if (managed) {
          managed.pendingTabOpens = Math.max(0, managed.pendingTabOpens - 1);
        }
        this.globalPendingTabOpens = Math.max(0, this.globalPendingTabOpens - 1);
      }
      if (this.closedSummaries.has(sessionId) || managed?.closed) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }

    let slotReleased = !preReservedSlot;
    const releaseSlot = (): void => {
      if (!slotReleased) {
        slotReleased = true;
        managed.pendingTabOpens = Math.max(0, managed.pendingTabOpens - 1);
        this.globalPendingTabOpens = Math.max(0, this.globalPendingTabOpens - 1);
      }
    };

    if (!isAllowedNavigationUrl(targetUrl)) {
      releaseSlot();
      throw new OwnerPlaneError(
        'invalid_input',
        `Disallowed navigation URL scheme: '${targetUrl}'`,
      );
    }

    if (!preReservedSlot && !bypassCap) {
      if (managed.tabs.length + managed.pendingTabOpens >= this.maxTabsPerSession) {
        throw new SessionPoolLimitError(
          `Session '${sessionId}' reached maximum open tab cap (${this.maxTabsPerSession})`,
          'tab_limit_reached',
        );
      }
      if (this.getTotalTabCount() + this.globalPendingTabOpens >= this.maxTotalTabs) {
        throw new SessionPoolLimitError(
          `Maximum total open tab cap (${this.maxTotalTabs}) reached`,
          'tab_limit_reached',
        );
      }
      managed.pendingTabOpens += 1;
      this.globalPendingTabOpens += 1;
      slotReleased = false;
    }

    let tab!: ManagedTab;
    try {
      tab = await managed.tabMutex.runExclusive(async () => {
        if (managed.closed || !this.sessions.has(sessionId)) {
          throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
        }

        const created = await this.createAndBootstrapTab(managed, targetUrl, {
          syncSessionViewportOnFallback: activate,
        });
        managed.tabs.push(created);
        managed.tabByWebContentsId.set(created.webContentsId, created);
        this.webContentsToSessionId.set(created.webContentsId, sessionId);

        // Synchronously transfer reservation into `managed.tabs.length` before releasing mutex.
        releaseSlot();

        if (activate) {
          await this.activateTabLocked(managed, created, { emitActivity: false });
        } else {
          managed.updatedAt = new Date(this.now()).toISOString();
          this.notifySessionUpdated(sessionId);
        }

        this.emitActivity(
          managed,
          options.isPopup ? 'popup_opened' : 'tab_opened',
          options.isPopup
            ? `Opened managed popup tab ${created.tabId} for ${targetUrl}`
            : `Opened tab ${created.tabId} for ${targetUrl}`,
          {
            tabId: created.tabId,
            url: targetUrl,
            activate,
            isPopup: options.isPopup === true,
          },
        );

        return created;
      });
    } finally {
      releaseSlot();
    }

    // Execute untrusted network navigation OUTSIDE `managed.tabMutex`!
    if (targetUrl !== 'about:blank') {
      const wc = tab.window.webContents;
      if (!managed.closed && !tab.closing && !wc.isDestroyed()) {
        const wasNeedsHuman = managed.state === 'needs_human';
        tab.lastMainFrameBlockReason = null;
        try {
          await wc.loadURL(targetUrl);
        } catch (err) {
          const keepAlive =
            tab.lastMainFrameBlockReason === null &&
            (tab.pendingAuth !== null ||
              this.pinStore.hasPendingApprovalsForTab(sessionId, tab.tabId) ||
              (!wasNeedsHuman && managed.state === 'needs_human'));
          if (keepAlive) {
            this.refreshTabMetadata(managed, tab);
            this.notifySessionUpdated(sessionId);
            const tabIdx = Math.max(0, managed.tabs.indexOf(tab));
            return {
              tab: this.toTabSummary(managed, tab, tabIdx),
              tabs: this.buildTabSummaries(managed),
              activeTabId: managed.activeTabId,
              session: this.toSummary(managed),
            };
          }

          // Capture mainFrame block reason BEFORE tearing down the failed nascent tab!
          const lastBlock = tab.lastMainFrameBlockReason;
          await this.closeTab(sessionId, tab.tabId).catch(() => undefined);
          if (lastBlock && typeof err === 'object' && err !== null) {
            (err as { lastMainFrameBlockReason?: LastMainFrameBlockReason }).lastMainFrameBlockReason =
              lastBlock;
          }
          throw err;
        }
      }
    }

    if (!managed.closed && !tab.closing) {
      this.refreshTabMetadata(managed, tab);
      this.notifySessionUpdated(sessionId);
    }

    const finalIdx = managed.tabs.indexOf(tab);
    const tabSummary =
      finalIdx >= 0
        ? this.toTabSummary(managed, tab, finalIdx)
        : this.toTabSummary(managed, tab, 0);

    return {
      tab: tabSummary,
      tabs: this.buildTabSummaries(managed),
      activeTabId: managed.activeTabId,
      session: this.toSummary(managed),
    };
  }

  /**
   * Switches the active tab of `sessionId` to `tabId`, invalidating stale refs on the
   * outgoing tab, advancing the session-wide monotonic `ariaEpoch`, and rebinding screencast
   * and remote takeover input dispatchers.
   */
  public async activateTab(
    sessionId: SessionId,
    tabId: TabId,
  ): Promise<OwnerTabActivateResponse> {
    const managed = this.requireOpenSession(sessionId);
    return await managed.tabMutex.runExclusive(async () => {
      if (managed.closed || !this.sessions.has(sessionId)) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      const targetTab = managed.tabs.find((t) => t.tabId === tabId && !t.closing);
      if (!targetTab) {
        throw new OwnerPlaneError(
          'not_found',
          `Tab '${tabId}' not found in session '${sessionId}'`,
        );
      }

      await this.activateTabLocked(managed, targetTab, { emitActivity: true });

      const idx = Math.max(0, managed.tabs.indexOf(targetTab));
      return {
        tab: this.toTabSummary(managed, targetTab, idx),
        tabs: this.buildTabSummaries(managed),
        activeTabId: managed.activeTabId,
        session: this.toSummary(managed),
      };
    });
  }

  /**
   * Closes `tabId` inside `sessionId`:
   * - Background tab: tears down cleanly without advancing active tab's `ariaEpoch`.
   * - Active tab (2+ tabs): activates neighbor at `Math.min(closedIndex, remaining.length - 1)`
   *   and switches screencast/takeover BEFORE tearing down the closed tab.
   * - Last remaining tab: spawns a fresh `about:blank` replacement tab (exempt from tab caps),
   *   activates it, then tears down the old tab so session & takeover stay alive cleanly.
   */
  public async closeTab(sessionId: SessionId, tabId: TabId): Promise<OwnerTabCloseResponse> {
    const managed = this.requireOpenSession(sessionId);
    return await managed.tabMutex.runExclusive(async () => {
      if (managed.closed || !this.sessions.has(sessionId)) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }

      const idx = managed.tabs.findIndex((t) => t.tabId === tabId);
      if (idx === -1) {
        throw new OwnerPlaneError(
          'not_found',
          `Tab '${tabId}' not found in session '${sessionId}'`,
        );
      }

      const closingTab = managed.tabs[idx]!;
      if (closingTab.closing) {
        return {
          closedTabId: tabId,
          activeTabId: managed.activeTabId,
          tabs: this.buildTabSummaries(managed),
          session: this.toSummary(managed),
        };
      }
      closingTab.closing = true;

      const wasActive = managed.activeTabId === closingTab.tabId;

      if (managed.tabs.length === 1) {
        // Last tab replacement: exempt from MAX_TABS_PER_SESSION / MAX_TOTAL_TABS caps!
        const replacement = await this.createAndBootstrapTab(managed, 'about:blank', {
          syncSessionViewportOnFallback: true,
        });
        managed.tabs.push(replacement);
        managed.tabByWebContentsId.set(replacement.webContentsId, replacement);
        this.webContentsToSessionId.set(replacement.webContentsId, sessionId);

        await this.activateTabLocked(managed, replacement, { emitActivity: false });

        const removeIdx = managed.tabs.indexOf(closingTab);
        if (removeIdx !== -1) {
          managed.tabs.splice(removeIdx, 1);
        }
      } else {
        managed.tabs.splice(idx, 1);
        if (wasActive) {
          const nextIdx = Math.min(idx, managed.tabs.length - 1);
          const nextActive = managed.tabs[nextIdx]!;
          await this.activateTabLocked(managed, nextActive, { emitActivity: false });
        }
      }

      await this.teardownTab(managed, closingTab, { wasActive });

      managed.updatedAt = new Date(this.now()).toISOString();
      this.emitActivity(managed, 'tab_closed', `Closed tab ${tabId}`, {
        closedTabId: tabId,
        activeTabId: managed.activeTabId,
        remainingTabs: managed.tabs.length,
      });
      this.notifySessionUpdated(sessionId);

      return {
        closedTabId: tabId,
        activeTabId: managed.activeTabId,
        tabs: this.buildTabSummaries(managed),
        session: this.toSummary(managed),
      };
    });
  }

  /**
   * Executes an Owner Plane navigation command (`back`, `forward`, `reload`, `goto`)
   * against the session's current active tab.
   */
  public async navigateActiveTab(
    sessionId: SessionId,
    req: OwnerNavigateRequest,
  ): Promise<OwnerNavigateResponse> {
    const managed = this.requireOpenSession(sessionId);
    const tab = this.getActiveTab(managed);
    const wc = tab.window.webContents;
    if (wc.isDestroyed()) {
      throw new OwnerPlaneError('session_closed', `Active tab in session '${sessionId}' is destroyed`);
    }

    if (req.action === 'back') {
      if (readCanGoBack(wc)) {
        if (wc.navigationHistory?.goBack) {
          wc.navigationHistory.goBack();
        } else {
          wc.goBack?.();
        }
      }
    } else if (req.action === 'forward') {
      if (readCanGoForward(wc)) {
        if (wc.navigationHistory?.goForward) {
          wc.navigationHistory.goForward();
        } else {
          wc.goForward?.();
        }
      }
    } else if (req.action === 'reload') {
      wc.reload?.();
    } else if (req.action === 'goto') {
      const validatedUrl = AllowedNavigationUrlSchema.parse(req.url);
      const wasNeedsHuman = managed.state === 'needs_human';
      tab.lastMainFrameBlockReason = null;
      try {
        await wc.loadURL(validatedUrl);
      } catch (err) {
        const keepAlive =
          tab.lastMainFrameBlockReason === null &&
          (tab.pendingAuth !== null ||
            this.pinStore.hasPendingApprovalsForTab(sessionId, tab.tabId) ||
            (!wasNeedsHuman && managed.state === 'needs_human'));
        if (!keepAlive) {
          throw err;
        }
      }
    }

    this.refreshTabMetadata(managed, tab);
    this.notifySessionUpdated(sessionId);
    return { session: this.toSummary(managed) };
  }

  /**
   * Pauses an active session fail-closed (`POST /api/v1/owner/sessions/:id/pause`).
   * Rejects `409 keeper_fill_active` or `409 human_control_active`; aborts in-flight `working` tools.
   */
  public async pauseSession(sessionId: SessionId, reason?: string): Promise<SessionSummary> {
    const managed = this.requireOpenSession(sessionId);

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
    this.notifySessionUpdated(sessionId);
    return this.toSummary(managed);
  }

  /**
   * Resumes a paused (or needs_human) session (`POST /api/v1/owner/sessions/:id/resume`).
   * Idempotent `200` if already `idle`; rejects `409` if `human_control` or `keeper_fill`.
   * Calls `lock.setPaused(false)`, bumps `ariaEpoch`, resolves active `browser_ask_human` waiters.
   */
  public async resumeSession(sessionId: SessionId): Promise<SessionSummary> {
    const managed = this.requireOpenSession(sessionId);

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
    this.notifySessionUpdated(sessionId);
    return this.toSummary(managed);
  }

  /**
   * Idempotent LAN TLS approval decision (`POST /api/v1/owner/tls/decide`).
   * - Rejects with `409 already_resolved` if the approval was already decided or purged.
   * - Broadcasts `tls.resolved`.
   * - Transitions `state -> 'idle'` ONLY if currently `needs_human(tls_pin)` and no other pending approvals remain.
   * - Reloads originating tab directly when `isHumanControl()`, or inside `lock.withExclusive` when `!isHumanControl() && !isPaused()`.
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
    if (managed && !managed.closed) {
      this.emitActivity(
        managed,
        'tls_pin_resolved',
        decision.approved
          ? `Approved LAN TLS pin for ${approval.origin} (${decision.scope})`
          : `Rejected LAN TLS certificate for ${approval.origin}`,
        {
          approvalId: approval.approvalId,
          ...(approval.tabId ? { tabId: approval.tabId } : {}),
          origin: approval.origin,
          approved: decision.approved,
          scope: decision.scope,
          leafSha256: approval.leafSha256,
        },
      );

      if (
        managed.state === 'needs_human' &&
        managed.needsHumanReason === 'tls_pin' &&
        !this.pinStore.hasPendingApprovalsForSession(managed.sessionId)
      ) {
        managed.state = 'idle';
        managed.needsHumanReason = null;
        managed.needsHumanMessage = null;
        managed.updatedAt = new Date(this.now()).toISOString();
        this.notifySessionUpdated(managed.sessionId);
        if (decision.approved) {
          this.resolveHumanWaiters(managed.sessionId, true, null);
        }
      }

      const targetTab =
        (approval.tabId
          ? managed.tabs.find((t) => t.tabId === approval.tabId && !t.closing)
          : undefined) ?? managed.tabs.find((t) => t.tabId === managed.activeTabId);

      if (
        decision.approved &&
        targetTab &&
        !targetTab.window.webContents.isDestroyed()
      ) {
        if (managed.lock.isHumanControl()) {
          await targetTab.window.webContents.loadURL(approval.url).catch(() => undefined);
        } else if (!managed.lock.isPaused()) {
          try {
            await managed.lock.withExclusive(async () => {
              if (!targetTab.window.webContents.isDestroyed()) {
                await targetTab.window.webContents.loadURL(approval.url);
              }
            });
          } catch {
            // Reload is best-effort if session changed state or failed again.
          }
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
   * Targets the active tab first, falling back to the first tab holding a pending dialog.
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
    const managed = this.requireOpenSession(sessionId);
    const activeTab = managed.tabs.find((t) => t.tabId === managed.activeTabId);
    const targetTab =
      (activeTab?.pendingDialog ? activeTab : undefined) ??
      managed.tabs.find((t) => t.pendingDialog !== null);

    if (!targetTab || !targetTab.pendingDialog) {
      return { handled: false, dialogType: null, message: null };
    }

    const pending = targetTab.pendingDialog;
    const params: Record<string, unknown> = { accept };
    if (promptText !== undefined) {
      params.promptText = promptText;
    }
    await targetTab.cdp.send('Page.handleJavaScriptDialog', params);
    targetTab.pendingDialog = null;

    if (targetTab.tabId === managed.activeTabId) {
      this.bumpAriaEpoch(sessionId);
      this.onDialogClosed?.(sessionId, accept);
    } else {
      targetTab.snapshotEngine.invalidate();
    }
    this.notifySessionUpdated(sessionId);

    return {
      handled: true,
      dialogType: pending.type,
      message: managed.redactor.scrubText(pending.message),
    };
  }

  /**
   * Responds to a pending HTTP 401/407 authentication challenge without logging credentials.
   * Targets the active tab first, falling back to the first tab holding a pending auth prompt.
   */
  public respondAuth401(sessionId: SessionId, username: string, password: string): boolean {
    const managed = this.requireOpenSession(sessionId);
    const activeTab = managed.tabs.find((t) => t.tabId === managed.activeTabId);
    const targetTab =
      (activeTab?.pendingAuth ? activeTab : undefined) ??
      managed.tabs.find((t) => t.pendingAuth !== null);

    if (!targetTab || !targetTab.pendingAuth) {
      return false;
    }

    const pending = targetTab.pendingAuth;
    targetTab.pendingAuth = null;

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

    if (
      managed.state === 'needs_human' &&
      managed.needsHumanReason === 'auth_401' &&
      !managed.tabs.some((t) => t.pendingAuth !== null)
    ) {
      managed.state = 'idle';
      managed.needsHumanReason = null;
      managed.needsHumanMessage = null;
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    this.resolveHumanWaiters(sessionId, true, null);
    if (targetTab.tabId === managed.activeTabId) {
      this.onAuth401Resolved?.(sessionId, false);
    }
    this.notifySessionUpdated(sessionId);
    return true;
  }

  /**
   * Cancels a pending HTTP 401/407 authentication challenge cleanly.
   * Targets the active tab first, falling back to the first tab holding a pending auth prompt.
   */
  public cancelAuth401(sessionId: SessionId): boolean {
    const managed = this.requireOpenSession(sessionId);
    const activeTab = managed.tabs.find((t) => t.tabId === managed.activeTabId);
    const targetTab =
      (activeTab?.pendingAuth ? activeTab : undefined) ??
      managed.tabs.find((t) => t.pendingAuth !== null);

    if (!targetTab || !targetTab.pendingAuth) {
      return false;
    }

    const pending = targetTab.pendingAuth;
    targetTab.pendingAuth = null;
    try {
      pending.callback();
    } catch {
      // Ignore callback errors.
    }

    if (
      managed.state === 'needs_human' &&
      managed.needsHumanReason === 'auth_401' &&
      !managed.tabs.some((t) => t.pendingAuth !== null)
    ) {
      managed.state = 'idle';
      managed.needsHumanReason = null;
      managed.needsHumanMessage = null;
    }
    managed.updatedAt = new Date(this.now()).toISOString();
    if (targetTab.tabId === managed.activeTabId) {
      this.onAuth401Resolved?.(sessionId, true);
    }
    this.notifySessionUpdated(sessionId);
    return true;
  }

  /**
   * Explicit, deterministic session teardown across ALL tabs in `managed.tabs`.
   */
  public async closeSession(sessionId: SessionId): Promise<boolean> {
    const managed = this.sessions.get(sessionId);
    if (!managed) {
      return false;
    }

    managed.closed = true;
    this.cancelDebouncedSessionUpdate(sessionId);
    this.viewportGenerations.delete(sessionId);
    this.sessions.delete(sessionId);

    // Detach session-level listeners & TLS pin store.
    for (const detach of managed.detachSessionListeners.splice(0)) {
      try {
        detach();
      } catch {
        // Ignore teardown cleanup errors.
      }
    }
    managed.detachTlsStore();
    this.sessionVerifyOptions.delete(sessionId);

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

    this.resolveHumanWaiters(sessionId, false, null);

    managed.state = 'closed';
    managed.pauseReason = null;
    managed.needsHumanReason = null;
    managed.needsHumanMessage = null;
    managed.updatedAt = new Date(this.now()).toISOString();

    this.screencastManager?.unregisterSession(sessionId);

    // Tear down every tab deterministically.
    const tabsToClose = managed.tabs.splice(0);
    for (const tab of tabsToClose) {
      tab.closing = true;
      await this.teardownTab(managed, tab, {
        wasActive: tab.tabId === managed.activeTabId,
        skipTlsPurge: true,
        skipNeedsHumanCheck: true,
      });
    }

    this.navigationTrackers.delete(sessionId);

    await Promise.allSettled([
      managed.session.clearStorageData(),
      managed.session.clearAuthCache(),
      managed.session.closeAllConnections(),
    ]);

    // Zeroize shared session SecretRedactor buffers exclusively on closeSession!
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
        ariaEpoch: managed.epochSource.getEpoch(),
        parentSessionId: managed.parentSessionId,
        createdAt: managed.createdAt,
        updatedAt: managed.updatedAt,
        label: managed.label,
        adblockBlockedCount: managed.adblockBlockedCount,
        pauseReason: null,
        ownerOnly: managed.ownerOnly,
        pendingDialog: null,
        pendingAuth: null,
        tabs: [],
      }),
    );

    this.onSessionClosed?.(sessionId);
    this.emitActivity(managed, 'session_closed', `Closed session ${sessionId}`);
    return true;
  }

  public async closeAllSessions(): Promise<void> {
    for (const sessionId of Array.from(this.updateDebounceTimers.keys())) {
      this.cancelDebouncedSessionUpdate(sessionId);
    }
    const ids = Array.from(this.sessions.keys());
    await Promise.allSettled(ids.map((id) => this.closeSession(id)));
  }

  public dispose(): void {
    for (const sessionId of Array.from(this.updateDebounceTimers.keys())) {
      this.cancelDebouncedSessionUpdate(sessionId);
    }
  }

  private requireOpenSession(sessionId: SessionId): ManagedAgentSession {
    const managed = this.sessions.get(sessionId);
    if (!managed || managed.closed) {
      if (this.closedSummaries.has(sessionId) || managed?.closed) {
        throw new OwnerPlaneError('session_closed', `Session '${sessionId}' is already closed`);
      }
      throw new OwnerPlaneError('session_not_found', `Session '${sessionId}' not found`);
    }
    return managed;
  }

  private async activateTabLocked(
    managed: ManagedAgentSession,
    targetTab: ManagedTab,
    options: { emitActivity: boolean },
  ): Promise<void> {
    const prevTab = managed.tabs.find((t) => t.tabId === managed.activeTabId);
    if (prevTab && prevTab.tabId === targetTab.tabId) {
      return;
    }

    // Invalidate outgoing tab refs and advance shared monotonic epoch so stale refs from
    // previous tabs can never resolve even when switching A -> B -> A.
    prevTab?.snapshotEngine.invalidate();
    managed.epochSource.nextEpoch();

    managed.activeTabId = targetTab.tabId;
    managed.updatedAt = new Date(this.now()).toISOString();

    await this.screencastManager?.switchActiveTarget(
      managed.sessionId,
      targetTab.cdp,
      targetTab.window.webContents,
    );
    await this.onActiveTabChanged?.(managed.sessionId, targetTab);

    if (options.emitActivity) {
      this.emitActivity(managed, 'tab_switched', `Switched active tab to ${targetTab.tabId}`, {
        tabId: targetTab.tabId,
        previousTabId: prevTab?.tabId ?? null,
      });
    }
    this.notifySessionUpdated(managed.sessionId);
  }

  private async createAndBootstrapTab(
    managed: ManagedAgentSession,
    initialUrl: string,
    options?: { syncSessionViewportOnFallback?: boolean },
  ): Promise<ManagedTab> {
    const tabId = TabIdSchema.parse(`tab_${crypto.randomBytes(6).toString('hex')}`);

    const webPreferences: HeadlessAgentWebPreferences = {
      session: managed.session,
      partition: managed.partition,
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

    const initialViewportGen = this.getViewportGeneration(managed.sessionId);
    const initialViewport = { ...managed.viewport };

    const win = this.createHeadlessWindow({
      show: false,
      width: initialViewport.width,
      height: initialViewport.height,
      useContentSize: true,
      frame: false,
      thickFrame: false,
      enableLargerThanScreen: true,
      webPreferences,
    });
    const wc = win.webContents;
    wc.stopPainting?.();
    wc.setFrameRate?.(IDLE_OSR_FRAME_RATE);

    try {
      wc.debugger.attach('1.3');
    } catch (err) {
      try {
        if (!win.isDestroyed()) {
          win.destroy();
        }
      } catch {
        // Ignore cleanup failure on attach error.
      }
      throw err;
    }
    const cdp = createDebuggerCdpTransport(wc.debugger);

    this.applyWebRtcPolicy(wc, initialUrl);

    const tabRedactor = createTabRedactorScope(managed.redactor);
    const oopifRegistry = new OopifTargetRegistry(cdp);
    const snapshotEngine = new AriaSnapshotEngine(
      cdp,
      tabRedactor,
      managed.epochSource,
      oopifRegistry,
    );
    const createdAt = new Date(this.now()).toISOString();

    const tab: ManagedTab = {
      tabId,
      window: win,
      webContentsId: wc.id,
      cdp,
      oopifRegistry,
      snapshotEngine,
      tabRedactor,
      driver: null,
      url: 'about:blank',
      title: '',
      origin: null,
      loading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt,
      updatedAt: createdAt,
      pendingDialog: null,
      pendingAuth: null,
      lastMainFrameBlockReason: null,
      closing: false,
      cleanupFns: [],
    };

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
      snapshotEngine.dispose();
      oopifRegistry.dispose();
      tabRedactor.zeroize();
      cdp.dispose();
      try {
        if (wc.debugger.isAttached()) {
          wc.debugger.detach();
        }
      } catch {
        // Ignore detach errors.
      }
      try {
        if (!win.isDestroyed()) {
          win.destroy();
        }
      } catch {
        // Ignore destroy errors.
      }
      throw new Error(`Tab '${tabId}' WebContents was destroyed during initialization`);
    }

    this.wireTabEvents(managed, tab);

    // Always keep file chooser interception enabled in headless mode so OS dialogs never hang.
    if (!wc.isDestroyed()) {
      await Promise.allSettled([
        cdp.send('Page.enable'),
        cdp.send('Log.enable'),
        oopifRegistry.ensureAutoAttach(),
        cdp.send('Page.setInterceptFileChooserDialog', { enabled: true }),
      ]);
      const syncSessionViewportOnFallback = options?.syncSessionViewportOnFallback ?? true;
      let appliedViewportGen = initialViewportGen;
      for (let attempt = 0; attempt < MAX_VIEWPORT_SYNC_ATTEMPTS; attempt += 1) {
        if (wc.isDestroyed() || managed.closed || tab.closing) {
          break;
        }
        const currentViewportGen = this.getViewportGeneration(managed.sessionId);
        const targetViewport = { ...managed.viewport };
        if (currentViewportGen !== appliedViewportGen && !win.isDestroyed()) {
          try {
            win.setContentSize(targetViewport.width, targetViewport.height);
          } catch {
            // Ignore transient window teardown errors during bootstrap.
          }
        }
        appliedViewportGen = currentViewportGen;
        const fallbackViewport = await this.applyTabViewportOverride(
          managed,
          tab,
          targetViewport,
          currentViewportGen,
        );
        if (this.getViewportGeneration(managed.sessionId) !== currentViewportGen) {
          continue;
        }
        if (
          fallbackViewport &&
          (syncSessionViewportOnFallback || managed.tabs.length === 0) &&
          !managed.closed &&
          !tab.closing &&
          (fallbackViewport.width !== managed.viewport.width ||
            fallbackViewport.height !== managed.viewport.height)
        ) {
          managed.viewport = fallbackViewport;
        }
        break;
      }
    }

    this.refreshTabMetadata(managed, tab);
    return tab;
  }

  private async teardownTab(
    managed: ManagedAgentSession,
    tab: ManagedTab,
    options: { wasActive: boolean; skipTlsPurge?: boolean; skipNeedsHumanCheck?: boolean },
  ): Promise<void> {
    const wc = tab.window.webContents;

    // 1. Remove all per-tab listeners FIRST (including `destroyed`) so intentional close never re-enters `closeTab`.
    for (const cleanup of tab.cleanupFns.splice(0)) {
      try {
        cleanup();
      } catch {
        // Ignore listener cleanup errors.
      }
    }

    // 2. Best-effort dismiss pending JavaScript dialog.
    if (tab.pendingDialog) {
      tab.pendingDialog = null;
      await tab.cdp
        .send('Page.handleJavaScriptDialog', { accept: false })
        .catch(() => undefined);
      if (options.wasActive) {
        this.onDialogClosed?.(managed.sessionId, false);
      }
    }

    // 3. Cancel pending HTTP 401 auth.
    if (tab.pendingAuth) {
      const pending = tab.pendingAuth;
      tab.pendingAuth = null;
      try {
        pending.callback();
      } catch {
        // Ignore callback errors during teardown.
      }
      if (options.wasActive) {
        this.onAuth401Resolved?.(managed.sessionId, true);
      }
    }

    // 4. Purge pending TLS approvals belonging to this tab.
    if (!options.skipTlsPurge) {
      const purged = this.pinStore.purgePendingApprovalsForTab(managed.sessionId, tab.tabId);
      for (const approval of purged) {
        this.onTlsResolved?.({
          approvalId: approval.approvalId,
          sessionId: approval.sessionId,
          approved: false,
          pin: null,
        });
      }
    }

    // 5. Clear `needs_human('tls_pin' | 'auth_401')` if no remaining tab holds such prompts
    //    (also handle when `managed.state` was temporarily `'working'` during an agent `browser_tab_close`).
    if (
      !options.skipNeedsHumanCheck &&
      !managed.closed &&
      (managed.state === 'needs_human' || managed.needsHumanReason !== null)
    ) {
      if (
        managed.needsHumanReason === 'tls_pin' &&
        !this.pinStore.hasPendingApprovalsForSession(managed.sessionId)
      ) {
        if (managed.state === 'needs_human') {
          managed.state = 'idle';
        }
        managed.needsHumanReason = null;
        managed.needsHumanMessage = null;
      } else if (
        managed.needsHumanReason === 'auth_401' &&
        !managed.tabs.some((t) => t.pendingAuth !== null)
      ) {
        if (managed.state === 'needs_human') {
          managed.state = 'idle';
        }
        managed.needsHumanReason = null;
        managed.needsHumanMessage = null;
      }
    }

    // 6. Clean tracker & map entries.
    this.navigationTrackers.get(managed.sessionId)?.clearWebContents(tab.webContentsId);
    managed.tabByWebContentsId.delete(tab.webContentsId);
    this.webContentsToSessionId.delete(tab.webContentsId);

    // 7. Dispose per-tab driver, snapshot engine, OOPIF registry, tab-scoped redactor node sets, and CDP transport.
    tab.driver?.dispose();
    tab.driver = null;
    tab.snapshotEngine.dispose();
    tab.oopifRegistry.dispose();
    tab.tabRedactor.zeroize();
    tab.cdp.dispose();

    try {
      if (wc.debugger.isAttached()) {
        wc.debugger.detach();
      }
    } catch {
      // Ignore detach errors if renderer already exited.
    }

    try {
      if (!wc.isDestroyed()) {
        wc.close({ waitForBeforeUnload: false });
      }
    } catch {
      // Ignore if already destroyed.
    }

    try {
      if (!tab.window.isDestroyed()) {
        tab.window.destroy();
      }
    } catch {
      // Ignore if already destroyed.
    }
  }

  private refreshTabMetadata(managed: ManagedAgentSession, tab: ManagedTab): void {
    const wc = tab.window.webContents;
    if (!wc.isDestroyed()) {
      const currentUrl = wc.getURL();
      if (currentUrl) {
        tab.url = currentUrl;
        tab.origin = extractOriginOrNull(currentUrl);
      }
      const currentTitle = wc.getTitle();
      if (typeof currentTitle === 'string') {
        tab.title = currentTitle;
      }
      tab.canGoBack = readCanGoBack(wc);
      tab.canGoForward = readCanGoForward(wc);
    }
    const ts = new Date(this.now()).toISOString();
    tab.updatedAt = ts;
    managed.updatedAt = ts;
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

  /**
   * Registers session-wide Electron.Session guards ONCE per session (`onBeforeRequest`,
   * `onResponseStarted`, `will-download`, `setCertificateVerifyProc`, `pinStore.attachSession`).
   * All handlers are cleanly detached on `closeSession`.
   */
  private wireNetworkAndTlsGuards(managed: ManagedAgentSession): void {
    const { session, sessionId } = managed;
    const tracker = new PendingNavigationTracker({
      deferPrivateCommitUntilDidNavigate: true,
    });
    this.navigationTrackers.set(sessionId, tracker);

    const resolveTabForWcId = (wcId?: number): ManagedTab | undefined => {
      if (wcId !== undefined) {
        const byId = managed.tabByWebContentsId.get(wcId);
        if (byId) {
          return byId;
        }
      }
      return managed.tabs.find((t) => t.tabId === managed.activeTabId) ?? managed.tabs[0];
    };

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
          const targetTab = resolveTabForWcId(event.webContentsId);
          if (targetTab) {
            targetTab.lastMainFrameBlockReason = {
              url: event.url,
              reason: 'security_block',
              timestamp: this.now(),
            };
          }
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

      // Stage 2: Synchronous O(1) verified-LAN bypass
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
            const targetTab = resolveTabForWcId(details.webContentsId);
            if (targetTab) {
              targetTab.lastMainFrameBlockReason = {
                url: details.url,
                reason: 'adblock_malware',
                timestamp: this.now(),
              };
            }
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
      getWebContents: (wcId) =>
        (wcId != null ? managed.tabByWebContentsId.get(wcId)?.window.webContents : undefined) ??
        resolveTabForWcId(undefined)?.window.webContents,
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

    const verifyOptions: CertificateVerifyProcOptions = {
      sessionId,
      session,
      pinStore: this.pinStore,
      navigationTracker: tracker,
      allowLanTargets: managed.allowLanTargets,
      trustedLanCidrs: this.trustedLanCidrs,
      classification: this.lanClassification,
      useCertErrorDeferral: true,
      resolveTabIdForWebContents: (wcId) =>
        wcId !== undefined ? managed.tabByWebContentsId.get(wcId)?.tabId : undefined,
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
        if (!managed.lock.isHumanControl() && !managed.lock.isPaused()) {
          managed.state = 'needs_human';
          managed.needsHumanReason = 'tls_pin';
          managed.needsHumanMessage = `Untrusted LAN certificate for ${approval.origin} (sha256: ${approval.leafSha256})`;
        }
        managed.updatedAt = new Date(this.now()).toISOString();
        this.onPendingTlsApproval?.(approval);
        this.notifySessionUpdated(managed.sessionId);
        this.emitActivity(
          managed,
          'tls_pin_requested',
          `Pending LAN TLS approval for ${approval.origin}`,
          {
            origin: approval.origin,
            leafSha256: approval.leafSha256,
            ...(approval.tabId ? { tabId: approval.tabId } : {}),
          },
        );
      },
      onPinMismatch: (info) => {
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
    this.sessionVerifyOptions.set(sessionId, verifyOptions);

    const verifyProc = createCertificateVerifyProc(verifyOptions);

    session.webRequest.onResponseStarted({ urls: ['<all_urls>'] }, onResponseStarted);
    session.setCertificateVerifyProc(verifyProc);
    managed.detachTlsStore();
    managed.detachTlsStore = this.pinStore.attachSession(session, () => {
      session.setCertificateVerifyProc(verifyProc);
    });

    // Quarantined per-session downloads with size cap (registered ONCE on session, detached on closeSession).
    const onWillDownload = (
      _event: ElectronEventLike,
      item: DownloadItemLike,
      downloadingWc?: WebContentsLike,
    ): void => {
      const targetWcId =
        downloadingWc?.id ?? resolveTabForWcId(undefined)?.webContentsId;
      tracker.clearProvisionalPrivateMainFrame(targetWcId);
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
    };

    attachRemovableListener(session, 'will-download', onWillDownload, managed.detachSessionListeners);
    managed.detachSessionListeners.push(() => {
      session.webRequest.onBeforeRequest(null, null);
      session.webRequest.onResponseStarted(null, null);
      session.setCertificateVerifyProc(null);
      session.setPermissionRequestHandler(null);
      session.setPermissionCheckHandler?.(null);
    });
  }

  /**
   * Attaches all per-tab WebContents & CDP listeners (deterministically cleaned up via `tab.cleanupFns`).
   */
  private wireTabEvents(managed: ManagedAgentSession, tab: ManagedTab): void {
    const wc = tab.window.webContents;
    const isActiveTab = (): boolean => managed.activeTabId === tab.tabId;

    // 0. Per-tab `certificate-error` handler (CRITICAL under `useCertErrorDeferral: true`).
    const baseVerifyOpts = this.sessionVerifyOptions.get(managed.sessionId);
    if (baseVerifyOpts) {
      const certErrorHandler = createCertificateErrorHandler({
        ...baseVerifyOpts,
        tabId: tab.tabId,
      });
      attachRemovableListener(wc, 'certificate-error', certErrorHandler, tab.cleanupFns);
    }

    // 1. In-session managed popup tabs with synchronous cap check, PNA/LAN isolation, adblock pre-filter, & disposition support.
    wc.setWindowOpenHandler((details) => {
      if (managed.closed || tab.closing || !this.sessions.has(managed.sessionId)) {
        return { action: 'deny' };
      }

      if (managed.lock.isPaused() || managed.lock.isNonPreemptibleActive()) {
        this.emitActivity(
          managed,
          'security_block',
          `Denied popup to ${details.url} while session is paused or executing keeper_fill`,
        );
        return { action: 'deny' };
      }

      if (!isAllowedNavigationUrl(details.url)) {
        this.emitActivity(
          managed,
          'security_block',
          `Blocked popup with disallowed URL scheme: ${details.url}`,
        );
        return { action: 'deny' };
      }

      if (details.url !== 'about:blank') {
        let parsedPopupUrl: URL | null = null;
        try {
          parsedPopupUrl = new URL(details.url);
        } catch {
          parsedPopupUrl = null;
        }
        if (
          parsedPopupUrl &&
          isTargetPrivateOrLan(parsedPopupUrl, this.pinStore, this.lanClassification)
        ) {
          if (!managed.allowLanTargets) {
            this.emitActivity(
              managed,
              'security_block',
              `Blocked popup to private/LAN target (lan_target_denied): ${details.url}`,
              { reason: 'lan_target_denied', url: details.url },
            );
            return { action: 'deny' };
          }
          const tracker = this.navigationTrackers.get(managed.sessionId);
          const openerOrigin = tracker?.getMainFrameOrigin(wc.id) || wc.getURL();
          const openerIsPublic =
            tracker?.isMainFramePublicIp(wc.id) === true ||
            isInitiatorPublicOrigin(openerOrigin, this.pinStore, this.lanClassification, tracker);
          if (openerIsPublic) {
            this.emitActivity(
              managed,
              'security_block',
              `Blocked public-to-private PNA popup from ${openerOrigin} to ${details.url}`,
              { reason: 'public_to_private_pna', openerOrigin, url: details.url },
            );
            return { action: 'deny' };
          }
        }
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

      // Synchronous cap enforcement BEFORE incrementing reservations.
      if (
        managed.tabs.length + managed.pendingTabOpens >= this.maxTabsPerSession ||
        this.getTotalTabCount() + this.globalPendingTabOpens >= this.maxTotalTabs
      ) {
        this.emitActivity(
          managed,
          'security_block',
          `Denied popup ${details.url}: tab cap reached (${managed.tabs.length}/${this.maxTabsPerSession} session, ${this.getTotalTabCount()}/${this.maxTotalTabs} total)`,
        );
        return { action: 'deny' };
      }

      managed.pendingTabOpens += 1;
      this.globalPendingTabOpens += 1;

      const activatePopup = details.disposition !== 'background-tab';
      void this.openTab(managed.sessionId, {
        url: details.url,
        activate: activatePopup,
        isPopup: true,
        preReservedSlot: true,
      }).catch((err) => {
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
    attachRemovableListener(
      wc,
      'login',
      (
        event: ElectronEventLike,
        request: { url?: string },
        authInfo: AuthInfoLike,
        callback: (username?: string, password?: string) => void,
      ) => {
        event.preventDefault();
        const authUrl = request?.url ?? wc.getURL();
        tab.pendingAuth = {
          authInfo,
          url: authUrl,
          callback,
        };
        if (!managed.lock.isHumanControl() && !managed.lock.isPaused()) {
          managed.state = 'needs_human';
          managed.needsHumanReason = 'auth_401';
          managed.needsHumanMessage = `HTTP ${authInfo.scheme} authentication required for ${authInfo.host}:${authInfo.port}`;
        }
        managed.updatedAt = new Date(this.now()).toISOString();

        const scrubbedAuth: PendingAuthSummary = {
          host: authInfo.host,
          port: authInfo.port,
          realm: managed.redactor.scrubText(authInfo.realm),
          scheme: authInfo.scheme,
          url: managed.redactor.scrubText(authUrl),
        };
        if (isActiveTab()) {
          this.onAuth401Pending?.(managed.sessionId, scrubbedAuth);
        }
        this.notifySessionUpdated(managed.sessionId);
        this.emitActivity(
          managed,
          'needs_human',
          `HTTP ${authInfo.scheme} authentication required for ${authInfo.host}:${authInfo.port}`,
          {
            reason: 'auth_401',
            tabId: tab.tabId,
            host: authInfo.host,
            port: authInfo.port,
            realm: authInfo.realm,
          },
        );
      },
      tab.cleanupFns,
    );

    // 3. `will-prevent-unload` interception so rogue beforeunload handlers cannot freeze teardown.
    attachRemovableListener(
      wc,
      'will-prevent-unload',
      (event: ElectronEventLike) => {
        event.preventDefault();
        this.emitActivity(
          managed,
          'dialog',
          'Intercepted beforeunload prompt automatically',
          { dialogType: 'beforeunload', tabId: tab.tabId },
        );
      },
      tab.cleanupFns,
    );

    // 4. CDP `Page.javascriptDialogOpening` / `Page.javascriptDialogClosed` interception.
    const onDialogOpening = (params: Record<string, unknown>): void => {
      const type = String(params.type ?? 'alert') as PendingJavaScriptDialog['type'];
      const message = String(params.message ?? '');
      const url = String(params.url ?? wc.getURL());
      const defaultPrompt =
        typeof params.defaultPrompt === 'string' ? params.defaultPrompt : undefined;
      tab.pendingDialog = { type, message, url, defaultPrompt };
      managed.updatedAt = new Date(this.now()).toISOString();

      const scrubbedDialog: PendingDialogSummary = {
        type,
        message: managed.redactor.scrubText(message),
        ...(defaultPrompt !== undefined
          ? { defaultPrompt: managed.redactor.scrubText(defaultPrompt) }
          : {}),
      };
      if (isActiveTab()) {
        this.onDialogOpened?.(managed.sessionId, scrubbedDialog);
      }
      this.notifySessionUpdated(managed.sessionId);
      this.emitActivity(
        managed,
        'dialog',
        `JavaScript ${type} dialog opened: ${scrubbedDialog.message}`,
        { dialogType: type, tabId: tab.tabId, url },
      );
    };
    tab.cdp.on('Page.javascriptDialogOpening', onDialogOpening);
    tab.cleanupFns.push(() => tab.cdp.off('Page.javascriptDialogOpening', onDialogOpening));

    const onDialogClosed = (params: Record<string, unknown>): void => {
      tab.pendingDialog = null;
      managed.updatedAt = new Date(this.now()).toISOString();
      const accepted = typeof params.result === 'boolean' ? params.result : undefined;
      if (isActiveTab()) {
        this.onDialogClosed?.(managed.sessionId, accepted);
      }
      this.notifySessionUpdated(managed.sessionId);
    };
    tab.cdp.on('Page.javascriptDialogClosed', onDialogClosed);
    tab.cleanupFns.push(() => tab.cdp.off('Page.javascriptDialogClosed', onDialogClosed));

    // 5. Always-intercepted headless file chooser event forwarding (active tab gated).
    const onFileChooserOpened = (params: Record<string, unknown>): void => {
      if (!isActiveTab()) {
        return;
      }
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
    };
    tab.cdp.on('Page.fileChooserOpened', onFileChooserOpened);
    tab.cleanupFns.push(() => tab.cdp.off('Page.fileChooserOpened', onFileChooserOpened));

    // 6. Cursor sync for remote TakeoverCanvas (active tab gated).
    attachRemovableListener(
      wc,
      'cursor-changed',
      (_event: ElectronEventLike, cursorType: string) => {
        if (isActiveTab() && typeof cursorType === 'string' && cursorType.length > 0) {
          this.onCursorChanged?.(managed.sessionId, cursorType);
        }
      },
      tab.cleanupFns,
    );

    // 7. Clipboard / exfiltration keyboard & context-menu lockdown on tainted sessions outside Human Control.
    attachRemovableListener(
      wc,
      'before-input-event',
      (event: ElectronEventLike, input: InputEventLike) => {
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
            { tabId: tab.tabId },
          );
        }
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
      'context-menu',
      (event: ElectronEventLike) => {
        if (managed.redactor.isSessionTainted() && !managed.lock.isHumanControl()) {
          event.preventDefault();
          this.emitActivity(
            managed,
            'security_block',
            'Blocked context-menu on tainted session outside Human Control',
            { tabId: tab.tabId },
          );
        }
      },
      tab.cleanupFns,
    );

    // 8. Loading, title, navigation, fail-load, and page-initiated `window.close()` (`destroyed`).
    attachRemovableListener(
      wc,
      'did-start-loading',
      () => {
        tab.loading = true;
        const ts = new Date(this.now()).toISOString();
        tab.updatedAt = ts;
        managed.updatedAt = ts;
        this.scheduleDebouncedSessionUpdate(managed.sessionId);
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
      'did-stop-loading',
      () => {
        tab.loading = false;
        this.refreshTabMetadata(managed, tab);
        this.scheduleDebouncedSessionUpdate(managed.sessionId);
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
      'page-title-updated',
      (_event: ElectronEventLike, title: string) => {
        if (typeof title === 'string') {
          tab.title = title;
        }
        const ts = new Date(this.now()).toISOString();
        tab.updatedAt = ts;
        managed.updatedAt = ts;
        this.scheduleDebouncedSessionUpdate(managed.sessionId);
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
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
          tab.loading = false;
          this.refreshTabMetadata(managed, tab);
          this.scheduleDebouncedSessionUpdate(managed.sessionId);
        }
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
      'did-navigate',
      (_event: ElectronEventLike, url: string) => {
        this.navigationTrackers.get(managed.sessionId)?.confirmMainFrameNavigation(wc.id, url);
        this.applyWebRtcPolicy(wc, url);
        tab.url = url;
        tab.origin = extractOriginOrNull(url);
        tab.oopifRegistry.invalidateGeometryCache();
        this.refreshTabMetadata(managed, tab);

        // Advance session epochSource ONLY for active tab; background tab only invalidates itself!
        if (isActiveTab()) {
          tab.snapshotEngine.bumpEpoch();
        } else {
          tab.snapshotEngine.invalidate();
        }

        this.notifySessionUpdated(managed.sessionId);
        this.emitActivity(managed, 'navigation', `Navigated to ${url}`, {
          url,
          tabId: tab.tabId,
        });
      },
      tab.cleanupFns,
    );

    attachRemovableListener(
      wc,
      'did-navigate-in-page',
      (_event: ElectronEventLike, url: string) => {
        tab.url = url;
        tab.origin = extractOriginOrNull(url);
        tab.oopifRegistry.invalidateGeometryCache();
        this.refreshTabMetadata(managed, tab);
        this.notifySessionUpdated(managed.sessionId);
      },
      tab.cleanupFns,
    );

    // Handle unexpected page-initiated `window.close()` cleanly (detached before intentional teardown).
    attachRemovableListener(
      wc,
      'destroyed',
      () => {
        if (!managed.closed && !tab.closing && this.sessions.has(managed.sessionId)) {
          void this.closeTab(managed.sessionId, tab.tabId).catch(() => undefined);
        }
      },
      tab.cleanupFns,
    );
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
