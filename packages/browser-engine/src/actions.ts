import fs from 'node:fs';
import path from 'node:path';
import type { z } from 'zod';
import {
  DialogTypeSchema,
  KeyModifierSchema,
  WaitConditionSchema,
  WaitUntilSchema,
  isAllowedNavigationUrl,
  normalizeAgentPointer,
  type ActionDelta,
  type AgentPointerAction,
  type AgentPointerBox,
  type AgentPointerPayload,
  type BrowserEvaluateResponse,
  type BrowserHandleDialogResponse,
  type BrowserNavigateResponse,
  type BrowserScreenshotResponse,
  type BrowserSnapshotResponse,
  type BrowserUploadFileResponse,
  type BrowserWaitResponse,
  type CdpEventHandler,
  type CdpSessionTransport,
  type GuardedActionKind,
  type RedactorGuard,
  type SessionLock,
  type SessionState,
  type TabId,
} from '@fish/protocol';

export type DialogType = z.infer<typeof DialogTypeSchema>;
export type KeyModifier = z.infer<typeof KeyModifierSchema>;
export type WaitCondition = z.infer<typeof WaitConditionSchema>;
export type WaitUntil = z.infer<typeof WaitUntilSchema>;

import {
  AriaSnapshotEngine,
  type AriaRefEntry,
  type AriaSnapshotResult,
  type SnapshotMode,
} from './aria-snapshot.js';
import {
  clearFocusedInputOopifSafe,
  dispatchSingleKeyCdp,
  dispatchTextCdp,
  resolveEditableNodeInSession,
} from './oopif-input.js';
import {
  queryNodeForLocationSafe,
  readSessionScrollOffset,
} from './oopif-registry.js';
import {
  BrowserEngineError,
  SessionLockError,
  SessionLockImpl,
} from './session-lock.js';
import {
  paintOpaqueMasks,
  paintSomBadges,
  type SomBox,
} from './som-overlay.js';

export interface ScrubbedConsoleError {
  level: 'error' | 'warning';
  text: string;
  timestamp: string;
}

export interface PendingDialog {
  type: DialogType;
  message: string;
  url: string;
  defaultPrompt?: string;
}

export interface ActionDeltaWithOptionalSnapshot extends ActionDelta {
  snapshot?: AriaSnapshotResult;
  consoleErrors?: readonly ScrubbedConsoleError[];
}

export interface NavigateInput {
  url: string;
  waitUntil?: WaitUntil;
  timeoutMs?: number;
  includeSnapshot?: boolean;
}

export interface NavigateResult extends BrowserNavigateResponse {
  snapshot?: AriaSnapshotResult;
}

export interface SnapshotInput {
  mode?: SnapshotMode;
  interactiveOnly?: boolean;
  maxChars?: number;
  includeIframes?: boolean;
}

export interface SnapshotOutput extends BrowserSnapshotResponse {
  mode: SnapshotMode;
  refCount: number;
}

export interface ClickInput {
  ref: string;
  epoch?: number;
  button?: 'left' | 'middle' | 'right';
  clickCount?: number;
  includeSnapshot?: boolean;
}

export interface ClickAtInput {
  x: number;
  y: number;
  button?: 'left' | 'middle' | 'right';
  clickCount?: number;
  includeSnapshot?: boolean;
}

export interface HoverInput {
  ref: string;
  epoch?: number;
  includeSnapshot?: boolean;
}

export interface MoveInput {
  x: number;
  y: number;
  includeSnapshot?: boolean;
}

export interface ElementViewportBox {
  x: number;
  y: number;
  width: number;
  height: number;
  cx: number;
  cy: number;
}

export interface TypeInput {
  ref: string;
  text: string;
  epoch?: number;
  clear?: boolean;
  submit?: boolean;
  includeSnapshot?: boolean;
}

export interface SelectInput {
  ref: string;
  values: string[];
  epoch?: number;
  includeSnapshot?: boolean;
}

export interface PressInput {
  key: string;
  ref?: string;
  epoch?: number;
  modifiers?: KeyModifier[];
  includeSnapshot?: boolean;
}

export interface ScrollInput {
  direction?: 'up' | 'down' | 'left' | 'right';
  amount?: number;
  ref?: string;
  epoch?: number;
  includeSnapshot?: boolean;
}

export interface WaitInput {
  condition: WaitCondition;
  timeoutMs?: number;
}

export interface ScreenshotInput {
  fullPage?: boolean;
  annotated?: boolean;
  format?: 'png' | 'jpeg';
  quality?: number;
}

export interface EvaluateInput {
  expression: string;
  awaitPromise?: boolean;
}

export interface HandleDialogInput {
  accept: boolean;
  promptText?: string;
}

export interface UploadFileInput {
  ref: string;
  filePaths: string[];
  epoch?: number;
}

export interface BrowserActionDriverOptions {
  sessionId: string;
  tabId?: TabId;
  cdp: CdpSessionTransport;
  redactor: RedactorGuard;
  lock: SessionLock;
  snapshotEngine?: AriaSnapshotEngine;
  initialState?: SessionState;
  blockedUploadPatterns?: readonly RegExp[];
  maxConsoleErrors?: number;
  getViewport?: () => { width: number; height: number };
  onPointer?: (event: AgentPointerPayload) => void;
  now?: () => number;
}

interface CdpBoxModelResponse {
  model?: {
    content?: number[];
    border?: number[];
  };
}

interface CdpContentQuadsResponse {
  quads?: number[][];
}

interface CdpLayoutMetricsResponse {
  cssLayoutViewport?: {
    pageX?: number;
    pageY?: number;
    clientWidth?: number;
    clientHeight?: number;
  };
  layoutViewport?: {
    pageX?: number;
    pageY?: number;
    clientWidth?: number;
    clientHeight?: number;
  };
  cssVisualViewport?: {
    pageX?: number;
    pageY?: number;
    clientWidth?: number;
    clientHeight?: number;
  };
  visualViewport?: {
    pageX?: number;
    pageY?: number;
    clientWidth?: number;
    clientHeight?: number;
  };
  cssContentSize?: { width?: number; height?: number };
  contentSize?: { width?: number; height?: number };
}

interface OopifRedactionSessionArg {
  cdpSessionId: string;
  frameId?: string;
  parentCdpSessionId?: string;
  offsetX?: number;
  offsetY?: number;
}

type RedactorGuardWithOopif = RedactorGuard & {
  getRedactionRects(
    cdp: CdpSessionTransport,
    oopifSessions?: readonly OopifRedactionSessionArg[],
  ): Promise<
    Array<{
      x: number;
      y: number;
      width: number;
      height: number;
      frameId?: string;
      backendNodeId?: number;
    }>
  >;
};

interface CdpNavigationHistoryResponse {
  currentIndex?: number;
  entries?: Array<{
    id?: number;
    url?: string;
    title?: string;
  }>;
}

const SENSITIVE_PATH_PATTERNS: readonly RegExp[] = [
  /\.kdbx($|\.)/i,
  /(^|[/\\])\.(fish|fishtank)([/\\]|$)/i,
  /(^|[/\\])\.config[/\\](fish|fishtank)([/\\]|$)/i,
  /(^|[/\\])\.ssh([/\\]|$)/i,
  /(^|[/\\])(id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys)(\.|$)/i,
  /%(local)?appdata%/i,
  /\$appdata\b/i,
  /(^|[/\\])appdata([/\\]|$)/i,
  /(^|[/\\])(\.aws|\.gnupg|\.kube|\.netrc|\.npmrc|\.pypirc)([/\\]|$)/i,
  /(^|[/\\])\.docker[/\\]config\.json$/i,
  /\/etc\/(shadow|gshadow|passwd|master\.passwd)$/i,
  /windows[/\\]system32[/\\]config[/\\]/i,
];

function parseModifierAlias(token: string): KeyModifier | null {
  switch (token.toLowerCase()) {
    case 'ctrl':
    case 'control':
      return 'Control';
    case 'meta':
    case 'cmd':
    case 'command':
    case 'super':
    case 'win':
      return 'Meta';
    case 'alt':
    case 'opt':
    case 'option':
      return 'Alt';
    case 'shift':
      return 'Shift';
    default:
      return null;
  }
}

function canonicalizeKeyName(raw: string): string {
  const trimmed = raw.trim();
  switch (trimmed.toLowerCase()) {
    case 'ins':
    case 'insert':
      return 'Insert';
    case 'del':
    case 'delete':
      return 'Delete';
    case 'esc':
    case 'escape':
      return 'Escape';
    case 'return':
    case 'enter':
      return 'Enter';
    case 'spacebar':
    case 'space':
      return ' ';
    default:
      return trimmed;
  }
}

/**
 * Normalizes a key chord (supporting both `modifiers: ['Control'], key: 'c'` and
 * combined strings like `'Ctrl+C'`, `'Meta+X'`, `'Ctrl+Insert'`, `'Shift+Delete'`)
 * and classifies whether it corresponds to a security-guarded action on tainted sessions.
 */
export function classifyGuardedShortcut(
  rawKey: string,
  explicitModifiers: readonly KeyModifier[] = [],
): {
  key: string;
  modifiers: KeyModifier[];
  guardedAction: GuardedActionKind | null;
} {
  const modSet = new Set<KeyModifier>(explicitModifiers);
  let keyToken = rawKey;

  if (rawKey.includes('+') && rawKey.length > 1) {
    const parts = rawKey
      .split('+')
      .map((p) => p.trim())
      .filter(Boolean);
    if (parts.length > 1) {
      const last = parts[parts.length - 1]!;
      let allPrefixAreMods = true;
      const parsedMods: KeyModifier[] = [];
      for (let i = 0; i < parts.length - 1; i += 1) {
        const mod = parseModifierAlias(parts[i]!);
        if (!mod) {
          allPrefixAreMods = false;
          break;
        }
        parsedMods.push(mod);
      }
      if (allPrefixAreMods) {
        for (const mod of parsedMods) {
          modSet.add(mod);
        }
        keyToken = last;
      }
    }
  }

  const key = canonicalizeKeyName(keyToken);
  const lowerKey = key.toLowerCase();
  const hasCtrl = modSet.has('Control');
  const hasMeta = modSet.has('Meta');
  const hasShift = modSet.has('Shift');

  let guardedAction: GuardedActionKind | null = null;

  if ((hasCtrl || hasMeta) && lowerKey === 'c') {
    guardedAction = 'clipboard_copy';
  } else if (hasCtrl && lowerKey === 'insert') {
    guardedAction = 'clipboard_copy';
  } else if ((hasCtrl || hasMeta) && lowerKey === 'x') {
    guardedAction = 'clipboard_cut';
  } else if (hasShift && lowerKey === 'delete') {
    guardedAction = 'clipboard_cut';
  } else if ((hasCtrl || hasMeta) && lowerKey === 'v') {
    guardedAction = 'clipboard_paste';
  } else if (hasShift && lowerKey === 'insert') {
    guardedAction = 'clipboard_paste';
  } else if ((hasCtrl || hasMeta) && lowerKey === 's') {
    guardedAction = 'save_page';
  } else if ((hasCtrl || hasMeta) && lowerKey === 'p') {
    guardedAction = 'print';
  } else if ((hasCtrl || hasMeta) && lowerKey === 'u') {
    guardedAction = 'view_source';
  }

  return {
    key,
    modifiers: Array.from(modSet),
    guardedAction,
  };
}

function crossPlatformBasename(filePath: string): string {
  return path.posix.basename(filePath.replace(/\\/g, '/'));
}

function assertCandidatePathsSafe(
  rawPath: string,
  candidates: readonly string[],
  extraPatterns?: readonly RegExp[],
): void {
  const envDirs = [process.env['APPDATA'], process.env['LOCALAPPDATA']].filter(
    (v): v is string => typeof v === 'string' && v.trim().length > 0,
  );

  for (const dir of envDirs) {
    const normDir = path.resolve(dir).replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
    for (const candidate of candidates) {
      const lowerCandidate = candidate.replace(/\\/g, '/').toLowerCase();
      if (lowerCandidate === normDir || lowerCandidate.startsWith(`${normDir}/`)) {
        throw new BrowserEngineError(
          'SENSITIVE_PATH_BLOCKED',
          `Uploading files from sensitive directory is blocked: "${crossPlatformBasename(rawPath)}"`,
          { reason: 'appdata_blocked' },
        );
      }
    }
  }

  const allPatterns = extraPatterns
    ? [...SENSITIVE_PATH_PATTERNS, ...extraPatterns]
    : SENSITIVE_PATH_PATTERNS;

  for (const candidate of candidates) {
    const normalized = candidate.replace(/\\/g, '/');
    for (const pattern of allPatterns) {
      if (pattern.test(candidate) || pattern.test(normalized)) {
        throw new BrowserEngineError(
          'SENSITIVE_PATH_BLOCKED',
          `Uploading sensitive file path is blocked: "${crossPlatformBasename(rawPath)}"`,
          { matchedPattern: pattern.source },
        );
      }
    }
  }
}

/**
 * Enforces the upload file blocklist with symlink resolution (`fs.realpathSync`)
 * BEFORE path pattern matching, failing closed on missing/unresolvable paths.
 *
 * Blocks `.fish`, `.fishtank`, `.config/fish`, `.config/fishtank`, KeePass databases (`.kdbx`),
 * SSH keys (`.ssh`), `%APPDATA%` / `AppData`, `.aws`, `.gnupg`, `.kube`, and other credential stores.
 *
 * Returns the canonical `fs.realpathSync` path for safe forwarding to `DOM.setFileInputFiles`.
 */
export function assertUploadPathAllowed(
  rawPath: string,
  extraPatterns?: readonly RegExp[],
): string {
  if (!rawPath || rawPath.trim().length === 0) {
    throw new BrowserEngineError('INVALID_INPUT', 'Upload file path cannot be empty');
  }
  if (rawPath.includes('\0')) {
    throw new BrowserEngineError(
      'SENSITIVE_PATH_BLOCKED',
      'Upload file path contains NUL byte',
    );
  }

  const resolvedPath = path.resolve(rawPath);

  let realPath: string;
  try {
    realPath = fs.realpathSync(rawPath);
  } catch {
    // Check raw/resolved strings against blocklist first so sensitive paths always report
    // SENSITIVE_PATH_BLOCKED instead of acting as a file-existence oracle.
    assertCandidatePathsSafe(rawPath, [rawPath, resolvedPath], extraPatterns);
    throw new BrowserEngineError(
      'INVALID_INPUT',
      `Upload file path does not exist or cannot be resolved: "${crossPlatformBasename(rawPath)}"`,
      { reason: 'path_unresolvable' },
    );
  }

  // Match patterns against raw, path.resolve, AND symlink-resolved realpath!
  assertCandidatePathsSafe(rawPath, [rawPath, resolvedPath, realPath], extraPatterns);

  let stat: fs.Stats;
  try {
    stat = fs.statSync(realPath);
  } catch {
    throw new BrowserEngineError(
      'INVALID_INPUT',
      `Upload file path cannot be inspected: "${crossPlatformBasename(rawPath)}"`,
      { reason: 'path_unresolvable' },
    );
  }

  if (!stat.isFile()) {
    throw new BrowserEngineError(
      'INVALID_INPUT',
      `Upload path must refer to a regular file: "${crossPlatformBasename(rawPath)}"`,
      { reason: 'not_a_regular_file' },
    );
  }

  return realPath;
}

function computeQuadBounds(quad: readonly number[]): ElementViewportBox | null {
  if (quad.length < 8) {
    return null;
  }
  const xs = [quad[0]!, quad[2]!, quad[4]!, quad[6]!];
  const ys = [quad[1]!, quad[3]!, quad[5]!, quad[7]!];
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const width = maxX - minX;
  const height = maxY - minY;
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return null;
  }
  return {
    x: minX,
    y: minY,
    width,
    height,
    cx: minX + width / 2,
    cy: minY + height / 2,
  };
}

async function resolveFrameOwnerOffsetOnce(
  cdp: CdpSessionTransport,
  frameId: string,
): Promise<{ found: true; offsetX: number; offsetY: number } | { found: false }> {
  try {
    const owner = await cdp.send<{ backendNodeId?: number }>('DOM.getFrameOwner', {
      frameId,
    });
    const backendNodeId = owner?.backendNodeId;
    if (typeof backendNodeId !== 'number' || !Number.isInteger(backendNodeId) || backendNodeId <= 0) {
      return { found: false };
    }
    try {
      const quadsResp = await cdp.send<CdpContentQuadsResponse>('DOM.getContentQuads', {
        backendNodeId,
      });
      const firstQuad = quadsResp?.quads?.[0];
      if (firstQuad) {
        const bounds = computeQuadBounds(firstQuad);
        if (bounds) {
          return { found: true, offsetX: bounds.x, offsetY: bounds.y };
        }
      }
    } catch {
      // Fallback to DOM.getBoxModel below.
    }
    const boxResp = await cdp.send<CdpBoxModelResponse>('DOM.getBoxModel', {
      backendNodeId,
    });
    const quad = boxResp?.model?.content ?? boxResp?.model?.border;
    if (quad) {
      const bounds = computeQuadBounds(quad);
      if (bounds) {
        return { found: true, offsetX: bounds.x, offsetY: bounds.y };
      }
    }
  } catch {
    // Best-effort when DOM.getFrameOwner is unavailable.
  }
  return { found: false };
}

/**
 * Resolves the top-level viewport offset `(offsetX, offsetY)` of an OOPIF iframe,
 * trying `frameId` first and falling back to `fallbackTargetId` only if `DOM.getFrameOwner`
 * fails or returns no positive `backendNodeId`.
 */
export async function resolveIframeViewportOffset(
  cdp: CdpSessionTransport,
  frameId?: string,
  fallbackTargetId?: string,
): Promise<{ offsetX: number; offsetY: number }> {
  if (frameId) {
    const primary = await resolveFrameOwnerOffsetOnce(cdp, frameId);
    if (primary.found) {
      return { offsetX: primary.offsetX, offsetY: primary.offsetY };
    }
  }
  if (fallbackTargetId && fallbackTargetId !== frameId) {
    const fallback = await resolveFrameOwnerOffsetOnce(cdp, fallbackTargetId);
    if (fallback.found) {
      return { offsetX: fallback.offsetX, offsetY: fallback.offsetY };
    }
  }
  return { offsetX: 0, offsetY: 0 };
}

async function getElementBoxViaCdp(
  cdp: CdpSessionTransport,
  backendNodeId: number,
  cdpSessionId?: string,
): Promise<ElementViewportBox | null> {
  try {
    const boxResp = await cdp.send<CdpBoxModelResponse>(
      'DOM.getBoxModel',
      { backendNodeId },
      cdpSessionId,
    );
    const quad = boxResp.model?.border ?? boxResp.model?.content;
    if (quad) {
      const bounds = computeQuadBounds(quad);
      if (bounds) {
        return bounds;
      }
    }
  } catch {
    // Fallback to DOM.getContentQuads below.
  }

  try {
    const quadsResp = await cdp.send<CdpContentQuadsResponse>(
      'DOM.getContentQuads',
      { backendNodeId },
      cdpSessionId,
    );
    const firstQuad = quadsResp.quads?.[0];
    if (firstQuad) {
      return computeQuadBounds(firstQuad);
    }
  } catch {
    return null;
  }

  return null;
}

/**
 * Resolves an element's top-level CSS viewport bounding box and center via browser-process CDP
 * (`DOM.getBoxModel` / `DOM.getContentQuads`), adding cumulative OOPIF iframe offsets when
 * `entry.cdpSessionId` is present. Zero page JS or DOM injection.
 */
export async function resolveElementViewportBox(
  cdp: CdpSessionTransport,
  snapshotEngine: AriaSnapshotEngine,
  entry: Pick<AriaRefEntry, 'backendNodeId' | 'frameId' | 'cdpSessionId'>,
): Promise<ElementViewportBox | null> {
  const localBox = await getElementBoxViaCdp(cdp, entry.backendNodeId, entry.cdpSessionId);
  if (!localBox) {
    return null;
  }
  if (!entry.cdpSessionId) {
    return localBox;
  }
  const registryOffset = await snapshotEngine
    .getOopifRegistry()
    .resolveViewportOffset(entry.cdpSessionId, entry.frameId);
  if (registryOffset.found) {
    return {
      x: localBox.x + registryOffset.offsetX,
      y: localBox.y + registryOffset.offsetY,
      width: localBox.width,
      height: localBox.height,
      cx: localBox.cx + registryOffset.offsetX,
      cy: localBox.cy + registryOffset.offsetY,
    };
  }
  const fallbackTargetId = snapshotEngine
    .getAttachedIframeTargets()
    .find((t) => t.cdpSessionId === entry.cdpSessionId)?.targetId;
  const offset = await resolveIframeViewportOffset(cdp, entry.frameId, fallbackTargetId);
  return {
    x: localBox.x + offset.offsetX,
    y: localBox.y + offset.offsetY,
    width: localBox.width,
    height: localBox.height,
    cx: localBox.cx + offset.offsetX,
    cy: localBox.cy + offset.offsetY,
  };
}

function readPngDimensions(pngBuffer: Buffer): { width: number; height: number } {
  // PNG IHDR chunk starts at byte 16: 4-byte big-endian width, 4-byte big-endian height.
  if (pngBuffer.length >= 24 && pngBuffer[0] === 0x89 && pngBuffer[1] === 0x50) {
    return {
      width: pngBuffer.readUInt32BE(16),
      height: pngBuffer.readUInt32BE(20),
    };
  }
  return { width: 1, height: 1 };
}

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.reject(
      signal.reason instanceof Error
        ? signal.reason
        : new SessionLockError('human_control_active', 'Operation aborted'),
    );
  }
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(
        signal.reason instanceof Error
          ? signal.reason
          : new SessionLockError('human_control_active', 'Operation aborted'),
      );
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function matchUrlPattern(url: string, pattern: string): boolean {
  if (url.includes(pattern)) {
    return true;
  }
  if (pattern.includes('*')) {
    const escaped = pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*');
    try {
      return new RegExp(`^${escaped}$`).test(url);
    } catch {
      return false;
    }
  }
  return false;
}

function scrubDeepValue(value: unknown, redactor: RedactorGuard, depth = 0): unknown {
  if (depth > 16 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return redactor.scrubText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubDeepValue(item, redactor, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[redactor.scrubText(k)] = scrubDeepValue(v, redactor, depth + 1);
    }
    return out;
  }
  return value;
}

function assertNotAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw signal.reason instanceof Error
      ? signal.reason
      : new SessionLockError('human_control_active', 'Operation aborted');
  }
}

/**
 * Core browser automation driver over in-process CDP (`1.3`).
 *
 * Coordinates `CdpSessionTransport`, `AriaSnapshotEngine`, `RedactorGuard`,
 * `SessionLock`, and pure Main-Process `pngjs` redaction/SoM compositing.
 */
export class BrowserActionDriver {
  public readonly sessionId: string;
  public readonly tabId: TabId;
  public readonly snapshotEngine: AriaSnapshotEngine;

  private readonly cdp: CdpSessionTransport;
  private readonly redactor: RedactorGuard;
  private readonly lock: SessionLock;
  private readonly blockedUploadPatterns?: readonly RegExp[];
  private readonly maxConsoleErrors: number;
  private readonly getViewport?: () => { width: number; height: number };
  private readonly onPointer?: (event: AgentPointerPayload) => void;
  private readonly now: () => number;

  private state: SessionState;
  private lastUrl = 'about:blank';
  private lastTitle = '';
  private lastObservedControlEpoch: number;
  private pendingDialog: PendingDialog | null = null;
  private readonly consoleErrors: ScrubbedConsoleError[] = [];
  private readonly unsubscribeControl?: () => void;

  private readonly onConsoleApiCalled: CdpEventHandler = (params) => {
    const type = typeof params['type'] === 'string' ? params['type'] : '';
    if (type !== 'error' && type !== 'assert' && type !== 'warning') {
      return;
    }
    const args = Array.isArray(params['args'])
      ? (params['args'] as Array<Record<string, unknown>>)
      : [];
    const parts = args.map((arg) => {
      if (typeof arg['value'] === 'string') return arg['value'];
      if (arg['value'] !== undefined) return String(arg['value']);
      if (typeof arg['description'] === 'string') return arg['description'];
      return '';
    });
    const rawText = parts.filter(Boolean).join(' ').trim();
    if (rawText) {
      this.recordConsoleError(type === 'warning' ? 'warning' : 'error', rawText);
    }
  };

  private readonly onExceptionThrown: CdpEventHandler = (params) => {
    const details = params['exceptionDetails'] as Record<string, unknown> | undefined;
    const exception = details?.['exception'] as Record<string, unknown> | undefined;
    const rawText =
      (typeof exception?.['description'] === 'string' && exception['description']) ||
      (typeof details?.['text'] === 'string' && details['text']) ||
      'Uncaught exception';
    this.recordConsoleError('error', rawText);
  };

  private readonly onLogEntryAdded: CdpEventHandler = (params) => {
    const entry = params['entry'] as Record<string, unknown> | undefined;
    const level = typeof entry?.['level'] === 'string' ? entry['level'] : '';
    if (level !== 'error' && level !== 'warning') {
      return;
    }
    const text = typeof entry?.['text'] === 'string' ? entry['text'] : '';
    if (text) {
      this.recordConsoleError(level, text);
    }
  };

  private readonly onDialogOpening: CdpEventHandler = (params) => {
    const rawType = typeof params['type'] === 'string' ? params['type'] : 'alert';
    const validType: DialogType =
      rawType === 'alert' ||
      rawType === 'confirm' ||
      rawType === 'prompt' ||
      rawType === 'beforeunload'
        ? rawType
        : 'alert';
    const rawMessage = typeof params['message'] === 'string' ? params['message'] : '';
    const rawUrl = typeof params['url'] === 'string' ? params['url'] : '';
    const rawPrompt =
      typeof params['defaultPrompt'] === 'string' ? params['defaultPrompt'] : undefined;

    const dialog: PendingDialog = {
      type: validType,
      message: this.redactor.scrubText(rawMessage),
      url: this.redactor.scrubText(rawUrl),
    };
    if (rawPrompt !== undefined) {
      dialog.defaultPrompt = this.redactor.scrubText(rawPrompt);
    }
    this.pendingDialog = dialog;
  };

  private readonly onDialogClosed: CdpEventHandler = () => {
    this.pendingDialog = null;
  };

  public constructor(options: BrowserActionDriverOptions) {
    this.sessionId = options.sessionId;
    this.tabId = options.tabId ?? 'tab_default';
    this.cdp = options.cdp;
    this.redactor = options.redactor;
    this.lock = options.lock;
    this.snapshotEngine =
      options.snapshotEngine ?? new AriaSnapshotEngine(options.cdp, options.redactor);
    this.state = options.initialState ?? 'idle';
    if (options.blockedUploadPatterns !== undefined) {
      this.blockedUploadPatterns = options.blockedUploadPatterns;
    }
    this.maxConsoleErrors = options.maxConsoleErrors ?? 50;
    this.getViewport = options.getViewport;
    this.onPointer = options.onPointer;
    this.now = options.now ?? (() => Date.now());
    this.lastObservedControlEpoch = this.lock.getControlEpoch();

    // Wire automatic ARIA epoch invalidation on human takeover handback / resume.
    if (this.lock instanceof SessionLockImpl) {
      this.unsubscribeControl = this.lock.onControlChange((event) => {
        this.lastObservedControlEpoch = event.controlEpoch;
        if (!event.humanControl) {
          this.snapshotEngine.bumpEpoch();
        }
      });
    }

    this.cdp.on('Runtime.consoleAPICalled', this.onConsoleApiCalled);
    this.cdp.on('Runtime.exceptionThrown', this.onExceptionThrown);
    this.cdp.on('Log.entryAdded', this.onLogEntryAdded);
    this.cdp.on('Page.javascriptDialogOpening', this.onDialogOpening);
    this.cdp.on('Page.javascriptDialogClosed', this.onDialogClosed);
  }

  public dispose(): void {
    this.unsubscribeControl?.();
    this.cdp.off('Runtime.consoleAPICalled', this.onConsoleApiCalled);
    this.cdp.off('Runtime.exceptionThrown', this.onExceptionThrown);
    this.cdp.off('Log.entryAdded', this.onLogEntryAdded);
    this.cdp.off('Page.javascriptDialogOpening', this.onDialogOpening);
    this.cdp.off('Page.javascriptDialogClosed', this.onDialogClosed);
    this.snapshotEngine.dispose();
  }

  public getConsoleErrors(): readonly ScrubbedConsoleError[] {
    return [...this.consoleErrors];
  }

  public clearConsoleErrors(): void {
    this.consoleErrors.length = 0;
  }

  public getPendingDialog(): PendingDialog | null {
    return this.pendingDialog ? { ...this.pendingDialog } : null;
  }

  /**
   * Navigates the page after enforcing strict `http:` / `https:` / `about:blank` URL allowlist.
   */
  public async navigate(input: NavigateInput): Promise<NavigateResult> {
    if (!isAllowedNavigationUrl(input.url)) {
      throw new BrowserEngineError(
        'NAVIGATION_BLOCKED',
        `Disallowed navigation URL scheme or syntax: "${this.redactor.scrubText(input.url)}"`,
        { url: this.redactor.scrubText(input.url) },
      );
    }

    const waitUntil: WaitUntil = input.waitUntil ?? 'load';
    const timeoutMs = input.timeoutMs ?? 30_000;

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      let loadPromise: Promise<void> | null = null;
      let cancelLoadWait: (() => void) | null = null;

      if (waitUntil !== 'commit') {
        const eventName =
          waitUntil === 'domcontentloaded'
            ? 'Page.domContentEventFired'
            : 'Page.loadEventFired';
        const waiter = this.createCdpEventWaiter(eventName, timeoutMs, signal);
        loadPromise = waiter.promise;
        cancelLoadWait = waiter.cancel;
      }

      try {
        const navResp = await this.cdp.send<{
          frameId?: string;
          loaderId?: string;
          errorText?: string;
        }>('Page.navigate', { url: input.url });

        if (typeof navResp.errorText === 'string' && navResp.errorText.length > 0) {
          cancelLoadWait?.();
          throw new BrowserEngineError(
            'NAVIGATION_BLOCKED',
            `Navigation failed: ${this.redactor.scrubText(navResp.errorText)}`,
            { errorText: this.redactor.scrubText(navResp.errorText) },
          );
        }

        if (loadPromise && navResp.loaderId) {
          await loadPromise;
        } else {
          cancelLoadWait?.();
        }
      } catch (err) {
        cancelLoadWait?.();
        throw err;
      }

      assertNotAborted(signal);
      this.snapshotEngine.bumpEpoch();

      const { url, title } = await this.readPageMeta(input.url);
      this.lastUrl = url;
      this.lastTitle = title;

      let snapshot: AriaSnapshotResult | undefined;
      if (input.includeSnapshot) {
        snapshot = await this.snapshotEngine.capture({ mode: 'interactive' });
      }

      const result: NavigateResult = {
        sessionId: this.sessionId,
        url,
        title,
        status: input.url === 'about:blank' ? null : 200,
        state: this.currentState(),
        needsHumanReason: null,
        ariaEpoch: this.snapshotEngine.getEpoch(),
        controlEpoch: this.lock.getControlEpoch(),
      };
      if (snapshot) {
        result.snapshot = snapshot;
      }
      return result;
    });
  }

  /**
   * Captures a compact, redacted YAML ARIA snapshot (`interactive`, `full`, or `diff`).
   */
  public async snapshot(input?: SnapshotInput): Promise<SnapshotOutput> {
    const mode: SnapshotMode =
      input?.mode ?? (input?.interactiveOnly === false ? 'full' : 'interactive');

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const snap = await this.snapshotEngine.capture({
        mode,
        maxChars: input?.maxChars,
        includeIframes: input?.includeIframes ?? true,
      });

      const meta = await this.readPageMeta(snap.url || this.lastUrl, snap.title || this.lastTitle);
      this.lastUrl = meta.url;
      this.lastTitle = meta.title;

      return {
        sessionId: this.sessionId,
        url: meta.url,
        title: meta.title,
        ariaEpoch: snap.epoch,
        controlEpoch: this.lock.getControlEpoch(),
        secretTainted: this.redactor.isSessionTainted(),
        truncated: snap.truncated,
        yaml: snap.yaml,
        mode: snap.mode,
        refCount: snap.refCount,
      };
    });
  }

  /**
   * Clicks an element resolved by compact ARIA ref (`@e1`, `@f1e4`).
   */
  public async click(input: ClickInput): Promise<ActionDeltaWithOptionalSnapshot> {
    const button = input.button ?? 'left';
    const clickCount = input.clickCount ?? 1;

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);

      if (button === 'right') {
        this.assertGuardedAction({
          kind: 'context_menu',
          backendNodeId: entry.backendNodeId,
          ref: input.ref,
          isHumanControl: false,
        });
      }

      this.assertGuardedAction({
        kind: 'click',
        backendNodeId: entry.backendNodeId,
        ref: input.ref,
        isHumanControl: false,
      });

      await this.scrollIntoViewSafe(entry);
      const box = await this.getElementBox(entry);
      if (!box) {
        throw new BrowserEngineError(
          'ELEMENT_NOT_FOUND',
          `Could not resolve clickable bounding box for ref "${input.ref}"`,
          { ref: input.ref, backendNodeId: entry.backendNodeId },
        );
      }

      const buttonsMask = button === 'left' ? 1 : button === 'right' ? 2 : 4;
      const pointerBox = this.onPointer
        ? await this.toViewportElementBox(entry, box)
        : null;

      // OSR-safe editable OOPIF focus guard: avoid raw mousePressed on editable OOPIF controls.
      let focusedViaEditableGuard = false;
      if (button === 'left' && entry.cdpSessionId !== undefined) {
        const editable = await resolveEditableNodeInSession(
          this.cdp,
          entry.backendNodeId,
          entry.cdpSessionId,
        );
        if (editable.editable) {
          try {
            await this.cdp.send(
              'DOM.focus',
              { backendNodeId: editable.focusBackendNodeId },
              entry.cdpSessionId,
            );
            focusedViaEditableGuard = true;
          } catch {
            // Fall through gracefully if node detached.
          }
        }
      }

      if (!focusedViaEditableGuard) {
        await this.cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mouseMoved', x: box.cx, y: box.cy, button: 'none', buttons: 0 },
          entry.cdpSessionId,
        );

        for (let i = 1; i <= clickCount; i += 1) {
          assertNotAborted(signal);
          await this.cdp.send(
            'Input.dispatchMouseEvent',
            {
              type: 'mousePressed',
              x: box.cx,
              y: box.cy,
              button,
              buttons: buttonsMask,
              clickCount: i,
            },
            entry.cdpSessionId,
          );
          await this.cdp.send(
            'Input.dispatchMouseEvent',
            {
              type: 'mouseReleased',
              x: box.cx,
              y: box.cy,
              button,
              buttons: 0,
              clickCount: i,
            },
            entry.cdpSessionId,
          );
        }
      }

      assertNotAborted(signal);
      if (pointerBox) {
        await this.emitPointer(signal, {
          action: clickCount >= 2 ? 'dblclick' : 'click',
          x: pointerBox.cx,
          y: pointerBox.cy,
          box: pointerBox,
        });
      }

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Clicks at explicit top-level CSS viewport coordinates `(x, y)`.
   * Enforces right-click `context_menu` lockdown and fails closed on secret-tainted
   * elements/redaction rectangles (main frame + OOPIF) when the session is secret-tainted.
   */
  public async clickAt(input: ClickAtInput): Promise<ActionDeltaWithOptionalSnapshot> {
    if (!Number.isFinite(input.x) || !Number.isFinite(input.y)) {
      throw new BrowserEngineError('INVALID_INPUT', 'clickAt requires finite x and y coordinates');
    }
    const button = input.button ?? 'left';
    const clickCount = input.clickCount ?? 1;
    if (!Number.isInteger(clickCount) || clickCount < 1 || clickCount > 3) {
      throw new BrowserEngineError('INVALID_INPUT', 'clickAt clickCount must be an integer between 1 and 3');
    }

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      if (button === 'right') {
        this.assertGuardedAction({
          kind: 'context_menu',
          isHumanControl: false,
        });
      }
      this.assertGuardedAction({
        kind: 'click',
        isHumanControl: false,
      });

      if (this.redactor.isSessionTainted()) {
        await this.assertCoordinateClickNotTainted(input.x, input.y, signal);
      }

      let dispatchSessionId: string | undefined;
      let dispatchX = input.x;
      let dispatchY = input.y;
      let focusedViaEditableGuard = false;

      const oopifRegistry = this.snapshotEngine.getOopifRegistry();
      if (oopifRegistry.hasAttachedTargets()) {
        const viewport =
          (await this.resolveCurrentViewport()) ?? {
            width: Math.max(1280, Math.ceil(input.x) + 1),
            height: Math.max(800, Math.ceil(input.y) + 1),
          };
        const hit = await oopifRegistry.hitTestPoint(input.x, input.y, viewport, { fresh: true });
        dispatchSessionId = hit.cdpSessionId;
        dispatchX = hit.localX;
        dispatchY = hit.localY;

        if (button === 'left' && dispatchSessionId !== undefined) {
          try {
            const { pageX, pageY } = await readSessionScrollOffset(this.cdp, dispatchSessionId);
            const maxX = Math.max(0, Math.floor(hit.frameWidth) - 1);
            const maxY = Math.max(0, Math.floor(hit.frameHeight) - 1);
            const clampedLocalX = Math.min(maxX, Math.max(0, Math.round(dispatchX)));
            const clampedLocalY = Math.min(maxY, Math.max(0, Math.round(dispatchY)));
            const located = await queryNodeForLocationSafe(
              this.cdp,
              {
                x: Math.round(clampedLocalX + pageX),
                y: Math.round(clampedLocalY + pageY),
                includeUserAgentShadowDOM: false,
                ignorePointerEventsNone: false,
              },
              dispatchSessionId,
            );
            if (typeof located?.backendNodeId === 'number' && located.backendNodeId > 0) {
              const editable = await resolveEditableNodeInSession(
                this.cdp,
                located.backendNodeId,
                dispatchSessionId,
              );
              if (editable.editable) {
                await this.cdp.send(
                  'DOM.focus',
                  { backendNodeId: editable.focusBackendNodeId },
                  dispatchSessionId,
                );
                focusedViaEditableGuard = true;
              }
            }
          } catch {
            // Fall through gracefully when DOM.getNodeForLocation or DOM.focus is unavailable.
          }
        }
      }

      if (!focusedViaEditableGuard) {
        const buttonsMask = button === 'left' ? 1 : button === 'right' ? 2 : 4;
        await this.cdp.send(
          'Input.dispatchMouseEvent',
          {
            type: 'mouseMoved',
            x: dispatchX,
            y: dispatchY,
            button: 'none',
            buttons: 0,
          },
          dispatchSessionId,
        );

        for (let i = 1; i <= clickCount; i += 1) {
          assertNotAborted(signal);
          await this.cdp.send(
            'Input.dispatchMouseEvent',
            {
              type: 'mousePressed',
              x: dispatchX,
              y: dispatchY,
              button,
              buttons: buttonsMask,
              clickCount: i,
            },
            dispatchSessionId,
          );
          await this.cdp.send(
            'Input.dispatchMouseEvent',
            {
              type: 'mouseReleased',
              x: dispatchX,
              y: dispatchY,
              button,
              buttons: 0,
              clickCount: i,
            },
            dispatchSessionId,
          );
        }
      }

      assertNotAborted(signal);
      await this.emitPointer(signal, {
        action: clickCount >= 2 ? 'dblclick' : 'click',
        x: input.x,
        y: input.y,
      });

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Hovers over an element resolved by compact ARIA ref (`@e1`, `@f1e4`).
   */
  public async hover(input: HoverInput): Promise<ActionDeltaWithOptionalSnapshot> {
    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
      this.assertGuardedAction({
        kind: 'hover',
        backendNodeId: entry.backendNodeId,
        ref: input.ref,
        isHumanControl: false,
      });

      await this.scrollIntoViewSafe(entry);
      const box = await this.getElementBox(entry);
      if (!box) {
        throw new BrowserEngineError(
          'ELEMENT_NOT_FOUND',
          `Could not resolve hoverable bounding box for ref "${input.ref}"`,
          { ref: input.ref, backendNodeId: entry.backendNodeId },
        );
      }

      const pointerBox = this.onPointer
        ? await this.toViewportElementBox(entry, box)
        : null;
      await this.cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mouseMoved', x: box.cx, y: box.cy, button: 'none', buttons: 0 },
        entry.cdpSessionId,
      );

      assertNotAborted(signal);
      if (pointerBox) {
        await this.emitPointer(signal, {
          action: 'hover',
          x: pointerBox.cx,
          y: pointerBox.cy,
          box: pointerBox,
        });
      }

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Moves the agent pointer to explicit CSS viewport coordinates `(x, y)`.
   */
  public async move(input: MoveInput): Promise<ActionDeltaWithOptionalSnapshot> {
    if (!Number.isFinite(input.x) || !Number.isFinite(input.y)) {
      throw new BrowserEngineError('INVALID_INPUT', 'move requires finite x and y coordinates');
    }

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      let dispatchSessionId: string | undefined;
      let dispatchX = input.x;
      let dispatchY = input.y;

      const oopifRegistry = this.snapshotEngine.getOopifRegistry();
      if (oopifRegistry.hasAttachedTargets()) {
        const viewport =
          (await this.resolveCurrentViewport()) ?? {
            width: Math.max(1280, Math.ceil(input.x) + 1),
            height: Math.max(800, Math.ceil(input.y) + 1),
          };
        const hit = await oopifRegistry.hitTestPoint(input.x, input.y, viewport, { fresh: false });
        dispatchSessionId = hit.cdpSessionId;
        dispatchX = hit.localX;
        dispatchY = hit.localY;
      }

      await this.cdp.send(
        'Input.dispatchMouseEvent',
        {
          type: 'mouseMoved',
          x: dispatchX,
          y: dispatchY,
          button: 'none',
          buttons: 0,
        },
        dispatchSessionId,
      );

      assertNotAborted(signal);
      await this.emitPointer(signal, {
        action: 'move',
        x: input.x,
        y: input.y,
      });

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Focuses and types text into an element resolved by compact ARIA ref.
   */
  public async type(input: TypeInput): Promise<ActionDeltaWithOptionalSnapshot> {
    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
      this.assertGuardedAction({
        kind: 'type',
        backendNodeId: entry.backendNodeId,
        ref: input.ref,
        clearing: Boolean(input.clear),
        isHumanControl: false,
      });
      await this.cdp.send(
        'DOM.focus',
        { backendNodeId: entry.backendNodeId },
        entry.cdpSessionId,
      );

      const pointerBox = this.onPointer
        ? await resolveElementViewportBox(this.cdp, this.snapshotEngine, entry)
        : null;

      if (input.clear) {
        // Select-all + Delete (OSR-safe on OOPIFs, never uses clipboard cut/copy).
        await clearFocusedInputOopifSafe(this.cdp, this.redactor, entry.cdpSessionId);
      }

      assertNotAborted(signal);
      if (input.text.length > 0) {
        await dispatchTextCdp(this.cdp, input.text, entry.cdpSessionId);
      }

      if (input.submit) {
        assertNotAborted(signal);
        await this.dispatchSingleKey('Enter', [], entry.cdpSessionId);
      }

      assertNotAborted(signal);
      if (pointerBox) {
        await this.emitPointer(signal, {
          action: input.clear ? 'fill' : 'type',
          x: pointerBox.cx,
          y: pointerBox.cy,
          box: pointerBox,
        });
      }

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Selects option value(s) in a `<select>` / combobox element.
   */
  public async select(input: SelectInput): Promise<ActionDeltaWithOptionalSnapshot> {
    if (input.values.length === 0) {
      throw new BrowserEngineError('INVALID_INPUT', 'select requires at least one value');
    }

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
      this.assertGuardedAction({
        kind: 'focus',
        backendNodeId: entry.backendNodeId,
        ref: input.ref,
        isHumanControl: false,
      });
      await this.cdp.send(
        'DOM.focus',
        { backendNodeId: entry.backendNodeId },
        entry.cdpSessionId,
      );

      const pointerBox = this.onPointer
        ? await resolveElementViewportBox(this.cdp, this.snapshotEngine, entry)
        : null;

      let selectedViaDom = false;
      if (!this.redactor.isSessionTainted()) {
        // Untainted session: select exact option values cleanly via DOM.resolveNode + callFunctionOn.
        const resolved = await this.cdp.send<{ object?: { objectId?: string } }>(
          'DOM.resolveNode',
          { backendNodeId: entry.backendNodeId },
          entry.cdpSessionId,
        );
        const objectId = resolved.object?.objectId;
        if (objectId) {
          await this.cdp.send(
            'Runtime.callFunctionOn',
            {
              objectId,
              functionDeclaration: `function(values) {
                const targetSet = new Set(values);
                if (this.options) {
                  for (const opt of Array.from(this.options)) {
                    opt.selected = targetSet.has(opt.value) || targetSet.has((opt.textContent || '').trim());
                  }
                } else {
                  this.value = values[0] ?? '';
                }
                this.dispatchEvent(new Event('input', { bubbles: true }));
                this.dispatchEvent(new Event('change', { bubbles: true }));
              }`,
              arguments: [{ value: input.values }],
              returnByValue: true,
            },
            entry.cdpSessionId,
          );
          selectedViaDom = true;
        }
      }

      if (!selectedViaDom) {
        // Tainted session fallback: zero JS execution — OSR-safe typeahead first value + Enter.
        const firstVal = input.values[0]!;
        await dispatchTextCdp(this.cdp, firstVal, entry.cdpSessionId);
        await this.dispatchSingleKey('Enter', [], entry.cdpSessionId);
      }

      assertNotAborted(signal);
      if (pointerBox) {
        await this.emitPointer(signal, {
          action: 'select',
          x: pointerBox.cx,
          y: pointerBox.cy,
          box: pointerBox,
        });
      }

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Dispatches a keyboard press, enforcing clipboard/save/print/view-source lockdown
   * via `RedactorGuard.assertActionAllowed` on tainted sessions.
   */
  public async press(input: PressInput): Promise<ActionDeltaWithOptionalSnapshot> {
    const classified = classifyGuardedShortcut(input.key, input.modifiers ?? []);

    // Enforce guarded shortcut policy BEFORE touching CDP!
    if (classified.guardedAction !== null) {
      this.assertGuardedAction({
        kind: classified.guardedAction,
        ref: input.ref,
        isHumanControl: false,
      });
    }

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      let targetSessionId: string | undefined;
      let targetBackendNodeId: number | undefined;
      if (input.ref) {
        const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
        targetSessionId = entry.cdpSessionId;
        targetBackendNodeId = entry.backendNodeId;
        this.assertGuardedAction({
          kind: 'press',
          backendNodeId: entry.backendNodeId,
          ref: input.ref,
          key: classified.key,
          modifiers: classified.modifiers,
          isHumanControl: false,
        });
        await this.cdp.send(
          'DOM.focus',
          { backendNodeId: entry.backendNodeId },
          targetSessionId,
        );
      }

      // Re-check inside lock with resolved backendNodeId to prevent TOCTOU races.
      if (classified.guardedAction !== null) {
        this.assertGuardedAction({
          kind: classified.guardedAction,
          backendNodeId: targetBackendNodeId,
          ref: input.ref,
          isHumanControl: false,
        });
      }

      await this.dispatchSingleKey(classified.key, classified.modifiers, targetSessionId);

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Scrolls the page or brings a referenced element into view.
   */
  public async scroll(input: ScrollInput): Promise<ActionDeltaWithOptionalSnapshot> {
    const amount = input.amount ?? 600;

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const knownViewport = this.getViewport?.();
      const hasKnownViewport =
        knownViewport !== undefined &&
        Number.isFinite(knownViewport.width) &&
        knownViewport.width > 0 &&
        Number.isFinite(knownViewport.height) &&
        knownViewport.height > 0;

      let wheelX = hasKnownViewport ? knownViewport.width / 2 : 100;
      let wheelY = hasKnownViewport ? knownViewport.height / 2 : 100;
      let pointerX = wheelX;
      let pointerY = wheelY;
      let pointerBox: ElementViewportBox | null = null;
      let targetSessionId: string | undefined;

      if (input.ref) {
        const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
        targetSessionId = entry.cdpSessionId;
        await this.scrollIntoViewSafe(entry);
        const box = await this.getElementBox(entry);
        if (box) {
          wheelX = box.cx;
          wheelY = box.cy;
          pointerBox = this.onPointer ? await this.toViewportElementBox(entry, box) : null;
          if (pointerBox) {
            pointerX = pointerBox.cx;
            pointerY = pointerBox.cy;
          }
        }
      }

      const direction = input.direction ?? (input.ref ? undefined : 'down');
      if (direction) {
        const deltaX = direction === 'right' ? amount : direction === 'left' ? -amount : 0;
        const deltaY = direction === 'down' ? amount : direction === 'up' ? -amount : 0;
        await this.cdp.send(
          'Input.dispatchMouseEvent',
          {
            type: 'mouseWheel',
            x: wheelX,
            y: wheelY,
            deltaX,
            deltaY,
          },
          targetSessionId,
        );
        this.snapshotEngine.getOopifRegistry().invalidateGeometryCache();
      }

      assertNotAborted(signal);
      if (this.onPointer && (direction !== undefined || pointerBox !== null)) {
        await this.emitPointer(signal, {
          action: 'scroll',
          x: pointerX,
          y: pointerY,
          box: pointerBox,
          viewport: hasKnownViewport ? knownViewport : null,
        });
      }

      return this.buildActionDelta(input.includeSnapshot === true);
    });
  }

  /**
   * Waits for time, text, URL, load state, or ref appearance (abortable on human takeover or pause).
   */
  public async wait(input: WaitInput): Promise<BrowserWaitResponse> {
    const timeoutMs = input.timeoutMs ?? 15_000;

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const startedAt = Date.now();
      let matched = false;
      const condition = input.condition;

      switch (condition.kind) {
        case 'time': {
          await abortableSleep(Math.min(condition.ms, timeoutMs), signal);
          matched = true;
          break;
        }

        case 'text': {
          const deadline = startedAt + timeoutMs;
          while (Date.now() <= deadline) {
            assertNotAborted(signal);
            const snap = await this.snapshotEngine.capture({ mode: 'full' });
            if (snap.yaml.includes(condition.text)) {
              matched = true;
              break;
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            await abortableSleep(Math.min(150, remaining), signal);
          }
          break;
        }

        case 'url': {
          const deadline = startedAt + timeoutMs;
          while (Date.now() <= deadline) {
            assertNotAborted(signal);
            const meta = await this.readPageMeta(this.lastUrl);
            if (matchUrlPattern(meta.url, condition.pattern)) {
              matched = true;
              break;
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            await abortableSleep(Math.min(150, remaining), signal);
          }
          break;
        }

        case 'load': {
          const eventName =
            condition.state === 'domcontentloaded'
              ? 'Page.domContentEventFired'
              : 'Page.loadEventFired';
          const waiter = this.createCdpEventWaiter(eventName, timeoutMs, signal);
          try {
            await waiter.promise;
            matched = true;
          } catch (err) {
            if (err instanceof BrowserEngineError && err.code === 'TIMEOUT') {
              matched = false;
            } else {
              throw err;
            }
          }
          break;
        }

        case 'ref': {
          const deadline = startedAt + timeoutMs;
          while (Date.now() <= deadline) {
            assertNotAborted(signal);
            try {
              this.snapshotEngine.resolveRef(condition.ref);
              matched = true;
              break;
            } catch {
              // Refresh snapshot and check again.
              await this.snapshotEngine.capture({ mode: 'interactive' });
              try {
                this.snapshotEngine.resolveRef(condition.ref);
                matched = true;
                break;
              } catch {
                const remaining = deadline - Date.now();
                if (remaining <= 0) break;
                await abortableSleep(Math.min(150, remaining), signal);
              }
            }
          }
          break;
        }
      }

      const meta = await this.readPageMeta(this.lastUrl, this.lastTitle);
      this.lastUrl = meta.url;
      this.lastTitle = meta.title;

      return {
        sessionId: this.sessionId,
        matched,
        elapsedMs: Math.max(0, Date.now() - startedAt),
        url: meta.url,
        title: meta.title,
        ariaEpoch: this.snapshotEngine.getEpoch(),
        controlEpoch: this.lock.getControlEpoch(),
      };
    });
  }

  /**
   * Captures a PNG screenshot, ALWAYS applying DPI-scaled opaque redaction masks from
   * `RedactorGuard.getRedactionRects`, and optionally compositing Set-of-Mark (`annotated: true`)
   * badges purely in Main Process AFTER redaction.
   */
  public async screenshot(input?: ScreenshotInput): Promise<BrowserScreenshotResponse> {
    const fullPage = input?.fullPage ?? false;
    const annotated = input?.annotated ?? false;

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const metrics = await this.safeGetLayoutMetrics();
      const layoutWidth = fullPage
        ? (metrics?.cssContentSize?.width ??
          metrics?.contentSize?.width ??
          metrics?.cssLayoutViewport?.clientWidth ??
          metrics?.layoutViewport?.clientWidth)
        : (metrics?.cssLayoutViewport?.clientWidth ??
          metrics?.layoutViewport?.clientWidth ??
          metrics?.cssVisualViewport?.clientWidth ??
          metrics?.visualViewport?.clientWidth);

      const layoutHeight = fullPage
        ? (metrics?.cssContentSize?.height ??
          metrics?.contentSize?.height ??
          metrics?.cssLayoutViewport?.clientHeight ??
          metrics?.layoutViewport?.clientHeight)
        : (metrics?.cssLayoutViewport?.clientHeight ??
          metrics?.layoutViewport?.clientHeight ??
          metrics?.cssVisualViewport?.clientHeight ??
          metrics?.visualViewport?.clientHeight);

      const rawPageX = fullPage
        ? (metrics?.cssVisualViewport?.pageX ??
          metrics?.cssLayoutViewport?.pageX ??
          metrics?.layoutViewport?.pageX ??
          0)
        : 0;
      const rawPageY = fullPage
        ? (metrics?.cssVisualViewport?.pageY ??
          metrics?.cssLayoutViewport?.pageY ??
          metrics?.layoutViewport?.pageY ??
          0)
        : 0;
      const scrollOffsetX = Number.isFinite(rawPageX) ? rawPageX : 0;
      const scrollOffsetY = Number.isFinite(rawPageY) ? rawPageY : 0;

      const captureResp = await this.cdp.send<{ data: string }>('Page.captureScreenshot', {
        format: 'png',
        captureBeyondViewport: fullPage,
      });

      assertNotAborted(signal);
      let pngBuffer: Buffer = Buffer.from(captureResp.data, 'base64');

      // Ensure nested OOPIF auto-attach has settled before resolving offsets for redaction masks and SoM boxes.
      await this.snapshotEngine.ensureIframeAutoAttach();
      const { oopifSessions, oopifOffsetBySession } = await this.buildOopifRedactionSessions();

      // 1. ALWAYS fetch and paint opaque DPI-scaled redaction masks FIRST.
      const rawRedactionRects =
        oopifSessions.length > 0
          ? await (this.redactor as RedactorGuardWithOopif).getRedactionRects(
              this.cdp,
              oopifSessions,
            )
          : await this.redactor.getRedactionRects(this.cdp);
      const redactionRects =
        scrollOffsetX !== 0 || scrollOffsetY !== 0
          ? rawRedactionRects.map((rect) => ({
              ...rect,
              x: rect.x + scrollOffsetX,
              y: rect.y + scrollOffsetY,
            }))
          : rawRedactionRects;
      if (redactionRects.length > 0) {
        pngBuffer = paintOpaqueMasks(pngBuffer, redactionRects, {
          layoutWidth,
          layoutHeight,
        });
      }

      // 2. Optionally composite Set-of-Mark badges in Main Process AFTER redaction masks.
      if (annotated) {
        let refs = this.snapshotEngine.getCurrentRefs();
        if (refs.length === 0) {
          await this.snapshotEngine.capture({ mode: 'interactive' });
          refs = this.snapshotEngine.getCurrentRefs();
        }
        const boxes: SomBox[] = [];
        for (const entry of refs) {
          assertNotAborted(signal);
          const box = await this.getElementBox(entry);
          if (box) {
            const iframeOffset = entry.cdpSessionId
              ? oopifOffsetBySession.get(entry.cdpSessionId)
              : undefined;
            boxes.push({
              ref: entry.ref,
              x: box.x + (iframeOffset?.offsetX ?? 0) + scrollOffsetX,
              y: box.y + (iframeOffset?.offsetY ?? 0) + scrollOffsetY,
              width: box.width,
              height: box.height,
              role: entry.role,
            });
          }
        }
        if (boxes.length > 0) {
          pngBuffer = paintSomBadges(pngBuffer, boxes, {
            layoutWidth,
            layoutHeight,
          });
        }
      }

      const { width, height } = readPngDimensions(pngBuffer);

      return {
        sessionId: this.sessionId,
        mimeType: 'image/png',
        dataBase64: pngBuffer.toString('base64'),
        width,
        height,
        annotated,
        redacted: redactionRects.length > 0 || this.redactor.isSessionTainted(),
        ariaEpoch: this.snapshotEngine.getEpoch(),
        controlEpoch: this.lock.getControlEpoch(),
      };
    });
  }

  /**
   * Evaluates JavaScript in the page.
   * HARD-BLOCKED permanently on any secret-tainted session via `RedactorGuard.assertEvaluateAllowed()`.
   */
  public async evaluate(input: EvaluateInput): Promise<BrowserEvaluateResponse> {
    // Strictly assert BEFORE locking or calling CDP.
    this.assertEvaluatePolicy();

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      // Re-assert inside the lock to eliminate any TOCTOU window.
      this.assertEvaluatePolicy();

      const resp = await this.cdp.send<{
        result?: { value?: unknown; description?: string; type?: string };
        exceptionDetails?: {
          text?: string;
          exception?: { description?: string };
        };
      }>('Runtime.evaluate', {
        expression: input.expression,
        awaitPromise: input.awaitPromise ?? true,
        returnByValue: true,
      });

      if (resp.exceptionDetails) {
        const rawErr =
          resp.exceptionDetails.exception?.description ??
          resp.exceptionDetails.text ??
          'Evaluation threw an exception';
        throw new BrowserEngineError('INTERNAL_ERROR', this.redactor.scrubText(rawErr));
      }

      const rawValue =
        resp.result?.value !== undefined ? resp.result.value : resp.result?.description;
      const scrubbed = scrubDeepValue(rawValue, this.redactor);

      return {
        sessionId: this.sessionId,
        value: scrubbed,
        truncated: false,
      };
    });
  }

  /**
   * Handles an open JavaScript dialog (`alert`, `confirm`, `prompt`, `beforeunload`),
   * returning scrubbed dialog text.
   */
  public async handleDialog(input: HandleDialogInput): Promise<BrowserHandleDialogResponse> {
    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const active = this.pendingDialog;
      await this.cdp.send('Page.handleJavaScriptDialog', {
        accept: input.accept,
        ...(input.promptText !== undefined ? { promptText: input.promptText } : {}),
      });

      this.pendingDialog = null;

      return {
        sessionId: this.sessionId,
        handled: true,
        dialogType: active?.type ?? null,
        message: active ? this.redactor.scrubText(active.message) : null,
        ariaEpoch: this.snapshotEngine.getEpoch(),
        controlEpoch: this.lock.getControlEpoch(),
      };
    });
  }

  /**
   * Sets files on an `<input type="file">` element after resolving symlinks via `fs.realpathSync`
   * and strictly blocking sensitive paths (`.fish`, `.fishtank`, `.config/fish`, `.kdbx`, `.ssh`, `%APPDATA%`, etc.).
   */
  public async uploadFile(input: UploadFileInput): Promise<BrowserUploadFileResponse> {
    if (input.filePaths.length === 0) {
      throw new BrowserEngineError('INVALID_INPUT', 'uploadFile requires at least one file path');
    }

    const canonicalPaths: string[] = [];
    for (const filePath of input.filePaths) {
      canonicalPaths.push(assertUploadPathAllowed(filePath, this.blockedUploadPatterns));
    }

    return this.lock.withExclusive(async (signal, controlEpoch) => {
      this.syncControlEpoch(controlEpoch);
      assertNotAborted(signal);

      const entry = this.snapshotEngine.resolveRef(input.ref, input.epoch);
      await this.cdp.send(
        'DOM.setFileInputFiles',
        {
          backendNodeId: entry.backendNodeId,
          files: canonicalPaths,
        },
        entry.cdpSessionId,
      );

      return {
        sessionId: this.sessionId,
        uploadedCount: canonicalPaths.length,
        fileNames: input.filePaths.map((p) => crossPlatformBasename(p)),
        ariaEpoch: this.snapshotEngine.getEpoch(),
        controlEpoch: this.lock.getControlEpoch(),
      };
    });
  }

  private assertEvaluatePolicy(): void {
    try {
      this.redactor.assertEvaluateAllowed();
    } catch (err) {
      if (err instanceof BrowserEngineError) {
        throw err;
      }
      throw new BrowserEngineError(
        'SECRET_TAINTED_BLOCKED',
        err instanceof Error
          ? this.redactor.scrubText(err.message)
          : 'browser_evaluate is permanently blocked on secret-tainted sessions',
      );
    }

    if (this.redactor.isSessionTainted()) {
      throw new BrowserEngineError(
        'SECRET_TAINTED_BLOCKED',
        'browser_evaluate is permanently blocked on secret-tainted sessions',
      );
    }
  }

  private assertGuardedAction(action: {
    kind: GuardedActionKind;
    backendNodeId?: number;
    ref?: string;
    isHumanControl?: boolean;
    clearing?: boolean;
    key?: string;
    modifiers?: readonly string[];
  }): void {
    try {
      this.redactor.assertActionAllowed(action);
    } catch (err) {
      if (err instanceof BrowserEngineError) {
        throw err;
      }
      throw new BrowserEngineError(
        'SECRET_TAINTED_BLOCKED',
        err instanceof Error
          ? this.redactor.scrubText(err.message)
          : `Action "${action.kind}" is blocked on secret-tainted sessions`,
        { action: action.kind },
      );
    }
  }

  private syncControlEpoch(controlEpoch: number): void {
    if (controlEpoch !== this.lastObservedControlEpoch) {
      this.lastObservedControlEpoch = controlEpoch;
      this.snapshotEngine.bumpEpoch();
    }
  }

  private currentState(): SessionState {
    if (this.lock.isHumanControl()) {
      return 'human_control';
    }
    if (this.lock.isPaused()) {
      return 'paused';
    }
    if (this.lock.isNonPreemptibleActive()) {
      return 'keeper_fill';
    }
    return this.state;
  }

  private recordConsoleError(level: 'error' | 'warning', rawText: string): void {
    const scrubbed = this.redactor.scrubText(rawText);
    this.consoleErrors.push({
      level,
      text: scrubbed,
      timestamp: new Date().toISOString(),
    });
    if (this.consoleErrors.length > this.maxConsoleErrors) {
      this.consoleErrors.splice(0, this.consoleErrors.length - this.maxConsoleErrors);
    }
  }

  private async dispatchSingleKey(
    key: string,
    modifiers: readonly KeyModifier[],
    cdpSessionId?: string,
  ): Promise<void> {
    await dispatchSingleKeyCdp(this.cdp, this.redactor, key, modifiers, cdpSessionId);
  }

  private async scrollIntoViewSafe(entry: AriaRefEntry): Promise<void> {
    try {
      await this.cdp.send(
        'DOM.scrollIntoViewIfNeeded',
        { backendNodeId: entry.backendNodeId },
        entry.cdpSessionId,
      );
    } catch {
      // Element may already be visible or transport may not implement scrollIntoViewIfNeeded.
    }
  }

  private async getElementBox(entry: AriaRefEntry): Promise<ElementViewportBox | null> {
    return getElementBoxViaCdp(this.cdp, entry.backendNodeId, entry.cdpSessionId);
  }

  private async toViewportElementBox(
    entry: Pick<AriaRefEntry, 'frameId' | 'cdpSessionId'>,
    localBox: ElementViewportBox,
  ): Promise<ElementViewportBox> {
    if (!entry.cdpSessionId) {
      return localBox;
    }
    const registryOffset = await this.snapshotEngine
      .getOopifRegistry()
      .resolveViewportOffset(entry.cdpSessionId, entry.frameId);
    if (registryOffset.found) {
      return {
        x: localBox.x + registryOffset.offsetX,
        y: localBox.y + registryOffset.offsetY,
        width: localBox.width,
        height: localBox.height,
        cx: localBox.cx + registryOffset.offsetX,
        cy: localBox.cy + registryOffset.offsetY,
      };
    }
    const fallbackTargetId = this.snapshotEngine
      .getAttachedIframeTargets()
      .find((t) => t.cdpSessionId === entry.cdpSessionId)?.targetId;
    const offset = await resolveIframeViewportOffset(this.cdp, entry.frameId, fallbackTargetId);
    return {
      x: localBox.x + offset.offsetX,
      y: localBox.y + offset.offsetY,
      width: localBox.width,
      height: localBox.height,
      cx: localBox.cx + offset.offsetX,
      cy: localBox.cy + offset.offsetY,
    };
  }

  private async resolveCurrentViewport(): Promise<{ width: number; height: number } | null> {
    if (this.getViewport) {
      const vp = this.getViewport();
      if (Number.isFinite(vp.width) && vp.width > 0 && Number.isFinite(vp.height) && vp.height > 0) {
        return vp;
      }
    }
    const metrics = await this.safeGetLayoutMetrics();
    const width =
      metrics?.cssLayoutViewport?.clientWidth ??
      metrics?.layoutViewport?.clientWidth ??
      metrics?.cssVisualViewport?.clientWidth ??
      metrics?.visualViewport?.clientWidth;
    const height =
      metrics?.cssLayoutViewport?.clientHeight ??
      metrics?.layoutViewport?.clientHeight ??
      metrics?.cssVisualViewport?.clientHeight ??
      metrics?.visualViewport?.clientHeight;
    if (
      typeof width === 'number' &&
      Number.isFinite(width) &&
      width > 0 &&
      typeof height === 'number' &&
      Number.isFinite(height) &&
      height > 0
    ) {
      return { width, height };
    }
    return null;
  }

  private async emitPointer(
    signal: AbortSignal,
    params: {
      action: AgentPointerAction;
      x: number;
      y: number;
      box?: AgentPointerBox | null;
      viewport?: { width: number; height: number } | null;
    },
  ): Promise<void> {
    if (!this.onPointer) {
      return;
    }
    if (signal.aborted || this.lock.isHumanControl() || this.lock.isPaused()) {
      return;
    }
    const viewport = params.viewport ?? (await this.resolveCurrentViewport());
    if (!viewport) {
      return;
    }
    if (signal.aborted || this.lock.isHumanControl() || this.lock.isPaused()) {
      return;
    }
    const payload = normalizeAgentPointer({
      sessionId: this.sessionId,
      tabId: this.tabId,
      action: params.action,
      x: params.x,
      y: params.y,
      viewportWidth: viewport.width,
      viewportHeight: viewport.height,
      box: params.box
        ? {
            x: params.box.x,
            y: params.box.y,
            width: params.box.width,
            height: params.box.height,
          }
        : undefined,
      ts: this.now(),
    });
    if (!payload) {
      return;
    }
    try {
      this.onPointer(payload);
    } catch {
      // Telemetry failures must never disrupt browser automation.
    }
  }

  private async buildOopifRedactionSessions(): Promise<{
    oopifSessions: OopifRedactionSessionArg[];
    oopifOffsetBySession: Map<string, { offsetX: number; offsetY: number }>;
    unverifiedFrameIds: Set<string>;
    unverifiedSessionByFrameId: Map<string, string>;
  }> {
    const registry = this.snapshotEngine.getOopifRegistry();
    const attachedIframes = registry.getAttachedTargets();
    const oopifSessions: OopifRedactionSessionArg[] = [];
    const oopifOffsetBySession = new Map<string, { offsetX: number; offsetY: number }>();
    const unverifiedFrameIds = new Set<string>();
    const unverifiedSessionByFrameId = new Map<string, string>();
    if (attachedIframes.length === 0) {
      return {
        oopifSessions,
        oopifOffsetBySession,
        unverifiedFrameIds,
        unverifiedSessionByFrameId,
      };
    }

    const frameIdByCdpSession = new Map<string, string>();
    for (const ref of this.snapshotEngine.getCurrentRefs()) {
      if (ref.cdpSessionId && ref.frameId && !frameIdByCdpSession.has(ref.cdpSessionId)) {
        frameIdByCdpSession.set(ref.cdpSessionId, ref.frameId);
      }
    }

    let childFrames: Array<{ id: string; url?: string }> | null = null;
    const ensureChildFrames = async (): Promise<Array<{ id: string; url?: string }>> => {
      if (childFrames !== null) {
        return childFrames;
      }
      const collected: Array<{ id: string; url?: string }> = [];
      try {
        const treeResp = await this.cdp.send<{
          frameTree?: {
            frame?: { id?: string; url?: string };
            childFrames?: Array<unknown>;
          };
        }>('Page.getFrameTree', {});
        const walk = (node: unknown, isRoot: boolean): void => {
          if (!node || typeof node !== 'object') return;
          const rec = node as {
            frame?: { id?: string; url?: string };
            childFrames?: Array<unknown>;
          };
          if (!isRoot && typeof rec.frame?.id === 'string' && rec.frame.id.length > 0) {
            collected.push({
              id: rec.frame.id,
              ...(typeof rec.frame.url === 'string' ? { url: rec.frame.url } : {}),
            });
          }
          if (Array.isArray(rec.childFrames)) {
            for (const child of rec.childFrames) {
              walk(child, false);
            }
          }
        };
        walk(treeResp?.frameTree, true);
      } catch {
        // Best-effort when Page.getFrameTree is unavailable in minimal mocks.
      }
      childFrames = collected;
      return childFrames;
    };

    for (const iframeTarget of attachedIframes) {
      let resolvedFrameId = frameIdByCdpSession.get(iframeTarget.cdpSessionId);
      if (!resolvedFrameId && iframeTarget.parentCdpSessionId === undefined) {
        const frames = await ensureChildFrames();
        const exactMatch = frames.find((f) => f.id === iframeTarget.targetId);
        const urlMatch =
          exactMatch ??
          (iframeTarget.url && iframeTarget.url !== 'about:blank'
            ? frames.find((f) => f.url === iframeTarget.url)
            : undefined);
        resolvedFrameId = urlMatch?.id ?? iframeTarget.targetId;
      }
      if (!resolvedFrameId) {
        resolvedFrameId = iframeTarget.targetId;
      }

      const resolvedOffset = await registry.resolveViewportOffset(
        iframeTarget.cdpSessionId,
        resolvedFrameId,
      );

      if (resolvedOffset.found) {
        oopifOffsetBySession.set(iframeTarget.cdpSessionId, {
          offsetX: resolvedOffset.offsetX,
          offsetY: resolvedOffset.offsetY,
        });
        oopifSessions.push({
          cdpSessionId: iframeTarget.cdpSessionId,
          frameId: resolvedFrameId,
          ...(iframeTarget.parentCdpSessionId !== undefined
            ? { parentCdpSessionId: iframeTarget.parentCdpSessionId }
            : {}),
          offsetX: resolvedOffset.offsetX,
          offsetY: resolvedOffset.offsetY,
        });
      } else {
        // Leave offsetX/offsetY undefined so SessionRedactorGuard can still fall back to record.frameId,
        // and mark both IDs unverified so assertCoordinateClickNotTainted fails closed.
        unverifiedFrameIds.add(resolvedFrameId);
        unverifiedFrameIds.add(iframeTarget.targetId);
        unverifiedSessionByFrameId.set(resolvedFrameId, iframeTarget.cdpSessionId);
        unverifiedSessionByFrameId.set(iframeTarget.targetId, iframeTarget.cdpSessionId);
        oopifSessions.push({
          cdpSessionId: iframeTarget.cdpSessionId,
          frameId: resolvedFrameId,
          ...(iframeTarget.parentCdpSessionId !== undefined
            ? { parentCdpSessionId: iframeTarget.parentCdpSessionId }
            : {}),
        });
      }
    }

    return {
      oopifSessions,
      oopifOffsetBySession,
      unverifiedFrameIds,
      unverifiedSessionByFrameId,
    };
  }

  private async assertCoordinateClickNotTainted(
    x: number,
    y: number,
    signal: AbortSignal,
  ): Promise<void> {
    // 1. Ensure nested OOPIF auto-attach has settled and run getRedactionRects FIRST
    //    (including verified cumulative OOPIF offsets) so dynamically discovered replacement
    //    nodes are registered in taintedNodeIds before DOM.getNodeForLocation hit-testing below.
    let redactionRects: Array<{
      x: number;
      y: number;
      width: number;
      height: number;
      frameId?: string;
    }>;
    let unverifiedFrameIds: Set<string>;
    let unverifiedSessionByFrameId: Map<string, string>;
    const registry = this.snapshotEngine.getOopifRegistry();
    try {
      await this.snapshotEngine.ensureIframeAutoAttach();
      const built = await this.buildOopifRedactionSessions();
      unverifiedFrameIds = built.unverifiedFrameIds;
      unverifiedSessionByFrameId = built.unverifiedSessionByFrameId;
      redactionRects =
        built.oopifSessions.length > 0
          ? await (this.redactor as RedactorGuardWithOopif).getRedactionRects(
              this.cdp,
              built.oopifSessions,
            )
          : await this.redactor.getRedactionRects(this.cdp);
    } catch (err) {
      if (err instanceof BrowserEngineError) {
        throw err;
      }
      throw new BrowserEngineError(
        'SECRET_TAINTED_BLOCKED',
        'Coordinate click blocked fail-closed because secret-tainted redaction bounds could not be verified',
      );
    }

    for (const rect of redactionRects) {
      if (
        x >= rect.x &&
        x <= rect.x + rect.width &&
        y >= rect.y &&
        y <= rect.y + rect.height
      ) {
        throw new BrowserEngineError(
          'SECRET_TAINTED_BLOCKED',
          'Coordinate click inside a secret-tainted or masked input region is blocked',
          { action: 'click' },
        );
      }
      if (rect.frameId && unverifiedFrameIds.has(rect.frameId)) {
        // Fail closed when an OOPIF redaction rect exists whose cumulative ancestor offset could not be verified.
        const matchingSessionId = unverifiedSessionByFrameId.get(rect.frameId);
        const verified = matchingSessionId
          ? await registry.resolveViewportOffset(matchingSessionId, rect.frameId)
          : await resolveFrameOwnerOffsetOnce(this.cdp, rect.frameId);
        if (!verified.found) {
          throw new BrowserEngineError(
            'SECRET_TAINTED_BLOCKED',
            'Coordinate click blocked fail-closed because tainted OOPIF frame offset could not be verified',
            { action: 'click' },
          );
        }
      }
    }

    assertNotAborted(signal);

    // 2. Defense-in-depth DOM.getNodeForLocation check in document coordinates (with pageX/pageY).
    try {
      let targetSessionId: string | undefined;
      let localX = x;
      let localY = y;
      if (registry.hasAttachedTargets()) {
        const viewport =
          (await this.resolveCurrentViewport()) ?? {
            width: Math.max(1280, Math.ceil(x) + 1),
            height: Math.max(800, Math.ceil(y) + 1),
          };
        const hit = await registry.hitTestPoint(x, y, viewport, { fresh: true });
        targetSessionId = hit.cdpSessionId;
        localX = hit.localX;
        localY = hit.localY;
      }
      const { pageX, pageY } = await readSessionScrollOffset(this.cdp, targetSessionId);
      const hit = await queryNodeForLocationSafe(
        this.cdp,
        {
          x: Math.round(localX + pageX),
          y: Math.round(localY + pageY),
          includeUserAgentShadowDOM: false,
        },
        targetSessionId,
      );
      if (typeof hit?.backendNodeId === 'number' && hit.backendNodeId > 0) {
        this.assertGuardedAction({
          kind: 'click',
          backendNodeId: hit.backendNodeId,
          isHumanControl: false,
        });
      }
    } catch (err) {
      if (err instanceof BrowserEngineError) {
        throw err;
      }
      // Best-effort when DOM.getNodeForLocation is unsupported in minimal mocks; redaction rect check above is authoritative.
    }
  }

  private async safeGetLayoutMetrics(): Promise<CdpLayoutMetricsResponse | undefined> {
    try {
      return await this.cdp.send<CdpLayoutMetricsResponse>('Page.getLayoutMetrics', {});
    } catch {
      return undefined;
    }
  }

  private async safeGetIframeOffset(frameId: string): Promise<{ offsetX: number; offsetY: number }> {
    return resolveIframeViewportOffset(this.cdp, frameId);
  }

  private async readPageMeta(
    fallbackUrl: string,
    fallbackTitle = '',
  ): Promise<{ url: string; title: string }> {
    try {
      const hist = await this.cdp.send<CdpNavigationHistoryResponse>(
        'Page.getNavigationHistory',
        {},
      );
      const idx = hist.currentIndex ?? -1;
      const entry =
        idx >= 0 && hist.entries && idx < hist.entries.length
          ? hist.entries[idx]
          : hist.entries?.[hist.entries.length - 1];
      const rawUrl = entry?.url ?? fallbackUrl;
      const rawTitle = entry?.title ?? fallbackTitle;
      return {
        url: this.redactor.scrubText(rawUrl),
        title: this.redactor.scrubText(rawTitle),
      };
    } catch {
      return {
        url: this.redactor.scrubText(fallbackUrl),
        title: this.redactor.scrubText(fallbackTitle),
      };
    }
  }

  private async buildActionDelta(
    includeSnapshot: boolean,
  ): Promise<ActionDeltaWithOptionalSnapshot> {
    const prevUrl = this.lastUrl;
    const prevTitle = this.lastTitle;
    const { url, title } = await this.readPageMeta(prevUrl, prevTitle);

    const urlChanged = url !== prevUrl;
    const titleChanged = title !== prevTitle;
    this.lastUrl = url;
    this.lastTitle = title;

    if (urlChanged) {
      this.snapshotEngine.bumpEpoch();
    }

    let snapshot: AriaSnapshotResult | undefined;
    if (includeSnapshot) {
      snapshot = await this.snapshotEngine.capture({ mode: 'interactive' });
    }

    const delta: ActionDeltaWithOptionalSnapshot = {
      sessionId: this.sessionId,
      url,
      title,
      state: this.currentState(),
      ariaEpoch: this.snapshotEngine.getEpoch(),
      controlEpoch: this.lock.getControlEpoch(),
      urlChanged,
      titleChanged,
      dialogOpen: this.pendingDialog !== null,
      secretTainted: this.redactor.isSessionTainted(),
    };

    if (snapshot) {
      delta.snapshot = snapshot;
    }

    return delta;
  }

  private createCdpEventWaiter(
    eventName: string,
    timeoutMs: number,
    signal: AbortSignal,
  ): { promise: Promise<void>; cancel: () => void } {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let handler: CdpEventHandler | undefined;
    let onAbort: (() => void) | undefined;

    const cleanup = (): void => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (handler) {
        this.cdp.off(eventName, handler);
        handler = undefined;
      }
      if (onAbort) {
        signal.removeEventListener('abort', onAbort);
        onAbort = undefined;
      }
    };

    const promise = new Promise<void>((resolve, reject) => {
      if (signal.aborted) {
        settled = true;
        reject(
          signal.reason instanceof Error
            ? signal.reason
            : new SessionLockError('human_control_active', 'Operation aborted'),
        );
        return;
      }

      handler = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve();
      };

      onAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(
          signal.reason instanceof Error
            ? signal.reason
            : new SessionLockError('human_control_active', 'Operation aborted'),
        );
      };

      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(
          new BrowserEngineError(
            'TIMEOUT',
            `Timed out after ${timeoutMs}ms waiting for ${eventName}`,
            { eventName, timeoutMs },
          ),
        );
      }, timeoutMs);

      this.cdp.on(eventName, handler);
      signal.addEventListener('abort', onAbort, { once: true });
    });

    const cancel = (): void => {
      if (!settled) {
        settled = true;
        cleanup();
      }
    };

    return { promise, cancel };
  }
}
