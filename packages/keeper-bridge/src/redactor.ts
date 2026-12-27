import crypto from 'node:crypto';
import { PNG } from 'pngjs';
import type {
  CdpSessionTransport,
  GuardedAction,
  GuardedActionKind,
  RedactionRect,
  RedactorGuard,
  SecretField,
} from '@fish/protocol';

export const REDACTED_PLACEHOLDER = '[REDACTED:keeper]';
export const MIN_SCRUB_SECRET_BYTES = 6;
export const DEFAULT_MASK_MARGIN_CSS_PX = 4;
export const FISH_MASKED_ATTRIBUTE = 'data-fish-masked';
export const FISH_MASKED_ATTRIBUTE_VALUE = '1';

export type TaintedSessionErrorCode =
  | 'TAINTED_SESSION_EVALUATE_BLOCKED'
  | 'TAINTED_SESSION_ACTION_BLOCKED';

export class TaintedSessionError extends Error {
  public readonly code: TaintedSessionErrorCode;
  public readonly toolErrorCode = 'secret_tainted_blocked' as const;
  public readonly action?: string;
  public readonly backendNodeId?: number;

  constructor(
    code: TaintedSessionErrorCode,
    message: string,
    details?: { action?: string; backendNodeId?: number },
  ) {
    super(message);
    this.name = 'TaintedSessionError';
    this.code = code;
    this.action = details?.action;
    this.backendNodeId = details?.backendNodeId;
  }
}

export interface ExtendedGuardedAction extends GuardedAction {
  key?: string;
  modifiers?: readonly string[];
  clearing?: boolean;
}

export interface TaintedNodeRecord {
  backendNodeId: number;
  frameId?: string;
  cdpSessionId?: string;
}

export interface OopifRedactionSession {
  cdpSessionId: string;
  frameId?: string;
  parentCdpSessionId?: string;
  offsetX?: number;
  offsetY?: number;
}

export interface PngRedactionOptions {
  viewportWidth: number;
  viewportHeight: number;
  marginCssPx?: number;
  fillRgba?: readonly [number, number, number, number];
}

interface CdpAXProperty {
  name?: string;
  value?: { type?: string; value?: unknown };
}

interface CdpAXNode {
  nodeId?: string;
  backendDOMNodeId?: number;
  role?: { type?: string; value?: unknown };
  name?: { type?: string; value?: unknown };
  value?: { type?: string; value?: unknown };
  description?: { type?: string; value?: unknown };
  properties?: CdpAXProperty[];
  frameId?: string;
}

interface CdpFullAXTreeResult {
  nodes?: CdpAXNode[];
}

interface CdpContentQuadsResult {
  quads?: number[][];
}

interface CdpBoxModelResult {
  model?: {
    border?: number[];
    content?: number[];
  };
}

interface CdpDomNode {
  nodeId?: number;
  backendNodeId?: number;
  nodeType?: number;
  nodeName?: string;
  localName?: string;
  attributes?: string[];
  frameId?: string;
  children?: CdpDomNode[];
  shadowRoots?: CdpDomNode[];
  contentDocument?: CdpDomNode;
}

interface CdpGetDocumentResult {
  root?: CdpDomNode;
}

interface CdpGetFrameOwnerResult {
  backendNodeId?: number;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function strictRfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function lowercasePercentEscapes(encoded: string): string {
  return encoded.replace(/%[0-9A-F]{2}/g, (match) => match.toLowerCase());
}

function addBase64UrlPadding(b64url: string): string {
  const remainder = b64url.length % 4;
  if (remainder === 0) {
    return b64url;
  }
  return b64url + '='.repeat(4 - remainder);
}

function generateTextVariants(rawStr: string, rawBuf: Buffer, out: Set<string>): void {
  if (rawBuf.byteLength < MIN_SCRUB_SECRET_BYTES) {
    return;
  }

  const add = (candidate: string): void => {
    if (candidate.length >= MIN_SCRUB_SECRET_BYTES) {
      out.add(candidate);
    }
  };

  // 1. Exact raw
  add(rawStr);

  // 2. URL-encoded variants (standard + RFC 3986, uppercase + lowercase hex, %20 and +)
  const urlStdUpper = encodeURIComponent(rawStr);
  const urlStdLower = lowercasePercentEscapes(urlStdUpper);
  const urlStrictUpper = strictRfc3986Encode(rawStr);
  const urlStrictLower = lowercasePercentEscapes(urlStrictUpper);

  add(urlStdUpper);
  add(urlStdLower);
  add(urlStrictUpper);
  add(urlStrictLower);

  add(urlStdUpper.replace(/%20/g, '+'));
  add(urlStdLower.replace(/%20/g, '+'));
  add(urlStrictUpper.replace(/%20/g, '+'));
  add(urlStrictLower.replace(/%20/g, '+'));

  // 3. Base64 & Base64URL (padded and unpadded)
  const b64 = rawBuf.toString('base64');
  const b64Unpadded = b64.replace(/=+$/, '');
  const b64Url = rawBuf.toString('base64url');
  const b64UrlPadded = addBase64UrlPadding(b64Url);

  add(b64);
  add(b64Unpadded);
  add(b64Url);
  add(b64UrlPadded);

  // 4. JSON-escaped
  const jsonEscaped = JSON.stringify(rawStr).slice(1, -1);
  add(jsonEscaped);
  if (jsonEscaped.includes('/')) {
    add(jsonEscaped.replace(/\//g, '\\/'));
  }

  // 5. Hex (lowercase & uppercase)
  const hexLower = rawBuf.toString('hex');
  add(hexLower);
  add(hexLower.toUpperCase());
}

/**
 * Multi-variant secret pattern matcher with explicit zeroization of retained byte buffers.
 *
 * - Never registers `username` field values.
 * - Enforces `>= 6` UTF-8 bytes for multi-variant text scrubbing (prevents short PIN / `admin`
 *   false-positive UI corruption).
 * - Matches SHA-256 (64-hex) and MD5 (32-hex) digests on exact hex boundaries to catch
 *   client-side-hashed logins (e.g. embedded router web UIs).
 */
export class SecretRedactor {
  private readonly retainedBuffers: Buffer[] = [];
  private readonly registeredFields: SecretField[] = [];
  private readonly literalVariants = new Set<string>();
  private readonly digestVariants = new Set<string>();

  private literalRegex: RegExp | null = null;
  private digestRegex: RegExp | null = null;
  private dirty = false;

  public registerSecret(secretBytes: Uint8Array, field: SecretField): void {
    if (field === 'username' || secretBytes.byteLength === 0) {
      return;
    }

    const copy = Buffer.from(secretBytes);
    this.retainedBuffers.push(copy);
    this.registeredFields.push(field);

    const rawStr = copy.toString('utf8');
    const trimmedStr = rawStr.trim();

    // Always register exact 64-hex SHA-256 and 32-hex MD5 digests (hex-boundary matched, zero UI false positives)
    this.addDigests(copy);
    if (trimmedStr.length > 0 && trimmedStr !== rawStr) {
      const trimmedBuf = Buffer.from(trimmedStr, 'utf8');
      try {
        this.addDigests(trimmedBuf);
        if (trimmedBuf.byteLength >= MIN_SCRUB_SECRET_BYTES) {
          generateTextVariants(trimmedStr, trimmedBuf, this.literalVariants);
        }
      } finally {
        trimmedBuf.fill(0);
      }
    }

    // Multi-variant text scrubbing strictly requires >= 6 UTF-8 bytes
    if (copy.byteLength >= MIN_SCRUB_SECRET_BYTES) {
      generateTextVariants(rawStr, copy, this.literalVariants);
    }

    this.dirty = true;
  }

  public scrubText(text: string): string {
    if (text.length === 0) {
      return text;
    }
    this.ensureCompiled();
    if (!this.digestRegex && !this.literalRegex) {
      return text;
    }

    let result = text;
    if (this.digestRegex) {
      result = result.replace(this.digestRegex, REDACTED_PLACEHOLDER);
    }
    if (this.literalRegex) {
      result = result.replace(this.literalRegex, REDACTED_PLACEHOLDER);
    }
    return result;
  }

  public containsSecret(text: string): boolean {
    if (text.length === 0) {
      return false;
    }
    this.ensureCompiled();
    if (this.digestRegex) {
      this.digestRegex.lastIndex = 0;
      if (this.digestRegex.test(text)) {
        return true;
      }
    }
    if (this.literalRegex) {
      this.literalRegex.lastIndex = 0;
      if (this.literalRegex.test(text)) {
        return true;
      }
    }
    return false;
  }

  public getRegisteredCount(): number {
    return this.retainedBuffers.length;
  }

  public cloneForChild(): SecretRedactor {
    const child = new SecretRedactor();
    for (let i = 0; i < this.retainedBuffers.length; i += 1) {
      const buf = this.retainedBuffers[i];
      const field = this.registeredFields[i];
      if (buf && field) {
        child.registerSecret(buf, field);
      }
    }
    for (const variant of this.literalVariants) {
      child.literalVariants.add(variant);
    }
    for (const digest of this.digestVariants) {
      child.digestVariants.add(digest);
    }
    if (child.literalVariants.size > 0 || child.digestVariants.size > 0) {
      child.dirty = true;
    }
    return child;
  }

  public zeroize(): void {
    for (const buf of this.retainedBuffers) {
      buf.fill(0);
    }
    this.retainedBuffers.length = 0;
    this.registeredFields.length = 0;
    this.literalVariants.clear();
    this.digestVariants.clear();
    this.literalRegex = null;
    this.digestRegex = null;
    this.dirty = false;
  }

  public toJSON(): Record<string, unknown> {
    return {
      registeredCount: this.retainedBuffers.length,
    };
  }

  public [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `SecretRedactor(registeredCount=${this.retainedBuffers.length})`;
  }

  private addDigests(buf: Buffer): void {
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const md5 = crypto.createHash('md5').update(buf).digest('hex');
    this.digestVariants.add(sha256);
    this.digestVariants.add(md5);
  }

  private ensureCompiled(): void {
    if (!this.dirty) {
      return;
    }

    if (this.literalVariants.size > 0) {
      const sorted = Array.from(this.literalVariants).sort((a, b) => b.length - a.length);
      this.literalRegex = new RegExp(sorted.map(escapeRegExp).join('|'), 'g');
    } else {
      this.literalRegex = null;
    }

    if (this.digestVariants.size > 0) {
      // Longest first (64-hex SHA-256 before 32-hex MD5), strict hex-character boundaries
      const sortedDigests = Array.from(this.digestVariants).sort((a, b) => b.length - a.length);
      this.digestRegex = new RegExp(
        `(?<![0-9a-fA-F])(?:${sortedDigests.join('|')})(?![0-9a-fA-F])`,
        'gi',
      );
    } else {
      this.digestRegex = null;
    }

    this.dirty = false;
  }
}

const ALWAYS_BLOCKED_TAINTED_ACTIONS = new Set<string>([
  'clipboard_copy',
  'clipboard_cut',
  'clipboard_paste',
  'save_page',
  'print',
  'view_source',
  'context_menu',
  'drag_from_tainted',
]);

const TAINTED_NODE_TARGETED_ACTIONS = new Set<string>([
  'type',
  'browser_type',
  'focus',
  'click',
  'browser_click',
  'input',
  'insert_text',
  'press',
  'browser_press',
  'key_press',
  'drag',
]);

function normalizeModifier(mod: string): string {
  const lower = mod.trim().toLowerCase();
  if (lower === 'ctrl' || lower === 'control') {
    return 'control';
  }
  if (lower === 'meta' || lower === 'cmd' || lower === 'command' || lower === 'super') {
    return 'meta';
  }
  if (lower === 'shift') {
    return 'shift';
  }
  if (lower === 'alt' || lower === 'option') {
    return 'alt';
  }
  return lower;
}

function normalizeKey(key: string): string {
  const lower = key.trim().toLowerCase();
  if (lower === 'del') {
    return 'delete';
  }
  if (lower === 'ins') {
    return 'insert';
  }
  return lower;
}

function parseShortcutString(raw: string): { modifiers: Set<string>; key: string } | null {
  if (!raw.includes('+')) {
    return null;
  }
  const parts = raw
    .split('+')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length < 2) {
    return null;
  }
  const keyPart = parts[parts.length - 1];
  if (!keyPart) {
    return null;
  }
  const modifiers = new Set<string>();
  for (let i = 0; i < parts.length - 1; i += 1) {
    const part = parts[i];
    if (part) {
      modifiers.add(normalizeModifier(part));
    }
  }
  return { modifiers, key: normalizeKey(keyPart) };
}

function isBlockedTaintedKeyCombo(modifiers: Set<string>, key: string): boolean {
  const hasControl = modifiers.has('control');
  const hasMeta = modifiers.has('meta');
  const hasShift = modifiers.has('shift');

  // Ctrl+C / Ctrl+X / Ctrl+V / Ctrl+S / Ctrl+P / Ctrl+U / Ctrl+Insert
  if (
    hasControl &&
    (key === 'c' ||
      key === 'x' ||
      key === 'v' ||
      key === 's' ||
      key === 'p' ||
      key === 'u' ||
      key === 'insert')
  ) {
    return true;
  }

  // Meta+C / Meta+X / Meta+V / Meta+S / Meta+P / Meta+U
  if (
    hasMeta &&
    (key === 'c' ||
      key === 'x' ||
      key === 'v' ||
      key === 's' ||
      key === 'p' ||
      key === 'u')
  ) {
    return true;
  }

  // Shift+Delete / Shift+Insert
  if (hasShift && (key === 'delete' || key === 'insert')) {
    return true;
  }

  return false;
}

function quadToRect(
  quad: readonly number[],
  backendNodeId?: number,
  frameId?: string,
): RedactionRect | null {
  if (quad.length < 8) {
    return null;
  }
  const x0 = quad[0]!;
  const y0 = quad[1]!;
  const x1 = quad[2]!;
  const y1 = quad[3]!;
  const x2 = quad[4]!;
  const y2 = quad[5]!;
  const x3 = quad[6]!;
  const y3 = quad[7]!;

  const minX = Math.min(x0, x1, x2, x3);
  const maxX = Math.max(x0, x1, x2, x3);
  const minY = Math.min(y0, y1, y2, y3);
  const maxY = Math.max(y0, y1, y2, y3);
  const width = maxX - minX;
  const height = maxY - minY;

  if (!Number.isFinite(minX) || !Number.isFinite(minY) || width <= 0 || height <= 0) {
    return null;
  }

  const rect: RedactionRect = { x: minX, y: minY, width, height };
  if (backendNodeId !== undefined) {
    rect.backendNodeId = backendNodeId;
  }
  if (frameId !== undefined) {
    rect.frameId = frameId;
  }
  return rect;
}

function getDomAttribute(attributes: readonly string[] | undefined, name: string): string | null {
  if (!attributes) {
    return null;
  }
  const lower = name.toLowerCase();
  for (let i = 0; i + 1 < attributes.length; i += 2) {
    if (attributes[i]?.toLowerCase() === lower) {
      return attributes[i + 1] ?? '';
    }
  }
  return null;
}

/**
 * Walks the browser-process DOM tree collecting both `<input type="password">`
 * and any element marked with `[data-fish-masked="1"]` (including ID-less TOTP / custom inputs).
 */
function collectSensitiveDomBackendIds(
  node: CdpDomNode | undefined,
  out: Map<number, string | undefined>,
  inheritedFrameId?: string,
): void {
  if (!node) {
    return;
  }
  const currentFrameId = node.frameId ?? inheritedFrameId;
  const tag = (node.localName ?? node.nodeName ?? '').toLowerCase();
  if (typeof node.backendNodeId === 'number') {
    const isPasswordInput =
      tag === 'input' &&
      getDomAttribute(node.attributes, 'type')?.trim().toLowerCase() === 'password';
    const isFishMasked =
      getDomAttribute(node.attributes, FISH_MASKED_ATTRIBUTE)?.trim() ===
      FISH_MASKED_ATTRIBUTE_VALUE;
    if (isPasswordInput || isFishMasked) {
      out.set(node.backendNodeId, currentFrameId);
    }
  }
  if (node.children) {
    for (const child of node.children) {
      collectSensitiveDomBackendIds(child, out, currentFrameId);
    }
  }
  if (node.shadowRoots) {
    for (const root of node.shadowRoots) {
      collectSensitiveDomBackendIds(root, out, currentFrameId);
    }
  }
  if (node.contentDocument) {
    collectSensitiveDomBackendIds(node.contentDocument, out, currentFrameId);
  }
}

function isAxPasswordNode(axNode: CdpAXNode): boolean {
  const roleVal = typeof axNode.role?.value === 'string' ? axNode.role.value.toLowerCase() : '';
  if (roleVal === 'password' || roleVal === 'passwordtext') {
    return true;
  }
  if (axNode.properties) {
    for (const prop of axNode.properties) {
      const propName = prop.name?.toLowerCase();
      const propVal = prop.value?.value;
      if (propName === 'secret' && propVal === true) {
        return true;
      }
      if (
        (propName === 'type' || propName === 'inputtype') &&
        typeof propVal === 'string' &&
        propVal.toLowerCase() === 'password'
      ) {
        return true;
      }
    }
  }
  return false;
}

function axNodeContainsSecret(axNode: CdpAXNode, redactor: SecretRedactor): boolean {
  const candidates: unknown[] = [
    axNode.value?.value,
    axNode.name?.value,
    axNode.description?.value,
  ];
  if (axNode.properties) {
    for (const prop of axNode.properties) {
      candidates.push(prop.value?.value);
    }
  }
  for (const val of candidates) {
    if (typeof val === 'string' && val.length > 0 && redactor.containsSecret(val)) {
      return true;
    }
  }
  return false;
}

/**
 * Session-scoped permanent zero-leak redaction & taint guard implementing `@fish/protocol`'s `RedactorGuard`.
 */
export class SessionRedactorGuard implements RedactorGuard {
  private readonly taintState: { tainted: boolean };
  private readonly redactor: SecretRedactor;
  private readonly ownsRedactor: boolean;
  private readonly taintedNodeIds = new Set<number>();
  private readonly taintedNodes = new Map<string, TaintedNodeRecord>();

  constructor(
    initialRedactor?: SecretRedactor,
    initialTainted: boolean | { tainted: boolean } = false,
    ownsRedactor = true,
  ) {
    this.redactor = initialRedactor ?? new SecretRedactor();
    this.taintState =
      typeof initialTainted === 'boolean' ? { tainted: initialTainted } : initialTainted;
    this.ownsRedactor = ownsRedactor;
  }

  public isSessionTainted(): boolean {
    return this.taintState.tainted;
  }

  /**
   * Permanently marks this session as secret-tainted.
   * NEVER cleared on input unmount, hash navigation (`#/login -> #/dashboard`), reload, or close.
   */
  public markTainted(): void {
    this.taintState.tainted = true;
  }

  public registerSecret(secretBytes: Uint8Array, field: SecretField): void {
    this.redactor.registerSecret(secretBytes, field);
  }

  public isTaintedNode(backendNodeId: number): boolean {
    return this.taintedNodeIds.has(backendNodeId);
  }

  public addTaintedNode(backendNodeId: number, frameId?: string, cdpSessionId?: string): void {
    if (!Number.isInteger(backendNodeId) || backendNodeId <= 0) {
      return;
    }
    this.taintedNodeIds.add(backendNodeId);
    const key = `${cdpSessionId ?? ''}::${backendNodeId}`;
    const existing = this.taintedNodes.get(key);
    const resolvedFrameId = frameId ?? existing?.frameId;
    const record: TaintedNodeRecord = {
      backendNodeId,
      ...(resolvedFrameId !== undefined ? { frameId: resolvedFrameId } : {}),
      ...(cdpSessionId !== undefined ? { cdpSessionId } : {}),
    };
    this.taintedNodes.set(key, record);
  }

  public getTaintedNodeIds(): readonly number[] {
    return Array.from(this.taintedNodeIds);
  }

  public getTaintedNodeRecords(): readonly TaintedNodeRecord[] {
    return Array.from(this.taintedNodes.values()).map((r) => ({ ...r }));
  }

  public scrubText(text: string): string {
    return this.redactor.scrubText(text);
  }

  /**
   * Length-blind redaction for ARIA snapshots / element values:
   * tainted nodes ALWAYS emit `[REDACTED:keeper]` regardless of secret length.
   */
  public scrubNodeValue(backendNodeId: number, value: string): string {
    if (this.taintedNodeIds.has(backendNodeId)) {
      return REDACTED_PLACEHOLDER;
    }
    return this.redactor.scrubText(value);
  }

  public containsSecret(text: string): boolean {
    return this.redactor.containsSecret(text);
  }

  public assertEvaluateAllowed(): void {
    if (this.taintState.tainted) {
      throw new TaintedSessionError(
        'TAINTED_SESSION_EVALUATE_BLOCKED',
        'TAINTED_SESSION_EVALUATE_BLOCKED: browser_evaluate is permanently disabled for secret-tainted sessions',
        { action: 'evaluate' },
      );
    }
  }

  public assertActionAllowed(action: ExtendedGuardedAction | GuardedActionKind): void {
    const normalized: ExtendedGuardedAction =
      typeof action === 'string' ? { kind: action } : action;
    const kindLower = normalized.kind.trim().toLowerCase();

    // Evaluate is ALWAYS blocked when tainted, regardless of isHumanControl
    if (kindLower === 'evaluate' || kindLower === 'browser_evaluate') {
      this.assertEvaluateAllowed();
      return;
    }

    if (!this.taintState.tainted) {
      // Even if someone explicitly added a tainted node without markTainted(), guard targeted node actions
      if (
        normalized.backendNodeId !== undefined &&
        this.taintedNodeIds.has(normalized.backendNodeId) &&
        !normalized.isHumanControl &&
        !normalized.clearing &&
        TAINTED_NODE_TARGETED_ACTIONS.has(kindLower)
      ) {
        throw new TaintedSessionError(
          'TAINTED_SESSION_ACTION_BLOCKED',
          `TAINTED_SESSION_ACTION_BLOCKED: action "${normalized.kind}" targeting tainted node ${normalized.backendNodeId} is blocked`,
          { action: normalized.kind, backendNodeId: normalized.backendNodeId },
        );
      }
      return;
    }

    // Human takeover has direct manual control over non-evaluate actions
    if (normalized.isHumanControl === true) {
      return;
    }

    // 1. Named forbidden actions in tainted sessions
    if (ALWAYS_BLOCKED_TAINTED_ACTIONS.has(kindLower)) {
      throw new TaintedSessionError(
        'TAINTED_SESSION_ACTION_BLOCKED',
        `TAINTED_SESSION_ACTION_BLOCKED: action "${normalized.kind}" is blocked in a secret-tainted session`,
        { action: normalized.kind, backendNodeId: normalized.backendNodeId },
      );
    }

    // 2. Shortcut passed directly as action string/kind (e.g. "Ctrl+C", "Meta+V", "Ctrl+Insert", "Shift+Delete")
    const parsedKindShortcut = parseShortcutString(normalized.kind);
    if (
      parsedKindShortcut &&
      isBlockedTaintedKeyCombo(parsedKindShortcut.modifiers, parsedKindShortcut.key)
    ) {
      throw new TaintedSessionError(
        'TAINTED_SESSION_ACTION_BLOCKED',
        `TAINTED_SESSION_ACTION_BLOCKED: shortcut "${normalized.kind}" is blocked in a secret-tainted session`,
        { action: normalized.kind, backendNodeId: normalized.backendNodeId },
      );
    }

    // 3. Structured key press ({ kind: 'press' | 'browser_press' | 'key_press', key, modifiers })
    if (typeof normalized.key === 'string' && normalized.key.length > 0) {
      const parsedKeyShortcut = parseShortcutString(normalized.key);
      if (parsedKeyShortcut) {
        if (normalized.modifiers) {
          for (const mod of normalized.modifiers) {
            parsedKeyShortcut.modifiers.add(normalizeModifier(mod));
          }
        }
        if (isBlockedTaintedKeyCombo(parsedKeyShortcut.modifiers, parsedKeyShortcut.key)) {
          throw new TaintedSessionError(
            'TAINTED_SESSION_ACTION_BLOCKED',
            `TAINTED_SESSION_ACTION_BLOCKED: shortcut "${normalized.key}" is blocked in a secret-tainted session`,
            { action: normalized.key, backendNodeId: normalized.backendNodeId },
          );
        }
      } else if (normalized.modifiers && normalized.modifiers.length > 0) {
        const modSet = new Set(normalized.modifiers.map(normalizeModifier));
        const normKey = normalizeKey(normalized.key);
        if (isBlockedTaintedKeyCombo(modSet, normKey)) {
          const desc = `${normalized.modifiers.join('+')}+${normalized.key}`;
          throw new TaintedSessionError(
            'TAINTED_SESSION_ACTION_BLOCKED',
            `TAINTED_SESSION_ACTION_BLOCKED: shortcut "${desc}" is blocked in a secret-tainted session`,
            { action: desc, backendNodeId: normalized.backendNodeId },
          );
        }
      }
    }

    // 4. Drag / typing / focusing directly into a tainted backendNodeId after fill (unless explicitly clearing)
    if (
      normalized.backendNodeId !== undefined &&
      this.taintedNodeIds.has(normalized.backendNodeId)
    ) {
      if (kindLower === 'clear') {
        return;
      }
      if (normalized.clearing === true && kindLower !== 'drag') {
        return;
      }
      if (TAINTED_NODE_TARGETED_ACTIONS.has(kindLower)) {
        throw new TaintedSessionError(
          'TAINTED_SESSION_ACTION_BLOCKED',
          `TAINTED_SESSION_ACTION_BLOCKED: action "${normalized.kind}" targeting tainted node ${normalized.backendNodeId} is blocked`,
          { action: normalized.kind, backendNodeId: normalized.backendNodeId },
        );
      }
    }
  }

  /**
   * Replacement-proof Show Password & ID-less TOTP masking defense (main frame + OOPIF subframes):
   * Queries `Accessibility.getFullAXTree` + `DOM.getContentQuads` + `DOM.getDocument`
   * in the browser process for:
   * (a) every tracked tainted node (routing OOPIF nodes to their recorded `cdpSessionId`),
   * (b) every `<input type="password">`,
   * (c) every element carrying `[data-fish-masked="1"]` (including ID-less TOTP / custom inputs), and
   * (d) any node whose live value/text matches `SecretRedactor` (catching Vue/React `v-if`
   *     replacement `<input type="text">` nodes with brand-new `backendNodeId`s!),
   * dynamically adding discovered nodes to `taintedNodeIds` and returning CSS layout rects
   * offset by the parent iframe's `(offsetX, offsetY)` for OOPIF subframes.
   */
  public async getRedactionRects(
    cdp: CdpSessionTransport,
    oopifSessions?: readonly OopifRedactionSession[],
  ): Promise<RedactionRect[]> {
    const rects = await this.collectRedactionRectsForSession(cdp, {
      offsetX: 0,
      offsetY: 0,
    });

    const oopifMap = new Map<string, OopifRedactionSession>();
    if (oopifSessions) {
      for (const session of oopifSessions) {
        if (session.cdpSessionId) {
          oopifMap.set(session.cdpSessionId, { ...session });
        }
      }
    }

    // Ensure every tracked tainted node with a cdpSessionId is queried even on single-arg getRedactionRects(cdp) calls.
    for (const record of this.taintedNodes.values()) {
      if (!record.cdpSessionId) {
        continue;
      }
      const existing = oopifMap.get(record.cdpSessionId);
      if (!existing) {
        oopifMap.set(record.cdpSessionId, {
          cdpSessionId: record.cdpSessionId,
          ...(record.frameId !== undefined ? { frameId: record.frameId } : {}),
        });
      } else if (existing.frameId === undefined && record.frameId !== undefined) {
        existing.frameId = record.frameId;
      }
    }

    for (const session of oopifMap.values()) {
      let offsetX = session.offsetX;
      let offsetY = session.offsetY;
      if ((offsetX === undefined || offsetY === undefined) && session.frameId) {
        const resolved = await this.resolveIframeOffset(
          cdp,
          session.frameId,
          session.parentCdpSessionId,
        );
        offsetX ??= resolved.offsetX;
        offsetY ??= resolved.offsetY;
      }
      const subRects = await this.collectRedactionRectsForSession(cdp, {
        cdpSessionId: session.cdpSessionId,
        ...(session.frameId !== undefined ? { defaultFrameId: session.frameId } : {}),
        offsetX: offsetX !== undefined && Number.isFinite(offsetX) ? offsetX : 0,
        offsetY: offsetY !== undefined && Number.isFinite(offsetY) ? offsetY : 0,
      });
      rects.push(...subRects);
    }

    return rects;
  }

  private async resolveIframeOffset(
    cdp: CdpSessionTransport,
    frameId: string,
    parentCdpSessionId?: string,
  ): Promise<{ offsetX: number; offsetY: number }> {
    try {
      const owner = await cdp.send<CdpGetFrameOwnerResult>(
        'DOM.getFrameOwner',
        { frameId },
        parentCdpSessionId,
      );
      const backendNodeId = owner?.backendNodeId;
      if (typeof backendNodeId !== 'number' || !Number.isInteger(backendNodeId) || backendNodeId <= 0) {
        return { offsetX: 0, offsetY: 0 };
      }

      try {
        const boxResult = await cdp.send<CdpBoxModelResult>(
          'DOM.getBoxModel',
          { backendNodeId },
          parentCdpSessionId,
        );
        const quad = boxResult?.model?.content ?? boxResult?.model?.border;
        if (quad) {
          const rect = quadToRect(quad);
          if (rect) {
            return { offsetX: rect.x, offsetY: rect.y };
          }
        }
      } catch {
        // Fall through to DOM.getContentQuads
      }

      const quadsResult = await cdp.send<CdpContentQuadsResult>(
        'DOM.getContentQuads',
        { backendNodeId },
        parentCdpSessionId,
      );
      const firstQuad = quadsResult?.quads?.[0];
      if (firstQuad) {
        const rect = quadToRect(firstQuad);
        if (rect) {
          return { offsetX: rect.x, offsetY: rect.y };
        }
      }
    } catch {
      // Best-effort when DOM.getFrameOwner is unavailable in minimal mocks
    }
    return { offsetX: 0, offsetY: 0 };
  }

  private async collectRedactionRectsForSession(
    cdp: CdpSessionTransport,
    options: {
      cdpSessionId?: string;
      defaultFrameId?: string;
      offsetX: number;
      offsetY: number;
    },
  ): Promise<RedactionRect[]> {
    const { cdpSessionId, defaultFrameId, offsetX, offsetY } = options;
    const candidateNodes = new Map<number, string | undefined>();

    // (a) Every tracked tainted node belonging to this CDP session
    for (const record of this.taintedNodes.values()) {
      if ((record.cdpSessionId ?? undefined) === cdpSessionId) {
        candidateNodes.set(record.backendNodeId, record.frameId ?? defaultFrameId);
      }
    }

    // (b) & (d) Scan live Accessibility tree in browser process for this session
    try {
      const axResult = await cdp.send<CdpFullAXTreeResult>(
        'Accessibility.getFullAXTree',
        {},
        cdpSessionId,
      );
      const nodes = axResult?.nodes ?? [];
      for (const axNode of nodes) {
        const backendId = axNode.backendDOMNodeId;
        if (typeof backendId !== 'number' || !Number.isInteger(backendId) || backendId <= 0) {
          continue;
        }

        const isPassword = isAxPasswordNode(axNode);
        const matchesSecret = axNodeContainsSecret(axNode, this.redactor);
        const nodeFrameId = axNode.frameId ?? defaultFrameId;

        if (matchesSecret) {
          // Dynamically taint replacement nodes (e.g. Vue v-if <input type="text"> Show Password)
          this.addTaintedNode(backendId, nodeFrameId, cdpSessionId);
          candidateNodes.set(backendId, nodeFrameId);
        } else if (isPassword) {
          candidateNodes.set(backendId, nodeFrameId);
        }
      }
    } catch {
      // Fall back gracefully if AXTree query fails on a transient frame state
    }

    // (b) & (c) Best-effort DOM scan for all <input type="password"> AND [data-fish-masked="1"] elements
    try {
      const docResult = await cdp.send<CdpGetDocumentResult>(
        'DOM.getDocument',
        { depth: -1, pierce: true },
        cdpSessionId,
      );
      if (docResult?.root) {
        collectSensitiveDomBackendIds(docResult.root, candidateNodes, defaultFrameId);
      }
    } catch {
      // Optional in minimal CDP mocks that only implement Accessibility.getFullAXTree + DOM.getContentQuads
    }

    const rects: RedactionRect[] = [];
    for (const [backendNodeId, frameId] of candidateNodes.entries()) {
      let foundQuad = false;
      try {
        const quadsResult = await cdp.send<CdpContentQuadsResult>(
          'DOM.getContentQuads',
          { backendNodeId },
          cdpSessionId,
        );
        for (const quad of quadsResult?.quads ?? []) {
          const rect = quadToRect(quad, backendNodeId, frameId);
          if (rect) {
            if (offsetX !== 0 || offsetY !== 0) {
              rect.x += offsetX;
              rect.y += offsetY;
            }
            rects.push(rect);
            foundQuad = true;
          }
        }
      } catch {
        // Node may have been unmounted (e.g. Vue v-if) — keep it in taintedNodeIds and never untaint!
      }

      if (!foundQuad) {
        try {
          const boxResult = await cdp.send<CdpBoxModelResult>(
            'DOM.getBoxModel',
            { backendNodeId },
            cdpSessionId,
          );
          const quad = boxResult?.model?.border ?? boxResult?.model?.content;
          if (quad) {
            const rect = quadToRect(quad, backendNodeId, frameId);
            if (rect) {
              if (offsetX !== 0 || offsetY !== 0) {
                rect.x += offsetX;
                rect.y += offsetY;
              }
              rects.push(rect);
            }
          }
        } catch {
          // Unmounted or non-rendered node
        }
      }
    }

    return rects;
  }

  /**
   * Creates a tab-scoped redactor guard that shares session-wide `secretTainted` state
   * and `SecretRedactor` patterns with the parent guard while isolating `taintedNodeIds`,
   * `taintedNodes`, `assertActionAllowed` node checks, `scrubNodeValue`, and
   * `getRedactionRects(cdp)` strictly per tab.
   *
   * Calling `zeroize()` on a tab scope clears ONLY tab-local node sets, leaving shared
   * `SecretRedactor` buffer zeroization exclusively to session-level `zeroize()`.
   */
  public createTabScope(): SessionRedactorGuard {
    return new SessionRedactorGuard(this.redactor, this.taintState, false);
  }

  /**
   * Creates a child guard for managed popups inheriting parent `secretTainted` and secret patterns.
   */
  public forkForChildSession(): SessionRedactorGuard {
    return new SessionRedactorGuard(this.redactor.cloneForChild(), this.taintState.tainted, true);
  }

  /**
   * Overwrites all retained secret buffers with 0 and clears pattern sets on session close
   * (or clears only tab-local node sets on a tab scope).
   * Deliberately preserves `secretTainted` permanence.
   */
  public zeroize(): void {
    if (!this.ownsRedactor) {
      this.taintedNodeIds.clear();
      this.taintedNodes.clear();
      return;
    }
    this.redactor.zeroize();
  }

  public toJSON(): Record<string, unknown> {
    return {
      secretTainted: this.taintState.tainted,
      taintedNodeCount: this.taintedNodeIds.size,
      registeredSecretCount: this.redactor.getRegisteredCount(),
    };
  }

  public [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `SessionRedactorGuard(secretTainted=${this.taintState.tainted}, taintedNodes=${this.taintedNodeIds.size})`;
  }
}

/**
 * DPI-scaled Main-Process PNG mask painter (+4px CSS margin by default).
 * Computes `scaleX = pngWidth / viewportWidth` and `scaleY = pngHeight / viewportHeight`
 * before painting opaque mask rects over all tainted / password / `[data-fish-masked="1"]` boxes.
 */
export function maskPngRedactionRects(
  pngBuffer: Buffer,
  rects: readonly RedactionRect[],
  options: PngRedactionOptions,
): Buffer {
  if (rects.length === 0) {
    return pngBuffer;
  }
  if (options.viewportWidth <= 0 || options.viewportHeight <= 0) {
    throw new RangeError('viewportWidth and viewportHeight must be positive numbers');
  }

  const png = PNG.sync.read(pngBuffer);
  const scaleX = png.width / options.viewportWidth;
  const scaleY = png.height / options.viewportHeight;
  const margin = options.marginCssPx ?? DEFAULT_MASK_MARGIN_CSS_PX;
  const [r, g, b, a] = options.fillRgba ?? [15, 23, 42, 255];

  for (const rect of rects) {
    const startX = Math.max(0, Math.floor((rect.x - margin) * scaleX));
    const endX = Math.min(png.width, Math.ceil((rect.x + rect.width + margin) * scaleX));
    const startY = Math.max(0, Math.floor((rect.y - margin) * scaleY));
    const endY = Math.min(png.height, Math.ceil((rect.y + rect.height + margin) * scaleY));

    for (let y = startY; y < endY; y += 1) {
      const rowOffset = y * png.width * 4;
      for (let x = startX; x < endX; x += 1) {
        const idx = rowOffset + x * 4;
        png.data[idx] = r;
        png.data[idx + 1] = g;
        png.data[idx + 2] = b;
        png.data[idx + 3] = a;
      }
    }
  }

  return PNG.sync.write(png);
}
