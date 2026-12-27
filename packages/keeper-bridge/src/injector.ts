import {
  HttpOriginSchema,
  SecretRefTokenSchema,
  type CdpSessionTransport,
  type HttpOrigin,
  type RedactorGuard,
  type SecretField,
  type SecretRefToken,
  type SessionLock,
  type ToolErrorCode,
} from '@fish/protocol';
import type { RedeemedSecret, SecretRedeemer } from './consumer-client.js';
import { FISH_MASKED_ATTRIBUTE, FISH_MASKED_ATTRIBUTE_VALUE } from './redactor.js';

export type SecretInjectionErrorCode =
  | 'INVALID_INPUT'
  | 'HUMAN_TAKEOVER_ABORTED'
  | 'INVALID_ORIGIN'
  | 'FRAME_NOT_FOUND'
  | 'FRAME_NAVIGATED'
  | 'ORIGIN_MISMATCH'
  | 'FIELD_MISMATCH'
  | 'UNSUPPORTED_SECRET_FIELD'
  | 'INVALID_TARGET_ELEMENT'
  | 'FOCUS_JUMP_DETECTED'
  | 'CROSS_ORIGIN_FORM_ACTION'
  | 'SUBMIT_TARGET_UNREACHABLE';

export class SecretInjectionError extends Error {
  public readonly code: SecretInjectionErrorCode;
  public readonly toolErrorCode: ToolErrorCode;

  constructor(
    code: SecretInjectionErrorCode,
    message: string,
    toolErrorCode: ToolErrorCode = 'keeper_error',
  ) {
    super(message);
    this.name = 'SecretInjectionError';
    this.code = code;
    this.toolErrorCode = toolErrorCode;
  }
}

export interface AuthoritativeFrameInfo {
  frameId: string;
  loaderId: string;
  url: string;
  origin: HttpOrigin;
  cdpSessionId?: string;
}

/**
 * Authoritative browser-process frame metadata provider.
 * MUST be backed by Electron/Chromium browser-process frame state (e.g. `webContents` frame tree
 * or `Page.getFrameTree`), NEVER `window.location.origin` from page JS.
 */
export interface SessionOriginProvider {
  getFrameInfo(frameId?: string): Promise<AuthoritativeFrameInfo>;
}

export interface FillSecretTarget {
  ref?: string;
  backendNodeId: number;
  frameId?: string;
  cdpSessionId?: string;
}

export interface SubmitTarget {
  ref?: string;
  backendNodeId: number;
  frameId?: string;
  cdpSessionId?: string;
}

export interface ScreencastPauseController {
  pause(): Promise<void> | void;
  resume(): Promise<void> | void;
}

export interface FillSecretParams {
  cdp: CdpSessionTransport;
  redactor: RedactorGuard;
  lock: SessionLock;
  consumer: SecretRedeemer;
  sessionOriginProvider?: SessionOriginProvider;
  target: FillSecretTarget;
  secretRef: SecretRefToken;
  clear?: boolean;
  submitRef?: SubmitTarget;
  expectedField?: SecretField;
  screencast?: ScreencastPauseController;
  insertUserCss?: (css: string, frameId?: string) => Promise<void>;
}

export interface FillSecretResult {
  filled: true;
  origin: HttpOrigin;
  field: SecretField;
  tabTainted: boolean;
  submitted: boolean;
}

interface CdpFrame {
  id: string;
  loaderId: string;
  url: string;
  securityOrigin?: string;
}

interface CdpFrameTree {
  frame: CdpFrame;
  childFrames?: CdpFrameTree[];
}

interface CdpGetFrameTreeResult {
  frameTree?: CdpFrameTree;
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

interface CdpDescribeNodeResult {
  node?: CdpDomNode;
}

interface CdpGetDocumentResult {
  root?: CdpDomNode;
}

interface CdpPushNodesResult {
  nodeIds?: number[];
}

interface CdpAXProperty {
  name?: string;
  value?: { type?: string; value?: unknown };
}

interface CdpAXNode {
  backendDOMNodeId?: number;
  role?: { type?: string; value?: unknown };
  properties?: CdpAXProperty[];
}

interface CdpFullAXTreeResult {
  nodes?: CdpAXNode[];
}

interface CdpContentQuadsResult {
  quads?: number[][];
}

interface CdpCreateStyleSheetResult {
  styleSheetId?: string;
}

const ALLOWED_TOTP_INPUT_TYPES = new Set(['text', 'tel', 'number', 'password']);
const ALLOWED_USERNAME_INPUT_TYPES = new Set([
  'text',
  'email',
  'tel',
  'url',
  'search',
  'number',
]);

function parseAttributes(attrs: readonly string[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!attrs) {
    return map;
  }
  for (let i = 0; i + 1 < attrs.length; i += 2) {
    const key = attrs[i]?.toLowerCase();
    if (key !== undefined) {
      map.set(key, attrs[i + 1] ?? '');
    }
  }
  return map;
}

function escapeCssIdentifier(id: string): string {
  return id.replace(/([^\w-])/g, '\\$1');
}

/**
 * Builds the User-Origin CSS rule that visually masks password inputs, `[data-fish-masked="1"]`
 * elements (including ID-less TOTP / custom inputs), and optional `#id` targets on resumed LAN screencasts.
 */
export function buildMaskCss(targetElementId?: string): string {
  const selectors = [
    'input[type="password"]',
    'input[autocomplete*="password"]',
    `[${FISH_MASKED_ATTRIBUTE}="${FISH_MASKED_ATTRIBUTE_VALUE}"]`,
  ];
  if (targetElementId && targetElementId.trim().length > 0) {
    selectors.push(`#${escapeCssIdentifier(targetElementId.trim())}`);
  }
  return `${selectors.join(', ')} { -webkit-text-security: disc !important; }`;
}

function validateAuthoritativeFrame(info: AuthoritativeFrameInfo): AuthoritativeFrameInfo {
  if (!info.frameId || !info.loaderId || !info.url) {
    throw new SecretInjectionError(
      'FRAME_NOT_FOUND',
      'Authoritative frame info is missing frameId, loaderId, or url',
      'navigation_blocked',
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(info.url);
  } catch {
    throw new SecretInjectionError(
      'INVALID_ORIGIN',
      'Authoritative frame URL is not a valid URL',
      'navigation_blocked',
    );
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new SecretInjectionError(
      'INVALID_ORIGIN',
      `Refused secret injection on non-HTTP(S) scheme "${parsedUrl.protocol}"`,
      'navigation_blocked',
    );
  }

  const originCheck = HttpOriginSchema.safeParse(info.origin);
  if (!originCheck.success || originCheck.data !== parsedUrl.origin) {
    throw new SecretInjectionError(
      'ORIGIN_MISMATCH',
      'Authoritative frame origin does not match canonical URL origin',
      'scope_denied',
    );
  }

  return {
    ...info,
    origin: originCheck.data,
  };
}

function findFrameInTree(tree: CdpFrameTree, targetFrameId?: string): CdpFrame | null {
  if (!targetFrameId || tree.frame.id === targetFrameId) {
    return tree.frame;
  }
  if (tree.childFrames) {
    for (const child of tree.childFrames) {
      const found = findFrameInTree(child, targetFrameId);
      if (found) {
        return found;
      }
    }
  }
  return null;
}

/**
 * Resolves authoritative frame origin + loaderId from Chromium browser-process `Page.getFrameTree`
 * (NEVER `window.location.origin` from page JS).
 */
export async function resolveAuthoritativeFrameFromCdp(
  cdp: CdpSessionTransport,
  frameId?: string,
  cdpSessionId?: string,
): Promise<AuthoritativeFrameInfo> {
  const result = await cdp.send<CdpGetFrameTreeResult>('Page.getFrameTree', {}, cdpSessionId);
  if (!result?.frameTree) {
    throw new SecretInjectionError(
      'FRAME_NOT_FOUND',
      'Page.getFrameTree did not return a valid frame tree',
      'internal_error',
    );
  }

  const frame = findFrameInTree(result.frameTree, frameId);
  if (!frame) {
    throw new SecretInjectionError(
      'FRAME_NOT_FOUND',
      `Target frame "${frameId ?? 'main'}" was not found in browser frame tree`,
      'element_not_found',
    );
  }

  if (frame.securityOrigin === 'null') {
    throw new SecretInjectionError(
      'INVALID_ORIGIN',
      'Refused secret injection into opaque sandboxed origin ("null")',
      'scope_denied',
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(frame.url);
  } catch {
    throw new SecretInjectionError(
      'INVALID_ORIGIN',
      'Target frame URL cannot be parsed as a valid HTTP(S) origin',
      'navigation_blocked',
    );
  }

  if (frame.securityOrigin && frame.securityOrigin !== parsedUrl.origin) {
    throw new SecretInjectionError(
      'ORIGIN_MISMATCH',
      'Frame securityOrigin does not match frame URL origin',
      'scope_denied',
    );
  }

  return validateAuthoritativeFrame({
    frameId: frame.id,
    loaderId: frame.loaderId,
    url: frame.url,
    origin: parsedUrl.origin,
    cdpSessionId,
  });
}

function validateTargetNodeForField(
  node: CdpDomNode | undefined,
  field: SecretField,
  expectedFrameId: string,
): { elementId?: string; nodeId?: number } {
  if (!node || node.nodeType !== 1) {
    throw new SecretInjectionError(
      'INVALID_TARGET_ELEMENT',
      'Target element is missing or not a live DOM Element',
      'element_not_found',
    );
  }

  if (node.frameId && node.frameId !== expectedFrameId) {
    throw new SecretInjectionError(
      'ORIGIN_MISMATCH',
      'Target element belongs to a different frame than the verified authoritative origin',
      'scope_denied',
    );
  }

  const tag = (node.localName ?? node.nodeName ?? '').toLowerCase();
  const attrs = parseAttributes(node.attributes);

  if (attrs.has('disabled') || attrs.has('readonly') || attrs.has('hidden')) {
    throw new SecretInjectionError(
      'INVALID_TARGET_ELEMENT',
      'Target element is disabled, readonly, or hidden',
      'invalid_input',
    );
  }

  const rawType = attrs.get('type');
  const inputType =
    rawType !== undefined && rawType.trim().length > 0 ? rawType.trim().toLowerCase() : 'text';

  if (field === 'password' || field === 'attr') {
    if (tag !== 'input' || inputType !== 'password') {
      throw new SecretInjectionError(
        'INVALID_TARGET_ELEMENT',
        `Secret field "${field}" can ONLY be filled into an editable <input type="password"> (got <${tag} type="${inputType}">)`,
        'scope_denied',
      );
    }
  } else if (field === 'totp') {
    if (tag !== 'input' || !ALLOWED_TOTP_INPUT_TYPES.has(inputType)) {
      throw new SecretInjectionError(
        'INVALID_TARGET_ELEMENT',
        `Secret field "totp" requires an editable <input> with type text|tel|number|password (got <${tag} type="${inputType}">)`,
        'scope_denied',
      );
    }
  } else if (field === 'username') {
    if (tag !== 'input' || !ALLOWED_USERNAME_INPUT_TYPES.has(inputType)) {
      throw new SecretInjectionError(
        'INVALID_TARGET_ELEMENT',
        `Secret field "username" requires an editable non-password <input> (got <${tag} type="${inputType}">)`,
        'scope_denied',
      );
    }
  } else {
    throw new SecretInjectionError(
      'UNSUPPORTED_SECRET_FIELD',
      `Secret field "${field}" is not supported for browser form filling`,
      'invalid_input',
    );
  }

  const elementId = attrs.get('id');
  const nodeId = typeof node.nodeId === 'number' && node.nodeId > 0 ? node.nodeId : undefined;
  return {
    ...(elementId ? { elementId } : {}),
    ...(nodeId !== undefined ? { nodeId } : {}),
  };
}

/**
 * Sets `data-fish-masked="1"` directly in the browser process via CDP `DOM.setAttributeValue`
 * (resolving `nodeId` via `DOM.pushNodesByBackendIdsToFrontend` when `describeNode` returns `0`).
 * Zero page JS executed.
 */
async function setFishMaskedAttribute(
  cdp: CdpSessionTransport,
  backendNodeId: number,
  knownNodeId?: number,
  cdpSessionId?: string,
): Promise<boolean> {
  let nodeId = knownNodeId;

  if (!nodeId || nodeId <= 0) {
    try {
      // Ensure DOM agent has a live document handle before pushing backendNodeIds.
      await cdp.send<CdpGetDocumentResult>('DOM.getDocument', { depth: 0 }, cdpSessionId);
    } catch {
      // Best-effort.
    }
    try {
      const pushed = await cdp.send<CdpPushNodesResult>(
        'DOM.pushNodesByBackendIdsToFrontend',
        { backendNodeIds: [backendNodeId] },
        cdpSessionId,
      );
      const firstId = pushed?.nodeIds?.[0];
      if (typeof firstId === 'number' && firstId > 0) {
        nodeId = firstId;
      }
    } catch {
      // Minimal CDP mocks may not implement pushNodesByBackendIdsToFrontend.
    }
  }

  if (!nodeId || nodeId <= 0) {
    return false;
  }

  try {
    await cdp.send(
      'DOM.setAttributeValue',
      {
        nodeId,
        name: FISH_MASKED_ATTRIBUTE,
        value: FISH_MASKED_ATTRIBUTE_VALUE,
      },
      cdpSessionId,
    );
    return true;
  } catch {
    return false;
  }
}

function extractFocusedBackendNodeId(nodes: readonly CdpAXNode[]): number | null {
  let webAreaFallback: number | null = null;
  for (const node of nodes) {
    if (typeof node.backendDOMNodeId !== 'number') {
      continue;
    }
    const isFocused = node.properties?.some(
      (p) => p.name === 'focused' && p.value?.value === true,
    );
    if (!isFocused) {
      continue;
    }
    const role = typeof node.role?.value === 'string' ? node.role.value.toLowerCase() : '';
    if (role === 'rootwebarea' || role === 'webarea') {
      webAreaFallback = node.backendDOMNodeId;
      continue;
    }
    return node.backendDOMNodeId;
  }
  return webAreaFallback;
}

async function getFocusedBackendNodeId(
  cdp: CdpSessionTransport,
  frameId: string,
  cdpSessionId?: string,
): Promise<number | null> {
  try {
    const axResult = await cdp.send<CdpFullAXTreeResult>(
      'Accessibility.getFullAXTree',
      { frameId },
      cdpSessionId,
    );
    return extractFocusedBackendNodeId(axResult?.nodes ?? []);
  } catch {
    return null;
  }
}

type OopifIsolatedOpResult =
  | { available: false }
  | { available: true; handled: boolean };

/**
 * Caches `${cdpSessionId}::${frameId} -> executionContextId` per `CdpSessionTransport`
 * to avoid allocating a new Blink `DOMWrapperWorld` + V8 `Context` on every secret fill/clear.
 */
const keeperIsolatedWorldCache = new WeakMap<CdpSessionTransport, Map<string, number>>();

function getKeeperWorldCache(cdp: CdpSessionTransport): Map<string, number> {
  let map = keeperIsolatedWorldCache.get(cdp);
  if (!map) {
    map = new Map<string, number>();
    keeperIsolatedWorldCache.set(cdp, map);
  }
  return map;
}

async function resolveOopifIsolatedWorldId(
  cdp: CdpSessionTransport,
  frameId: string,
  cdpSessionId: string,
  forceRefresh = false,
): Promise<number | null> {
  const cache = getKeeperWorldCache(cdp);
  const key = `${cdpSessionId}::${frameId}`;
  if (!forceRefresh) {
    const cached = cache.get(key);
    if (typeof cached === 'number') {
      return cached;
    }
  } else {
    cache.delete(key);
  }

  try {
    const world = await cdp.send<{ executionContextId?: number }>(
      'Page.createIsolatedWorld',
      {
        frameId,
        worldName: 'fish_keeper_oopif',
        grantUniveralAccess: false,
      },
      cdpSessionId,
    );
    if (typeof world?.executionContextId === 'number') {
      cache.set(key, world.executionContextId);
      return world.executionContextId;
    }
    return null;
  } catch {
    return null;
  }
}

type ResolvedKeeperNode =
  | { available: false }
  | { available: true; objectId: string | null };

async function resolveNodeInKeeperIsolatedWorld(
  cdp: CdpSessionTransport,
  frameId: string,
  backendNodeId: number,
  cdpSessionId: string,
): Promise<ResolvedKeeperNode> {
  const cache = getKeeperWorldCache(cdp);
  const key = `${cdpSessionId}::${frameId}`;
  const hadCached = cache.has(key);
  let worldAvailable = false;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const executionContextId = await resolveOopifIsolatedWorldId(
      cdp,
      frameId,
      cdpSessionId,
      attempt > 0,
    );
    if (executionContextId === null) {
      return worldAvailable ? { available: true, objectId: null } : { available: false };
    }
    worldAvailable = true;
    try {
      const resolved = await cdp.send<{ object?: { objectId?: string } }>(
        'DOM.resolveNode',
        { backendNodeId, executionContextId },
        cdpSessionId,
      );
      const objectId = resolved?.object?.objectId;
      if (objectId) {
        return { available: true, objectId };
      }
      if (hadCached && attempt === 0) {
        cache.delete(key);
        continue;
      }
      return { available: true, objectId: null };
    } catch {
      if (hadCached && attempt === 0) {
        cache.delete(key);
        continue;
      }
      return { available: true, objectId: null };
    }
  }
  return { available: true, objectId: null };
}

async function clearInputInOopifIsolatedWorld(
  cdp: CdpSessionTransport,
  frameId: string,
  backendNodeId: number,
  cdpSessionId: string,
): Promise<OopifIsolatedOpResult> {
  const resolved = await resolveNodeInKeeperIsolatedWorld(
    cdp,
    frameId,
    backendNodeId,
    cdpSessionId,
  );
  if (!resolved.available) {
    return { available: false };
  }
  if (!resolved.objectId) {
    return { available: true, handled: false };
  }
  const { objectId } = resolved;
  try {
    const callRes = await cdp.send<{ result?: { value?: unknown }; exceptionDetails?: unknown }>(
      'Runtime.callFunctionOn',
      {
        objectId,
        functionDeclaration: `function() {
          const doc = this.ownerDocument || document;
          const win = doc.defaultView || window;
          const nonText = new Set(['button','submit','reset','checkbox','radio','range','color','file','image','hidden']);
          if (this instanceof win.HTMLTextAreaElement || (this instanceof win.HTMLInputElement && !nonText.has((this.type || '').toLowerCase()))) {
            if (this.disabled || this.readOnly) return true;
            const len = this.value.length;
            if (len > 0) {
              if (typeof this.setRangeText === 'function') {
                try { this.setRangeText('', 0, len, 'end'); } catch { this.value = ''; }
              } else {
                this.value = '';
              }
              this.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'deleteContentBackward' }));
            }
            return true;
          }
          if (this instanceof win.HTMLElement && this.isContentEditable) {
            this.textContent = '';
            this.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'deleteContentBackward' }));
            return true;
          }
          return false;
        }`,
        returnByValue: true,
        silent: true,
      },
      cdpSessionId,
    );
    return {
      available: true,
      handled: !callRes?.exceptionDetails && callRes?.result?.value === true,
    };
  } catch {
    return { available: true, handled: false };
  } finally {
    await cdp.send('Runtime.releaseObject', { objectId }, cdpSessionId).catch(() => {});
  }
}

async function insertSecretInOopifIsolatedWorld(
  cdp: CdpSessionTransport,
  frameId: string,
  backendNodeId: number,
  secretText: string,
  cdpSessionId: string,
): Promise<OopifIsolatedOpResult> {
  const resolved = await resolveNodeInKeeperIsolatedWorld(
    cdp,
    frameId,
    backendNodeId,
    cdpSessionId,
  );
  if (!resolved.available) {
    return { available: false };
  }
  if (!resolved.objectId) {
    return { available: true, handled: false };
  }
  const { objectId } = resolved;
  try {
    const callRes = await cdp.send<{ result?: { value?: unknown }; exceptionDetails?: unknown }>(
      'Runtime.callFunctionOn',
      {
        objectId,
        functionDeclaration: `function(val) {
          if (!this.isConnected) return false;
          const doc = this.ownerDocument || document;
          const win = doc.defaultView || window;
          const nonText = new Set(['button','submit','reset','checkbox','radio','range','color','file','image','hidden']);
          if (!(this instanceof win.HTMLTextAreaElement || (this instanceof win.HTMLInputElement && !nonText.has((this.type || '').toLowerCase())))) return false;
          if (this.disabled || this.readOnly) return false;
          const cur = this.value;
          const start = typeof this.selectionStart === 'number' ? this.selectionStart : cur.length;
          const end = typeof this.selectionEnd === 'number' ? this.selectionEnd : cur.length;
          if (typeof this.setRangeText === 'function') {
            try { this.setRangeText(val, start, end, 'end'); } catch { this.value = cur.slice(0, start) + val + cur.slice(end); }
          } else {
            this.value = cur.slice(0, start) + val + cur.slice(end);
          }
          this.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'insertText' }));
          return true;
        }`,
        arguments: [{ value: secretText }],
        returnByValue: true,
        silent: true,
      },
      cdpSessionId,
    );
    return {
      available: true,
      handled: !callRes?.exceptionDetails && callRes?.result?.value === true,
    };
  } catch {
    return { available: true, handled: false };
  } finally {
    await cdp.send('Runtime.releaseObject', { objectId }, cdpSessionId).catch(() => {});
  }
}

async function clearFocusedInput(
  cdp: CdpSessionTransport,
  cdpSessionId?: string,
  targetInfo?: { frameId: string; backendNodeId: number },
): Promise<void> {
  if (cdpSessionId !== undefined) {
    if (targetInfo) {
      const clearRes = await clearInputInOopifIsolatedWorld(
        cdp,
        targetInfo.frameId,
        targetInfo.backendNodeId,
        cdpSessionId,
      );
      if (clearRes.available) {
        return;
      }
    }
    // OSR-safe OOPIF fallback when isolated world is unavailable (e.g. minimal mocks).
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'rawKeyDown',
        key: 'a',
        code: 'KeyA',
        modifiers: 2, // Control
      },
      cdpSessionId,
    );
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'keyUp',
        key: 'a',
        code: 'KeyA',
        modifiers: 2,
      },
      cdpSessionId,
    );
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'rawKeyDown',
        key: 'Backspace',
        code: 'Backspace',
      },
      cdpSessionId,
    );
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'keyUp',
        key: 'Backspace',
        code: 'Backspace',
      },
      cdpSessionId,
    );
    return;
  }

  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyDown',
      key: 'a',
      code: 'KeyA',
      modifiers: 2, // Control
      commands: ['selectAll'],
    },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyUp',
      key: 'a',
      code: 'KeyA',
      modifiers: 2,
    },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyDown',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      nativeVirtualKeyCode: 8,
    },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyUp',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      nativeVirtualKeyCode: 8,
    },
    cdpSessionId,
  );
}

async function injectUserMaskCss(
  cdp: CdpSessionTransport,
  frameId: string,
  css: string,
  cdpSessionId?: string,
  insertUserCss?: (css: string, frameId?: string) => Promise<void>,
): Promise<void> {
  if (insertUserCss) {
    await insertUserCss(css, frameId);
    return;
  }

  try {
    const created = await cdp.send<CdpCreateStyleSheetResult>(
      'CSS.createStyleSheet',
      { frameId },
      cdpSessionId,
    );
    if (created?.styleSheetId) {
      await cdp.send(
        'CSS.setStyleSheetText',
        { styleSheetId: created.styleSheetId, text: css },
        cdpSessionId,
      );
    }
  } catch {
    // Best-effort when CDP CSS domain is unavailable in minimal mocks; PNG redaction still masks rects
  }
}

function collectFormActionsFromTree(
  root: CdpDomNode,
  lookupBackendIds: ReadonlySet<number>,
): string[] {
  const actions: string[] = [];
  const formsById = new Map<string, string>();
  const referencedFormIds = new Set<string>();

  const walk = (node: CdpDomNode, enclosingFormActions: readonly string[]): void => {
    const tag = (node.localName ?? node.nodeName ?? '').toLowerCase();
    const attrs = parseAttributes(node.attributes);

    let nextFormActions = enclosingFormActions;
    if (tag === 'form') {
      const actionAttr = attrs.get('action')?.trim() ?? '';
      const formIdAttr = attrs.get('id')?.trim();
      if (formIdAttr) {
        formsById.set(formIdAttr, actionAttr);
      }
      nextFormActions = [...enclosingFormActions, actionAttr];
    }

    if (typeof node.backendNodeId === 'number' && lookupBackendIds.has(node.backendNodeId)) {
      const formActionAttr = attrs.get('formaction')?.trim();
      if (formActionAttr) {
        actions.push(formActionAttr);
      }
      const linkedFormId = attrs.get('form')?.trim();
      if (linkedFormId) {
        referencedFormIds.add(linkedFormId);
      } else if (nextFormActions.length > 0) {
        const nearest = nextFormActions[nextFormActions.length - 1];
        if (nearest) {
          actions.push(nearest);
        }
      }
    }

    if (node.children) {
      for (const child of node.children) {
        walk(child, nextFormActions);
      }
    }
    if (node.shadowRoots) {
      for (const shadow of node.shadowRoots) {
        walk(shadow, nextFormActions);
      }
    }
    if (node.contentDocument) {
      walk(node.contentDocument, []);
    }
  };

  walk(root, []);

  for (const formId of referencedFormIds) {
    const action = formsById.get(formId);
    if (action) {
      actions.push(action);
    }
  }

  return actions;
}

function assertFormActionSameOrigin(
  rawAction: string,
  frameUrl: string,
  authoritativeOrigin: HttpOrigin,
): void {
  const trimmed = rawAction.trim();
  if (trimmed.length === 0) {
    return;
  }

  let resolved: URL;
  try {
    resolved = new URL(trimmed, frameUrl);
  } catch {
    throw new SecretInjectionError(
      'CROSS_ORIGIN_FORM_ACTION',
      'Refused to submit form with unparseable action URL',
      'navigation_blocked',
    );
  }

  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    throw new SecretInjectionError(
      'CROSS_ORIGIN_FORM_ACTION',
      `Refused to submit form with disallowed action scheme "${resolved.protocol}"`,
      'navigation_blocked',
    );
  }

  if (resolved.origin !== authoritativeOrigin) {
    throw new SecretInjectionError(
      'CROSS_ORIGIN_FORM_ACTION',
      `Refused to submit form with cross-origin action "${resolved.origin}" (expected "${authoritativeOrigin}")`,
      'navigation_blocked',
    );
  }
}

async function verifySubmitFormSameOrigin(
  cdp: CdpSessionTransport,
  submitTarget: SubmitTarget,
  inputTarget: FillSecretTarget,
  frame: AuthoritativeFrameInfo,
): Promise<void> {
  // 1. Check submit element's own `formaction` attribute via DOM.describeNode
  try {
    const described = await cdp.send<CdpDescribeNodeResult>(
      'DOM.describeNode',
      { backendNodeId: submitTarget.backendNodeId, depth: 0 },
      submitTarget.cdpSessionId ?? frame.cdpSessionId,
    );
    const attrs = parseAttributes(described?.node?.attributes);
    const formaction = attrs.get('formaction');
    if (formaction) {
      assertFormActionSameOrigin(formaction, frame.url, frame.origin);
    }
  } catch (err) {
    if (err instanceof SecretInjectionError) {
      throw err;
    }
  }

  // 2. Inspect enclosing <form action> via browser-process DOM.getDocument (zero page JS!)
  const docResult = await cdp.send<CdpGetDocumentResult>(
    'DOM.getDocument',
    { depth: -1, pierce: true },
    submitTarget.cdpSessionId ?? frame.cdpSessionId,
  );
  if (docResult?.root) {
    const lookupIds = new Set<number>([submitTarget.backendNodeId, inputTarget.backendNodeId]);
    const actions = collectFormActionsFromTree(docResult.root, lookupIds);
    for (const action of actions) {
      assertFormActionSameOrigin(action, frame.url, frame.origin);
    }
  }
}

async function clickBackendNode(
  cdp: CdpSessionTransport,
  backendNodeId: number,
  cdpSessionId?: string,
): Promise<void> {
  const quadsResult = await cdp.send<CdpContentQuadsResult>(
    'DOM.getContentQuads',
    { backendNodeId },
    cdpSessionId,
  );
  const firstQuad = quadsResult?.quads?.[0];
  if (!firstQuad || firstQuad.length < 8) {
    throw new SecretInjectionError(
      'SUBMIT_TARGET_UNREACHABLE',
      'Submit target has no visible layout quad to click',
      'element_not_found',
    );
  }

  const cx = (firstQuad[0]! + firstQuad[2]! + firstQuad[4]! + firstQuad[6]!) / 4;
  const cy = (firstQuad[1]! + firstQuad[3]! + firstQuad[5]! + firstQuad[7]!) / 4;

  await cdp.send(
    'Input.dispatchMouseEvent',
    { type: 'mouseMoved', x: cx, y: cy, button: 'none', clickCount: 0 },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    { type: 'mousePressed', x: cx, y: cy, button: 'left', clickCount: 1 },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    { type: 'mouseReleased', x: cx, y: cy, button: 'left', clickCount: 1 },
    cdpSessionId,
  );
}

type ExtendedTaintRecorder = RedactorGuard & {
  addTaintedNode(backendNodeId: number, frameId?: string, cdpSessionId?: string): void;
};

function recordTaintedNode(
  redactor: RedactorGuard,
  backendNodeId: number,
  frameId?: string,
  cdpSessionId?: string,
): void {
  (redactor as ExtendedTaintRecorder).addTaintedNode(backendNodeId, frameId, cdpSessionId);
}

/**
 * Atomic, zero-leak secret injector orchestrating Keeper redemption and CDP `Input.insertText`.
 *
 * Security invariants:
 * - Exclusively serialized with `SessionLock.withExclusive(..., { nonPreemptible: true })`
 *   and monotonic `controlEpoch` checks.
 * - Uses authoritative browser-process frame origin + `loaderId` (NEVER page JS `window.location.origin`).
 * - Strictly validates Keeper's authoritative `field` against live `DOM.describeNode` attributes.
 * - Registers secret + taints session + taints node + stamps `data-fish-masked="1"` + injects
 *   idempotent User-Origin masking CSS (`[data-fish-masked="1"] { -webkit-text-security: disc !important; }`)
 *   BEFORE `Input.insertText`, ensuring even ID-less TOTP/custom inputs stay masked on resumed LAN screencasts.
 * - Pauses screencast, detects focus-jump (tainting & clearing jumped node), verifies same-origin `<form action>`.
 * - Zeroizes redeemed secret `Buffer` in `finally` and returns ONLY non-secret metadata.
 */
export class ZeroLeakSecretInjector {
  private readonly injectedCssByTransport = new WeakMap<CdpSessionTransport, Set<string>>();

  public async fillSecret(params: FillSecretParams): Promise<FillSecretResult> {
    const secretRefCheck = SecretRefTokenSchema.safeParse(params.secretRef);
    if (!secretRefCheck.success) {
      throw new SecretInjectionError(
        'INVALID_INPUT',
        'Invalid opaque Keeper secretRef token format',
        'invalid_input',
      );
    }

    if (!Number.isInteger(params.target.backendNodeId) || params.target.backendNodeId <= 0) {
      throw new SecretInjectionError(
        'INVALID_INPUT',
        'Target backendNodeId must be a positive integer',
        'invalid_input',
      );
    }

    const { cdp, redactor, lock, consumer, target, submitRef } = params;

    return lock.withExclusive(
      async (signal, initialControlEpoch) => {
        const assertNotTakenOver = (): void => {
          if (
            signal.aborted ||
            lock.isHumanControl() ||
            lock.getControlEpoch() !== initialControlEpoch
          ) {
            throw new SecretInjectionError(
              'HUMAN_TAKEOVER_ABORTED',
              'Aborted secret injection because human takeover occurred mid-flight',
              'human_control_active',
            );
          }
        };

        const readAuthoritativeFrame = async (): Promise<AuthoritativeFrameInfo> => {
          if (params.sessionOriginProvider) {
            const info = await params.sessionOriginProvider.getFrameInfo(target.frameId);
            return validateAuthoritativeFrame(info);
          }
          return resolveAuthoritativeFrameFromCdp(cdp, target.frameId, target.cdpSessionId);
        };

        assertNotTakenOver();

        // Step 2: Authoritative browser-process target frame origin + loaderId (main or subframe)
        const initialFrame = await readAuthoritativeFrame();
        const effectiveCdpSessionId = target.cdpSessionId ?? initialFrame.cdpSessionId;

        assertNotTakenOver();

        // Step 3: Redeem opaque secretRef bound to authoritativeOrigin
        let redeemed: RedeemedSecret | null = null;
        try {
          redeemed = await consumer.redeem({
            origin: initialFrame.origin,
            secretRef: secretRefCheck.data,
          });

          // Abort & zeroize immediately if human took over during pipe redemption!
          assertNotTakenOver();

          if (redeemed.origin !== initialFrame.origin) {
            throw new SecretInjectionError(
              'ORIGIN_MISMATCH',
              'Redeemed secret origin did not match target frame origin',
              'scope_denied',
            );
          }

          if (params.expectedField && redeemed.field !== params.expectedField) {
            throw new SecretInjectionError(
              'FIELD_MISMATCH',
              `Expected secret field "${params.expectedField}" but Keeper returned "${redeemed.field}"`,
              'scope_denied',
            );
          }

          // Step 4: Validate Keeper's authoritative `field` against live target element via DOM.describeNode
          const described = await cdp.send<CdpDescribeNodeResult>(
            'DOM.describeNode',
            { backendNodeId: target.backendNodeId, depth: 0 },
            effectiveCdpSessionId,
          );
          const { elementId, nodeId } = validateTargetNodeForField(
            described?.node,
            redeemed.field,
            initialFrame.frameId,
          );

          assertNotTakenOver();

          // Step 5: Pre-insert tainting, secret registration, `data-fish-masked="1"`, and idempotent User-Origin CSS
          const shouldTaint = redeemed.field !== 'username';

          if (shouldTaint) {
            redactor.registerSecret(redeemed.value, redeemed.field);
            redactor.markTainted();
            recordTaintedNode(
              redactor,
              target.backendNodeId,
              initialFrame.frameId,
              effectiveCdpSessionId,
            );

            // Stamp `data-fish-masked="1"` directly on the target element via browser-process CDP
            // so even ID-less TOTP / custom inputs stay visually masked and detected by getRedactionRects.
            await setFishMaskedAttribute(cdp, target.backendNodeId, nodeId, effectiveCdpSessionId);

            const maskCss = buildMaskCss(elementId);
            const cssCacheKey = `${effectiveCdpSessionId ?? ''}::${initialFrame.frameId}::${initialFrame.loaderId}::${maskCss}`;
            let injectedSet = this.injectedCssByTransport.get(cdp);
            if (!injectedSet) {
              injectedSet = new Set<string>();
              this.injectedCssByTransport.set(cdp, injectedSet);
            }
            if (!injectedSet.has(cssCacheKey)) {
              await injectUserMaskCss(
                cdp,
                initialFrame.frameId,
                maskCss,
                effectiveCdpSessionId,
                params.insertUserCss,
              );
              injectedSet.add(cssCacheKey);
            }
          }

          // Step 6: Pause screencast, focus, clear, re-verify epoch + frame, Input.insertText, verify post-insert focus
          await params.screencast?.pause();
          try {
            await cdp.send(
              'DOM.focus',
              { backendNodeId: target.backendNodeId },
              effectiveCdpSessionId,
            );

            // Detect immediate onfocus jump BEFORE clearing or inserting secret!
            const preInsertFocused = await getFocusedBackendNodeId(
              cdp,
              initialFrame.frameId,
              effectiveCdpSessionId,
            );
            if (preInsertFocused !== null && preInsertFocused !== target.backendNodeId) {
              if (shouldTaint) {
                recordTaintedNode(
                  redactor,
                  preInsertFocused,
                  initialFrame.frameId,
                  effectiveCdpSessionId,
                );
              }
              try {
                await cdp.send(
                  'DOM.focus',
                  { backendNodeId: preInsertFocused },
                  effectiveCdpSessionId,
                );
                await clearFocusedInput(cdp, effectiveCdpSessionId, {
                  frameId: initialFrame.frameId,
                  backendNodeId: preInsertFocused,
                });
              } catch {
                // Best-effort cleanup of hijacked element
              }
              throw new SecretInjectionError(
                'FOCUS_JUMP_DETECTED',
                'Focus jumped to another element during DOM.focus; aborted before Input.insertText',
                'secret_tainted_blocked',
              );
            }

            if (params.clear !== false) {
              await clearFocusedInput(cdp, effectiveCdpSessionId, {
                frameId: initialFrame.frameId,
                backendNodeId: target.backendNodeId,
              });
            }

            // Re-verify controlEpoch + frame loaderId + URL right before Input.insertText
            assertNotTakenOver();
            const currentFrame = await readAuthoritativeFrame();
            if (
              currentFrame.frameId !== initialFrame.frameId ||
              currentFrame.loaderId !== initialFrame.loaderId ||
              currentFrame.origin !== initialFrame.origin ||
              currentFrame.url !== initialFrame.url
            ) {
              throw new SecretInjectionError(
                'FRAME_NAVIGATED',
                'Target frame navigated or reloaded mid-fill; aborted before Input.insertText',
                'navigation_blocked',
              );
            }

            // Atomic CDP text insertion (secret string exists only transiently on call stack)
            if (effectiveCdpSessionId === undefined) {
              await cdp.send(
                'Input.insertText',
                { text: redeemed.value.toString('utf8') },
                effectiveCdpSessionId,
              );
            } else {
              // OSR-safe OOPIF path: prefer cached isolated V8 world (`DOM.resolveNode` + `setRangeText`
              // returning only boolean, avoiding Electron 35.7.5 OSR `0xC0000005` crash and page
              // prototype tampering). Fall back to per-codepoint `type: 'char'` ONLY when isolated
              // worlds are unavailable; fail closed if the target element is rejected.
              const rawSecret = redeemed.value.toString('utf8');
              const isolatedRes = await insertSecretInOopifIsolatedWorld(
                cdp,
                initialFrame.frameId,
                target.backendNodeId,
                rawSecret,
                effectiveCdpSessionId,
              );
              if (isolatedRes.available) {
                if (!isolatedRes.handled) {
                  throw new SecretInjectionError(
                    'INVALID_TARGET_ELEMENT',
                    'Target OOPIF element is disabled, read-only, or no longer a text input',
                    'invalid_input',
                  );
                }
              } else {
                const normalized = rawSecret.replace(/\r\n|\n/g, '\r');
                for (const ch of normalized) {
                  await cdp.send(
                    'Input.dispatchKeyEvent',
                    { type: 'char', text: ch },
                    effectiveCdpSessionId,
                  );
                }
              }
            }

            // Post-insert focus verification: catch focus-jump triggered by input/keydown handlers
            const postInsertFocused = await getFocusedBackendNodeId(
              cdp,
              initialFrame.frameId,
              effectiveCdpSessionId,
            );
            if (postInsertFocused !== null && postInsertFocused !== target.backendNodeId) {
              if (shouldTaint) {
                recordTaintedNode(
                  redactor,
                  postInsertFocused,
                  initialFrame.frameId,
                  effectiveCdpSessionId,
                );
              }
              try {
                await cdp.send(
                  'DOM.focus',
                  { backendNodeId: postInsertFocused },
                  effectiveCdpSessionId,
                );
                await clearFocusedInput(cdp, effectiveCdpSessionId, {
                  frameId: initialFrame.frameId,
                  backendNodeId: postInsertFocused,
                });
                await cdp.send(
                  'DOM.focus',
                  { backendNodeId: target.backendNodeId },
                  effectiveCdpSessionId,
                );
                await clearFocusedInput(cdp, effectiveCdpSessionId, {
                  frameId: initialFrame.frameId,
                  backendNodeId: target.backendNodeId,
                });
              } catch {
                // Best-effort cleanup
              }
              throw new SecretInjectionError(
                'FOCUS_JUMP_DETECTED',
                'Focus jumped to another element during Input.insertText; hijacked node tainted and cleared',
                'secret_tainted_blocked',
              );
            }
          } finally {
            await params.screencast?.resume();
          }

          // Step 7: Optional submitRef with same-origin <form action> check
          let submitted = false;
          if (submitRef) {
            assertNotTakenOver();
            const preSubmitFrame = await readAuthoritativeFrame();
            if (
              preSubmitFrame.loaderId !== initialFrame.loaderId ||
              preSubmitFrame.origin !== initialFrame.origin
            ) {
              throw new SecretInjectionError(
                'FRAME_NAVIGATED',
                'Target frame changed before submitRef click',
                'navigation_blocked',
              );
            }

            await verifySubmitFormSameOrigin(cdp, submitRef, target, initialFrame);
            await clickBackendNode(
              cdp,
              submitRef.backendNodeId,
              submitRef.cdpSessionId ?? effectiveCdpSessionId,
            );
            submitted = true;
          }

          // Step 8: Return ONLY non-secret metadata
          return {
            filled: true,
            origin: initialFrame.origin,
            field: redeemed.field,
            tabTainted: redactor.isSessionTainted(),
            submitted,
          };
        } finally {
          if (redeemed) {
            redeemed.value.fill(0);
            redeemed = null;
          }
        }
      },
      { nonPreemptible: true },
    );
  }
}
