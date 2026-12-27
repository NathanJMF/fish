import type { z } from 'zod';
import type {
  CdpSessionTransport,
  KeyModifierSchema,
  RedactorGuard,
} from '@fish/protocol';

type KeyModifier = z.infer<typeof KeyModifierSchema>;

/**
 * HTML `<input type="...">` values that do NOT accept text editing and therefore
 * do not trigger Electron OSR editable-OOPIF focus/input crashes.
 */
export const NON_TEXT_INPUT_TYPES: ReadonlySet<string> = new Set([
  'button',
  'submit',
  'reset',
  'checkbox',
  'radio',
  'range',
  'color',
  'file',
  'image',
  'hidden',
]);

const LABEL_INTERACTIVE_STOP_TAGS: ReadonlySet<string> = new Set([
  'button',
  'a',
  'select',
  'input',
  'textarea',
  'summary',
]);

const LABELABLE_TAGS: ReadonlySet<string> = new Set([
  'button',
  'input',
  'meter',
  'output',
  'progress',
  'select',
  'textarea',
]);

const MODIFIER_BITS: Record<KeyModifier, number> = {
  Alt: 1,
  Control: 2,
  Meta: 4,
  Shift: 8,
};

const SPECIAL_KEY_CODES: Readonly<
  Record<string, { code: string; keyCode: number; text?: string }>
> = {
  Enter: { code: 'Enter', keyCode: 13, text: '\r' },
  Tab: { code: 'Tab', keyCode: 9 },
  Escape: { code: 'Escape', keyCode: 27 },
  Backspace: { code: 'Backspace', keyCode: 8 },
  Delete: { code: 'Delete', keyCode: 46 },
  Insert: { code: 'Insert', keyCode: 45 },
  ArrowUp: { code: 'ArrowUp', keyCode: 38 },
  ArrowDown: { code: 'ArrowDown', keyCode: 40 },
  ArrowLeft: { code: 'ArrowLeft', keyCode: 37 },
  ArrowRight: { code: 'ArrowRight', keyCode: 39 },
  Home: { code: 'Home', keyCode: 36 },
  End: { code: 'End', keyCode: 35 },
  PageUp: { code: 'PageUp', keyCode: 33 },
  PageDown: { code: 'PageDown', keyCode: 34 },
  Space: { code: 'Space', keyCode: 32, text: ' ' },
  ' ': { code: 'Space', keyCode: 32, text: ' ' },
};

export type EditableNodeResolution =
  | { editable: true; focusBackendNodeId: number }
  | { editable: false };

interface CdpDomNode {
  nodeId?: number;
  backendNodeId?: number;
  nodeType?: number;
  nodeName?: string;
  localName?: string;
  attributes?: string[];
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

function getTagName(node: CdpDomNode): string {
  return (node.localName ?? node.nodeName ?? '').toLowerCase();
}

function isDirectlyEditableElement(node: CdpDomNode): boolean {
  const tag = getTagName(node);
  const attrs = parseAttributes(node.attributes);
  if (tag === 'textarea') {
    return !attrs.has('disabled');
  }
  if (tag === 'input') {
    if (attrs.has('disabled')) {
      return false;
    }
    const inputType = attrs.get('type')?.trim().toLowerCase() ?? '';
    return !NON_TEXT_INPUT_TYPES.has(inputType);
  }
  return false;
}

function getContentEditableState(node: CdpDomNode): 'editable' | 'false' | 'inherit' {
  const attrs = parseAttributes(node.attributes);
  if (!attrs.has('contenteditable')) {
    return 'inherit';
  }
  const value = (attrs.get('contenteditable') ?? '').trim().toLowerCase();
  if (value === '' || value === 'true' || value === 'plaintext-only') {
    return 'editable';
  }
  if (value === 'false') {
    return 'false';
  }
  return 'inherit';
}

interface DomPathResult {
  docAncestors: CdpDomNode[];
  treeScopeRoot: CdpDomNode;
}

function findNodePath(
  node: CdpDomNode,
  targetBackendNodeId: number,
  docAncestors: CdpDomNode[],
  treeScopeRoot: CdpDomNode,
): DomPathResult | null {
  const nextAncestors = [...docAncestors, node];
  if (node.backendNodeId === targetBackendNodeId) {
    return { docAncestors: nextAncestors, treeScopeRoot };
  }

  if (node.children) {
    for (const child of node.children) {
      const found = findNodePath(child, targetBackendNodeId, nextAncestors, treeScopeRoot);
      if (found) {
        return found;
      }
    }
  }

  if (node.shadowRoots) {
    for (const shadowRoot of node.shadowRoots) {
      // Shadow roots establish a new ID tree scope; traverse inside them.
      const found = findNodePath(shadowRoot, targetBackendNodeId, nextAncestors, shadowRoot);
      if (found) {
        return found;
      }
    }
  }

  if (node.contentDocument) {
    // Crossing a contentDocument boundary resets BOTH contenteditable inheritance and <label for> ID scope.
    const found = findNodePath(
      node.contentDocument,
      targetBackendNodeId,
      [],
      node.contentDocument,
    );
    if (found) {
      return found;
    }
  }

  return null;
}

function findElementByIdInTreeScope(
  root: CdpDomNode,
  id: string,
): CdpDomNode | null {
  const attrs = parseAttributes(root.attributes);
  if (attrs.get('id') === id) {
    return root;
  }
  if (root.children) {
    for (const child of root.children) {
      const found = findElementByIdInTreeScope(child, id);
      if (found) {
        return found;
      }
    }
  }
  // Do NOT cross into shadowRoots or contentDocument when resolving <label for="id">.
  return null;
}

function findFirstLabelableDescendant(node: CdpDomNode): CdpDomNode | null {
  if (!node.children) {
    return null;
  }
  for (const child of node.children) {
    const tag = getTagName(child);
    if (LABELABLE_TAGS.has(tag)) {
      if (tag === 'input') {
        const type = parseAttributes(child.attributes).get('type')?.trim().toLowerCase() ?? '';
        if (type === 'hidden') {
          continue;
        }
      }
      return child;
    }
    const nested = findFirstLabelableDescendant(child);
    if (nested) {
      return nested;
    }
  }
  return null;
}

/**
 * Inserts text over CDP in a way that is crash-free on Electron 35.7.5 Windows OSR OOPIFs:
 * - Root session (`cdpSessionId === undefined`): uses `Input.insertText`.
 * - OOPIF session (`cdpSessionId !== undefined`): normalizes newlines to `\r` and dispatches
 *   per-Unicode-code-point `Input.dispatchKeyEvent({ type: 'char', text: ch })`.
 *
 * Security invariant: NEVER logs `text`.
 */
export type IsolatedWorldRunResult =
  | { available: false }
  | { available: true; handled: boolean };

interface CdpFrameTreeResult {
  frameTree?: {
    frame?: {
      id?: string;
    };
  };
}

interface CdpCreateIsolatedWorldResult {
  executionContextId?: number;
}

interface CdpEvaluateObjectResult {
  result?: {
    objectId?: string;
    value?: unknown;
  };
  exceptionDetails?: unknown;
}

interface CdpCallFunctionResult {
  result?: {
    value?: unknown;
  };
  exceptionDetails?: unknown;
}

/**
 * Caches `cdpSessionId -> executionContextId` per `CdpSessionTransport` so we do not
 * allocate a brand-new Blink `DOMWrapperWorld` + V8 `Context` on every OOPIF keystroke.
 * Stale contexts (e.g. after frame navigation/reload) are evicted and recreated on demand.
 */
const isolatedContextCache = new WeakMap<CdpSessionTransport, Map<string, number>>();

function getSessionContextCache(cdp: CdpSessionTransport): Map<string, number> {
  let map = isolatedContextCache.get(cdp);
  if (!map) {
    map = new Map<string, number>();
    isolatedContextCache.set(cdp, map);
  }
  return map;
}

async function resolveOopifIsolatedContext(
  cdp: CdpSessionTransport,
  cdpSessionId: string,
  forceRefresh = false,
): Promise<number | null> {
  const cache = getSessionContextCache(cdp);
  if (!forceRefresh) {
    const cached = cache.get(cdpSessionId);
    if (typeof cached === 'number') {
      return cached;
    }
  } else {
    cache.delete(cdpSessionId);
  }

  try {
    const ft = await cdp.send<CdpFrameTreeResult>('Page.getFrameTree', {}, cdpSessionId);
    const frameId = ft?.frameTree?.frame?.id;
    if (!frameId) {
      return null;
    }
    const world = await cdp.send<CdpCreateIsolatedWorldResult>(
      'Page.createIsolatedWorld',
      {
        frameId,
        worldName: 'fish_oopif_input',
        grantUniveralAccess: false,
      },
      cdpSessionId,
    );
    if (typeof world?.executionContextId === 'number') {
      cache.set(cdpSessionId, world.executionContextId);
      return world.executionContextId;
    }
    return null;
  } catch {
    return null;
  }
}

async function acquireIsolatedGlobalAnchor(
  cdp: CdpSessionTransport,
  cdpSessionId: string,
): Promise<string | null> {
  const cache = getSessionContextCache(cdp);
  const hadCached = cache.has(cdpSessionId);

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const forceRefresh = attempt > 0;
    const contextId = await resolveOopifIsolatedContext(cdp, cdpSessionId, forceRefresh);
    if (contextId === null) {
      return null;
    }
    try {
      const anchor = await cdp.send<CdpEvaluateObjectResult>(
        'Runtime.evaluate',
        {
          expression: 'globalThis',
          contextId,
          returnByValue: false,
          silent: true,
        },
        cdpSessionId,
      );
      const objectId = anchor?.result?.objectId;
      if (objectId && !anchor?.exceptionDetails) {
        return objectId;
      }
      cache.delete(cdpSessionId);
      if (!hadCached && attempt === 0) {
        return null;
      }
    } catch {
      cache.delete(cdpSessionId);
      if (!hadCached && attempt === 0) {
        return null;
      }
    }
  }
  return null;
}

async function runInOopifIsolatedWorld(
  cdp: CdpSessionTransport,
  cdpSessionId: string,
  functionDeclaration: string,
  args: Array<{ value: unknown }>,
): Promise<IsolatedWorldRunResult> {
  const objectId = await acquireIsolatedGlobalAnchor(cdp, cdpSessionId);
  if (!objectId) {
    return { available: false };
  }
  try {
    const callRes = await cdp.send<CdpCallFunctionResult>(
      'Runtime.callFunctionOn',
      {
        objectId,
        functionDeclaration,
        arguments: args,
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

const OOPIF_NON_TEXT_TYPES_EXPR =
  "new Set(['button','submit','reset','checkbox','radio','range','color','file','image','hidden'])";

const DEEP_ACTIVE_ELEMENT_SNIPPET = `
  let el = document.activeElement;
  for (let d = 0; d < 16 && el; d += 1) {
    if (el.shadowRoot && el.shadowRoot.activeElement && el.shadowRoot.activeElement !== el) {
      el = el.shadowRoot.activeElement;
      continue;
    }
    try {
      if (el.contentDocument && el.contentDocument.activeElement && el.contentDocument.activeElement !== el) {
        el = el.contentDocument.activeElement;
        continue;
      }
    } catch {}
    break;
  }
`;

const OOPIF_INSERT_TEXT_FN = `function(text) {
  ${DEEP_ACTIVE_ELEMENT_SNIPPET}
  if (!el) return false;
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  const nonText = ${OOPIF_NON_TEXT_TYPES_EXPR};
  const tag = (el.tagName || '').toLowerCase();
  const inputType = tag === 'input' ? (el.type || '').toLowerCase() : '';

  if (el instanceof win.HTMLTextAreaElement || (el instanceof win.HTMLInputElement && !nonText.has(inputType))) {
    if (el.disabled || el.readOnly) return true;
    const val = el.value;
    const start = typeof el.selectionStart === 'number' ? el.selectionStart : val.length;
    const end = typeof el.selectionEnd === 'number' ? el.selectionEnd : val.length;
    let chunk = text;
    if (typeof el.maxLength === 'number' && el.maxLength >= 0) {
      const remaining = Math.max(0, el.maxLength - (val.length - (end - start)));
      chunk = text.slice(0, remaining);
    }
    if (chunk.length === 0) return true;
    if (typeof el.setRangeText === 'function') {
      try {
        el.setRangeText(chunk, start, end, 'end');
      } catch {
        el.value = val.slice(0, start) + chunk + val.slice(end);
      }
    } else {
      el.value = val.slice(0, start) + chunk + val.slice(end);
    }
    el.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'insertText', data: chunk }));
    return true;
  }

  if (el.isContentEditable) {
    const sel = win.getSelection();
    if (sel && sel.rangeCount > 0 && el.contains(sel.getRangeAt(0).commonAncestorContainer)) {
      const range = sel.getRangeAt(0);
      range.deleteContents();
      const tn = doc.createTextNode(text);
      range.insertNode(tn);
      range.setStartAfter(tn);
      range.collapse(true);
      sel.removeAllRanges();
      sel.addRange(range);
    } else {
      const tn = doc.createTextNode(text);
      el.appendChild(tn);
      if (sel) {
        const range = doc.createRange();
        range.setStartAfter(tn);
        range.collapse(true);
        sel.removeAllRanges();
        sel.addRange(range);
      }
    }
    el.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
    return true;
  }

  if (el instanceof win.HTMLSelectElement && !el.disabled) {
    const needle = text.trim().toLowerCase();
    let matchIdx = -1;
    for (let i = 0; i < el.options.length; i += 1) {
      const opt = el.options[i];
      if (!opt || opt.disabled) continue;
      if (opt.value === text || opt.text.trim() === text.trim()) {
        matchIdx = i;
        break;
      }
    }
    if (matchIdx === -1 && needle.length > 0) {
      for (let i = 0; i < el.options.length; i += 1) {
        const opt = el.options[i];
        if (!opt || opt.disabled) continue;
        if (opt.text.trim().toLowerCase().startsWith(needle)) {
          matchIdx = i;
          break;
        }
      }
    }
    if (matchIdx >= 0 && el.selectedIndex !== matchIdx) {
      el.selectedIndex = matchIdx;
      el.dispatchEvent(new win.Event('input', { bubbles: true }));
      el.dispatchEvent(new win.Event('change', { bubbles: true }));
    }
    return matchIdx >= 0;
  }

  if (
    text === ' ' &&
    !el.disabled &&
    (el instanceof win.HTMLButtonElement ||
      tag === 'summary' ||
      (el instanceof win.HTMLInputElement &&
        (inputType === 'button' ||
          inputType === 'submit' ||
          inputType === 'reset' ||
          inputType === 'checkbox' ||
          inputType === 'radio')))
  ) {
    const kd = new win.KeyboardEvent('keydown', { key: ' ', code: 'Space', bubbles: true, cancelable: true });
    const notPrevented = el.dispatchEvent(kd);
    if (notPrevented) {
      el.click();
    }
    el.dispatchEvent(new win.KeyboardEvent('keyup', { key: ' ', code: 'Space', bubbles: true }));
    return true;
  }

  return false;
}`;

const OOPIF_DELETE_FN = `function(direction, keyName, codeName) {
  ${DEEP_ACTIVE_ELEMENT_SNIPPET}
  if (!el) el = document.body;
  if (!el) return false;
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  const nonText = ${OOPIF_NON_TEXT_TYPES_EXPR};
  const kd = new win.KeyboardEvent('keydown', { key: keyName, code: codeName, bubbles: true, cancelable: true });
  const notPrevented = el.dispatchEvent(kd);
  if (notPrevented) {
    if (el instanceof win.HTMLTextAreaElement || (el instanceof win.HTMLInputElement && !nonText.has((el.type || '').toLowerCase()))) {
      if (!el.disabled && !el.readOnly) {
        const val = el.value;
        const start = typeof el.selectionStart === 'number' ? el.selectionStart : val.length;
        const end = typeof el.selectionEnd === 'number' ? el.selectionEnd : val.length;
        let delStart = start;
        let delEnd = end;
        if (start === end) {
          if (direction === 'backward' && start > 0) {
            delStart = start - 1;
          } else if (direction === 'forward' && end < val.length) {
            delEnd = end + 1;
          }
        }
        if (delEnd > delStart) {
          if (typeof el.setRangeText === 'function') {
            try {
              el.setRangeText('', delStart, delEnd, 'end');
            } catch {
              el.value = val.slice(0, delStart) + val.slice(delEnd);
            }
          } else {
            el.value = val.slice(0, delStart) + val.slice(delEnd);
          }
          el.dispatchEvent(new win.InputEvent('input', {
            bubbles: true,
            inputType: direction === 'backward' ? 'deleteContentBackward' : 'deleteContentForward',
          }));
        }
      }
    } else if (el.isContentEditable) {
      const sel = win.getSelection();
      if (sel && sel.rangeCount > 0 && el.contains(sel.getRangeAt(0).commonAncestorContainer)) {
        if (!sel.isCollapsed) {
          sel.deleteFromDocument();
        } else if (typeof sel.modify === 'function') {
          sel.modify('extend', direction, 'character');
          if (sel.rangeCount > 0 && el.contains(sel.getRangeAt(0).commonAncestorContainer)) {
            sel.deleteFromDocument();
          }
        }
        el.dispatchEvent(new win.InputEvent('input', {
          bubbles: true,
          inputType: direction === 'backward' ? 'deleteContentBackward' : 'deleteContentForward',
        }));
      }
    }
  }
  el.dispatchEvent(new win.KeyboardEvent('keyup', { key: keyName, code: codeName, bubbles: true }));
  return true;
}`;

const OOPIF_ENTER_FN = `function(hasCommandModifier) {
  ${DEEP_ACTIVE_ELEMENT_SNIPPET}
  if (!el) el = document.body;
  if (!el) return false;
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  const kd = new win.KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true });
  const notPrevented = el.dispatchEvent(kd);
  if (notPrevented && !hasCommandModifier) {
    if (el instanceof win.HTMLTextAreaElement && !el.disabled && !el.readOnly) {
      const val = el.value;
      const start = typeof el.selectionStart === 'number' ? el.selectionStart : val.length;
      const end = typeof el.selectionEnd === 'number' ? el.selectionEnd : val.length;
      if (typeof el.setRangeText === 'function') {
        el.setRangeText('\\n', start, end, 'end');
      } else {
        el.value = val.slice(0, start) + '\\n' + val.slice(end);
      }
      el.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'insertLineBreak' }));
    } else if (
      el instanceof win.HTMLButtonElement ||
      (el instanceof win.HTMLAnchorElement && el.hasAttribute('href')) ||
      (el instanceof win.HTMLInputElement && (el.type === 'button' || el.type === 'submit' || el.type === 'reset'))
    ) {
      if (!el.disabled) {
        el.click();
      }
    } else if (el instanceof win.HTMLInputElement && el.form && typeof el.form.requestSubmit === 'function') {
      try { el.form.requestSubmit(); } catch {}
    }
  }
  el.dispatchEvent(new win.KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', bubbles: true }));
  return true;
}`;

const OOPIF_CLEAR_FN = `function() {
  ${DEEP_ACTIVE_ELEMENT_SNIPPET}
  if (!el) return false;
  const doc = el.ownerDocument || document;
  const win = doc.defaultView || window;
  const nonText = ${OOPIF_NON_TEXT_TYPES_EXPR};
  if (el instanceof win.HTMLTextAreaElement || (el instanceof win.HTMLInputElement && !nonText.has((el.type || '').toLowerCase()))) {
    if (el.disabled || el.readOnly) return true;
    const len = el.value.length;
    if (len > 0) {
      if (typeof el.setRangeText === 'function') {
        try {
          el.setRangeText('', 0, len, 'end');
        } catch {
          el.value = '';
        }
      } else {
        el.value = '';
      }
      el.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'deleteContentBackward' }));
    }
    return true;
  }
  if (el.isContentEditable) {
    el.textContent = '';
    el.dispatchEvent(new win.InputEvent('input', { bubbles: true, inputType: 'deleteContentBackward' }));
    return true;
  }
  return false;
}`;

/**
 * Inserts text into the active element in a CDP session without triggering Electron 35.7.5
 * Windows OSR OOPIF crashes (`0xC0000005`):
 * - Root session (`cdpSessionId === undefined`): uses `Input.insertText`.
 * - OOPIF session (`cdpSessionId !== undefined`): uses a cached isolated V8 world
 *   (`Page.createIsolatedWorld` + `setRangeText`/Range/`HTMLSelectElement`/Space activation,
 *   piercing open Shadow DOM and same-origin subframes, returning ONLY boolean, releasing
 *   `objectId` in `finally`). Falls back to per-codepoint `Input.dispatchKeyEvent({ type: 'char' })`
 *   ONLY when `Page.createIsolatedWorld` is unavailable (e.g. minimal unit-test mocks).
 * Never logs `text`.
 */
export async function dispatchTextCdp(
  cdp: CdpSessionTransport,
  text: string,
  cdpSessionId?: string,
): Promise<void> {
  if (text.length === 0) {
    return;
  }
  if (cdpSessionId === undefined) {
    await cdp.send('Input.insertText', { text });
    return;
  }
  const isolatedRes = await runInOopifIsolatedWorld(cdp, cdpSessionId, OOPIF_INSERT_TEXT_FN, [
    { value: text },
  ]);
  if (isolatedRes.available) {
    return;
  }
  const normalized = text.replace(/\r\n|\n/g, '\r');
  for (const ch of normalized) {
    await cdp.send('Input.dispatchKeyEvent', { type: 'char', text: ch }, cdpSessionId);
  }
}

export async function dispatchOopifDeleteKey(
  cdp: CdpSessionTransport,
  key: 'Backspace' | 'Delete',
  code: string,
  cdpSessionId: string,
): Promise<IsolatedWorldRunResult> {
  return runInOopifIsolatedWorld(cdp, cdpSessionId, OOPIF_DELETE_FN, [
    { value: key === 'Backspace' ? 'backward' : 'forward' },
    { value: key },
    { value: code },
  ]);
}

export async function dispatchOopifEnterKey(
  cdp: CdpSessionTransport,
  hasCommandModifier: boolean,
  cdpSessionId: string,
): Promise<IsolatedWorldRunResult> {
  return runInOopifIsolatedWorld(cdp, cdpSessionId, OOPIF_ENTER_FN, [
    { value: hasCommandModifier },
  ]);
}

/**
 * Dispatches a single key press/chord over CDP with OSR-safe OOPIF handling:
 * - Root session (`cdpSessionId === undefined`): preserves existing `keyDown`/`rawKeyDown` + `keyUp`.
 * - OOPIF session (`cdpSessionId !== undefined`):
 *   - Printable key without command modifiers (including `'Space'` -> `' '`): `dispatchTextCdp`.
 *   - `'Enter'`: `rawKeyDown` (no vkey/text) + `char '\r'` (when no cmd mod) + `keyUp` (no vkey).
 *   - `'Backspace'` / `'Delete'`: `rawKeyDown` (no vkey/commands) + untainted `document.execCommand`
 *     when `!redactor.isSessionTainted() && !hasCommandModifier && !hasShift` + `keyUp` (no vkey).
 *   - Other control keys/chords: `rawKeyDown` (no vkey/text) + `keyUp` (no vkey).
 */
export async function dispatchSingleKeyCdp(
  cdp: CdpSessionTransport,
  redactor: RedactorGuard,
  key: string,
  modifiers: readonly KeyModifier[],
  cdpSessionId?: string,
): Promise<void> {
  let modifierMask = 0;
  for (const mod of modifiers) {
    modifierMask |= MODIFIER_BITS[mod];
  }

  const normalizedKey = key === 'Space' ? ' ' : key;
  const special = SPECIAL_KEY_CODES[key] ?? SPECIAL_KEY_CODES[normalizedKey];
  const hasCommandModifier =
    modifiers.includes('Control') ||
    modifiers.includes('Meta') ||
    modifiers.includes('Alt');
  const hasShift = modifiers.includes('Shift');

  const code =
    special?.code ??
    (normalizedKey.length === 1 && /[a-z]/i.test(normalizedKey)
      ? `Key${normalizedKey.toUpperCase()}`
      : normalizedKey.length === 1 && /[0-9]/.test(normalizedKey)
        ? `Digit${normalizedKey}`
        : normalizedKey);

  if (cdpSessionId === undefined) {
    const isPrintable = !hasCommandModifier && Array.from(normalizedKey).length === 1;
    const text = hasCommandModifier ? undefined : (special?.text ?? (isPrintable ? normalizedKey : undefined));
    const windowsVirtualKeyCode =
      special?.keyCode ??
      (normalizedKey.length === 1 ? normalizedKey.toUpperCase().charCodeAt(0) : 0);

    await cdp.send('Input.dispatchKeyEvent', {
      type: text ? 'keyDown' : 'rawKeyDown',
      key: normalizedKey,
      code,
      windowsVirtualKeyCode,
      nativeVirtualKeyCode: windowsVirtualKeyCode,
      modifiers: modifierMask,
      ...(text !== undefined ? { text, unmodifiedText: text } : {}),
    });

    await cdp.send('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: normalizedKey,
      code,
      windowsVirtualKeyCode,
      nativeVirtualKeyCode: windowsVirtualKeyCode,
      modifiers: modifierMask,
    });
    return;
  }

  // OSR-safe OOPIF path: never send `keyDown` with `text`, and never send `windowsVirtualKeyCode` or `commands`.
  const isPrintable = !hasCommandModifier && Array.from(normalizedKey).length === 1;
  if (isPrintable) {
    await dispatchTextCdp(cdp, normalizedKey, cdpSessionId);
    return;
  }

  if (normalizedKey === 'Enter') {
    if (!hasCommandModifier) {
      const enterRes = await dispatchOopifEnterKey(cdp, false, cdpSessionId);
      if (enterRes.available) {
        return;
      }
    }
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'rawKeyDown',
        key: 'Enter',
        code: 'Enter',
        modifiers: modifierMask,
      },
      cdpSessionId,
    );
    if (!hasCommandModifier) {
      await cdp.send(
        'Input.dispatchKeyEvent',
        {
          type: 'char',
          text: '\r',
        },
        cdpSessionId,
      );
    }
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'keyUp',
        key: 'Enter',
        code: 'Enter',
        modifiers: modifierMask,
      },
      cdpSessionId,
    );
    return;
  }

  if (normalizedKey === 'Backspace' || normalizedKey === 'Delete') {
    if (!hasCommandModifier && !hasShift) {
      const delRes = await dispatchOopifDeleteKey(cdp, normalizedKey, code, cdpSessionId);
      if (delRes.available) {
        return;
      }
      if (!redactor.isSessionTainted()) {
        const execCmd = normalizedKey === 'Backspace' ? 'delete' : 'forwardDelete';
        const keyLiteral = JSON.stringify(normalizedKey);
        const codeLiteral = JSON.stringify(code);
        try {
          await cdp.send(
            'Runtime.evaluate',
            {
              expression: `(() => {
                const el = document.activeElement || document.body;
                if (!el) return false;
                const kd = new KeyboardEvent('keydown', { key: ${keyLiteral}, code: ${codeLiteral}, bubbles: true, cancelable: true });
                const notPrevented = el.dispatchEvent(kd);
                if (notPrevented) {
                  document.execCommand('${execCmd}');
                }
                el.dispatchEvent(new KeyboardEvent('keyup', { key: ${keyLiteral}, code: ${codeLiteral}, bubbles: true }));
                return true;
              })()`,
              returnByValue: true,
            },
            cdpSessionId,
          );
          return;
        } catch {
          // Fall through to pure-CDP safe sequence when Runtime.evaluate is unavailable.
        }
      }
    }

    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'rawKeyDown',
        key: normalizedKey,
        code,
        modifiers: modifierMask,
      },
      cdpSessionId,
    );
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'keyUp',
        key: normalizedKey,
        code,
        modifiers: modifierMask,
      },
      cdpSessionId,
    );
    return;
  }

  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'rawKeyDown',
      key: normalizedKey,
      code,
      modifiers: modifierMask,
    },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyUp',
      key: normalizedKey,
      code,
      modifiers: modifierMask,
    },
    cdpSessionId,
  );
}

/**
 * Clears the currently focused input in an OSR-safe, taint-respecting manner:
 * - Root session: `Control+a` followed by `Backspace`.
 * - OOPIF session (untainted): `document.execCommand('selectAll'); document.execCommand('delete');`.
 * - OOPIF session (tainted): pure-CDP `rawKeyDown`/`keyUp` without vkey/commands (zero page JS).
 */
export async function clearFocusedInputOopifSafe(
  cdp: CdpSessionTransport,
  redactor: RedactorGuard,
  cdpSessionId?: string,
): Promise<void> {
  if (cdpSessionId === undefined) {
    await dispatchSingleKeyCdp(cdp, redactor, 'a', ['Control'], undefined);
    await dispatchSingleKeyCdp(cdp, redactor, 'Backspace', [], undefined);
    return;
  }

  const clearRes = await runInOopifIsolatedWorld(cdp, cdpSessionId, OOPIF_CLEAR_FN, []);
  if (clearRes.available) {
    return;
  }

  if (!redactor.isSessionTainted()) {
    try {
      await cdp.send(
        'Runtime.evaluate',
        {
          expression: "document.execCommand('selectAll'); document.execCommand('delete');",
          returnByValue: true,
        },
        cdpSessionId,
      );
      return;
    } catch {
      // Fall through to pure-CDP safe sequence when Runtime.evaluate is unavailable.
    }
  }

  await dispatchSingleKeyCdp(cdp, redactor, 'a', ['Control'], cdpSessionId);
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'rawKeyDown',
      key: 'Backspace',
      code: 'Backspace',
      modifiers: 0,
    },
    cdpSessionId,
  );
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyUp',
      key: 'Backspace',
      code: 'Backspace',
      modifiers: 0,
    },
    cdpSessionId,
  );
}

/**
 * Resolves whether a DOM node inside a CDP session represents (or activates) an editable
 * text target that should be focused via `DOM.focus` on Electron OSR OOPIFs:
 * - `<textarea>` (not disabled)
 * - `<input>` (not disabled, excluding `NON_TEXT_INPUT_TYPES`)
 * - `[contenteditable]` (`"" | "true" | "plaintext-only"`, stopping at `"false"`)
 * - `<label>` (including nested non-interactive descendants like `<span>`, stopping at
 *   interactive controls like `<button>`/`<a>`, resolving `for` ID or descendant editable input)
 *
 * Traverses `shadowRoots` and resets both `contenteditable` inheritance and `<label for>`
 * ID scope across `contentDocument` boundaries.
 */
export async function resolveEditableNodeInSession(
  cdp: CdpSessionTransport,
  backendNodeId: number,
  cdpSessionId?: string,
): Promise<EditableNodeResolution> {
  if (!Number.isInteger(backendNodeId) || backendNodeId <= 0) {
    return { editable: false };
  }

  let hitNode: CdpDomNode | undefined;
  try {
    const described = await cdp.send<CdpDescribeNodeResult>(
      'DOM.describeNode',
      { backendNodeId, depth: 0 },
      cdpSessionId,
    );
    hitNode = described?.node;
  } catch {
    return { editable: false };
  }

  if (!hitNode) {
    return { editable: false };
  }

  const effectiveHitId = hitNode.backendNodeId ?? backendNodeId;
  if (isDirectlyEditableElement(hitNode)) {
    return { editable: true, focusBackendNodeId: effectiveHitId };
  }

  const hitCeState = getContentEditableState(hitNode);
  if (hitCeState === 'editable') {
    return { editable: true, focusBackendNodeId: effectiveHitId };
  }

  const hitTag = getTagName(hitNode);
  if (
    hitTag === 'input' ||
    hitTag === 'textarea' ||
    hitTag === 'select' ||
    hitTag === 'button'
  ) {
    return { editable: false };
  }

  let docRoot: CdpDomNode | undefined;
  try {
    const doc = await cdp.send<CdpGetDocumentResult>(
      'DOM.getDocument',
      { depth: -1, pierce: true },
      cdpSessionId,
    );
    docRoot = doc?.root;
  } catch {
    return { editable: false };
  }

  if (!docRoot) {
    return { editable: false };
  }

  const path = findNodePath(docRoot, backendNodeId, [], docRoot);
  if (!path) {
    return { editable: false };
  }

  const { docAncestors, treeScopeRoot } = path;

  // 1. Check nearest [contenteditable] ancestor within the same document, stopping at "false".
  for (let i = docAncestors.length - 1; i >= 0; i -= 1) {
    const ancestor = docAncestors[i]!;
    const ceState = getContentEditableState(ancestor);
    if (ceState === 'false') {
      break;
    }
    if (ceState === 'editable') {
      const hostId = ancestor.backendNodeId;
      if (typeof hostId === 'number' && hostId > 0) {
        return { editable: true, focusBackendNodeId: hostId };
      }
      break;
    }
  }

  // 2. Check enclosing <label>, stopping at interactive controls like <button> or <a>.
  for (let i = docAncestors.length - 1; i >= 0; i -= 1) {
    const ancestor = docAncestors[i]!;
    const tag = getTagName(ancestor);
    if (LABEL_INTERACTIVE_STOP_TAGS.has(tag)) {
      return { editable: false };
    }
    if (tag === 'label') {
      const attrs = parseAttributes(ancestor.attributes);
      const forId = attrs.get('for')?.trim();
      if (forId) {
        const target = findElementByIdInTreeScope(treeScopeRoot, forId);
        if (
          target &&
          isDirectlyEditableElement(target) &&
          typeof target.backendNodeId === 'number' &&
          target.backendNodeId > 0
        ) {
          return { editable: true, focusBackendNodeId: target.backendNodeId };
        }
        return { editable: false };
      }
      const descendant = findFirstLabelableDescendant(ancestor);
      if (
        descendant &&
        isDirectlyEditableElement(descendant) &&
        typeof descendant.backendNodeId === 'number' &&
        descendant.backendNodeId > 0
      ) {
        return { editable: true, focusBackendNodeId: descendant.backendNodeId };
      }
      return { editable: false };
    }
  }

  return { editable: false };
}
