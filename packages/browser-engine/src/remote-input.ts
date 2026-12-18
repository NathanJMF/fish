import {
  INPUT_MODIFIER_ALT,
  INPUT_MODIFIER_CTRL,
  INPUT_MODIFIER_META,
  type CdpSessionTransport,
  type RedactorGuard,
  type RemoteKeyEvent,
  type RemoteMouseButton,
  type RemoteMouseEvent,
  type SelectOption,
  type SelectRect,
  type Viewport,
} from '@fish/protocol';
import { isPasswordAXNode, type CdpAXNode } from './aria-snapshot.js';

const FISH_MASKED_ATTR = 'data-fish-masked';
const BLOCKED_HEADLESS_SHORTCUT_KEYS = new Set(['s', 'p', 'o']);
const BLOCKED_HEADLESS_SHORTCUT_CODES = new Set(['KeyS', 'KeyP', 'KeyO']);

export interface RemoteInputDispatcherOptions {
  cdp: CdpSessionTransport;
  redactor: RedactorGuard;
  cdpSessionId?: string;
}

export type RemoteMouseInput = Omit<RemoteMouseEvent, 'kind'> & { kind?: 'mouse' };
export type RemoteKeyInput = Omit<RemoteKeyEvent, 'kind'> & { kind?: 'key' };

export interface OpenedSelectInfo {
  rect: SelectRect;
  options: SelectOption[];
  selectedValues: string[];
  multiple: boolean;
  backendNodeId: number;
}

export interface DispatchMouseResult {
  dispatched: boolean;
  suppressed?: boolean;
  selectOpened?: OpenedSelectInfo;
}

export interface DispatchKeyResult {
  dispatched: boolean;
  blocked?: boolean;
  reason?: 'shortcut_blocked';
  tainted?: boolean;
}

export interface DispatchInsertTextResult {
  dispatched: boolean;
  tainted: boolean;
}

interface HeldKeyRecord {
  key: string;
  code: string;
  windowsVirtualKeyCode?: number;
  location?: number;
  isKeypad?: boolean;
  modifiers: number;
}

interface HeldMouseRecord {
  button: RemoteMouseButton;
  x: number;
  y: number;
}

interface CdpDomNode {
  nodeId?: number;
  backendNodeId?: number;
  nodeType?: number;
  nodeName?: string;
  localName?: string;
  nodeValue?: string;
  attributes?: string[];
  children?: CdpDomNode[];
  shadowRoots?: CdpDomNode[];
  contentDocument?: CdpDomNode;
}

interface CdpNodeForLocationResult {
  backendNodeId?: number;
  nodeId?: number;
  frameId?: string;
}

interface CdpDescribeNodeResult {
  node?: CdpDomNode;
}

interface CdpGetDocumentResult {
  root?: CdpDomNode;
}

interface CdpBoxModelResult {
  model?: {
    border?: number[];
    content?: number[];
  };
}

interface CdpContentQuadsResult {
  quads?: number[][];
}

interface CdpResolveNodeResult {
  object?: {
    objectId?: string;
  };
}

interface CdpCallFunctionResult {
  result?: {
    value?: unknown;
  };
  exceptionDetails?: unknown;
}

interface CdpFullAXTreeResult {
  nodes?: CdpAXNode[];
}

interface CdpRuntimeEvaluateResult {
  result?: {
    value?: unknown;
  };
}

function clampCoord(value: number, max: number): number {
  const safeMax = Number.isFinite(max) && max > 0 ? max : 0;
  if (!Number.isFinite(value)) {
    return 0;
  }
  if (value < 0) return 0;
  if (value > safeMax) return safeMax;
  return value;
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

function collectTextContent(node: CdpDomNode | undefined): string {
  if (!node) {
    return '';
  }
  if (node.nodeType === 3 && typeof node.nodeValue === 'string') {
    return node.nodeValue;
  }
  if (!node.children || node.children.length === 0) {
    return '';
  }
  let text = '';
  for (const child of node.children) {
    text += collectTextContent(child);
  }
  return text;
}

function quadToSelectRect(quad: readonly number[]): SelectRect | null {
  if (quad.length < 8) {
    return null;
  }
  const xs = [quad[0]!, quad[2]!, quad[4]!, quad[6]!];
  const ys = [quad[1]!, quad[3]!, quad[5]!, quad[7]!];
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const width = Math.max(0, maxX - minX);
  const height = Math.max(0, maxY - minY);
  if (!Number.isFinite(minX) || !Number.isFinite(minY)) {
    return null;
  }
  return { x: minX, y: minY, width, height };
}

function findAncestorSelect(
  node: CdpDomNode | undefined,
  targetBackendNodeId: number,
  currentSelect: CdpDomNode | null,
): CdpDomNode | null {
  if (!node) {
    return null;
  }
  const tag = (node.localName ?? node.nodeName ?? '').toLowerCase();
  const nextSelect = tag === 'select' ? node : currentSelect;

  if (node.backendNodeId === targetBackendNodeId) {
    return nextSelect;
  }

  if (node.children) {
    for (const child of node.children) {
      const found = findAncestorSelect(child, targetBackendNodeId, nextSelect);
      if (found) return found;
    }
  }
  if (node.shadowRoots) {
    for (const shadow of node.shadowRoots) {
      const found = findAncestorSelect(shadow, targetBackendNodeId, nextSelect);
      if (found) return found;
    }
  }
  if (node.contentDocument) {
    const found = findAncestorSelect(node.contentDocument, targetBackendNodeId, null);
    if (found) return found;
  }
  return null;
}

function extractSelectOptionsFromDom(
  selectNode: CdpDomNode,
  redactor: RedactorGuard,
): { options: SelectOption[]; selectedValues: string[]; multiple: boolean } {
  const selectAttrs = parseAttributes(selectNode.attributes);
  const multiple = selectAttrs.has('multiple');
  const options: SelectOption[] = [];
  const selectedValues: string[] = [];

  const visitChildren = (
    children: readonly CdpDomNode[] | undefined,
    groupLabel?: string,
    groupDisabled = false,
  ): void => {
    if (!children) return;
    for (const child of children) {
      const tag = (child.localName ?? child.nodeName ?? '').toLowerCase();
      const attrs = parseAttributes(child.attributes);
      if (tag === 'optgroup') {
        const nextGroup = attrs.get('label');
        const nextDisabled = groupDisabled || attrs.has('disabled');
        visitChildren(
          child.children,
          nextGroup !== undefined ? redactor.scrubText(nextGroup) : groupLabel,
          nextDisabled,
        );
      } else if (tag === 'option') {
        const rawText = collectTextContent(child).trim();
        const rawLabel = (attrs.get('label') ?? rawText).trim();
        const rawValue = attrs.has('value') ? (attrs.get('value') ?? '') : rawText;
        const disabled = groupDisabled || attrs.has('disabled');
        const selected = attrs.has('selected');
        const scrubbedValue = redactor.scrubText(rawValue);
        const scrubbedLabel = redactor.scrubText(rawLabel || rawValue);

        const opt: SelectOption = {
          value: scrubbedValue,
          label: scrubbedLabel,
          disabled,
          selected,
          ...(groupLabel !== undefined ? { group: groupLabel } : {}),
        };
        options.push(opt);
        if (selected) {
          selectedValues.push(scrubbedValue);
        }
      }
    }
  };

  visitChildren(selectNode.children);

  // In HTML, a non-multiple <select> defaults to selecting the first non-disabled option if none has `selected`.
  if (!multiple && selectedValues.length === 0) {
    const firstEnabled = options.find((o) => !o.disabled);
    if (firstEnabled) {
      firstEnabled.selected = true;
      selectedValues.push(firstEnabled.value);
    }
  }

  return { options, selectedValues, multiple };
}

/**
 * Returns `true` if a key event corresponds to `Ctrl+S` / `Ctrl+P` / `Ctrl+O`
 * (or `Meta` equivalents) which must be blocked during headless remote takeover
 * so Chromium never hangs trying to open an invisible native OS dialog.
 */
export function isBlockedHeadlessShortcut(
  event: Pick<RemoteKeyInput, 'key' | 'code' | 'modifiers'>,
): boolean {
  const modifiers = event.modifiers ?? 0;
  const hasCtrlOrMeta = (modifiers & (INPUT_MODIFIER_CTRL | INPUT_MODIFIER_META)) !== 0;
  const hasAlt = (modifiers & INPUT_MODIFIER_ALT) !== 0;
  if (!hasCtrlOrMeta || hasAlt) {
    return false;
  }

  const lowerKey = event.key.trim().toLowerCase();
  return (
    BLOCKED_HEADLESS_SHORTCUT_KEYS.has(lowerKey) ||
    BLOCKED_HEADLESS_SHORTCUT_CODES.has(event.code)
  );
}

/**
 * High-fidelity CDP remote input dispatcher for Fish Owner Plane interactive takeover.
 *
 * Security & fidelity invariants:
 * - Strictly clamps mouse coordinates to `[0, viewport.width]` x `[0, viewport.height]`.
 * - Bridges native `<select>` elements on `mousePressed`: suppresses forwarding the press
 *   AND paired `mouseReleased` to Chromium, focuses via `DOM.focus`, and returns safe
 *   option metadata so the dashboard can render a local HTML popover.
 * - Blocks headless OS-dialog shortcuts (`Ctrl/Meta + S/P/O`).
 * - Suppresses `text` on `Input.dispatchKeyEvent` when Ctrl/Alt/Meta modifiers are set.
 * - Automatically taints the session (`redactor.markTainted()`) when human types (`keyDown`)
 *   or pastes (`dispatchInsertText`) into `<input type="password">` or `[data-fish-masked="1"]`.
 * - Never logs raw text passed to `dispatchInsertText`.
 * - Tracks all pressed keys & mouse buttons for clean `releaseAllHeld()` on blur/teardown.
 */
export class RemoteInputDispatcher {
  private readonly cdp: CdpSessionTransport;
  private readonly redactor: RedactorGuard;
  private readonly cdpSessionId?: string;

  private suppressedSelectMouseUp = false;
  private activeSelectBackendNodeId: number | null = null;
  private readonly heldKeys = new Map<string, HeldKeyRecord>();
  private readonly heldMouseButtons = new Map<RemoteMouseButton, HeldMouseRecord>();

  public constructor(options: RemoteInputDispatcherOptions) {
    this.cdp = options.cdp;
    this.redactor = options.redactor;
    if (options.cdpSessionId !== undefined) {
      this.cdpSessionId = options.cdpSessionId;
    }
  }

  public getHeldKeyCount(): number {
    return this.heldKeys.size;
  }

  public getHeldMouseButtonCount(): number {
    return this.heldMouseButtons.size;
  }

  public isSelectMouseUpSuppressed(): boolean {
    return this.suppressedSelectMouseUp;
  }

  public getActiveSelectBackendNodeId(): number | null {
    return this.activeSelectBackendNodeId;
  }

  /**
   * Dispatches a remote mouse event (`mousePressed`, `mouseReleased`, `mouseMoved`, `mouseWheel`)
   * with strict viewport coordinate clamping and native `<select>` popover bridging.
   */
  public async dispatchMouse(
    event: RemoteMouseInput,
    viewport: Viewport,
  ): Promise<DispatchMouseResult> {
    const x = clampCoord(event.x, viewport.width);
    const y = clampCoord(event.y, viewport.height);
    const modifiers = event.modifiers ?? 0;
    const button: RemoteMouseButton = event.button ?? (event.action === 'mouseMoved' || event.action === 'mouseWheel' ? 'none' : 'left');

    if (event.action === 'mousePressed') {
      // Check for enabled native <select> on primary button press.
      if (button === 'left') {
        const selectOpened = await this.tryOpenNativeSelect(x, y);
        if (selectOpened) {
          this.suppressedSelectMouseUp = true;
          this.activeSelectBackendNodeId = selectOpened.backendNodeId;
          return {
            dispatched: false,
            suppressed: true,
            selectOpened,
          };
        }
      }
      this.suppressedSelectMouseUp = false;
      this.activeSelectBackendNodeId = null;

      if (button !== 'none') {
        this.heldMouseButtons.set(button, { button, x, y });
      }
    } else if (event.action === 'mouseReleased') {
      if (this.suppressedSelectMouseUp) {
        this.suppressedSelectMouseUp = false;
        return {
          dispatched: false,
          suppressed: true,
        };
      }
      if (button !== 'none') {
        this.heldMouseButtons.delete(button);
      }
    } else if (event.action === 'mouseMoved') {
      // Keep last known coordinates up to date for any held buttons (e.g. during drags).
      for (const held of this.heldMouseButtons.values()) {
        held.x = x;
        held.y = y;
      }
    }

    const params: Record<string, unknown> = {
      type: event.action,
      x,
      y,
      button,
      modifiers,
    };

    if (event.buttons !== undefined) {
      params['buttons'] = event.buttons;
    }
    if (event.clickCount !== undefined) {
      params['clickCount'] = event.clickCount;
    }
    if (event.action === 'mouseWheel') {
      params['deltaX'] = Number.isFinite(event.deltaX) ? event.deltaX : 0;
      params['deltaY'] = Number.isFinite(event.deltaY) ? event.deltaY : 0;
    }

    await this.cdp.send('Input.dispatchMouseEvent', params, this.cdpSessionId);
    return { dispatched: true };
  }

  /**
   * Applies selected option value(s) to an open `<select>` element identified by `backendNodeId`
   * and dispatches bubbling `input` and `change` events.
   */
  public async chooseSelectValues(
    backendNodeId: number,
    values: readonly string[],
  ): Promise<boolean> {
    if (!Number.isInteger(backendNodeId) || backendNodeId <= 0) {
      return false;
    }

    try {
      await this.cdp.send('DOM.focus', { backendNodeId }, this.cdpSessionId);
    } catch {
      // Element may already be focused or detached.
    }

    try {
      const resolved = await this.cdp.send<CdpResolveNodeResult>(
        'DOM.resolveNode',
        { backendNodeId },
        this.cdpSessionId,
      );
      const objectId = resolved?.object?.objectId;
      if (!objectId) {
        return false;
      }

      const callResp = await this.cdp.send<CdpCallFunctionResult>(
        'Runtime.callFunctionOn',
        {
          objectId,
          functionDeclaration: `function(values) {
            if (!this || String(this.tagName || '').toLowerCase() !== 'select' || this.disabled) {
              return false;
            }
            const targetSet = new Set(Array.isArray(values) ? values : []);
            const isMultiple = Boolean(this.multiple);
            let matchedAny = false;
            const opts = Array.from(this.options || []);
            for (const opt of opts) {
              if (opt.disabled) continue;
              const match = targetSet.has(opt.value);
              if (isMultiple) {
                opt.selected = match;
                if (match) matchedAny = true;
              } else if (match && !matchedAny) {
                opt.selected = true;
                matchedAny = true;
              } else {
                opt.selected = false;
              }
            }
            this.dispatchEvent(new Event('input', { bubbles: true }));
            this.dispatchEvent(new Event('change', { bubbles: true }));
            return true;
          }`,
          arguments: [{ value: [...values] }],
          returnByValue: true,
        },
        this.cdpSessionId,
      );

      this.activeSelectBackendNodeId = null;
      if (callResp?.exceptionDetails) {
        return false;
      }
      return callResp?.result?.value === true;
    } catch {
      return false;
    }
  }

  /**
   * Dispatches a remote keyboard event (`keyDown` / `keyUp`) over CDP.
   * Blocks headless OS dialog shortcuts (`Ctrl/Meta + S/P/O`), suppresses `text` when
   * Ctrl/Alt/Meta modifiers are set, tracks held keys, and taints the session if typing
   * into `<input type="password">` or `[data-fish-masked="1"]`.
   */
  public async dispatchKey(event: RemoteKeyInput): Promise<DispatchKeyResult> {
    const modifiers = event.modifiers ?? 0;

    if (isBlockedHeadlessShortcut(event)) {
      return {
        dispatched: false,
        blocked: true,
        reason: 'shortcut_blocked',
      };
    }

    const keyId = event.code || event.key;
    const hasCommandModifier =
      (modifiers & (INPUT_MODIFIER_ALT | INPUT_MODIFIER_CTRL | INPUT_MODIFIER_META)) !== 0;

    if (event.action === 'keyDown') {
      const tainted = await this.checkAndTaintActiveSensitiveField();

      const effectiveText = hasCommandModifier
        ? undefined
        : event.text !== undefined && event.text.length > 0
          ? event.text
          : event.key === 'Enter'
            ? '\r'
            : event.key.length === 1
              ? event.key
              : undefined;

      const params: Record<string, unknown> = {
        type: effectiveText !== undefined ? 'keyDown' : 'rawKeyDown',
        key: event.key,
        code: event.code,
        modifiers,
      };

      if (event.windowsVirtualKeyCode !== undefined) {
        params['windowsVirtualKeyCode'] = event.windowsVirtualKeyCode;
        params['nativeVirtualKeyCode'] = event.windowsVirtualKeyCode;
      }
      if (event.location !== undefined) {
        params['location'] = event.location;
      }
      if (event.isKeypad !== undefined) {
        params['isKeypad'] = event.isKeypad;
      }
      if (event.autoRepeat !== undefined) {
        params['autoRepeat'] = event.autoRepeat;
      }
      if (effectiveText !== undefined) {
        params['text'] = effectiveText;
        params['unmodifiedText'] = effectiveText;
      }

      const held: HeldKeyRecord = {
        key: event.key,
        code: event.code,
        modifiers,
        ...(event.windowsVirtualKeyCode !== undefined
          ? { windowsVirtualKeyCode: event.windowsVirtualKeyCode }
          : {}),
        ...(event.location !== undefined ? { location: event.location } : {}),
        ...(event.isKeypad !== undefined ? { isKeypad: event.isKeypad } : {}),
      };
      this.heldKeys.set(keyId, held);

      await this.cdp.send('Input.dispatchKeyEvent', params, this.cdpSessionId);
      return { dispatched: true, tainted };
    }

    // keyUp
    this.heldKeys.delete(keyId);
    const params: Record<string, unknown> = {
      type: 'keyUp',
      key: event.key,
      code: event.code,
      modifiers,
    };
    if (event.windowsVirtualKeyCode !== undefined) {
      params['windowsVirtualKeyCode'] = event.windowsVirtualKeyCode;
      params['nativeVirtualKeyCode'] = event.windowsVirtualKeyCode;
    }
    if (event.location !== undefined) {
      params['location'] = event.location;
    }
    if (event.isKeypad !== undefined) {
      params['isKeypad'] = event.isKeypad;
    }

    await this.cdp.send('Input.dispatchKeyEvent', params, this.cdpSessionId);
    return { dispatched: true };
  }

  /**
   * Sends `Input.insertText` for remote paste / IME composition without logging `text`,
   * tainting the session if the active focused element is `<input type="password">` or `[data-fish-masked="1"]`.
   */
  public async dispatchInsertText(text: string): Promise<DispatchInsertTextResult> {
    if (text.length === 0) {
      return { dispatched: false, tainted: this.redactor.isSessionTainted() };
    }

    const tainted = await this.checkAndTaintActiveSensitiveField();
    await this.cdp.send('Input.insertText', { text }, this.cdpSessionId);
    return { dispatched: true, tainted };
  }

  /**
   * Releases all currently held keys and mouse buttons on blur or takeover teardown.
   */
  public async releaseAllHeld(): Promise<void> {
    this.suppressedSelectMouseUp = false;
    this.activeSelectBackendNodeId = null;

    const keysToRelease = Array.from(this.heldKeys.values());
    this.heldKeys.clear();
    for (const key of keysToRelease) {
      const params: Record<string, unknown> = {
        type: 'keyUp',
        key: key.key,
        code: key.code,
        modifiers: 0,
      };
      if (key.windowsVirtualKeyCode !== undefined) {
        params['windowsVirtualKeyCode'] = key.windowsVirtualKeyCode;
        params['nativeVirtualKeyCode'] = key.windowsVirtualKeyCode;
      }
      if (key.location !== undefined) {
        params['location'] = key.location;
      }
      if (key.isKeypad !== undefined) {
        params['isKeypad'] = key.isKeypad;
      }
      try {
        await this.cdp.send('Input.dispatchKeyEvent', params, this.cdpSessionId);
      } catch {
        // Best-effort teardown so remaining held inputs are still released.
      }
    }

    const buttonsToRelease = Array.from(this.heldMouseButtons.values());
    this.heldMouseButtons.clear();
    for (const held of buttonsToRelease) {
      try {
        await this.cdp.send(
          'Input.dispatchMouseEvent',
          {
            type: 'mouseReleased',
            x: held.x,
            y: held.y,
            button: held.button,
            buttons: 0,
            clickCount: 1,
          },
          this.cdpSessionId,
        );
      } catch {
        // Best-effort teardown.
      }
    }
  }

  private async tryOpenNativeSelect(x: number, y: number): Promise<OpenedSelectInfo | null> {
    let located: CdpNodeForLocationResult | undefined;
    try {
      located = await this.cdp.send<CdpNodeForLocationResult>(
        'DOM.getNodeForLocation',
        {
          x: Math.round(x),
          y: Math.round(y),
          includeUserAgentShadowDOM: false,
        },
        this.cdpSessionId,
      );
    } catch {
      return null;
    }

    const hitBackendId = located?.backendNodeId;
    const hitNodeId = located?.nodeId;
    if (
      (typeof hitBackendId !== 'number' || hitBackendId <= 0) &&
      (typeof hitNodeId !== 'number' || hitNodeId <= 0)
    ) {
      return null;
    }

    let described: CdpDescribeNodeResult | undefined;
    try {
      const describeParams =
        typeof hitBackendId === 'number' && hitBackendId > 0
          ? { backendNodeId: hitBackendId, depth: -1 }
          : { nodeId: hitNodeId, depth: -1 };
      described = await this.cdp.send<CdpDescribeNodeResult>(
        'DOM.describeNode',
        describeParams,
        this.cdpSessionId,
      );
    } catch {
      return null;
    }

    const hitNode = described?.node;
    if (!hitNode) {
      return null;
    }

    const hitTag = (hitNode.localName ?? hitNode.nodeName ?? '').toLowerCase();
    let selectNode: CdpDomNode | null = null;

    if (hitTag === 'select') {
      selectNode = hitNode;
    } else if (hitTag === 'option' || hitTag === 'optgroup') {
      const lookupId = hitNode.backendNodeId ?? hitBackendId;
      if (typeof lookupId === 'number' && lookupId > 0) {
        try {
          const doc = await this.cdp.send<CdpGetDocumentResult>(
            'DOM.getDocument',
            { depth: -1, pierce: true },
            this.cdpSessionId,
          );
          if (doc?.root) {
            selectNode = findAncestorSelect(doc.root, lookupId, null);
          }
        } catch {
          // Best-effort ancestor resolution.
        }
      }
    } else {
      return null;
    }

    if (!selectNode) {
      return null;
    }

    const selectBackendNodeId = selectNode.backendNodeId ?? hitBackendId;
    if (typeof selectBackendNodeId !== 'number' || selectBackendNodeId <= 0) {
      return null;
    }

    const selectAttrs = parseAttributes(selectNode.attributes);
    if (selectAttrs.has('disabled')) {
      return null;
    }

    // Focus the <select> element directly via CDP without dispatching a native mouse click.
    try {
      await this.cdp.send('DOM.focus', { backendNodeId: selectBackendNodeId }, this.cdpSessionId);
    } catch {
      // Best-effort focus.
    }

    const isSensitiveSelect =
      this.redactor.isTaintedNode(selectBackendNodeId) ||
      selectAttrs.get(FISH_MASKED_ATTR)?.trim() === '1';

    let rect = await this.readNodeRect(selectBackendNodeId);

    // When untainted and non-sensitive, read live DOM selection state via scoped callFunctionOn;
    // otherwise stay strictly in pure-CDP DOM metadata (never executing page JS on tainted sessions).
    if (!this.redactor.isSessionTainted() && !isSensitiveSelect) {
      const liveSelect = await this.tryReadLiveSelectState(selectBackendNodeId);
      if (liveSelect) {
        if (liveSelect.disabled) {
          return null;
        }
        return {
          rect: liveSelect.rect ?? rect,
          options: liveSelect.options,
          selectedValues: liveSelect.selectedValues,
          multiple: liveSelect.multiple,
          backendNodeId: selectBackendNodeId,
        };
      }
    }

    const extracted = extractSelectOptionsFromDom(selectNode, this.redactor);
    if (isSensitiveSelect) {
      return {
        rect,
        options: [],
        selectedValues: [],
        multiple: extracted.multiple,
        backendNodeId: selectBackendNodeId,
      };
    }

    return {
      rect,
      options: extracted.options,
      selectedValues: extracted.selectedValues,
      multiple: extracted.multiple,
      backendNodeId: selectBackendNodeId,
    };
  }

  private async tryReadLiveSelectState(backendNodeId: number): Promise<{
    disabled: boolean;
    rect?: SelectRect;
    options: SelectOption[];
    selectedValues: string[];
    multiple: boolean;
  } | null> {
    try {
      const resolved = await this.cdp.send<CdpResolveNodeResult>(
        'DOM.resolveNode',
        { backendNodeId },
        this.cdpSessionId,
      );
      const objectId = resolved?.object?.objectId;
      if (!objectId) {
        return null;
      }

      const resp = await this.cdp.send<CdpCallFunctionResult>(
        'Runtime.callFunctionOn',
        {
          objectId,
          functionDeclaration: `function() {
            if (!this || String(this.tagName || '').toLowerCase() !== 'select') {
              return null;
            }
            const r = this.getBoundingClientRect();
            const options = Array.from(this.options || []).map((opt) => {
              const parent = opt.parentElement;
              const isGroup = parent && String(parent.tagName || '').toLowerCase() === 'optgroup';
              return {
                value: String(opt.value ?? ''),
                label: String(opt.label || opt.textContent || opt.value || '').trim(),
                disabled: Boolean(opt.disabled || (isGroup && parent.disabled)),
                selected: Boolean(opt.selected),
                ...(isGroup && parent.label ? { group: String(parent.label) } : {}),
              };
            });
            return {
              disabled: Boolean(this.disabled),
              multiple: Boolean(this.multiple),
              rect: { x: r.x, y: r.y, width: r.width, height: r.height },
              options,
            };
          }`,
          returnByValue: true,
        },
        this.cdpSessionId,
      );

      const raw = resp?.result?.value;
      if (!raw || typeof raw !== 'object') {
        return null;
      }

      const rec = raw as Record<string, unknown>;
      const disabled = rec['disabled'] === true;
      const multiple = rec['multiple'] === true;
      const rawOptions = Array.isArray(rec['options']) ? rec['options'] : [];
      const options: SelectOption[] = [];
      const selectedValues: string[] = [];

      for (const item of rawOptions) {
        if (!item || typeof item !== 'object') continue;
        const o = item as Record<string, unknown>;
        const value = this.redactor.scrubText(typeof o['value'] === 'string' ? o['value'] : '');
        const label = this.redactor.scrubText(typeof o['label'] === 'string' ? o['label'] : value);
        const optDisabled = o['disabled'] === true;
        const selected = o['selected'] === true;
        const group =
          typeof o['group'] === 'string' ? this.redactor.scrubText(o['group']) : undefined;
        options.push({
          value,
          label,
          disabled: optDisabled,
          selected,
          ...(group !== undefined ? { group } : {}),
        });
        if (selected) {
          selectedValues.push(value);
        }
      }

      let rect: SelectRect | undefined;
      const rawRect = rec['rect'] as Record<string, unknown> | undefined;
      if (
        rawRect &&
        typeof rawRect['x'] === 'number' &&
        typeof rawRect['y'] === 'number' &&
        typeof rawRect['width'] === 'number' &&
        typeof rawRect['height'] === 'number' &&
        Number.isFinite(rawRect['x']) &&
        Number.isFinite(rawRect['y']) &&
        Number.isFinite(rawRect['width']) &&
        Number.isFinite(rawRect['height'])
      ) {
        rect = {
          x: rawRect['x'],
          y: rawRect['y'],
          width: Math.max(0, rawRect['width']),
          height: Math.max(0, rawRect['height']),
        };
      }

      return {
        disabled,
        ...(rect ? { rect } : {}),
        options,
        selectedValues,
        multiple,
      };
    } catch {
      return null;
    }
  }

  private async readNodeRect(backendNodeId: number): Promise<SelectRect> {
    try {
      const box = await this.cdp.send<CdpBoxModelResult>(
        'DOM.getBoxModel',
        { backendNodeId },
        this.cdpSessionId,
      );
      const quad = box?.model?.border ?? box?.model?.content;
      if (quad) {
        const rect = quadToSelectRect(quad);
        if (rect) return rect;
      }
    } catch {
      // Fallback to DOM.getContentQuads.
    }

    try {
      const quads = await this.cdp.send<CdpContentQuadsResult>(
        'DOM.getContentQuads',
        { backendNodeId },
        this.cdpSessionId,
      );
      const first = quads?.quads?.[0];
      if (first) {
        const rect = quadToSelectRect(first);
        if (rect) return rect;
      }
    } catch {
      // Fall through to zero rect.
    }

    return { x: 0, y: 0, width: 0, height: 0 };
  }

  /**
   * Inspects the currently focused element via pure CDP (`Accessibility.getFullAXTree` + `DOM.describeNode`,
   * with read-only untainted fallback) and marks the session tainted if it is `<input type="password">`
   * or `[data-fish-masked="1"]`.
   */
  private async checkAndTaintActiveSensitiveField(): Promise<boolean> {
    let foundFocusedAx = false;

    try {
      const axResp = await this.cdp.send<CdpFullAXTreeResult>(
        'Accessibility.getFullAXTree',
        {},
        this.cdpSessionId,
      );
      const nodes = axResp?.nodes ?? [];
      let focusedNode: CdpAXNode | null = null;
      for (const node of nodes) {
        const isFocused = node.properties?.some(
          (p) => p.name.toLowerCase() === 'focused' && p.value?.value === true,
        );
        if (!isFocused) continue;
        const role = typeof node.role?.value === 'string' ? node.role.value.toLowerCase() : '';
        if (role === 'rootwebarea' || role === 'webarea') {
          continue;
        }
        focusedNode = node;
        break;
      }

      if (focusedNode) {
        foundFocusedAx = true;
        const backendNodeId = focusedNode.backendDOMNodeId;

        if (isPasswordAXNode(focusedNode)) {
          this.redactor.markTainted();
          if (typeof backendNodeId === 'number' && backendNodeId > 0) {
            this.redactor.addTaintedNode(backendNodeId);
          }
          return true;
        }

        if (typeof backendNodeId === 'number' && backendNodeId > 0) {
          if (this.redactor.isTaintedNode(backendNodeId)) {
            this.redactor.markTainted();
            return true;
          }

          try {
            const described = await this.cdp.send<CdpDescribeNodeResult>(
              'DOM.describeNode',
              { backendNodeId, depth: 0 },
              this.cdpSessionId,
            );
            const domNode = described?.node;
            if (domNode) {
              const tag = (domNode.localName ?? domNode.nodeName ?? '').toLowerCase();
              const attrs = parseAttributes(domNode.attributes);
              const isPassword =
                tag === 'input' && attrs.get('type')?.trim().toLowerCase() === 'password';
              const isMasked = attrs.get(FISH_MASKED_ATTR)?.trim() === '1';

              if (isPassword || isMasked) {
                this.redactor.markTainted();
                this.redactor.addTaintedNode(backendNodeId);
                return true;
              }
            }
          } catch {
            // Node may have detached between AX query and describeNode.
          }
        }
      }
    } catch {
      // Fallback below when untainted.
    }

    // Fallback for minimal CDP mocks that do not implement Accessibility.getFullAXTree:
    // NEVER execute JS when already tainted, and NEVER read element `.value`!
    if (!foundFocusedAx && !this.redactor.isSessionTainted()) {
      try {
        const evalResp = await this.cdp.send<CdpRuntimeEvaluateResult>(
          'Runtime.evaluate',
          {
            expression: `(() => {
              const el = document.activeElement;
              if (!el) return false;
              const isPw = String(el.tagName || '').toLowerCase() === 'input' &&
                String(el.type || '').toLowerCase() === 'password';
              const isMasked = typeof el.getAttribute === 'function' &&
                el.getAttribute('data-fish-masked') === '1';
              return isPw || isMasked;
            })()`,
            returnByValue: true,
          },
          this.cdpSessionId,
        );
        if (evalResp?.result?.value === true) {
          this.redactor.markTainted();
          return true;
        }
      } catch {
        // Ignore if Runtime.evaluate is unavailable.
      }
    }

    return this.redactor.isSessionTainted();
  }
}
