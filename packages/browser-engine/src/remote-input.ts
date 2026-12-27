import {
  INPUT_MODIFIER_ALT,
  INPUT_MODIFIER_CTRL,
  INPUT_MODIFIER_META,
  INPUT_MODIFIER_SHIFT,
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
import {
  dispatchOopifDeleteKey,
  dispatchOopifEnterKey,
  dispatchSingleKeyCdp,
  dispatchTextCdp,
  resolveEditableNodeInSession,
} from './oopif-input.js';
import {
  queryNodeForLocationSafe,
  readSessionScrollOffset,
  type OopifHitTestResult,
  type OopifTargetRegistry,
} from './oopif-registry.js';

const FISH_MASKED_ATTR = 'data-fish-masked';
const BLOCKED_HEADLESS_SHORTCUT_KEYS = new Set(['s', 'p', 'o']);
const BLOCKED_HEADLESS_SHORTCUT_CODES = new Set(['KeyS', 'KeyP', 'KeyO']);

export interface RemoteInputDispatcherOptions {
  cdp: CdpSessionTransport;
  redactor: RedactorGuard;
  cdpSessionId?: string;
  oopifRegistry?: OopifTargetRegistry;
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
  cdpSessionId?: string;
  omitVirtualKeyCode?: boolean;
}

interface HeldMouseRecord {
  button: RemoteMouseButton;
  x: number;
  y: number;
  cdpSessionId?: string;
}

interface PointerCaptureState {
  cdpSessionId?: string;
  originX: number;
  originY: number;
  scaleX: number;
  scaleY: number;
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
 * - Routes mouse/drag/wheel/keyboard/paste events cleanly into nested cross-origin OOPIFs
 *   via `OopifTargetRegistry`, with OSR-safe editable focus (`DOM.focus`) and per-codepoint
 *   `type: 'char'` text dispatch.
 * - Bridges native `<select>` elements on `mousePressed`: suppresses forwarding the press
 *   AND paired `mouseReleased` to Chromium, focuses via `DOM.focus`, and returns safe
 *   option metadata mapped back to root viewport coordinates so the dashboard can render
 *   a local HTML popover.
 * - Blocks headless OS-dialog shortcuts (`Ctrl/Meta + S/P/O`).
 * - Suppresses `text` on `Input.dispatchKeyEvent` when Ctrl/Alt/Meta modifiers are set.
 * - Automatically taints the session (`redactor.markTainted()`) when human types (`keyDown`)
 *   or pastes (`dispatchInsertText`) into `<input type="password">` or `[data-fish-masked="1"]`.
 * - Never logs raw text passed to `dispatchInsertText`.
 * - Tracks all pressed keys & mouse buttons (per `cdpSessionId`) for clean `releaseAllHeld()`
 *   on blur/teardown/OOPIF detach.
 */
export class RemoteInputDispatcher {
  private readonly cdp: CdpSessionTransport;
  private readonly redactor: RedactorGuard;
  private readonly cdpSessionId?: string;
  private readonly oopifRegistry?: OopifTargetRegistry;
  private readonly unsubscribeDetach?: () => void;

  private pointerCapture: PointerCaptureState | null = null;
  private focusedCdpSessionId: string | undefined = undefined;
  private focusedBackendNodeId: number | null = null;
  private focusedFrameId: string | undefined = undefined;
  private suppressedMouseUpButton: RemoteMouseButton | null = null;
  private activeSelectBackendNodeId: number | null = null;
  private activeSelectCdpSessionId: string | undefined = undefined;
  private readonly heldKeys = new Map<string, HeldKeyRecord>();
  private readonly heldMouseButtons = new Map<RemoteMouseButton, HeldMouseRecord>();

  public constructor(options: RemoteInputDispatcherOptions) {
    this.cdp = options.cdp;
    this.redactor = options.redactor;
    if (options.cdpSessionId !== undefined) {
      this.cdpSessionId = options.cdpSessionId;
    }
    if (options.oopifRegistry !== undefined) {
      this.oopifRegistry = options.oopifRegistry;
      this.unsubscribeDetach = this.oopifRegistry.onDetach((detachedIds) => {
        this.handleSessionsDetached(detachedIds);
      });
    }
  }

  public dispose(): void {
    this.unsubscribeDetach?.();
    this.resetNavigationState();
  }

  public resetNavigationState(): void {
    this.pointerCapture = null;
    this.focusedCdpSessionId = undefined;
    this.focusedBackendNodeId = null;
    this.focusedFrameId = undefined;
    this.suppressedMouseUpButton = null;
    this.activeSelectBackendNodeId = null;
    this.activeSelectCdpSessionId = undefined;
    this.heldKeys.clear();
    this.heldMouseButtons.clear();
  }

  public getHeldKeyCount(): number {
    return this.heldKeys.size;
  }

  public getHeldMouseButtonCount(): number {
    return this.heldMouseButtons.size;
  }

  public isSelectMouseUpSuppressed(): boolean {
    return this.suppressedMouseUpButton !== null && this.activeSelectBackendNodeId !== null;
  }

  public getActiveSelectBackendNodeId(): number | null {
    return this.activeSelectBackendNodeId;
  }

  /**
   * Dispatches a remote mouse event (`mousePressed`, `mouseReleased`, `mouseMoved`, `mouseWheel`)
   * with strict viewport coordinate clamping, nested OOPIF routing, pointer capture,
   * native `<select>` popover bridging, and OSR-safe OOPIF editable focusing.
   */
  public async dispatchMouse(
    event: RemoteMouseInput,
    viewport: Viewport,
  ): Promise<DispatchMouseResult> {
    const x = clampCoord(event.x, viewport.width);
    const y = clampCoord(event.y, viewport.height);
    const modifiers = event.modifiers ?? 0;
    const button: RemoteMouseButton =
      event.button ??
      (event.action === 'mouseMoved' || event.action === 'mouseWheel' ? 'none' : 'left');

    let dispatchSessionId: string | undefined = this.cdpSessionId;
    let dispatchX = x;
    let dispatchY = y;
    let effectiveButton: RemoteMouseButton = button;
    let effectiveButtons: number | undefined = event.buttons;

    if (event.action === 'mousePressed') {
      if (this.suppressedMouseUpButton !== null && button === this.suppressedMouseUpButton) {
        this.suppressedMouseUpButton = null;
      }

      if (this.pointerCapture !== null && this.heldMouseButtons.size > 0) {
        // Multi-button capture rule: preserve active pointerCapture while another button is held.
        const mapped = this.mapViaCapture(this.pointerCapture, x, y);
        dispatchSessionId = this.pointerCapture.cdpSessionId;
        dispatchX = mapped.localX;
        dispatchY = mapped.localY;
      } else {
        const target = await this.resolveMouseTarget(x, y, viewport, true);
        dispatchSessionId = target.cdpSessionId;
        dispatchX = target.localX;
        dispatchY = target.localY;

        this.focusedCdpSessionId = target.cdpSessionId;
        this.focusedBackendNodeId = null;
        this.focusedFrameId = undefined;

        if (button === 'left' && this.heldMouseButtons.size === 0) {
          const located = await this.queryNodeAtTargetPoint(target);

          const selectOpened = located
            ? await this.tryOpenNativeSelect(located, target)
            : null;
          if (selectOpened) {
            this.suppressedMouseUpButton = 'left';
            this.activeSelectBackendNodeId = selectOpened.backendNodeId;
            this.activeSelectCdpSessionId = target.cdpSessionId;
            return {
              dispatched: false,
              suppressed: true,
              selectOpened,
            };
          }

          // Clear any previous <select> tracking BEFORE editable OOPIF early return.
          this.activeSelectBackendNodeId = null;
          this.activeSelectCdpSessionId = undefined;

          if (
            target.cdpSessionId !== undefined &&
            typeof located?.backendNodeId === 'number' &&
            located.backendNodeId > 0
          ) {
            const editable = await resolveEditableNodeInSession(
              this.cdp,
              located.backendNodeId,
              target.cdpSessionId,
            );
            if (editable.editable) {
              try {
                await this.cdp.send(
                  'DOM.focus',
                  { backendNodeId: editable.focusBackendNodeId },
                  target.cdpSessionId,
                );
                this.focusedCdpSessionId = target.cdpSessionId;
                this.focusedBackendNodeId = editable.focusBackendNodeId;
                this.focusedFrameId = located.frameId;
                this.suppressedMouseUpButton = 'left';
                return { dispatched: true };
              } catch {
                // Node may have detached between hit-test and DOM.focus; fall through gracefully.
              }
            }
          }
        } else {
          this.activeSelectBackendNodeId = null;
          this.activeSelectCdpSessionId = undefined;
        }

        if (button !== 'none') {
          this.pointerCapture = {
            ...(target.cdpSessionId !== undefined
              ? { cdpSessionId: target.cdpSessionId }
              : {}),
            originX: target.originX,
            originY: target.originY,
            scaleX: target.scaleX,
            scaleY: target.scaleY,
          };
        }
      }

      if (button !== 'none') {
        this.heldMouseButtons.set(button, {
          button,
          x: dispatchX,
          y: dispatchY,
          ...(dispatchSessionId !== undefined ? { cdpSessionId: dispatchSessionId } : {}),
        });
      }
    } else if (event.action === 'mouseReleased') {
      if (this.suppressedMouseUpButton !== null && button === this.suppressedMouseUpButton) {
        this.suppressedMouseUpButton = null;
        return {
          dispatched: false,
          suppressed: true,
        };
      }

      if (this.pointerCapture !== null) {
        const mapped = this.mapViaCapture(this.pointerCapture, x, y);
        dispatchSessionId = this.pointerCapture.cdpSessionId;
        dispatchX = mapped.localX;
        dispatchY = mapped.localY;
      } else {
        const target = await this.resolveMouseTarget(x, y, viewport, true);
        dispatchSessionId = target.cdpSessionId;
        dispatchX = target.localX;
        dispatchY = target.localY;
      }

      if (button !== 'none') {
        this.heldMouseButtons.delete(button);
      }
      if (this.heldMouseButtons.size === 0) {
        this.pointerCapture = null;
      }
    } else if (event.action === 'mouseMoved') {
      if (this.suppressedMouseUpButton !== null && this.heldMouseButtons.size === 0) {
        // Prevent orphan drag moves with buttons: 1 when the paired mousePressed was suppressed.
        effectiveButton = 'none';
        effectiveButtons = 0;
      }

      if (this.pointerCapture !== null) {
        const mapped = this.mapViaCapture(this.pointerCapture, x, y);
        dispatchSessionId = this.pointerCapture.cdpSessionId;
        dispatchX = mapped.localX;
        dispatchY = mapped.localY;
        for (const held of this.heldMouseButtons.values()) {
          held.x = dispatchX;
          held.y = dispatchY;
        }
      } else {
        const target = await this.resolveMouseTarget(x, y, viewport, false);
        dispatchSessionId = target.cdpSessionId;
        dispatchX = target.localX;
        dispatchY = target.localY;
      }
    } else if (event.action === 'mouseWheel') {
      if (this.pointerCapture !== null) {
        const mapped = this.mapViaCapture(this.pointerCapture, x, y);
        dispatchSessionId = this.pointerCapture.cdpSessionId;
        dispatchX = mapped.localX;
        dispatchY = mapped.localY;
      } else {
        const target = await this.resolveMouseTarget(x, y, viewport, true);
        dispatchSessionId = target.cdpSessionId;
        dispatchX = target.localX;
        dispatchY = target.localY;
      }
    }

    const params: Record<string, unknown> = {
      type: event.action,
      x: dispatchX,
      y: dispatchY,
      button: effectiveButton,
      modifiers,
    };

    if (effectiveButtons !== undefined) {
      params['buttons'] = effectiveButtons;
    }
    if (event.clickCount !== undefined) {
      params['clickCount'] = event.clickCount;
    }
    if (event.action === 'mouseWheel') {
      params['deltaX'] = Number.isFinite(event.deltaX) ? event.deltaX : 0;
      params['deltaY'] = Number.isFinite(event.deltaY) ? event.deltaY : 0;
    }

    await this.cdp.send('Input.dispatchMouseEvent', params, dispatchSessionId);
    if (event.action === 'mouseWheel') {
      this.oopifRegistry?.invalidateGeometryCache();
    }
    return { dispatched: true };
  }

  /**
   * Applies selected option value(s) to an open `<select>` element identified by `backendNodeId`
   * and dispatches bubbling `input` and `change` events.
   *
   * Security invariant: NEVER executes `Runtime.callFunctionOn` when `redactor.isSessionTainted()`.
   */
  public async chooseSelectValues(
    backendNodeId: number,
    values: readonly string[],
  ): Promise<boolean> {
    if (!Number.isInteger(backendNodeId) || backendNodeId <= 0) {
      return false;
    }

    const targetSessionId = this.activeSelectCdpSessionId ?? this.cdpSessionId;

    try {
      await this.cdp.send('DOM.focus', { backendNodeId }, targetSessionId);
    } catch {
      // Element may already be focused or detached.
    }

    if (this.redactor.isSessionTainted()) {
      this.activeSelectBackendNodeId = null;
      this.activeSelectCdpSessionId = undefined;
      const firstValue = values[0];
      if (typeof firstValue !== 'string' || firstValue.length === 0) {
        return false;
      }
      try {
        await dispatchTextCdp(this.cdp, firstValue, targetSessionId);
        await dispatchSingleKeyCdp(this.cdp, this.redactor, 'Enter', [], targetSessionId);
        return true;
      } catch {
        return false;
      }
    }

    try {
      const resolved = await this.cdp.send<CdpResolveNodeResult>(
        'DOM.resolveNode',
        { backendNodeId },
        targetSessionId,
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
        targetSessionId,
      );

      this.activeSelectBackendNodeId = null;
      this.activeSelectCdpSessionId = undefined;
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
   * Ctrl/Alt/Meta modifiers are set, routes to the active OOPIF safely without crashing OSR,
   * tracks held keys per `cdpSessionId`, and taints the session if typing into
   * `<input type="password">` or `[data-fish-masked="1"]`.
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

    const activeSessionId = this.cdpSessionId ?? this.focusedCdpSessionId;
    const keyId = event.code || event.key;
    const hasCommandModifier =
      (modifiers & (INPUT_MODIFIER_ALT | INPUT_MODIFIER_CTRL | INPUT_MODIFIER_META)) !== 0;
    const hasShift = (modifiers & INPUT_MODIFIER_SHIFT) !== 0;

    if (event.action === 'keyDown') {
      if (event.key === 'Tab') {
        this.focusedBackendNodeId = null;
        this.focusedFrameId = undefined;
      }

      const tainted = await this.checkAndTaintActiveSensitiveField(activeSessionId);

      const effectiveText = hasCommandModifier
        ? undefined
        : event.text !== undefined && event.text.length > 0
          ? event.text
          : event.key === 'Enter'
            ? '\r'
            : event.key === 'Space'
              ? ' '
              : Array.from(event.key).length === 1
                ? event.key
                : undefined;

      if (activeSessionId === undefined) {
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
          cdpSessionId: undefined,
          ...(event.windowsVirtualKeyCode !== undefined
            ? { windowsVirtualKeyCode: event.windowsVirtualKeyCode }
            : {}),
          ...(event.location !== undefined ? { location: event.location } : {}),
          ...(event.isKeypad !== undefined ? { isKeypad: event.isKeypad } : {}),
        };
        this.heldKeys.set(keyId, held);

        await this.cdp.send('Input.dispatchKeyEvent', params, undefined);
        return { dispatched: true, tainted };
      }

      // OOPIF OSR-safe path
      if (effectiveText !== undefined && event.key !== 'Enter') {
        await dispatchTextCdp(this.cdp, effectiveText, activeSessionId);
        return { dispatched: true, tainted };
      }

      // On Electron 35.7.5 Windows OSR, sending `rawKeyDown` or `char` to an OOPIF after
      // mouse interactions can trigger a child-frame IME crash (`0xC0000005`). Prefer an
      // isolated V8 world (`Page.createIsolatedWorld`) for Backspace/Delete and Enter.
      if (
        (event.key === 'Backspace' || event.key === 'Delete') &&
        !hasCommandModifier &&
        !hasShift
      ) {
        const delRes = await dispatchOopifDeleteKey(
          this.cdp,
          event.key,
          event.code || event.key,
          activeSessionId,
        );
        if (delRes.available) {
          return { dispatched: true, tainted };
        }
        if (!this.redactor.isSessionTainted()) {
          const execCmd = event.key === 'Backspace' ? 'delete' : 'forwardDelete';
          const keyLiteral = JSON.stringify(event.key);
          const codeLiteral = JSON.stringify(event.code || event.key);
          try {
            await this.cdp.send(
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
              activeSessionId,
            );
            return { dispatched: true, tainted };
          } catch {
            // Fall through to pure-CDP safe sequence when Runtime.evaluate is unavailable.
          }
        }
      }

      if (event.key === 'Enter' && !hasCommandModifier) {
        const enterRes = await dispatchOopifEnterKey(
          this.cdp,
          false,
          activeSessionId,
        );
        if (enterRes.available) {
          return { dispatched: true, tainted };
        }
      }

      const rawParams: Record<string, unknown> = {
        type: 'rawKeyDown',
        key: event.key,
        code: event.code,
        modifiers,
      };
      if (event.location !== undefined) {
        rawParams['location'] = event.location;
      }
      if (event.isKeypad !== undefined) {
        rawParams['isKeypad'] = event.isKeypad;
      }
      if (event.autoRepeat !== undefined) {
        rawParams['autoRepeat'] = event.autoRepeat;
      }

      const held: HeldKeyRecord = {
        key: event.key,
        code: event.code,
        modifiers,
        cdpSessionId: activeSessionId,
        omitVirtualKeyCode: true,
        ...(event.location !== undefined ? { location: event.location } : {}),
        ...(event.isKeypad !== undefined ? { isKeypad: event.isKeypad } : {}),
      };
      this.heldKeys.set(keyId, held);

      await this.cdp.send('Input.dispatchKeyEvent', rawParams, activeSessionId);

      if (event.key === 'Enter' && !hasCommandModifier) {
        await this.cdp.send(
          'Input.dispatchKeyEvent',
          { type: 'char', text: '\r' },
          activeSessionId,
        );
      }

      return { dispatched: true, tainted };
    }

    // keyUp
    const held = this.heldKeys.get(keyId);
    this.heldKeys.delete(keyId);
    // Preserve exact session recorded at keyDown (including `undefined` for root!).
    const targetSessionId = held !== undefined ? held.cdpSessionId : activeSessionId;

    const isOopifSynthesizedNoOp =
      held === undefined &&
      targetSessionId !== undefined &&
      !hasCommandModifier &&
      (event.key === 'Backspace' ||
        event.key === 'Delete' ||
        event.key === 'Enter' ||
        event.key === 'Space' ||
        (event.text !== undefined && event.text.length > 0) ||
        Array.from(event.key).length === 1);
    if (isOopifSynthesizedNoOp) {
      return { dispatched: false };
    }

    const omitVkey = held?.omitVirtualKeyCode === true || targetSessionId !== undefined;
    const params: Record<string, unknown> = {
      type: 'keyUp',
      key: event.key,
      code: event.code,
      modifiers,
    };
    if (!omitVkey && event.windowsVirtualKeyCode !== undefined) {
      params['windowsVirtualKeyCode'] = event.windowsVirtualKeyCode;
      params['nativeVirtualKeyCode'] = event.windowsVirtualKeyCode;
    }
    if (event.location !== undefined) {
      params['location'] = event.location;
    }
    if (event.isKeypad !== undefined) {
      params['isKeypad'] = event.isKeypad;
    }

    await this.cdp.send('Input.dispatchKeyEvent', params, targetSessionId);
    return { dispatched: true };
  }

  /**
   * Inserts remote paste / IME composition text without logging `text`,
   * tainting the session if the active focused element is `<input type="password">`
   * or `[data-fish-masked="1"]`, using OSR-safe per-codepoint `char` dispatch on OOPIFs.
   */
  public async dispatchInsertText(text: string): Promise<DispatchInsertTextResult> {
    if (text.length === 0) {
      return { dispatched: false, tainted: this.redactor.isSessionTainted() };
    }

    const activeSessionId = this.cdpSessionId ?? this.focusedCdpSessionId;
    const tainted = await this.checkAndTaintActiveSensitiveField(activeSessionId);
    await dispatchTextCdp(this.cdp, text, activeSessionId);
    return { dispatched: true, tainted };
  }

  /**
   * Releases all currently held keys and mouse buttons on their recorded `cdpSessionId`
   * (skipping detached OOPIF sessions) on blur or takeover teardown.
   */
  public async releaseAllHeld(): Promise<void> {
    this.suppressedMouseUpButton = null;
    this.activeSelectBackendNodeId = null;
    this.activeSelectCdpSessionId = undefined;
    this.pointerCapture = null;

    const keysToRelease = Array.from(this.heldKeys.values());
    this.heldKeys.clear();
    for (const key of keysToRelease) {
      if (
        key.cdpSessionId !== undefined &&
        this.oopifRegistry &&
        !this.oopifRegistry.isSessionAttached(key.cdpSessionId)
      ) {
        continue;
      }
      const omitVkey = key.omitVirtualKeyCode === true || key.cdpSessionId !== undefined;
      const params: Record<string, unknown> = {
        type: 'keyUp',
        key: key.key,
        code: key.code,
        modifiers: 0,
      };
      if (!omitVkey && key.windowsVirtualKeyCode !== undefined) {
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
        await this.cdp.send('Input.dispatchKeyEvent', params, key.cdpSessionId);
      } catch {
        // Best-effort teardown so remaining held inputs are still released.
      }
    }

    const buttonsToRelease = Array.from(this.heldMouseButtons.values());
    this.heldMouseButtons.clear();
    for (const held of buttonsToRelease) {
      if (
        held.cdpSessionId !== undefined &&
        this.oopifRegistry &&
        !this.oopifRegistry.isSessionAttached(held.cdpSessionId)
      ) {
        continue;
      }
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
          held.cdpSessionId,
        );
      } catch {
        // Best-effort teardown.
      }
    }
  }

  private handleSessionsDetached(detachedIds: ReadonlySet<string>): void {
    if (
      this.pointerCapture?.cdpSessionId !== undefined &&
      detachedIds.has(this.pointerCapture.cdpSessionId)
    ) {
      this.pointerCapture = null;
    }

    for (const [button, held] of this.heldMouseButtons.entries()) {
      if (held.cdpSessionId !== undefined && detachedIds.has(held.cdpSessionId)) {
        this.heldMouseButtons.delete(button);
      }
    }

    for (const [keyId, held] of this.heldKeys.entries()) {
      if (held.cdpSessionId !== undefined && detachedIds.has(held.cdpSessionId)) {
        this.heldKeys.delete(keyId);
      }
    }

    if (
      this.focusedCdpSessionId !== undefined &&
      detachedIds.has(this.focusedCdpSessionId)
    ) {
      this.focusedCdpSessionId = undefined;
      this.focusedBackendNodeId = null;
      this.focusedFrameId = undefined;
      this.suppressedMouseUpButton = null;
    }

    if (
      this.activeSelectCdpSessionId !== undefined &&
      detachedIds.has(this.activeSelectCdpSessionId)
    ) {
      this.activeSelectBackendNodeId = null;
      this.activeSelectCdpSessionId = undefined;
      this.suppressedMouseUpButton = null;
    }
  }

  private async resolveMouseTarget(
    x: number,
    y: number,
    viewport: Viewport,
    fresh: boolean,
  ): Promise<OopifHitTestResult> {
    if (this.cdpSessionId !== undefined) {
      return {
        cdpSessionId: this.cdpSessionId,
        localX: x,
        localY: y,
        originX: 0,
        originY: 0,
        scaleX: 1,
        scaleY: 1,
        frameWidth: viewport.width,
        frameHeight: viewport.height,
      };
    }
    if (this.oopifRegistry) {
      return this.oopifRegistry.hitTestPoint(x, y, viewport, { fresh });
    }
    return {
      cdpSessionId: undefined,
      localX: x,
      localY: y,
      originX: 0,
      originY: 0,
      scaleX: 1,
      scaleY: 1,
      frameWidth: viewport.width,
      frameHeight: viewport.height,
    };
  }

  private mapViaCapture(
    capture: PointerCaptureState,
    x: number,
    y: number,
  ): { localX: number; localY: number } {
    return {
      localX: (x - capture.originX) / capture.scaleX,
      localY: (y - capture.originY) / capture.scaleY,
    };
  }

  private async queryNodeAtTargetPoint(
    target: OopifHitTestResult,
  ): Promise<CdpNodeForLocationResult | null> {
    const { pageX, pageY } = await readSessionScrollOffset(this.cdp, target.cdpSessionId);
    const maxX = Math.max(0, Math.floor(target.frameWidth) - 1);
    const maxY = Math.max(0, Math.floor(target.frameHeight) - 1);
    const clampedLocalX = Math.min(maxX, Math.max(0, Math.round(target.localX)));
    const clampedLocalY = Math.min(maxY, Math.max(0, Math.round(target.localY)));

    return queryNodeForLocationSafe(
      this.cdp,
      {
        x: Math.round(clampedLocalX + pageX),
        y: Math.round(clampedLocalY + pageY),
        includeUserAgentShadowDOM: false,
        ignorePointerEventsNone: false,
      },
      target.cdpSessionId,
    );
  }

  private mapLocalRectToRoot(rect: SelectRect, target: OopifHitTestResult): SelectRect {
    return {
      x: rect.x * target.scaleX + target.originX,
      y: rect.y * target.scaleY + target.originY,
      width: rect.width * target.scaleX,
      height: rect.height * target.scaleY,
    };
  }

  private async tryOpenNativeSelect(
    located: CdpNodeForLocationResult,
    target: OopifHitTestResult,
  ): Promise<OpenedSelectInfo | null> {
    const sessionId = target.cdpSessionId;
    const hitBackendId = located.backendNodeId;
    const hitNodeId = located.nodeId;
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
        sessionId,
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
            sessionId,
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
      await this.cdp.send('DOM.focus', { backendNodeId: selectBackendNodeId }, sessionId);
    } catch {
      // Best-effort focus.
    }

    const isSensitiveSelect =
      this.redactor.isTaintedNode(selectBackendNodeId) ||
      selectAttrs.get(FISH_MASKED_ATTR)?.trim() === '1';

    const localRect = await this.readNodeRect(selectBackendNodeId, sessionId);

    // When untainted and non-sensitive, read live DOM selection state via scoped callFunctionOn;
    // otherwise stay strictly in pure-CDP DOM metadata (never executing page JS on tainted sessions).
    if (!this.redactor.isSessionTainted() && !isSensitiveSelect) {
      const liveSelect = await this.tryReadLiveSelectState(selectBackendNodeId, sessionId);
      if (liveSelect) {
        if (liveSelect.disabled) {
          return null;
        }
        return {
          rect: this.mapLocalRectToRoot(liveSelect.rect ?? localRect, target),
          options: liveSelect.options,
          selectedValues: liveSelect.selectedValues,
          multiple: liveSelect.multiple,
          backendNodeId: selectBackendNodeId,
        };
      }
    }

    const extracted = extractSelectOptionsFromDom(selectNode, this.redactor);
    const mappedRect = this.mapLocalRectToRoot(localRect, target);
    if (isSensitiveSelect) {
      return {
        rect: mappedRect,
        options: [],
        selectedValues: [],
        multiple: extracted.multiple,
        backendNodeId: selectBackendNodeId,
      };
    }

    return {
      rect: mappedRect,
      options: extracted.options,
      selectedValues: extracted.selectedValues,
      multiple: extracted.multiple,
      backendNodeId: selectBackendNodeId,
    };
  }

  private async tryReadLiveSelectState(
    backendNodeId: number,
    cdpSessionId?: string,
  ): Promise<{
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
        cdpSessionId,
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
        cdpSessionId,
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

  private async readNodeRect(
    backendNodeId: number,
    cdpSessionId?: string,
  ): Promise<SelectRect> {
    try {
      const box = await this.cdp.send<CdpBoxModelResult>(
        'DOM.getBoxModel',
        { backendNodeId },
        cdpSessionId,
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
        cdpSessionId,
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

  private async isDomNodeSensitive(
    backendNodeId: number,
    cdpSessionId?: string,
  ): Promise<boolean> {
    if (this.redactor.isTaintedNode(backendNodeId)) {
      return true;
    }
    try {
      const described = await this.cdp.send<CdpDescribeNodeResult>(
        'DOM.describeNode',
        { backendNodeId, depth: 0 },
        cdpSessionId,
      );
      const domNode = described?.node;
      if (!domNode) {
        return false;
      }
      const tag = (domNode.localName ?? domNode.nodeName ?? '').toLowerCase();
      const attrs = parseAttributes(domNode.attributes);
      const isPassword =
        tag === 'input' && attrs.get('type')?.trim().toLowerCase() === 'password';
      const isMasked = attrs.get(FISH_MASKED_ATTR)?.trim() === '1';
      return isPassword || isMasked;
    } catch {
      return false;
    }
  }

  /**
   * Inspects the currently focused element in `targetSessionId` via pure CDP
   * (`Accessibility.getFullAXTree` + `DOM.describeNode`, positive-only `focusedBackendNodeId`
   * fallback for OSR OOPIFs, and read-only untainted `document.activeElement` fallback)
   * and marks the session tainted if it is `<input type="password">` or `[data-fish-masked="1"]`.
   */
  private async checkAndTaintActiveSensitiveField(
    targetSessionId?: string,
  ): Promise<boolean> {
    let foundFocusedAx = false;

    try {
      const axResp = await this.cdp.send<CdpFullAXTreeResult>(
        'Accessibility.getFullAXTree',
        {},
        targetSessionId,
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
        const frameId =
          focusedNode.frameId ??
          (targetSessionId === this.focusedCdpSessionId ? this.focusedFrameId : undefined);

        if (isPasswordAXNode(focusedNode)) {
          this.redactor.markTainted();
          if (typeof backendNodeId === 'number' && backendNodeId > 0) {
            this.redactor.addTaintedNode(backendNodeId, frameId, targetSessionId);
          }
          return true;
        }

        if (typeof backendNodeId === 'number' && backendNodeId > 0) {
          if (this.redactor.isTaintedNode(backendNodeId)) {
            this.redactor.markTainted();
            this.redactor.addTaintedNode(backendNodeId, frameId, targetSessionId);
            return true;
          }

          if (await this.isDomNodeSensitive(backendNodeId, targetSessionId)) {
            this.redactor.markTainted();
            this.redactor.addTaintedNode(backendNodeId, frameId, targetSessionId);
            return true;
          }
        }
      }
    } catch {
      // Fallback below.
    }

    // Positive-only fallback when AX tree omits `focused: true` on an OSR OOPIF:
    // Only short-circuits if the tracked focusedBackendNodeId tests positive; otherwise
    // continues to the untainted document.activeElement check below.
    if (
      !foundFocusedAx &&
      this.focusedBackendNodeId !== null &&
      targetSessionId === this.focusedCdpSessionId
    ) {
      const candidateId = this.focusedBackendNodeId;
      if (await this.isDomNodeSensitive(candidateId, targetSessionId)) {
        this.redactor.markTainted();
        this.redactor.addTaintedNode(candidateId, this.focusedFrameId, targetSessionId);
        return true;
      }
    }

    // Fallback for minimal CDP mocks or OSR targets that do not expose AX focus:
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
          targetSessionId,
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
