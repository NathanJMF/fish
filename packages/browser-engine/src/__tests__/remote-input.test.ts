import { describe, expect, it, vi } from 'vitest';
import {
  INPUT_MODIFIER_ALT,
  INPUT_MODIFIER_CTRL,
  INPUT_MODIFIER_META,
  INPUT_MODIFIER_SHIFT,
  type CdpEventHandler,
  type CdpSessionTransport,
  type RedactionRect,
  type RedactorGuard,
  type SecretField,
} from '@fish/protocol';
import {
  OopifTargetRegistry,
  RemoteInputDispatcher,
  isBlockedHeadlessShortcut,
  resolveEditableNodeInSession,
} from '../index.js';

interface RecordedCall {
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

class MockCdp implements CdpSessionTransport {
  public readonly calls: RecordedCall[] = [];
  private readonly handlers = new Map<string, Set<CdpEventHandler>>();
  private readonly responders = new Map<
    string,
    (params?: Record<string, unknown>, sessionId?: string) => unknown | Promise<unknown>
  >();

  public onMethod(
    method: string,
    fn: (params?: Record<string, unknown>, sessionId?: string) => unknown | Promise<unknown>,
  ): void {
    this.responders.set(method, fn);
  }

  public async send<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T> {
    this.calls.push({ method, params, sessionId });
    const fn = this.responders.get(method);
    if (fn) {
      return (await fn(params, sessionId)) as T;
    }
    return {} as T;
  }

  public on(event: string, handler: CdpEventHandler): void {
    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
    }
    set.add(handler);
  }

  public off(event: string, handler: CdpEventHandler): void {
    this.handlers.get(event)?.delete(handler);
  }

  public emit(event: string, params: Record<string, unknown>, sessionId?: string): void {
    const set = this.handlers.get(event);
    if (!set) return;
    for (const handler of Array.from(set)) {
      handler(params, sessionId);
    }
  }
}

class MockRedactor implements RedactorGuard {
  public tainted = false;
  public readonly taintedNodes = new Set<number>();
  public readonly taintedRecords: Array<{
    backendNodeId: number;
    frameId?: string;
    cdpSessionId?: string;
  }> = [];
  private readonly secrets: string[] = [];

  public isSessionTainted(): boolean {
    return this.tainted;
  }
  public markTainted(): void {
    this.tainted = true;
  }
  public registerSecret(secretBytes: Uint8Array, field: SecretField): void {
    if (field === 'username') return;
    this.secrets.push(Buffer.from(secretBytes).toString('utf8'));
  }
  public isTaintedNode(backendNodeId: number): boolean {
    return this.taintedNodes.has(backendNodeId);
  }
  public addTaintedNode(backendNodeId: number, frameId?: string, cdpSessionId?: string): void {
    this.taintedNodes.add(backendNodeId);
    this.taintedRecords.push({ backendNodeId, frameId, cdpSessionId });
  }
  public scrubText(text: string): string {
    let out = text;
    for (const s of this.secrets) {
      out = out.split(s).join('[REDACTED:keeper]');
    }
    return out;
  }
  public assertEvaluateAllowed(): void {
    if (this.tainted) throw new Error('tainted');
  }
  public assertActionAllowed(): void {}
  public async getRedactionRects(): Promise<RedactionRect[]> {
    return [];
  }
  public zeroize(): void {
    this.secrets.length = 0;
  }
}

describe('RemoteInputDispatcher', () => {
  const viewport = { width: 1280, height: 720 };

  it('strictly clamps mouse coordinates to [0, viewportWidth/Height] and dispatches press/move/wheel/release', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    cdp.onMethod('DOM.getNodeForLocation', () => ({ backendNodeId: 50 }));
    cdp.onMethod('DOM.describeNode', () => ({
      node: { backendNodeId: 50, localName: 'button', attributes: [] },
    }));

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });

    await dispatcher.dispatchMouse(
      { action: 'mouseMoved', x: -50, y: 9999, modifiers: 0 },
      viewport,
    );
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 1500, y: -10, button: 'left', buttons: 1, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(dispatcher.getHeldMouseButtonCount()).toBe(1);

    await dispatcher.dispatchMouse(
      { action: 'mouseWheel', x: 500, y: 300, deltaX: 0, deltaY: 120, modifiers: 0 },
      viewport,
    );
    await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 1500, y: -10, button: 'left', buttons: 0, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(dispatcher.getHeldMouseButtonCount()).toBe(0);

    const mouseCalls = cdp.calls.filter((c) => c.method === 'Input.dispatchMouseEvent');
    expect(mouseCalls).toHaveLength(4);
    expect(mouseCalls[0]?.params).toMatchObject({ type: 'mouseMoved', x: 0, y: 720 });
    expect(mouseCalls[1]?.params).toMatchObject({ type: 'mousePressed', x: 1280, y: 0, button: 'left' });
    expect(mouseCalls[2]?.params).toMatchObject({ type: 'mouseWheel', x: 500, y: 300, deltaX: 0, deltaY: 120 });
    expect(mouseCalls[3]?.params).toMatchObject({ type: 'mouseReleased', x: 1280, y: 0, button: 'left' });
  });

  it('bridges native <select> on mousePressed: suppresses Input.dispatchMouseEvent AND paired mouseReleased, focuses via DOM.focus, returns options, and applies chooseSelectValues', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();

    cdp.onMethod('DOM.getNodeForLocation', () => ({ backendNodeId: 401 }));
    cdp.onMethod('DOM.describeNode', () => ({
      node: {
        backendNodeId: 401,
        localName: 'select',
        attributes: ['id', 'country'],
        children: [
          {
            localName: 'optgroup',
            attributes: ['label', 'North America'],
            children: [
              {
                localName: 'option',
                attributes: ['value', 'us', 'selected', ''],
                children: [{ nodeType: 3, nodeValue: 'United States' }],
              },
              {
                localName: 'option',
                attributes: ['value', 'ca'],
                children: [{ nodeType: 3, nodeValue: 'Canada' }],
              },
            ],
          },
          {
            localName: 'option',
            attributes: ['value', 'disabled_opt', 'disabled', ''],
            children: [{ nodeType: 3, nodeValue: 'Disabled Option' }],
          },
        ],
      },
    }));
    cdp.onMethod('DOM.getBoxModel', () => ({
      model: { border: [100, 200, 300, 200, 300, 232, 100, 232] },
    }));
    cdp.onMethod('DOM.resolveNode', () => ({ object: { objectId: 'select-obj-1' } }));
    cdp.onMethod('Runtime.callFunctionOn', (params) => {
      const fnSrc = String(params?.['functionDeclaration'] ?? '');
      if (fnSrc.includes('getBoundingClientRect')) {
        return {
          result: {
            value: {
              disabled: false,
              multiple: false,
              rect: { x: 100, y: 200, width: 200, height: 32 },
              options: [
                { value: 'us', label: 'United States', disabled: false, selected: true, group: 'North America' },
                { value: 'ca', label: 'Canada', disabled: false, selected: false, group: 'North America' },
                { value: 'disabled_opt', label: 'Disabled Option', disabled: true, selected: false },
              ],
            },
          },
        };
      }
      return { result: { value: true } };
    });

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });

    // 1. mousePressed hits <select> -> suppresses Input.dispatchMouseEvent and returns selectOpened!
    const downRes = await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 150, y: 215, button: 'left', buttons: 1, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(downRes.dispatched).toBe(false);
    expect(downRes.suppressed).toBe(true);
    expect(dispatcher.isSelectMouseUpSuppressed()).toBe(true);
    expect(downRes.selectOpened).toEqual({
      backendNodeId: 401,
      rect: { x: 100, y: 200, width: 200, height: 32 },
      multiple: false,
      selectedValues: ['us'],
      options: [
        { value: 'us', label: 'United States', disabled: false, selected: true, group: 'North America' },
        { value: 'ca', label: 'Canada', disabled: false, selected: false, group: 'North America' },
        { value: 'disabled_opt', label: 'Disabled Option', disabled: true, selected: false },
      ],
    });
    expect(cdp.calls.some((c) => c.method === 'DOM.focus' && c.params?.['backendNodeId'] === 401)).toBe(true);

    // 2. Paired mouseReleased MUST also be suppressed and clear the flag!
    const upRes = await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 150, y: 215, button: 'left', buttons: 0, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(upRes.dispatched).toBe(false);
    expect(upRes.suppressed).toBe(true);
    expect(dispatcher.isSelectMouseUpSuppressed()).toBe(false);

    // ZERO Input.dispatchMouseEvent calls reached Chromium!
    expect(cdp.calls.filter((c) => c.method === 'Input.dispatchMouseEvent')).toHaveLength(0);

    // 3. Subsequent normal mouseReleased is no longer suppressed
    const nextUp = await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 50, y: 50, button: 'left', buttons: 0, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(nextUp.dispatched).toBe(true);
    expect(cdp.calls.filter((c) => c.method === 'Input.dispatchMouseEvent')).toHaveLength(1);

    // 4. chooseSelectValues applies selection and dispatches input + change events
    const applied = await dispatcher.chooseSelectValues(401, ['ca']);
    expect(applied).toBe(true);
    const applyCall = cdp.calls.find(
      (c) =>
        c.method === 'Runtime.callFunctionOn' &&
        Array.isArray(c.params?.['arguments']) &&
        JSON.stringify(c.params?.['arguments']).includes('ca'),
    );
    expect(applyCall).toBeDefined();
    expect(String(applyCall?.params?.['functionDeclaration'])).toContain("new Event('input'");
    expect(String(applyCall?.params?.['functionDeclaration'])).toContain("new Event('change'");
  });

  it('detects <select> when hitting child <option> on tainted session using pure CDP without calling Runtime.callFunctionOn', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    redactor.markTainted();
    redactor.registerSecret(Buffer.from('SecretOptValue!', 'utf8'), 'password');

    cdp.onMethod('DOM.getNodeForLocation', () => ({ backendNodeId: 502 }));
    cdp.onMethod('DOM.describeNode', () => ({
      node: { backendNodeId: 502, localName: 'option', attributes: ['value', 'a'] },
    }));
    cdp.onMethod('DOM.getDocument', () => ({
      root: {
        nodeId: 1,
        nodeType: 9,
        children: [
          {
            backendNodeId: 500,
            localName: 'select',
            attributes: ['multiple', ''],
            children: [
              {
                backendNodeId: 502,
                localName: 'option',
                attributes: ['value', 'SecretOptValue!', 'selected', ''],
                children: [{ nodeType: 3, nodeValue: 'Label SecretOptValue!' }],
              },
            ],
          },
        ],
      },
    }));
    cdp.onMethod('DOM.getBoxModel', () => ({
      model: { border: [10, 20, 110, 20, 110, 50, 10, 50] },
    }));

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });
    const res = await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 50, y: 30, button: 'left', modifiers: 0 },
      viewport,
    );

    expect(res.dispatched).toBe(false);
    expect(res.selectOpened?.backendNodeId).toBe(500);
    expect(res.selectOpened?.multiple).toBe(true);
    expect(res.selectOpened?.options[0]?.value).toBe('[REDACTED:keeper]');
    expect(res.selectOpened?.options[0]?.label).toBe('Label [REDACTED:keeper]');
    expect(cdp.calls.some((c) => c.method === 'Runtime.callFunctionOn')).toBe(false);
  });

  it('does not suppress disabled <select> clicks', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    cdp.onMethod('DOM.getNodeForLocation', () => ({ backendNodeId: 601 }));
    cdp.onMethod('DOM.describeNode', () => ({
      node: { backendNodeId: 601, localName: 'select', attributes: ['disabled', ''] },
    }));

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });
    const res = await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 40, y: 40, button: 'left', modifiers: 0 },
      viewport,
    );
    expect(res.dispatched).toBe(true);
    expect(res.selectOpened).toBeUndefined();
    expect(dispatcher.isSelectMouseUpSuppressed()).toBe(false);
  });

  it('blocks Ctrl+S / Ctrl+P / Ctrl+O (and Meta equivalents) and suppresses text when Ctrl/Alt/Meta is active', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });

    const blockedEvents = [
      { action: 'keyDown' as const, key: 's', code: 'KeyS', text: 's', modifiers: INPUT_MODIFIER_CTRL },
      { action: 'keyDown' as const, key: 'S', code: 'KeyS', modifiers: INPUT_MODIFIER_CTRL | INPUT_MODIFIER_SHIFT },
      { action: 'keyDown' as const, key: 'p', code: 'KeyP', text: 'p', modifiers: INPUT_MODIFIER_CTRL },
      { action: 'keyDown' as const, key: 'o', code: 'KeyO', text: 'o', modifiers: INPUT_MODIFIER_CTRL },
      { action: 'keyDown' as const, key: 's', code: 'KeyS', modifiers: INPUT_MODIFIER_META },
      { action: 'keyDown' as const, key: 'p', code: 'KeyP', modifiers: INPUT_MODIFIER_META },
      { action: 'keyDown' as const, key: 'o', code: 'KeyO', modifiers: INPUT_MODIFIER_META },
    ];

    for (const ev of blockedEvents) {
      expect(isBlockedHeadlessShortcut(ev)).toBe(true);
      const res = await dispatcher.dispatchKey(ev);
      expect(res).toEqual({
        dispatched: false,
        blocked: true,
        reason: 'shortcut_blocked',
      });
    }
    expect(cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent')).toHaveLength(0);

    // Allowed Ctrl+A forwards rawKeyDown WITHOUT text!
    const ctrlA = await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'a',
      code: 'KeyA',
      text: 'a',
      windowsVirtualKeyCode: 65,
      modifiers: INPUT_MODIFIER_CTRL,
    });
    expect(ctrlA.dispatched).toBe(true);

    // Allowed Alt+F forwards rawKeyDown WITHOUT text!
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'f',
      code: 'KeyF',
      text: 'f',
      modifiers: INPUT_MODIFIER_ALT,
    });

    // Normal printable character forwards keyDown WITH text
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'h',
      code: 'KeyH',
      text: 'h',
      windowsVirtualKeyCode: 72,
      location: 0,
      isKeypad: false,
      autoRepeat: false,
      modifiers: 0,
    });

    const keyCalls = cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent');
    expect(keyCalls).toHaveLength(3);
    expect(keyCalls[0]?.params).toMatchObject({
      type: 'rawKeyDown',
      key: 'a',
      code: 'KeyA',
      modifiers: INPUT_MODIFIER_CTRL,
    });
    expect(keyCalls[0]?.params?.['text']).toBeUndefined();
    expect(keyCalls[1]?.params?.['text']).toBeUndefined();
    expect(keyCalls[2]?.params).toMatchObject({
      type: 'keyDown',
      key: 'h',
      code: 'KeyH',
      text: 'h',
      unmodifiedText: 'h',
      windowsVirtualKeyCode: 72,
      location: 0,
      isKeypad: false,
      autoRepeat: false,
    });
  });

  it('taints session when typing (keyDown) OR pasting (dispatchInsertText) into <input type="password"> or [data-fish-masked="1"] and never logs insertText', async () => {
    // Case 1: keyDown into <input type="password">
    const cdpPw = new MockCdp();
    const redactorPw = new MockRedactor();
    cdpPw.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        {
          nodeId: 'n1',
          backendDOMNodeId: 77,
          role: { value: 'textbox' },
          properties: [{ name: 'focused', value: { value: true } }],
        },
      ],
    }));
    cdpPw.onMethod('DOM.describeNode', () => ({
      node: {
        backendNodeId: 77,
        localName: 'input',
        attributes: ['type', 'password'],
      },
    }));

    const dispPw = new RemoteInputDispatcher({ cdp: cdpPw, redactor: redactorPw });
    expect(redactorPw.isSessionTainted()).toBe(false);
    const keyRes = await dispPw.dispatchKey({
      action: 'keyDown',
      key: 'x',
      code: 'KeyX',
      text: 'x',
      modifiers: 0,
    });
    expect(keyRes.dispatched).toBe(true);
    expect(keyRes.tainted).toBe(true);
    expect(redactorPw.isSessionTainted()).toBe(true);
    expect(redactorPw.isTaintedNode(77)).toBe(true);

    // Case 2: dispatchInsertText (paste) into ID-less [data-fish-masked="1"] TOTP input
    const cdpMasked = new MockCdp();
    const redactorMasked = new MockRedactor();
    cdpMasked.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        {
          nodeId: 'n2',
          backendDOMNodeId: 88,
          role: { value: 'textbox' },
          properties: [{ name: 'focused', value: { value: true } }],
        },
      ],
    }));
    cdpMasked.onMethod('DOM.describeNode', () => ({
      node: {
        backendNodeId: 88,
        localName: 'input',
        attributes: ['type', 'tel', 'data-fish-masked', '1'],
      },
    }));

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const dispMasked = new RemoteInputDispatcher({ cdp: cdpMasked, redactor: redactorMasked });
      const pasteSecret = '654321';
      const pasteRes = await dispMasked.dispatchInsertText(pasteSecret);
      expect(pasteRes).toEqual({ dispatched: true, tainted: true });
      expect(redactorMasked.isSessionTainted()).toBe(true);
      expect(redactorMasked.isTaintedNode(88)).toBe(true);
      expect(cdpMasked.calls.some((c) => c.method === 'Input.insertText')).toBe(true);

      expect(logSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
      expect(errSpy).not.toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
      warnSpy.mockRestore();
      errSpy.mockRestore();
    }
  });

  it('tracks held keys and mouse buttons and releases all cleanly via releaseAllHeld()', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    cdp.onMethod('DOM.getNodeForLocation', () => ({ backendNodeId: 10 }));
    cdp.onMethod('DOM.describeNode', () => ({
      node: { backendNodeId: 10, localName: 'div', attributes: [] },
    }));

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor });

    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'Shift',
      code: 'ShiftLeft',
      windowsVirtualKeyCode: 16,
      modifiers: INPUT_MODIFIER_SHIFT,
    });
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'A',
      code: 'KeyA',
      text: 'A',
      windowsVirtualKeyCode: 65,
      modifiers: INPUT_MODIFIER_SHIFT,
    });
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 200, y: 150, button: 'left', buttons: 1, clickCount: 1, modifiers: 0 },
      viewport,
    );
    await dispatcher.dispatchMouse(
      { action: 'mouseMoved', x: 350, y: 250, modifiers: 0 },
      viewport,
    );

    expect(dispatcher.getHeldKeyCount()).toBe(2);
    expect(dispatcher.getHeldMouseButtonCount()).toBe(1);

    cdp.calls.length = 0;
    await dispatcher.releaseAllHeld();

    expect(dispatcher.getHeldKeyCount()).toBe(0);
    expect(dispatcher.getHeldMouseButtonCount()).toBe(0);

    const keyUps = cdp.calls.filter(
      (c) => c.method === 'Input.dispatchKeyEvent' && c.params?.['type'] === 'keyUp',
    );
    expect(keyUps.map((c) => c.params?.['code'])).toEqual(['ShiftLeft', 'KeyA']);

    const mouseUps = cdp.calls.filter(
      (c) => c.method === 'Input.dispatchMouseEvent' && c.params?.['type'] === 'mouseReleased',
    );
    expect(mouseUps).toHaveLength(1);
    expect(mouseUps[0]?.params).toMatchObject({
      type: 'mouseReleased',
      x: 350,
      y: 250,
      button: 'left',
      buttons: 0,
    });
  });

  it('routes L0/L1/L2 clicks, preserves multi-button pointerCapture during drag outside iframe, and cleans up on detach mid-drag', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    const registry = new OopifTargetRegistry(cdp);

    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    cdp.emit(
      'Target.attachedToTarget',
      {
        sessionId: 'oopif-l2',
        targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://c.test/' },
      },
      'oopif-l1',
    );

    const quad = (x: number, y: number, w: number, h: number) => [x, y, x + w, y, x + w, y + h, x, y + h];
    cdp.onMethod('DOM.getFrameOwner', (params, sessionId) => {
      if (sessionId === undefined && params?.['frameId'] === 't-l1') return { backendNodeId: 100 };
      if (sessionId === 'oopif-l1' && params?.['frameId'] === 't-l2') return { backendNodeId: 200 };
      return {};
    });
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 100) {
        return { model: { content: quad(100, 100, 400, 300) } };
      }
      if (sessionId === 'oopif-l1' && params?.['backendNodeId'] === 200) {
        return { model: { content: quad(50, 50, 200, 150) } };
      }
      return {};
    });
    cdp.onMethod('DOM.getNodeForLocation', (_params, sessionId) => {
      if (sessionId === undefined) return { backendNodeId: 100 };
      if (sessionId === 'oopif-l1') return { backendNodeId: 200 };
      if (sessionId === 'oopif-l2') return { backendNodeId: 300 }; // non-editable checkbox
      return {};
    });
    cdp.onMethod('DOM.describeNode', (params, sessionId) => {
      if (sessionId === 'oopif-l2' && params?.['backendNodeId'] === 300) {
        return { node: { backendNodeId: 300, localName: 'input', attributes: ['type', 'checkbox'] } };
      }
      return { node: { backendNodeId: 1, localName: 'div', attributes: [] } };
    });

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor, oopifRegistry: registry });

    // Press left inside L2 (root 200, 200 -> L2 local 50, 50)
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 200, y: 200, button: 'left', buttons: 1, clickCount: 1, modifiers: 0 },
      viewport,
    );
    // Drag OUTSIDE iframe bounds (root 900, 600 -> L2 local 750, 450) — must stay captured on oopif-l2!
    await dispatcher.dispatchMouse(
      { action: 'mouseMoved', x: 900, y: 600, button: 'none', buttons: 1, modifiers: 0 },
      viewport,
    );
    // Secondary right button press while left is held — MUST preserve L2 pointerCapture!
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 900, y: 600, button: 'right', buttons: 3, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(dispatcher.getHeldMouseButtonCount()).toBe(2);

    // Release right button -> left still held -> pointerCapture stays on oopif-l2
    await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 900, y: 600, button: 'right', buttons: 1, clickCount: 1, modifiers: 0 },
      viewport,
    );
    expect(dispatcher.getHeldMouseButtonCount()).toBe(1);

    const mouseCalls = cdp.calls.filter((c) => c.method === 'Input.dispatchMouseEvent');
    expect(mouseCalls.map((c) => ({ sessionId: c.sessionId, type: c.params?.['type'], x: c.params?.['x'], y: c.params?.['y'] }))).toEqual([
      { sessionId: 'oopif-l2', type: 'mousePressed', x: 50, y: 50 },
      { sessionId: 'oopif-l2', type: 'mouseMoved', x: 750, y: 450 },
      { sessionId: 'oopif-l2', type: 'mousePressed', x: 750, y: 450 },
      { sessionId: 'oopif-l2', type: 'mouseReleased', x: 750, y: 450 },
    ]);

    // Detach L1 mid-drag -> recursively detaches L2 and clears held mouse buttons & capture!
    cdp.emit('Target.detachedFromTarget', { sessionId: 'oopif-l1' });
    expect(dispatcher.getHeldMouseButtonCount()).toBe(0);

    // Subsequent releaseAllHeld sends ZERO events to detached oopif-l2
    cdp.calls.length = 0;
    await dispatcher.releaseAllHeld();
    expect(cdp.calls.filter((c) => c.method === 'Input.dispatchMouseEvent')).toHaveLength(0);

    dispatcher.dispose();
    registry.dispose();
  });

  it('maps nested L2 <select> rect back to root viewport space, clears activeSelect on editable OOPIF click, and enforces zero-JS tainted chooseSelectValues', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    const registry = new OopifTargetRegistry(cdp);

    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    const quad = (x: number, y: number, w: number, h: number) => [x, y, x + w, y, x + w, y + h, x, y + h];
    cdp.onMethod('DOM.getFrameOwner', () => ({ backendNodeId: 100 }));
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 100) {
        return {
          model: {
            content: quad(100, 50, 400, 300),
            border: quad(100, 50, 400, 300),
            width: 200,
            height: 150, // scale = 2
          },
        };
      }
      if (sessionId === 'oopif-l1' && params?.['backendNodeId'] === 401) {
        return { model: { border: quad(10, 20, 80, 16) } };
      }
      return {};
    });

    let hitNodeInOopif = 401;
    cdp.onMethod('DOM.getNodeForLocation', (_params, sessionId) => {
      if (sessionId === undefined) return { backendNodeId: 100 };
      return { backendNodeId: hitNodeInOopif, frameId: 'frame-l1' };
    });
    cdp.onMethod('DOM.describeNode', (params) => {
      if (params?.['backendNodeId'] === 401) {
        return {
          node: {
            backendNodeId: 401,
            localName: 'select',
            attributes: ['id', 'lang'],
            children: [
              {
                localName: 'option',
                attributes: ['value', 'en', 'selected', ''],
                children: [{ nodeType: 3, nodeValue: 'English' }],
              },
              {
                localName: 'option',
                attributes: ['value', 'fr'],
                children: [{ nodeType: 3, nodeValue: 'French' }],
              },
            ],
          },
        };
      }
      return {
        node: {
          backendNodeId: 402,
          localName: 'input',
          attributes: ['type', 'text'],
        },
      };
    });

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor, oopifRegistry: registry });

    // Open <select> inside scaled OOPIF
    const res = await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 140, y: 100, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    expect(res.dispatched).toBe(false);
    expect(res.suppressed).toBe(true);
    expect(dispatcher.isSelectMouseUpSuppressed()).toBe(true);
    // Local rect (10, 20, 80, 16) mapped via scale=2, origin=(100, 50) -> (120, 90, 160, 32)
    expect(res.selectOpened?.rect).toEqual({ x: 120, y: 90, width: 160, height: 32 });

    // Tainted chooseSelectValues MUST NOT call Runtime.callFunctionOn!
    redactor.markTainted();
    cdp.calls.length = 0;
    const ok = await dispatcher.chooseSelectValues(401, ['fr']);
    expect(ok).toBe(true);
    expect(cdp.calls.some((c) => c.method === 'Runtime.callFunctionOn')).toBe(false);
    expect(cdp.calls.some((c) => c.method === 'DOM.focus' && c.sessionId === 'oopif-l1')).toBe(true);
    expect(
      cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent' && c.sessionId === 'oopif-l1').map((c) => ({
        type: c.params?.['type'],
        text: c.params?.['text'],
        key: c.params?.['key'],
      })),
    ).toEqual([
      { type: 'char', text: 'f', key: undefined },
      { type: 'char', text: 'r', key: undefined },
      { type: 'rawKeyDown', text: undefined, key: 'Enter' },
      { type: 'char', text: '\r', key: undefined },
      { type: 'keyUp', text: undefined, key: 'Enter' },
    ]);

    // Re-open select, then click an editable OOPIF input -> activeSelectBackendNodeId MUST clear before editable early return!
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 140, y: 100, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    expect(dispatcher.getActiveSelectBackendNodeId()).toBe(401);

    hitNodeInOopif = 402;
    cdp.calls.length = 0;
    const editRes = await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 150, y: 110, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    expect(editRes).toEqual({ dispatched: true });
    expect(dispatcher.getActiveSelectBackendNodeId()).toBeNull();
    expect(dispatcher.isSelectMouseUpSuppressed()).toBe(false);
    expect(cdp.calls.some((c) => c.method === 'DOM.focus' && c.params?.['backendNodeId'] === 402 && c.sessionId === 'oopif-l1')).toBe(true);
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchMouseEvent')).toBe(false);

    // mouseMoved while editable mouseUp is suppressed MUST zero button:'none', buttons:0
    await dispatcher.dispatchMouse(
      { action: 'mouseMoved', x: 155, y: 112, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    const moveCall = cdp.calls.find((c) => c.method === 'Input.dispatchMouseEvent' && c.params?.['type'] === 'mouseMoved');
    expect(moveCall?.params).toMatchObject({ button: 'none', buttons: 0 });

    // Paired mouseReleased is suppressed cleanly
    const upRes = await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 155, y: 112, button: 'left', buttons: 0, modifiers: 0 },
      viewport,
    );
    expect(upRes).toEqual({ dispatched: false, suppressed: true });

    dispatcher.dispose();
    registry.dispose();
  });

  it('uses OSR-safe OOPIF char typing (including surrogate pairs), untainted vs tainted Backspace, HeldKeyRecord.cdpSessionId on root-to-OOPIF keyUp, and 3-arg addTaintedNode + Tab focus clearing', async () => {
    const cdp = new MockCdp();
    const redactor = new MockRedactor();
    const registry = new OopifTargetRegistry(cdp);

    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-l1',
      targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://b.test/' },
    });
    const quad = (x: number, y: number, w: number, h: number) => [x, y, x + w, y, x + w, y + h, x, y + h];
    cdp.onMethod('DOM.getFrameOwner', () => ({ backendNodeId: 100 }));
    cdp.onMethod('DOM.getBoxModel', () => ({ model: { content: quad(100, 100, 400, 300) } }));
    cdp.onMethod('DOM.getNodeForLocation', (_params, sessionId) => {
      if (sessionId === undefined) return { backendNodeId: 100 };
      return { backendNodeId: 700, frameId: 'l1-frame' };
    });

    let inputType = 'text';
    cdp.onMethod('DOM.describeNode', (params) => {
      if (params?.['backendNodeId'] === 700) {
        return { node: { backendNodeId: 700, localName: 'input', attributes: ['type', inputType] } };
      }
      return { node: { backendNodeId: 1, localName: 'div', attributes: [] } };
    });

    const dispatcher = new RemoteInputDispatcher({ cdp, redactor, oopifRegistry: registry });

    // 1. Press Shift on ROOT (cdpSessionId === undefined)
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'Shift',
      code: 'ShiftLeft',
      windowsVirtualKeyCode: 16,
      modifiers: INPUT_MODIFIER_SHIFT,
    });

    // 2. Click editable input inside OOPIF -> moves focus to 'oopif-l1'
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 150, y: 150, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 150, y: 150, button: 'left', buttons: 0, modifiers: 0 },
      viewport,
    );

    // 3. Release Shift -> MUST go to ROOT (undefined), NOT 'oopif-l1'!
    cdp.calls.length = 0;
    await dispatcher.dispatchKey({
      action: 'keyUp',
      key: 'Shift',
      code: 'ShiftLeft',
      windowsVirtualKeyCode: 16,
      modifiers: 0,
    });
    const shiftUp = cdp.calls.find((c) => c.method === 'Input.dispatchKeyEvent');
    expect(shiftUp?.sessionId).toBeUndefined();
    expect(shiftUp?.params?.['windowsVirtualKeyCode']).toBe(16);

    // 4. Safe OOPIF paste with surrogate pair + newline -> per-codepoint char with \r, never Input.insertText
    cdp.calls.length = 0;
    await dispatcher.dispatchInsertText('a😀\nb');
    expect(cdp.calls.some((c) => c.method === 'Input.insertText')).toBe(false);
    const charCalls = cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent');
    expect(charCalls.map((c) => ({ sid: c.sessionId, type: c.params?.['type'], text: c.params?.['text'] }))).toEqual([
      { sid: 'oopif-l1', type: 'char', text: 'a' },
      { sid: 'oopif-l1', type: 'char', text: '😀' },
      { sid: 'oopif-l1', type: 'char', text: '\r' },
      { sid: 'oopif-l1', type: 'char', text: 'b' },
    ]);

    // 5. Untainted OOPIF Backspace (when isolated world unavailable) -> synthesized KeyboardEvent + execCommand('delete'), zero rawKeyDown/keyUp
    cdp.calls.length = 0;
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      modifiers: 0,
    });
    await dispatcher.dispatchKey({
      action: 'keyUp',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      modifiers: 0,
    });
    const bsKeys = cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent');
    expect(bsKeys).toHaveLength(0);
    expect(
      cdp.calls.some(
        (c) =>
          c.method === 'Runtime.evaluate' &&
          c.sessionId === 'oopif-l1' &&
          String(c.params?.['expression']).includes("document.execCommand('delete')"),
      ),
    ).toBe(true);

    // 6. Switch to password input in OOPIF (with AX tree omitting focused:true -> positive-only focusedBackendNodeId fallback)
    inputType = 'password';
    await dispatcher.dispatchMouse(
      { action: 'mousePressed', x: 150, y: 150, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    await dispatcher.dispatchMouse(
      { action: 'mouseReleased', x: 150, y: 150, button: 'left', buttons: 0, modifiers: 0 },
      viewport,
    );

    const pwKeyRes = await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 's',
      code: 'KeyS',
      text: 's',
      modifiers: 0,
    });
    expect(pwKeyRes.tainted).toBe(true);
    expect(redactor.isSessionTainted()).toBe(true);
    expect(redactor.taintedRecords).toContainEqual({
      backendNodeId: 700,
      frameId: 'l1-frame',
      cdpSessionId: 'oopif-l1',
    });

    // 7. Tainted OOPIF Backspace -> ZERO Runtime.evaluate! Pure-CDP rawKeyDown + keyUp without vkey/commands
    cdp.calls.length = 0;
    await dispatcher.dispatchKey({
      action: 'keyDown',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      modifiers: 0,
    });
    await dispatcher.dispatchKey({
      action: 'keyUp',
      key: 'Backspace',
      code: 'Backspace',
      windowsVirtualKeyCode: 8,
      modifiers: 0,
    });
    expect(cdp.calls.some((c) => c.method === 'Runtime.evaluate')).toBe(false);
    const taintedBsKeys = cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent');
    expect(taintedBsKeys).toHaveLength(2);
    expect(taintedBsKeys[0]?.sessionId).toBe('oopif-l1');
    expect(taintedBsKeys[0]?.params?.['type']).toBe('rawKeyDown');
    expect(taintedBsKeys[0]?.params?.['windowsVirtualKeyCode']).toBeUndefined();
    expect(taintedBsKeys[0]?.params?.['commands']).toBeUndefined();
    expect(taintedBsKeys[1]?.sessionId).toBe('oopif-l1');
    expect(taintedBsKeys[1]?.params?.['type']).toBe('keyUp');
    expect(taintedBsKeys[1]?.params?.['windowsVirtualKeyCode']).toBeUndefined();

    // 8. Tab clears focusedBackendNodeId so subsequent keyDown doesn't reuse stale node 700
    const redactor2 = new MockRedactor();
    const disp2 = new RemoteInputDispatcher({ cdp, redactor: redactor2, oopifRegistry: registry });
    await disp2.dispatchMouse(
      { action: 'mousePressed', x: 150, y: 150, button: 'left', buttons: 1, modifiers: 0 },
      viewport,
    );
    await disp2.dispatchKey({ action: 'keyDown', key: 'Tab', code: 'Tab', modifiers: 0 });
    expect(redactor2.isSessionTainted()).toBe(false);

    disp2.dispose();
    dispatcher.dispose();
    registry.dispose();
  });

  it('resolveEditableNodeInSession handles [contenteditable] inheritance/false/contentDocument reset, <label> with nested <span>/for/button-stop, shadowRoots, and NON_TEXT_INPUT_TYPES', async () => {
    const cdp = new MockCdp();
    const nodesById = new Map<number, Record<string, unknown>>([
      [10, { backendNodeId: 10, localName: 'span', attributes: [] }],
      [11, { backendNodeId: 11, localName: 'span', attributes: [] }],
      [12, { backendNodeId: 12, localName: 'span', attributes: [] }],
      [13, { backendNodeId: 13, localName: 'a', attributes: ['href', '#'] }],
      [14, { backendNodeId: 14, localName: 'span', attributes: [] }],
      [15, { backendNodeId: 15, localName: 'span', attributes: [] }],
      [16, { backendNodeId: 16, localName: 'input', attributes: ['type', 'checkbox'] }],
      [17, { backendNodeId: 17, localName: 'textarea', attributes: ['disabled', ''] }],
      [18, { backendNodeId: 18, localName: 'textarea', attributes: [] }],
    ]);

    cdp.onMethod('DOM.describeNode', (params) => ({
      node: nodesById.get(Number(params?.['backendNodeId'])),
    }));
    cdp.onMethod('DOM.getDocument', () => ({
      root: {
        backendNodeId: 1,
        localName: '#document',
        children: [
          // 1. [contenteditable="true"] > span(10) and [contenteditable="false"] > span(11)
          {
            backendNodeId: 100,
            localName: 'div',
            attributes: ['contenteditable', 'true'],
            children: [
              { backendNodeId: 10, localName: 'span', attributes: [] },
              {
                backendNodeId: 101,
                localName: 'div',
                attributes: ['contenteditable', 'false'],
                children: [{ backendNodeId: 11, localName: 'span', attributes: [] }],
              },
              // contentDocument inside contenteditable MUST reset contenteditable inheritance AND <label for> ID scope!
              {
                backendNodeId: 102,
                localName: 'iframe',
                contentDocument: {
                  backendNodeId: 103,
                  localName: '#document',
                  children: [
                    {
                      backendNodeId: 104,
                      localName: 'label',
                      attributes: ['for', 'outer-email'],
                      children: [{ backendNodeId: 15, localName: 'span', attributes: [] }],
                    },
                  ],
                },
              },
            ],
          },
          // 2. <label for="outer-email"><span>(12)</span><a href="#">(13)</a></label> + <input id="outer-email" type="email">(200)
          {
            backendNodeId: 110,
            localName: 'label',
            attributes: ['for', 'outer-email'],
            children: [
              { backendNodeId: 12, localName: 'span', attributes: [] },
              { backendNodeId: 13, localName: 'a', attributes: ['href', '#'] },
            ],
          },
          {
            backendNodeId: 200,
            localName: 'input',
            attributes: ['id', 'outer-email', 'type', 'email'],
          },
          // 3. Shadow root containing <label><span>(14)</span><input type="text">(201)</label>
          {
            backendNodeId: 120,
            localName: 'my-widget',
            shadowRoots: [
              {
                backendNodeId: 121,
                localName: '#shadow-root',
                children: [
                  {
                    backendNodeId: 122,
                    localName: 'label',
                    children: [
                      { backendNodeId: 14, localName: 'span', attributes: [] },
                      { backendNodeId: 201, localName: 'input', attributes: ['type', 'text'] },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
    }));

    expect(await resolveEditableNodeInSession(cdp, 10, 'oopif')).toEqual({ editable: true, focusBackendNodeId: 100 });
    expect(await resolveEditableNodeInSession(cdp, 11, 'oopif')).toEqual({ editable: false });
    expect(await resolveEditableNodeInSession(cdp, 12, 'oopif')).toEqual({ editable: true, focusBackendNodeId: 200 });
    expect(await resolveEditableNodeInSession(cdp, 13, 'oopif')).toEqual({ editable: false }); // stopped at <a>
    expect(await resolveEditableNodeInSession(cdp, 14, 'oopif')).toEqual({ editable: true, focusBackendNodeId: 201 }); // shadowRoot
    expect(await resolveEditableNodeInSession(cdp, 15, 'oopif')).toEqual({ editable: false }); // contentDocument reset both contenteditable & label-for
    expect(await resolveEditableNodeInSession(cdp, 16, 'oopif')).toEqual({ editable: false }); // checkbox in NON_TEXT_INPUT_TYPES
    expect(await resolveEditableNodeInSession(cdp, 17, 'oopif')).toEqual({ editable: false }); // disabled textarea
    expect(await resolveEditableNodeInSession(cdp, 18, 'oopif')).toEqual({ editable: true, focusBackendNodeId: 18 }); // enabled textarea
  });

  it('caches OOPIF isolated world across keystrokes, recreates on stale context, releases objectIds, never falls back to char on available=true, and preserves Ctrl+Enter keyUp symmetry', async () => {
    let createWorldCalls = 0;
    let currentContextId = 100;
    let invalidateContextNext = false;
    let callFunctionReturnValue: unknown = true;
    const releasedObjectIds: string[] = [];
    const evalSilentFlags: boolean[] = [];
    const callSilentFlags: boolean[] = [];
    let objSeq = 0;

    const cdp = new MockCdp();
    cdp.onMethod('Page.getFrameTree', (_params, sessionId) => {
      if (sessionId === 'oopif-iso') {
        return { frameTree: { frame: { id: 'iso-frame-1' } } };
      }
      return {};
    });
    cdp.onMethod('Page.createIsolatedWorld', (_params, sessionId) => {
      if (sessionId === 'oopif-iso') {
        createWorldCalls += 1;
        currentContextId += 1;
        return { executionContextId: currentContextId };
      }
      return {};
    });
    cdp.onMethod('Runtime.evaluate', (params, sessionId) => {
      if (sessionId === 'oopif-iso' && params?.['expression'] === 'globalThis') {
        evalSilentFlags.push(params?.['silent'] === true);
        if (invalidateContextNext) {
          invalidateContextNext = false;
          throw new Error('Cannot find context with specified id');
        }
        objSeq += 1;
        return { result: { objectId: `global-obj-${objSeq}` } };
      }
      return {};
    });
    cdp.onMethod('Runtime.callFunctionOn', (params, sessionId) => {
      if (sessionId === 'oopif-iso') {
        callSilentFlags.push(params?.['silent'] === true);
        return { result: { value: callFunctionReturnValue } };
      }
      return {};
    });
    cdp.onMethod('Runtime.releaseObject', (params, sessionId) => {
      if (sessionId === 'oopif-iso') {
        releasedObjectIds.push(String(params?.['objectId'] ?? ''));
      }
      return {};
    });

    const redactor = new MockRedactor();
    const dispatcher = new RemoteInputDispatcher({
      cdp,
      redactor,
      cdpSessionId: 'oopif-iso',
    });

    // 1. Two consecutive text inserts reuse the SAME cached isolated world (createIsolatedWorld called once)
    await dispatcher.dispatchInsertText('ab');
    await dispatcher.dispatchKey({ action: 'keyDown', key: 'c', code: 'KeyC', text: 'c', modifiers: 0 });
    await dispatcher.dispatchKey({ action: 'keyUp', key: 'c', code: 'KeyC', modifiers: 0 });
    expect(createWorldCalls).toBe(1);
    expect(releasedObjectIds).toEqual(['global-obj-1', 'global-obj-2']);
    expect(evalSilentFlags.every(Boolean)).toBe(true);
    expect(callSilentFlags.every(Boolean)).toBe(true);
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchKeyEvent')).toBe(false);

    // 2. Stale context after frame reload evicts cache and recreates world once
    invalidateContextNext = true;
    await dispatcher.dispatchKey({ action: 'keyDown', key: 'Backspace', code: 'Backspace', modifiers: 0 });
    await dispatcher.dispatchKey({ action: 'keyUp', key: 'Backspace', code: 'Backspace', modifiers: 0 });
    expect(createWorldCalls).toBe(2);
    expect(releasedObjectIds).toEqual(['global-obj-1', 'global-obj-2', 'global-obj-3']);
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchKeyEvent')).toBe(false);

    // 3. When isolated world is available but returns false (e.g. non-editable body), NEVER fall back to type: 'char'
    cdp.calls.length = 0;
    callFunctionReturnValue = false;
    await dispatcher.dispatchInsertText('x');
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchKeyEvent')).toBe(false);
    expect(releasedObjectIds).toHaveLength(4);

    // 4. Unmodified Enter uses isolated world (zero CDP key events on keyDown & keyUp)
    cdp.calls.length = 0;
    callFunctionReturnValue = true;
    await dispatcher.dispatchKey({ action: 'keyDown', key: 'Enter', code: 'Enter', modifiers: 0 });
    await dispatcher.dispatchKey({ action: 'keyUp', key: 'Enter', code: 'Enter', modifiers: 0 });
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchKeyEvent')).toBe(false);

    // 5. Ctrl+Enter uses pure-CDP rawKeyDown + symmetric keyUp (no vkey, preserves Ctrl modifier)
    cdp.calls.length = 0;
    await dispatcher.dispatchKey({ action: 'keyDown', key: 'Enter', code: 'Enter', modifiers: 2 });
    await dispatcher.dispatchKey({ action: 'keyUp', key: 'Enter', code: 'Enter', modifiers: 2 });
    const ctrlEnterEvents = cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent');
    expect(ctrlEnterEvents).toHaveLength(2);
    expect(ctrlEnterEvents[0]?.params?.['type']).toBe('rawKeyDown');
    expect(ctrlEnterEvents[0]?.params?.['modifiers']).toBe(2);
    expect(ctrlEnterEvents[0]?.params?.['windowsVirtualKeyCode']).toBeUndefined();
    expect(ctrlEnterEvents[1]?.params?.['type']).toBe('keyUp');
    expect(ctrlEnterEvents[1]?.params?.['modifiers']).toBe(2);
    expect(ctrlEnterEvents[1]?.params?.['windowsVirtualKeyCode']).toBeUndefined();

    dispatcher.dispose();
  });
});
