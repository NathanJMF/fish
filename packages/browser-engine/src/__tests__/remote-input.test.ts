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
  RemoteInputDispatcher,
  isBlockedHeadlessShortcut,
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
}

class MockRedactor implements RedactorGuard {
  public tainted = false;
  public readonly taintedNodes = new Set<number>();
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
  public addTaintedNode(backendNodeId: number): void {
    this.taintedNodes.add(backendNodeId);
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
});
