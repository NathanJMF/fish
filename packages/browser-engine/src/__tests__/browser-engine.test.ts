import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { PNG } from 'pngjs';
import type {
  AgentPointerPayload,
  CdpEventHandler,
  CdpSessionTransport,
  GuardedAction,
  GuardedActionKind,
  RedactionRect,
  RedactorGuard,
  SecretField,
} from '@fish/protocol';
import {
  AriaSnapshotEngine,
  BrowserActionDriver,
  BrowserEngineError,
  DEFAULT_MASK_COLOR,
  DEFAULT_SOM_BADGE_BG_COLOR,
  DEFAULT_SOM_BADGE_TEXT_COLOR,
  DEFAULT_SOM_BORDER_COLOR,
  HumanControlError,
  REDACTED_VALUE_MARKER,
  SessionLockError,
  SessionLockImpl,
  assertUploadPathAllowed,
  paintOpaqueMasks,
  paintSomBadges,
  resolveElementViewportBox,
  type CdpAXNode,
  type CdpFrameTree,
} from '../index.js';

interface RecordedCdpCall {
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

class MockCdpTransport implements CdpSessionTransport {
  public readonly calls: RecordedCdpCall[] = [];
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

class MockRedactorGuard implements RedactorGuard {
  private tainted = false;
  private readonly secrets: string[] = [];
  private readonly taintedNodes = new Set<number>();
  public redactionRects: RedactionRect[] = [];
  public readonly actionChecks: Array<GuardedAction | GuardedActionKind> = [];

  public isSessionTainted(): boolean {
    return this.tainted;
  }

  public markTainted(): void {
    this.tainted = true;
  }

  public registerSecret(secretBytes: Uint8Array, field: SecretField): void {
    if (field === 'username') return;
    const text = Buffer.from(secretBytes).toString('utf8');
    if (text.length >= 6) {
      this.secrets.push(text);
    }
  }

  public isTaintedNode(backendNodeId: number): boolean {
    return this.taintedNodes.has(backendNodeId);
  }

  public addTaintedNode(backendNodeId: number): void {
    this.taintedNodes.add(backendNodeId);
  }

  public scrubText(text: string): string {
    let out = text;
    for (const secret of this.secrets) {
      if (secret.length > 0) {
        out = out.split(secret).join(REDACTED_VALUE_MARKER);
      }
    }
    return out;
  }

  public assertEvaluateAllowed(): void {
    if (this.tainted) {
      throw new Error('Evaluate blocked: session is permanently secret-tainted');
    }
  }

  public assertActionAllowed(
    action: (GuardedAction & { clearing?: boolean }) | GuardedActionKind,
  ): void {
    this.actionChecks.push(action);
    const normalized = typeof action === 'string' ? { kind: action } : action;
    const isHuman = normalized.isHumanControl === true;
    const kind = normalized.kind;
    const alwaysBlocked = new Set([
      'clipboard_copy',
      'clipboard_cut',
      'clipboard_paste',
      'save_page',
      'print',
      'view_source',
      'context_menu',
      'drag_from_tainted',
    ]);
    const targetedTainted = new Set(['type', 'click', 'press', 'focus', 'drag']);
    if (this.tainted && !isHuman && alwaysBlocked.has(kind)) {
      throw new Error(`Action "${kind}" blocked on secret-tainted session`);
    }
    if (
      normalized.backendNodeId !== undefined &&
      this.taintedNodes.has(normalized.backendNodeId) &&
      !isHuman &&
      !normalized.clearing &&
      targetedTainted.has(kind)
    ) {
      throw new Error(
        `Action "${kind}" targeting tainted node ${normalized.backendNodeId} is blocked`,
      );
    }
  }

  public async getRedactionRects(_cdp: CdpSessionTransport): Promise<RedactionRect[]> {
    return [...this.redactionRects];
  }

  public zeroize(): void {
    this.secrets.length = 0;
    this.taintedNodes.clear();
  }
}

function createSolidPng(
  width: number,
  height: number,
  r: number,
  g: number,
  b: number,
  a = 255,
): Buffer {
  const png = new PNG({ width, height });
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (width * y + x) << 2;
      png.data[idx] = r;
      png.data[idx + 1] = g;
      png.data[idx + 2] = b;
      png.data[idx + 3] = a;
    }
  }
  return PNG.sync.write(png);
}

function getPixel(png: PNG, x: number, y: number): { r: number; g: number; b: number; a: number } {
  const idx = (png.width * y + x) << 2;
  return {
    r: png.data[idx]!,
    g: png.data[idx + 1]!,
    b: png.data[idx + 2]!,
    a: png.data[idx + 3]!,
  };
}

function quadFromRect(x: number, y: number, w: number, h: number): number[] {
  return [x, y, x + w, y, x + w, y + h, x, y + h];
}

describe('AriaSnapshotEngine', () => {
  it('renders compact low-token YAML, omits empty generic wrappers, and supports full + diff modes', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();

    const frameTree: CdpFrameTree = {
      frame: { id: 'main-frame', url: 'https://192.0.2.1/login', name: '' },
    };

    let buttonName = 'Log In';
    cdp.onMethod('Page.getFrameTree', () => ({ frameTree }));
    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        {
          nodeId: 'root',
          role: { value: 'RootWebArea' },
          name: { value: 'Router Admin' },
          childIds: ['wrap1'],
        },
        {
          nodeId: 'wrap1',
          role: { value: 'generic' },
          childIds: ['wrap2'],
        },
        {
          nodeId: 'wrap2',
          ignored: true,
          role: { value: 'none' },
          childIds: ['h1', 'p1', 'form1'],
        },
        {
          nodeId: 'h1',
          role: { value: 'heading' },
          name: { value: 'Sign In' },
          properties: [{ name: 'level', value: { value: 1 } }],
          childIds: ['h1_txt'],
        },
        {
          nodeId: 'h1_txt',
          role: { value: 'StaticText' },
          name: { value: 'Sign In' },
        },
        {
          nodeId: 'p1',
          role: { value: 'paragraph' },
          name: { value: 'Enter router credentials below.' },
        },
        {
          nodeId: 'form1',
          role: { value: 'form' },
          name: { value: 'Auth' },
          childIds: ['user', 'submit'],
        },
        {
          nodeId: 'user',
          role: { value: 'textbox' },
          name: { value: 'Username' },
          value: { value: 'admin' },
          backendDOMNodeId: 101,
        },
        {
          nodeId: 'submit',
          role: { value: 'button' },
          name: { value: buttonName },
          backendDOMNodeId: 102,
        },
      ] satisfies CdpAXNode[],
    }));

    const engine = new AriaSnapshotEngine(cdp, redactor);

    const snap1 = await engine.capture({ mode: 'interactive' });
    expect(snap1.epoch).toBe(1);
    expect(snap1.refCount).toBe(2);
    expect(snap1.yaml).toContain('- heading "Sign In" [level=1]');
    expect(snap1.yaml).toContain('- textbox "Username" @e1:');
    expect(snap1.yaml).toContain('value: "admin"');
    expect(snap1.yaml).toContain('- button "Log In" @e2');
    expect(snap1.yaml).not.toContain('generic');
    expect(snap1.yaml).not.toContain('paragraph');

    const snapFull = await engine.capture({ mode: 'full' });
    expect(snapFull.epoch).toBe(2);
    expect(snapFull.yaml).toContain('- paragraph "Enter router credentials below."');

    await engine.capture({ mode: 'interactive' });
    buttonName = 'Signing In...';
    const snapDiff = await engine.capture({ mode: 'diff' });
    expect(snapDiff.epoch).toBe(4);
    expect(snapDiff.mode).toBe('diff');
    expect(snapDiff.yaml).toContain('-   - button "Log In" @e2');
    expect(snapDiff.yaml).toContain('+   - button "Signing In..." @e2');
    expect(snapDiff.yaml).toContain('# ... (');

    const snapNoChange = await engine.capture({ mode: 'diff' });
    expect(snapNoChange.yaml).toContain('# (no changes)');

    engine.dispose();
  });

  it('assigns @f1e4 iframe refs via Page.getFrameTree and OOPIF Target.setAutoAttach', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: {
        frame: { id: 'main', url: 'https://router.example.local/' },
        childFrames: [
          {
            frame: {
              id: 'child-iframe-1',
              parentId: 'main',
              url: 'https://auth.router.example.local/embed',
              name: 'AuthFrame',
            },
          },
        ],
      } satisfies CdpFrameTree,
    }));

    cdp.onMethod('Accessibility.getFullAXTree', (params, sessionId) => {
      if (sessionId === 'oopif-session-1') {
        return {
          nodes: [
            {
              nodeId: 'froot',
              role: { value: 'RootWebArea' },
              childIds: ['fe1', 'fe2', 'fe3', 'fe4'],
            },
            { nodeId: 'fe1', role: { value: 'link' }, name: { value: 'Help' }, backendDOMNodeId: 201 },
            { nodeId: 'fe2', role: { value: 'textbox' }, name: { value: 'Code' }, backendDOMNodeId: 202 },
            { nodeId: 'fe3', role: { value: 'checkbox' }, name: { value: 'Remember' }, backendDOMNodeId: 203 },
            { nodeId: 'fe4', role: { value: 'button' }, name: { value: 'Verify OTP' }, backendDOMNodeId: 204 },
          ] satisfies CdpAXNode[],
        };
      }
      if (params?.['frameId'] === 'main') {
        return {
          nodes: [
            { nodeId: 'mroot', role: { value: 'RootWebArea' }, childIds: ['mbtn'] },
            { nodeId: 'mbtn', role: { value: 'button' }, name: { value: 'Main Button' }, backendDOMNodeId: 10 },
          ] satisfies CdpAXNode[],
        };
      }
      return { nodes: [] };
    });

    const engine = new AriaSnapshotEngine(cdp, redactor);
    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-session-1',
      targetInfo: {
        targetId: 'child-iframe-1',
        type: 'iframe',
        url: 'https://auth.router.example.local/embed',
        title: 'AuthFrame',
      },
    });

    const snap = await engine.capture({ mode: 'interactive', includeIframes: true });
    expect(cdp.calls.some((c) => c.method === 'Target.setAutoAttach')).toBe(true);
    expect(snap.yaml).toContain('- button "Main Button" @e1');
    expect(snap.yaml).toContain('- iframe [f1] "AuthFrame":');
    expect(snap.yaml).toContain('- button "Verify OTP" @f1e4');

    const refEntry = engine.resolveRef('@f1e4', snap.epoch);
    expect(refEntry).toMatchObject({
      ref: '@f1e4',
      backendNodeId: 204,
      frameId: 'child-iframe-1',
      cdpSessionId: 'oopif-session-1',
      role: 'button',
      name: 'Verify OTP',
      isPassword: false,
    });

    engine.dispose();
  });

  it('enforces length-blind [REDACTED:keeper] on password, data-fish-masked, and tainted nodes and scrubs all text', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const secretVal = 'SuperSecretPassword!999';
    redactor.registerSecret(Buffer.from(secretVal, 'utf8'), 'password');
    redactor.markTainted();
    redactor.addTaintedNode(302);

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: { frame: { id: 'main', url: `https://router.example.local/?leak=${secretVal}` } },
    }));
    cdp.onMethod('DOM.getDocument', () => ({
      root: {
        nodeId: 1,
        nodeType: 9,
        nodeName: '#document',
        children: [
          {
            nodeId: 4,
            backendNodeId: 303,
            nodeType: 1,
            nodeName: 'INPUT',
            localName: 'input',
            attributes: ['type', 'tel', 'data-fish-masked', '1'],
          },
        ],
      },
    }));
    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        {
          nodeId: 'r',
          role: { value: 'RootWebArea' },
          name: { value: `Title ${secretVal}` },
          childIds: ['pw_short', 'pw_long', 'tainted_text', 'masked_totp'],
        },
        {
          nodeId: 'pw_short',
          role: { value: 'textbox' },
          name: { value: 'Short PIN' },
          value: { value: '123' },
          properties: [{ name: 'isPassword', value: { value: true } }],
          backendDOMNodeId: 300,
        },
        {
          nodeId: 'pw_long',
          role: { value: 'textbox' },
          name: { value: 'Long Password' },
          value: { value: secretVal.repeat(3) },
          description: { value: `Hint contains ${secretVal}` },
          properties: [{ name: 'isPassword', value: { value: true } }],
          backendDOMNodeId: 301,
        },
        {
          nodeId: 'tainted_text',
          role: { value: 'textbox' },
          name: { value: 'Revealed Password' },
          value: { value: 'x' },
          backendDOMNodeId: 302,
        },
        {
          nodeId: 'masked_totp',
          role: { value: 'textbox' },
          name: { value: 'OTP Code' },
          value: { value: '654321' },
          backendDOMNodeId: 303,
        },
      ] satisfies CdpAXNode[],
    }));

    const engine = new AriaSnapshotEngine(cdp, redactor);
    const snap = await engine.capture();

    expect(snap.yaml).not.toContain('123');
    expect(snap.yaml).not.toContain('654321');
    expect(snap.yaml).not.toContain(secretVal);
    expect(snap.yaml).not.toContain('value: "x"');
    expect(snap.url).not.toContain(secretVal);
    expect(snap.title).not.toContain(secretVal);

    const matches = snap.yaml.match(/value: "\[REDACTED:keeper\]"/g) ?? [];
    expect(matches.length).toBe(4);
    expect(snap.yaml).toContain('description: "Hint contains [REDACTED:keeper]"');

    expect(engine.resolveRef('@e1', snap.epoch).isPassword).toBe(true);
    expect(engine.resolveRef('@e2', snap.epoch).isPassword).toBe(true);
    expect(engine.resolveRef('@e3', snap.epoch).tainted).toBe(true);
    expect(engine.resolveRef('@e4', snap.epoch).tainted).toBe(true);

    engine.dispose();
  });

  it('rejects stale refs fast with STALE_REF after epoch bump or mismatched epoch', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: { frame: { id: 'main', url: 'https://example.com/' } },
    }));
    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        { nodeId: 'r', role: { value: 'RootWebArea' }, childIds: ['b1'] },
        { nodeId: 'b1', role: { value: 'button' }, name: { value: 'Save' }, backendDOMNodeId: 42 },
      ] satisfies CdpAXNode[],
    }));

    const engine = new AriaSnapshotEngine(cdp, redactor);
    const snap1 = await engine.capture();
    expect(engine.resolveRef('@e1', snap1.epoch).backendNodeId).toBe(42);

    const snap2 = await engine.capture();
    expect(snap2.epoch).toBe(snap1.epoch + 1);
    expect(() => engine.resolveRef('@e1', snap1.epoch)).toThrowError(BrowserEngineError);
    try {
      engine.resolveRef('@e1', snap1.epoch);
    } catch (err) {
      expect(err).toBeInstanceOf(BrowserEngineError);
      expect((err as BrowserEngineError).code).toBe('STALE_REF');
      expect((err as BrowserEngineError).toToolError().code).toBe('stale_ref');
    }

    engine.bumpEpoch();
    try {
      engine.resolveRef('@e1');
      expect.unreachable('Expected STALE_REF after bumpEpoch');
    } catch (err) {
      expect(err).toBeInstanceOf(BrowserEngineError);
      expect((err as BrowserEngineError).code).toBe('STALE_REF');
    }

    engine.dispose();
  });

  it('detects real Chromium <input type="password"> via DOM.getDocument even when AXTree omits isPassword properties (main + OOPIF)', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: {
        frame: { id: 'main', url: 'https://router.example.local/login' },
        childFrames: [
          {
            frame: {
              id: 'oopif-auth-frame',
              parentId: 'main',
              url: 'https://sso.router.example.local/frame',
              name: 'SSO',
            },
          },
        ],
      } satisfies CdpFrameTree,
    }));

    cdp.onMethod('DOM.getDocument', (_params, sessionId) => {
      if (sessionId === 'oopif-sess-pw') {
        return {
          root: {
            nodeId: 1,
            nodeType: 9,
            nodeName: '#document',
            children: [
              {
                nodeId: 2,
                backendNodeId: 601,
                nodeType: 1,
                nodeName: 'INPUT',
                localName: 'input',
                attributes: ['TYPE', 'PASSWORD', 'name', 'sso_pass'],
              },
            ],
          },
        };
      }
      return {
        root: {
          nodeId: 1,
          nodeType: 9,
          nodeName: '#document',
          children: [
            {
              nodeId: 10,
              backendNodeId: 500,
              nodeType: 1,
              nodeName: 'INPUT',
              localName: 'input',
              attributes: ['type', 'password', 'id', 'router-pw'],
            },
            {
              nodeId: 11,
              backendNodeId: 501,
              nodeType: 1,
              nodeName: 'INPUT',
              localName: 'input',
              attributes: ['type', 'text', 'id', 'router-user'],
            },
          ],
        },
      };
    });

    cdp.onMethod('Accessibility.getFullAXTree', (_params, sessionId) => {
      if (sessionId === 'oopif-sess-pw') {
        return {
          nodes: [
            { nodeId: 'fr', role: { value: 'RootWebArea' }, childIds: ['fpw'] },
            {
              nodeId: 'fpw',
              role: { value: 'textbox' },
              name: { value: 'SSO Password' },
              value: { value: '••••••••••••' },
              backendDOMNodeId: 601,
            },
          ] satisfies CdpAXNode[],
        };
      }
      return {
        nodes: [
          { nodeId: 'r', role: { value: 'RootWebArea' }, name: { value: 'Router Login' }, childIds: ['u', 'pw'] },
          {
            nodeId: 'u',
            role: { value: 'textbox' },
            name: { value: 'Username' },
            value: { value: 'admin' },
            backendDOMNodeId: 501,
          },
          {
            nodeId: 'pw',
            role: { value: 'textbox' },
            name: { value: 'Password' },
            value: { value: '••••••••' },
            backendDOMNodeId: 500,
          },
        ] satisfies CdpAXNode[],
      };
    });

    const engine = new AriaSnapshotEngine(cdp, redactor);
    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-sess-pw',
      targetInfo: {
        targetId: 'oopif-auth-frame',
        type: 'iframe',
        url: 'https://sso.router.example.local/frame',
        title: 'SSO',
      },
    });

    const snap = await engine.capture({ mode: 'interactive', includeIframes: true });

    expect(snap.yaml).not.toContain('•');
    expect(snap.yaml).toContain('- textbox "Username" @e1:');
    expect(snap.yaml).toContain('value: "admin"');
    expect(snap.yaml).toContain('- textbox "Password" @e2 [password]:');
    expect(snap.yaml).toContain('- textbox "SSO Password" @f1e1 [password]:');

    const redactedMatches = snap.yaml.match(/value: "\[REDACTED:keeper\]"/g) ?? [];
    expect(redactedMatches).toHaveLength(2);

    expect(engine.resolveRef('@e2', snap.epoch)).toMatchObject({
      backendNodeId: 500,
      isPassword: true,
      tainted: true,
    });
    expect(engine.resolveRef('@f1e1', snap.epoch)).toMatchObject({
      backendNodeId: 601,
      cdpSessionId: 'oopif-sess-pw',
      isPassword: true,
      tainted: true,
    });

    engine.dispose();
  });

  it('suppresses child statictext bullet nodes inside 24-char password and secret-tainted inputs in interactive and full modes', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    redactor.addTaintedNode(702);

    const bullets24 = '•'.repeat(24);
    const revealedSecret24 = 'RevealedSecretValue!24ch';

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: { frame: { id: 'main', url: 'http://127.0.0.1:9999/login' } },
    }));
    cdp.onMethod('DOM.getDocument', () => ({
      root: {
        nodeId: 1,
        nodeType: 9,
        nodeName: '#document',
        children: [
          {
            nodeId: 2,
            backendNodeId: 701,
            nodeType: 1,
            nodeName: 'INPUT',
            localName: 'input',
            attributes: ['type', 'password', 'id', 'pw24'],
          },
          {
            nodeId: 3,
            backendNodeId: 702,
            nodeType: 1,
            nodeName: 'INPUT',
            localName: 'input',
            attributes: ['type', 'text', 'id', 'tainted24'],
          },
        ],
      },
    }));

    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        {
          nodeId: 'root',
          role: { value: 'RootWebArea' },
          name: { value: 'Login' },
          childIds: ['pw24', 'tainted24', 'visible_text'],
        },
        {
          nodeId: 'pw24',
          role: { value: 'textbox' },
          name: { value: 'Router Password' },
          value: { value: bullets24 },
          backendDOMNodeId: 701,
          childIds: ['pw24_inner', 'pw24_direct_static'],
        },
        {
          nodeId: 'pw24_inner',
          role: { value: 'generic' },
          childIds: ['pw24_nested_static'],
        },
        {
          nodeId: 'pw24_nested_static',
          role: { value: 'StaticText' },
          name: { value: bullets24 },
        },
        {
          nodeId: 'pw24_direct_static',
          role: { value: 'StaticText' },
          name: { value: bullets24 },
        },
        {
          nodeId: 'tainted24',
          role: { value: 'textbox' },
          name: { value: 'API Key' },
          value: { value: revealedSecret24 },
          backendDOMNodeId: 702,
          childIds: ['tainted24_inner'],
        },
        {
          nodeId: 'tainted24_inner',
          role: { value: 'generic' },
          childIds: ['tainted24_static'],
        },
        {
          nodeId: 'tainted24_static',
          role: { value: 'StaticText' },
          name: { value: revealedSecret24 },
        },
        {
          nodeId: 'visible_text',
          role: { value: 'StaticText' },
          name: { value: 'Normal Help Text' },
        },
      ] satisfies CdpAXNode[],
    }));

    const engine = new AriaSnapshotEngine(cdp, redactor);

    for (const mode of ['interactive', 'full'] as const) {
      const snap = await engine.capture({ mode });
      expect(snap.yaml).not.toContain('•');
      expect(snap.yaml).not.toContain(revealedSecret24);
      expect(snap.yaml).toContain('- textbox "Router Password" @e1 [password]:');
      expect(snap.yaml).toContain('- textbox "API Key" @e2 [tainted]:');

      const redactedMatches = snap.yaml.match(/value: "\[REDACTED:keeper\]"/g) ?? [];
      expect(redactedMatches).toHaveLength(2);

      const lines = snap.yaml.split('\n');
      const staticTextLines = lines.filter((line) => line.includes('- statictext'));
      if (mode === 'full') {
        expect(staticTextLines).toEqual(['- statictext "Normal Help Text"']);
      } else {
        expect(staticTextLines).toEqual([]);
      }
    }

    engine.dispose();
  });
});

describe('PNG Redaction Masks & Set-of-Mark Compositor (som-overlay)', () => {
  it('paints DPI-scaled (deviceScaleFactor=1.5) opaque masks at exact bitmap pixel coordinates with +4px padding', () => {
    const basePng = createSolidPng(300, 300, 0, 255, 0, 255);

    const maskedBuf = paintOpaqueMasks(
      basePng,
      [{ x: 40, y: 60, width: 80, height: 20 }],
      { layoutWidth: 200, layoutHeight: 200 },
    );

    const decoded = PNG.sync.read(maskedBuf);
    expect(decoded.width).toBe(300);
    expect(decoded.height).toBe(300);

    expect(getPixel(decoded, 100, 105)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(decoded, 60, 90)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(decoded, 179, 119)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(decoded, 54, 84)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(decoded, 185, 125)).toEqual(DEFAULT_MASK_COLOR);

    expect(getPixel(decoded, 53, 100)).toEqual({ r: 0, g: 255, b: 0, a: 255 });
    expect(getPixel(decoded, 186, 100)).toEqual({ r: 0, g: 255, b: 0, a: 255 });
    expect(getPixel(decoded, 100, 83)).toEqual({ r: 0, g: 255, b: 0, a: 255 });
    expect(getPixel(decoded, 100, 126)).toEqual({ r: 0, g: 255, b: 0, a: 255 });
    expect(getPixel(decoded, 5, 5)).toEqual({ r: 0, g: 255, b: 0, a: 255 });
  });

  it('composites crisp SoM bounding boxes and @eN badges AFTER opaque redaction masks', () => {
    const basePng = createSolidPng(300, 300, 240, 240, 240, 255);
    const masked = paintOpaqueMasks(
      basePng,
      [{ x: 40, y: 60, width: 80, height: 20 }],
      { layoutWidth: 200, layoutHeight: 200 },
    );
    const annotated = paintSomBadges(
      masked,
      [{ ref: '@e1', x: 40, y: 60, width: 80, height: 20, role: 'textbox' }],
      { layoutWidth: 200, layoutHeight: 200 },
    );

    const decoded = PNG.sync.read(annotated);

    expect(getPixel(decoded, 120, 105)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(decoded, 120, 90)).toEqual(DEFAULT_SOM_BORDER_COLOR);

    let sawBadgeBg = false;
    let sawBadgeText = false;
    for (let y = 55; y < 90; y += 1) {
      for (let x = 60; x < 140; x += 1) {
        const px = getPixel(decoded, x, y);
        if (
          px.r === DEFAULT_SOM_BADGE_BG_COLOR.r &&
          px.g === DEFAULT_SOM_BADGE_BG_COLOR.g &&
          px.b === DEFAULT_SOM_BADGE_BG_COLOR.b
        ) {
          sawBadgeBg = true;
        }
        if (
          px.r === DEFAULT_SOM_BADGE_TEXT_COLOR.r &&
          px.g === DEFAULT_SOM_BADGE_TEXT_COLOR.g &&
          px.b === DEFAULT_SOM_BADGE_TEXT_COLOR.b
        ) {
          sawBadgeText = true;
        }
      }
    }
    expect(sawBadgeBg).toBe(true);
    expect(sawBadgeText).toBe(true);
  });
});

describe('BrowserActionDriver security & behavior', () => {
  let tempRoot: string;

  beforeAll(() => {
    const tmpBase = os.tmpdir();
    // On Windows, os.tmpdir() resides under AppData\Local\Temp which is intentionally blocked by
    // assertUploadPathAllowed; use a sibling test temp dir outside AppData so real-file & symlink
    // assertions exercise the exact non-AppData upload path cleanly on every OS.
    const safeParent = /appdata/i.test(tmpBase)
      ? path.dirname(fileURLToPath(import.meta.url))
      : tmpBase;
    tempRoot = fs.mkdtempSync(path.join(safeParent, '.tmp-fish-upload-'));
  });

  afterAll(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  function createDriverFixture() {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const lock = new SessionLockImpl();

    let currentUrl = 'https://192.0.2.1/login';
    let currentTitle = 'Example Router Login';

    cdp.onMethod('Page.getNavigationHistory', () => ({
      currentIndex: 0,
      entries: [{ id: 1, url: currentUrl, title: currentTitle }],
    }));

    cdp.onMethod('Page.navigate', (params) => {
      currentUrl = String(params?.['url'] ?? currentUrl);
      queueMicrotask(() => {
        cdp.emit('Page.domContentEventFired', {});
        cdp.emit('Page.loadEventFired', {});
      });
      return { frameId: 'main', loaderId: 'loader-1' };
    });

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: { frame: { id: 'main', url: currentUrl } },
    }));

    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        { nodeId: 'r', role: { value: 'RootWebArea' }, name: { value: currentTitle }, childIds: ['u', 'p', 'b', 'f'] },
        { nodeId: 'u', role: { value: 'textbox' }, name: { value: 'Username' }, backendDOMNodeId: 11 },
        {
          nodeId: 'p',
          role: { value: 'textbox' },
          name: { value: 'Password' },
          properties: [{ name: 'isPassword', value: { value: true } }],
          backendDOMNodeId: 12,
        },
        { nodeId: 'b', role: { value: 'button' }, name: { value: 'Submit' }, backendDOMNodeId: 13 },
        { nodeId: 'f', role: { value: 'file' }, name: { value: 'Firmware' }, backendDOMNodeId: 14 },
      ] satisfies CdpAXNode[],
    }));

    cdp.onMethod('DOM.getBoxModel', (params) => {
      const id = params?.['backendNodeId'];
      if (id === 12) {
        return { model: { border: quadFromRect(40, 60, 80, 20), content: quadFromRect(40, 60, 80, 20) } };
      }
      return { model: { border: quadFromRect(10, 10, 60, 20), content: quadFromRect(10, 10, 60, 20) } };
    });

    cdp.onMethod('Page.getLayoutMetrics', () => ({
      cssLayoutViewport: { clientWidth: 200, clientHeight: 200 },
      layoutViewport: { clientWidth: 200, clientHeight: 200 },
    }));

    cdp.onMethod('Page.captureScreenshot', () => ({
      data: createSolidPng(300, 300, 0, 255, 0, 255).toString('base64'),
    }));

    cdp.onMethod('Runtime.evaluate', (params) => ({
      result: { value: `eval:${String(params?.['expression'] ?? '')}` },
    }));

    const driver = new BrowserActionDriver({
      sessionId: 'sess_test_1',
      cdp,
      redactor,
      lock,
    });

    return {
      cdp,
      redactor,
      lock,
      driver,
      setPage: (url: string, title: string) => {
        currentUrl = url;
        currentTitle = title;
      },
    };
  }

  it('rejects disallowed URL schemes and permits http:, https:, and about:blank', async () => {
    const { driver, cdp } = createDriverFixture();

    for (const badUrl of [
      'javascript:alert(1)',
      'file:///C:/Users/user/secrets.kdbx',
      'data:text/html,<script>alert(1)</script>',
      'blob:https://example.com/123',
      'chrome://settings',
      'ftp://192.0.2.1/file',
    ]) {
      await expect(driver.navigate({ url: badUrl })).rejects.toMatchObject({
        code: 'NAVIGATION_BLOCKED',
      });
    }
    expect(cdp.calls.filter((c) => c.method === 'Page.navigate')).toHaveLength(0);

    const okHttps = await driver.navigate({ url: 'https://192.0.2.1/dashboard' });
    expect(okHttps.url).toBe('https://192.0.2.1/dashboard');

    const okBlank = await driver.navigate({ url: 'about:blank' });
    expect(okBlank.url).toBe('about:blank');

    driver.dispose();
  });

  it('hard-blocks evaluate and clipboard/save/print/view-source shortcuts on tainted sessions', async () => {
    const { driver, cdp, redactor } = createDriverFixture();

    const evalOk = await driver.evaluate({ expression: '1 + 1' });
    expect(evalOk.value).toBe('eval:1 + 1');

    redactor.markTainted();
    const callsBefore = cdp.calls.length;

    await expect(driver.evaluate({ expression: 'document.cookie' })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });

    const blockedShortcuts = [
      { key: 'c', modifiers: ['Control' as const] },
      { key: 'x', modifiers: ['Control' as const] },
      { key: 'v', modifiers: ['Control' as const] },
      { key: 's', modifiers: ['Control' as const] },
      { key: 'p', modifiers: ['Control' as const] },
      { key: 'u', modifiers: ['Control' as const] },
      { key: 'c', modifiers: ['Meta' as const] },
      { key: 'x', modifiers: ['Meta' as const] },
      { key: 'Insert', modifiers: ['Control' as const] },
      { key: 'Delete', modifiers: ['Shift' as const] },
      { key: 'Ctrl+C', modifiers: [] },
      { key: 'Shift+Delete', modifiers: [] },
    ];

    for (const shortcut of blockedShortcuts) {
      await expect(driver.press(shortcut)).rejects.toMatchObject({
        code: 'SECRET_TAINTED_BLOCKED',
      });
    }

    expect(cdp.calls.length).toBe(callsBefore);

    const tabDelta = await driver.press({ key: 'Tab' });
    expect(tabDelta.secretTainted).toBe(true);
    expect(tabDelta.snapshot).toBeUndefined();

    driver.dispose();
  });

  it('blocks sensitive upload paths (.fish, .fishtank, .config/fish, .kdbx, .ssh, %APPDATA%), resolves symlinks via fs.realpathSync, rejects missing paths fail-closed, and allows real safe files', async () => {
    const { driver, cdp } = createDriverFixture();
    await driver.snapshot();

    // 1. Direct sensitive paths (even when not present on disk) MUST throw SENSITIVE_PATH_BLOCKED
    for (const badPath of [
      'C:\\Users\\user\\vaults\\prod.kdbx',
      '/home/user/.ssh/id_ed25519',
      '%APPDATA%\\Keeper\\config.json',
      'C:\\Users\\user\\AppData\\Roaming\\secret.txt',
      '/home/user/.fish/owner-token',
      'C:\\Users\\user\\.fish\\tls\\node.key',
      '/home/user/.fishtank/nodes.json',
      '/home/user/.config/fish/config.json',
      '/home/user/.config/fishtank/settings.json',
    ]) {
      expect(() => assertUploadPathAllowed(badPath)).toThrowError(BrowserEngineError);
      await expect(
        driver.uploadFile({ ref: '@e4', filePaths: [badPath] }),
      ).rejects.toMatchObject({ code: 'SENSITIVE_PATH_BLOCKED' });
    }

    // 2. Real files inside .fish / .fishtank / .config/fish directories MUST be blocked
    const fishDir = path.join(tempRoot, '.fish');
    const fishtankDir = path.join(tempRoot, '.fishtank');
    const configFishDir = path.join(tempRoot, '.config', 'fish');
    fs.mkdirSync(fishDir, { recursive: true });
    fs.mkdirSync(fishtankDir, { recursive: true });
    fs.mkdirSync(configFishDir, { recursive: true });

    const fishTokenFile = path.join(fishDir, 'owner-token');
    const fishtankNodesFile = path.join(fishtankDir, 'nodes.json');
    const configFishFile = path.join(configFishDir, 'config.json');
    fs.writeFileSync(fishTokenFile, 'fown_placeholder', 'utf8');
    fs.writeFileSync(fishtankNodesFile, '{}', 'utf8');
    fs.writeFileSync(configFishFile, '{}', 'utf8');

    for (const realSensitive of [fishTokenFile, fishtankNodesFile, configFishFile]) {
      await expect(
        driver.uploadFile({ ref: '@e4', filePaths: [realSensitive] }),
      ).rejects.toMatchObject({ code: 'SENSITIVE_PATH_BLOCKED' });
    }

    // 3. Symlink evasion: an innocent-looking symlink pointing into `.fish/` MUST be caught via fs.realpathSync!
    const symlinkPath = path.join(tempRoot, 'innocent-report.txt');
    let symlinkCreated = false;
    try {
      fs.symlinkSync(fishTokenFile, symlinkPath, 'file');
      symlinkCreated = true;
    } catch {
      // On Windows without Developer Mode / SeCreateSymbolicLinkPrivilege, verify via fs.realpathSync spy
    }

    if (symlinkCreated) {
      await expect(
        driver.uploadFile({ ref: '@e4', filePaths: [symlinkPath] }),
      ).rejects.toMatchObject({ code: 'SENSITIVE_PATH_BLOCKED' });
    } else {
      const spy = vi.spyOn(fs, 'realpathSync').mockReturnValue(fishTokenFile);
      try {
        await expect(
          driver.uploadFile({ ref: '@e4', filePaths: [symlinkPath] }),
        ).rejects.toMatchObject({ code: 'SENSITIVE_PATH_BLOCKED' });
      } finally {
        spy.mockRestore();
      }
    }

    // 4. Missing / unresolvable path MUST fail closed!
    const missingPath = path.join(tempRoot, 'does-not-exist-firmware.bin');
    expect(() => assertUploadPathAllowed(missingPath)).toThrowError(BrowserEngineError);
    await expect(
      driver.uploadFile({ ref: '@e4', filePaths: [missingPath] }),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    // 5. Directory path MUST fail closed!
    await expect(
      driver.uploadFile({ ref: '@e4', filePaths: [tempRoot] }),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    expect(cdp.calls.filter((c) => c.method === 'DOM.setFileInputFiles')).toHaveLength(0);

    // 6. Real safe regular file SUCCEEDS and passes canonical realpath to DOM.setFileInputFiles!
    const safeFile = path.join(tempRoot, 'firmware-v1.bin');
    fs.writeFileSync(safeFile, Buffer.from([0x01, 0x02, 0x03, 0x04]));

    const okUpload = await driver.uploadFile({
      ref: '@e4',
      filePaths: [safeFile],
    });
    expect(okUpload.uploadedCount).toBe(1);
    expect(okUpload.fileNames).toEqual(['firmware-v1.bin']);

    const setFilesCall = cdp.calls.find((c) => c.method === 'DOM.setFileInputFiles');
    expect(setFilesCall?.params?.['files']).toEqual([fs.realpathSync(safeFile)]);

    driver.dispose();
  });

  it('captures and scrubs console errors & JS dialogs, returns compact deltas, and applies DPI-scaled redaction + SoM on screenshots', async () => {
    const { driver, cdp, redactor } = createDriverFixture();
    const secret = 'TopSecretRouterKey!42';
    redactor.registerSecret(Buffer.from(secret, 'utf8'), 'password');
    redactor.redactionRects = [{ x: 40, y: 60, width: 80, height: 20, backendNodeId: 12 }];

    cdp.emit('Runtime.consoleAPICalled', {
      type: 'error',
      args: [{ value: `Auth failed for key=${secret}` }],
    });
    cdp.emit('Page.javascriptDialogOpening', {
      type: 'alert',
      message: `Password rejected: ${secret}`,
      url: 'https://192.0.2.1/login',
    });

    const errors = driver.getConsoleErrors();
    expect(errors).toHaveLength(1);
    expect(errors[0]!.text).toBe(`Auth failed for key=${REDACTED_VALUE_MARKER}`);

    const dialogResp = await driver.handleDialog({ accept: true });
    expect(dialogResp.handled).toBe(true);
    expect(dialogResp.dialogType).toBe('alert');
    expect(dialogResp.message).toBe(`Password rejected: ${REDACTED_VALUE_MARKER}`);

    const snap = await driver.snapshot();
    const clickDelta = await driver.click({ ref: '@e3', epoch: snap.ariaEpoch });
    expect(clickDelta.snapshot).toBeUndefined();
    expect(clickDelta.sessionId).toBe('sess_test_1');

    const clickWithSnap = await driver.click({
      ref: '@e3',
      epoch: snap.ariaEpoch,
      includeSnapshot: true,
    });
    expect(clickWithSnap.snapshot?.yaml).toContain('- button "Submit" @e3');

    const shot = await driver.screenshot({ annotated: true });
    expect(shot.mimeType).toBe('image/png');
    expect(shot.width).toBe(300);
    expect(shot.height).toBe(300);
    expect(shot.redacted).toBe(true);
    expect(shot.annotated).toBe(true);

    const png = PNG.sync.read(Buffer.from(shot.dataBase64, 'base64'));
    expect(getPixel(png, 120, 105)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(png, 120, 90)).toEqual(DEFAULT_SOM_BORDER_COLOR);

    driver.dispose();
  });

  it('drives type, select (untainted + tainted zero-JS fallback), scroll, wait, and OOPIF clicks cleanly', async () => {
    const { driver, cdp, redactor, lock, setPage } = createDriverFixture();
    cdp.onMethod('DOM.resolveNode', () => ({ object: { objectId: 'obj-1' } }));

    const snap = await driver.snapshot();

    const typeDelta = await driver.type({
      ref: '@e1',
      text: 'admin',
      epoch: snap.ariaEpoch,
      clear: true,
      submit: true,
    });
    expect(typeDelta.snapshot).toBeUndefined();
    expect(cdp.calls.some((c) => c.method === 'Input.insertText' && c.params?.['text'] === 'admin')).toBe(true);

    await driver.select({ ref: '@e1', values: ['option-a'], epoch: snap.ariaEpoch });
    expect(cdp.calls.some((c) => c.method === 'Runtime.callFunctionOn')).toBe(true);

    redactor.markTainted();
    const callFnCountBefore = cdp.calls.filter((c) => c.method === 'Runtime.callFunctionOn').length;
    await driver.select({ ref: '@e1', values: ['option-b'], epoch: snap.ariaEpoch });
    expect(cdp.calls.filter((c) => c.method === 'Runtime.callFunctionOn')).toHaveLength(
      callFnCountBefore,
    );

    await driver.scroll({ direction: 'down', amount: 400 });
    expect(
      cdp.calls.some(
        (c) => c.method === 'Input.dispatchMouseEvent' && c.params?.['type'] === 'mouseWheel' && c.params?.['deltaY'] === 400,
      ),
    ).toBe(true);

    setPage('https://192.0.2.1/status', 'Router Status');
    const urlWait = await driver.wait({
      condition: { kind: 'url', pattern: '*/status' },
      timeoutMs: 1000,
    });
    expect(urlWait.matched).toBe(true);

    const longWait = driver.wait({ condition: { kind: 'time', ms: 5000 }, timeoutMs: 5000 });
    await new Promise((r) => setTimeout(r, 15));
    await lock.acquireHumanTakeover();
    await expect(longWait).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });

    driver.dispose();
  });

  it('shifts redaction masks and SoM boxes by (pageX, pageY) on scrolled fullPage: true screenshots', async () => {
    const { driver, cdp, redactor } = createDriverFixture();

    cdp.onMethod('Page.getLayoutMetrics', () => ({
      cssVisualViewport: { pageX: 10, pageY: 150, clientWidth: 200, clientHeight: 200 },
      cssLayoutViewport: { pageX: 10, pageY: 150, clientWidth: 200, clientHeight: 200 },
      layoutViewport: { pageX: 10, pageY: 150, clientWidth: 200, clientHeight: 200 },
      cssContentSize: { width: 200, height: 400 },
      contentSize: { width: 200, height: 400 },
    }));
    cdp.onMethod('Page.captureScreenshot', () => ({
      data: createSolidPng(200, 400, 0, 255, 0, 255).toString('base64'),
    }));

    redactor.redactionRects = [{ x: 40, y: 60, width: 80, height: 20, backendNodeId: 12 }];

    const snap = await driver.snapshot();
    expect(snap.ariaEpoch).toBe(1);

    const shot = await driver.screenshot({ fullPage: true, annotated: true });
    expect(shot.width).toBe(200);
    expect(shot.height).toBe(400);
    expect(shot.redacted).toBe(true);

    const png = PNG.sync.read(Buffer.from(shot.dataBase64, 'base64'));
    expect(getPixel(png, 90, 220)).toEqual(DEFAULT_MASK_COLOR);
    expect(getPixel(png, 90, 210)).toEqual(DEFAULT_SOM_BORDER_COLOR);
    expect(getPixel(png, 90, 70)).toEqual({ r: 0, g: 255, b: 0, a: 255 });

    driver.dispose();
  });

  it('blocks type(), click(), and targeted press() on tainted nodes via assertGuardedAction unless clear: true', async () => {
    const { driver, cdp, redactor } = createDriverFixture();
    const snap = await driver.snapshot();

    redactor.markTainted();
    redactor.addTaintedNode(12);

    const callsBefore = cdp.calls.length;

    await expect(
      driver.type({ ref: '@e2', text: 'append', epoch: snap.ariaEpoch }),
    ).rejects.toMatchObject({ code: 'SECRET_TAINTED_BLOCKED' });

    await expect(
      driver.click({ ref: '@e2', epoch: snap.ariaEpoch }),
    ).rejects.toMatchObject({ code: 'SECRET_TAINTED_BLOCKED' });

    await expect(
      driver.press({ key: 'a', ref: '@e2', epoch: snap.ariaEpoch }),
    ).rejects.toMatchObject({ code: 'SECRET_TAINTED_BLOCKED' });

    expect(cdp.calls.length).toBe(callsBefore);

    const clearedDelta = await driver.type({
      ref: '@e2',
      text: 'replacement',
      clear: true,
      epoch: snap.ariaEpoch,
    });
    expect(clearedDelta.secretTainted).toBe(true);
    expect(
      cdp.calls.some((c) => c.method === 'Input.insertText' && c.params?.['text'] === 'replacement'),
    ).toBe(true);

    const submitDelta = await driver.click({ ref: '@e3', epoch: snap.ariaEpoch });
    expect(submitDelta.secretTainted).toBe(true);

    driver.dispose();
  });

  it('invalidates ARIA snapshot refs automatically on human takeover handback', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const lock = new SessionLockImpl();

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: { frame: { id: 'main', url: 'https://example.com/' } },
    }));
    cdp.onMethod('Accessibility.getFullAXTree', () => ({
      nodes: [
        { nodeId: 'r', role: { value: 'RootWebArea' }, childIds: ['b'] },
        { nodeId: 'b', role: { value: 'button' }, name: { value: 'Go' }, backendDOMNodeId: 7 },
      ] satisfies CdpAXNode[],
    }));
    cdp.onMethod('DOM.getBoxModel', () => ({
      model: { border: quadFromRect(0, 0, 50, 20) },
    }));

    const driver = new BrowserActionDriver({
      sessionId: 'sess_handback',
      cdp,
      redactor,
      lock,
    });

    const snap = await driver.snapshot();
    expect(snap.ariaEpoch).toBe(1);

    await lock.acquireHumanTakeover();
    await expect(driver.click({ ref: '@e1' })).rejects.toBeInstanceOf(SessionLockError);
    await expect(driver.click({ ref: '@e1' })).rejects.toBeInstanceOf(HumanControlError);
    await expect(driver.click({ ref: '@e1' })).rejects.toMatchObject({
      code: 'human_control_active',
      retryable: true,
    });

    await lock.releaseHumanTakeover();
    await expect(driver.click({ ref: '@e1' })).rejects.toMatchObject({ code: 'STALE_REF' });

    driver.dispose();
  });

  it('enforces shared monotonic EpochSource across tabs and non-epoch-bumping background invalidate()', async () => {
    let sharedEpoch = 0;
    const epochSource = {
      getEpoch: () => sharedEpoch,
      nextEpoch: () => {
        sharedEpoch += 1;
        return sharedEpoch;
      },
    };

    const makeCdp = (label: string): MockCdpTransport => {
      const cdp = new MockCdpTransport();
      cdp.onMethod('Page.getFrameTree', () => ({
        frameTree: { frame: { id: 'main', url: `https://example.com/${label}` } },
      }));
      cdp.onMethod('Accessibility.getFullAXTree', () => ({
        nodes: [
          { nodeId: 'r', role: { value: 'RootWebArea' }, childIds: ['b'] },
          { nodeId: 'b', role: { value: 'button' }, name: { value: label }, backendDOMNodeId: 11 },
        ] satisfies CdpAXNode[],
      }));
      return cdp;
    };

    const redactor = new MockRedactorGuard();
    const tabA = new AriaSnapshotEngine(makeCdp('tab-a'), redactor, epochSource);
    const tabB = new AriaSnapshotEngine(makeCdp('tab-b'), redactor, epochSource);

    // 1. Capture on Tab A -> epoch 1
    const snapA = await tabA.capture();
    expect(snapA.epoch).toBe(1);
    expect(tabA.getEpoch()).toBe(1);
    expect(tabA.resolveRef('@e1').name).toBe('tab-a');

    // 2. Background tab B navigates -> invalidate() does NOT advance shared epochSource or break Tab A!
    tabB.invalidate();
    expect(sharedEpoch).toBe(1);
    expect(tabA.resolveRef('@e1').name).toBe('tab-a');
    expect(() => tabB.resolveRef('@e1')).toThrowError(BrowserEngineError);

    // 3. Switch A -> B: invalidate A, advance epochSource -> 2; capture on B -> epoch 3
    tabA.invalidate();
    expect(epochSource.nextEpoch()).toBe(2);
    // Even without expectedEpoch, stale ref on Tab A or Tab B fails fast with STALE_REF
    expect(() => tabA.resolveRef('@e1')).toThrowError(/STALE_REF|Stale ref/);
    expect(() => tabB.resolveRef('@e1')).toThrowError(/STALE_REF|Stale ref/);

    const snapB = await tabB.capture();
    expect(snapB.epoch).toBe(3);
    expect(tabB.resolveRef('@e1').name).toBe('tab-b');

    // 4. Switch B -> A: invalidate B, advance epochSource -> 4; old Tab A ref still rejected even without epoch
    tabB.invalidate();
    expect(epochSource.nextEpoch()).toBe(4);
    expect(() => tabA.resolveRef('@e1')).toThrowError(/Stale ref/);
    expect(() => tabB.resolveRef('@e1')).toThrowError(/Stale ref/);

    // Fresh capture on Tab A gets epoch 5 (strictly monotonic)
    const snapA2 = await tabA.capture();
    expect(snapA2.epoch).toBe(5);
    expect(tabA.resolveRef('@e1', 5).name).toBe('tab-a');
    expect(() => tabA.resolveRef('@e1', 1)).toThrowError(/Stale ref/);

    tabA.dispose();
    tabB.dispose();
  });

  it('emits zero-DOM-footprint agent.pointer telemetry across all driver actions, OOPIF offsets, and coordinate clamping', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const lock = new SessionLockImpl();
    const pointers: AgentPointerPayload[] = [];
    let tick = 1_734_480_000_000;

    const frameTree: CdpFrameTree = {
      frame: { id: 'main', url: 'https://example.com/form' },
      childFrames: [
        {
          frame: { id: 'child-frame-1', parentId: 'main', url: 'https://child.example.com/widget' },
        },
      ],
    };
    cdp.onMethod('Page.getFrameTree', () => ({ frameTree }));
    cdp.onMethod('Page.getNavigationHistory', () => ({
      currentIndex: 0,
      entries: [{ id: 1, url: 'https://example.com/form', title: 'Form Page' }],
    }));
    cdp.onMethod('Accessibility.getFullAXTree', (_params, sessionId) => {
      if (sessionId === 'oopif-sess-1') {
        return {
          nodes: [
            { nodeId: 'ir', role: { value: 'RootWebArea' }, childIds: ['ib'] },
            { nodeId: 'ib', role: { value: 'button' }, name: { value: 'Child Submit' }, backendDOMNodeId: 77 },
          ] satisfies CdpAXNode[],
        };
      }
      return {
        nodes: [
          { nodeId: 'r', role: { value: 'RootWebArea' }, childIds: ['b1', 't1', 's1'] },
          { nodeId: 'b1', role: { value: 'button' }, name: { value: 'Go' }, backendDOMNodeId: 10 },
          { nodeId: 't1', role: { value: 'textbox' }, name: { value: 'Secret Note' }, backendDOMNodeId: 11 },
          { nodeId: 's1', role: { value: 'combobox' }, name: { value: 'Region' }, backendDOMNodeId: 12 },
        ] satisfies CdpAXNode[],
      };
    });
    cdp.onMethod('DOM.getFrameOwner', (params) => {
      if (params?.['frameId'] === 'child-frame-1') {
        return { backendNodeId: 500 };
      }
      return {};
    });
    cdp.onMethod('DOM.getContentQuads', (params) => {
      if (params?.['backendNodeId'] === 500) {
        return { quads: [[100, 200, 500, 200, 500, 500, 100, 500]] };
      }
      return { quads: [] };
    });
    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      const id = params?.['backendNodeId'];
      if (sessionId === 'oopif-sess-1' && id === 77) {
        // Iframe-local (20, 30, 80x40) -> top-level (120, 230, 80x40), center (160, 250)
        return { model: { border: [20, 30, 100, 30, 100, 70, 20, 70] } };
      }
      if (id === 10) {
        return { model: { border: [100, 100, 200, 100, 200, 140, 100, 140] } };
      }
      if (id === 11) {
        return { model: { border: [50, 200, 250, 200, 250, 232, 50, 232] } };
      }
      if (id === 12) {
        return { model: { border: [50, 260, 210, 260, 210, 290, 50, 290] } };
      }
      return {};
    });
    cdp.onMethod('DOM.resolveNode', () => ({ object: { objectId: 'obj-select-1' } }));

    const driver = new BrowserActionDriver({
      sessionId: 'sess_ptr_01',
      tabId: 'tab_ptr_01',
      cdp,
      redactor,
      lock,
      getViewport: () => ({ width: 1280, height: 720 }),
      now: () => {
        tick += 10;
        return tick;
      },
      onPointer: (ev) => pointers.push(ev),
    });

    // Attach OOPIF target with targetId != frameId (matched by URL) to verify frameId-first lookup
    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-sess-1',
      targetInfo: {
        targetId: 'unrelated-target-id',
        type: 'iframe',
        url: 'https://child.example.com/widget',
      },
    });

    await driver.snapshot();

    await driver.click({ ref: '@e1' });
    await driver.click({ ref: '@e1', clickCount: 2 });
    await driver.hover({ ref: '@e1' });
    await driver.move({ x: 1500, y: -10 }); // Clamped to (1280, 0)
    await driver.clickAt({ x: 300, y: 400 });
    await driver.type({ ref: '@e2', text: 'do-not-leak-typed-value', clear: false });
    await driver.type({ ref: '@e2', text: 'do-not-leak-filled-value', clear: true });
    await driver.select({ ref: '@e3', values: ['do-not-leak-option'] });
    await driver.scroll({ direction: 'down', amount: 300 });
    await driver.click({ ref: '@f1e1' }); // OOPIF click

    // Tainted fallback path for select() also emits 'select' without leaking values
    redactor.markTainted();
    await driver.select({ ref: '@e3', values: ['tainted-option-secret'] });

    expect(pointers.map((p) => p.action)).toEqual([
      'click',
      'dblclick',
      'hover',
      'move',
      'click',
      'type',
      'fill',
      'select',
      'scroll',
      'click',
      'select',
    ]);

    // Verify exact coordinates, viewport, OOPIF offset, and clamping
    expect(pointers[0]).toMatchObject({
      sessionId: 'sess_ptr_01',
      tabId: 'tab_ptr_01',
      x: 150,
      y: 120,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 100, y: 100, width: 100, height: 40 },
    });
    expect(pointers[3]).toMatchObject({
      action: 'move',
      x: 1280,
      y: 0,
    });
    expect(pointers[3]?.box).toBeUndefined();
    expect(pointers[4]).toMatchObject({
      action: 'click',
      x: 300,
      y: 400,
    });
    expect(pointers[8]).toMatchObject({
      action: 'scroll',
      x: 640,
      y: 360,
    });
    // OOPIF click uses iframe-local coords in CDP dispatch, but top-level offset coords in pointer event!
    expect(pointers[9]).toMatchObject({
      action: 'click',
      x: 160,
      y: 250,
      box: { x: 120, y: 230, width: 80, height: 40 },
    });
    const oopifMouseCall = cdp.calls.find(
      (c) => c.method === 'Input.dispatchMouseEvent' && c.sessionId === 'oopif-sess-1' && c.params?.['type'] === 'mousePressed',
    );
    expect(oopifMouseCall?.params).toMatchObject({ x: 60, y: 50 });

    // Strict zero-leak check across all emitted pointer payloads
    const serialized = JSON.stringify(pointers);
    expect(serialized).not.toContain('do-not-leak');
    expect(serialized).not.toContain('tainted-option-secret');
    expect(serialized).not.toContain('Secret Note');
    expect(serialized).not.toContain('Region');

    // Zero target-page DOM injection (no Runtime.evaluate, CSS.createStyleSheet, or DOM.setAttributeValue)
    const forbiddenDomMethods = new Set([
      'Runtime.evaluate',
      'CSS.createStyleSheet',
      'CSS.setStyleSheetText',
      'DOM.setAttributeValue',
    ]);
    expect(cdp.calls.some((c) => forbiddenDomMethods.has(c.method))).toBe(false);

    driver.dispose();
  });

  it('enforces clickAt tainted-session lockdown and suppresses pointer emission on abort/human_control/pause', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const lock = new SessionLockImpl();
    const pointers: AgentPointerPayload[] = [];

    redactor.markTainted();
    redactor.addTaintedNode(42);
    redactor.redactionRects = [{ x: 200, y: 200, width: 120, height: 32 }];
    cdp.onMethod('DOM.getNodeForLocation', (params) => {
      if (params?.['x'] === 50 && params?.['y'] === 50) {
        return { backendNodeId: 42 };
      }
      return { backendNodeId: 99 };
    });

    const driver = new BrowserActionDriver({
      sessionId: 'sess_tainted_ptr',
      tabId: 'tab_tainted_01',
      cdp,
      redactor,
      lock,
      getViewport: () => ({ width: 1280, height: 720 }),
      onPointer: (ev) => pointers.push(ev),
    });

    // Right-click blocked on tainted session
    await expect(driver.clickAt({ x: 10, y: 10, button: 'right' })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });
    // Tainted node hit via DOM.getNodeForLocation blocked
    await expect(driver.clickAt({ x: 50, y: 50 })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });
    // Coordinate inside redaction rect blocked even if DOM.getNodeForLocation returns untainted node
    await expect(driver.clickAt({ x: 250, y: 215 })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });
    // Non-finite coords rejected
    await expect(driver.clickAt({ x: Number.NaN, y: 10 })).rejects.toMatchObject({
      code: 'INVALID_INPUT',
    });
    await expect(driver.move({ x: Number.POSITIVE_INFINITY, y: 10 })).rejects.toMatchObject({
      code: 'INVALID_INPUT',
    });
    expect(pointers).toHaveLength(0);

    // Safe untainted coordinate succeeds
    await driver.clickAt({ x: 10, y: 10 });
    expect(pointers).toHaveLength(1);
    expect(pointers[0]).toMatchObject({ action: 'click', x: 10, y: 10 });

    // Abort-window suppression: if takeover aborts mid-flight during a CDP await, NO pointer emits!
    let resolveDelayedMove!: () => void;
    cdp.onMethod('Input.dispatchMouseEvent', () => new Promise<void>((res) => {
      resolveDelayedMove = res;
    }));
    const movePromise = driver.move({ x: 400, y: 300 });
    // Yield so move enters Input.dispatchMouseEvent, then acquire human takeover (aborts signal!)
    await Promise.resolve();
    const takeoverPromise = lock.acquireHumanTakeover({ timeoutMs: 2000 });
    resolveDelayedMove();
    await expect(movePromise).rejects.toThrow();
    await takeoverPromise;
    expect(pointers).toHaveLength(1);

    // While in human_control, driver actions are rejected and zero pointers emit
    await expect(driver.move({ x: 120, y: 120 })).rejects.toBeInstanceOf(HumanControlError);
    expect(pointers).toHaveLength(1);

    driver.dispose();
  });

  it('blocks clickAt inside tainted OOPIF regions when targetId !== frameId and runs getRedactionRects before DOM.getNodeForLocation', async () => {
    const cdp = new MockCdpTransport();
    const lock = new SessionLockImpl();
    const callOrder: string[] = [];
    const seenOopifSessions: Array<{
      cdpSessionId: string;
      frameId?: string;
      offsetX?: number;
      offsetY?: number;
    }> = [];

    const baseRedactor = new MockRedactorGuard();
    baseRedactor.markTainted();
    // Override getRedactionRects to record call order, capture OOPIF offsets, and dynamically taint node 88
    const oopifAwareRedactor: RedactorGuard & {
      getRedactionRects(
        transport: CdpSessionTransport,
        oopifSessions?: readonly Array<{
          cdpSessionId: string;
          frameId?: string;
          offsetX?: number;
          offsetY?: number;
        }>[number][],
      ): Promise<RedactionRect[]>;
    } = Object.assign(baseRedactor, {
      async getRedactionRects(
        _transport: CdpSessionTransport,
        oopifSessions?: readonly {
          cdpSessionId: string;
          frameId?: string;
          offsetX?: number;
          offsetY?: number;
        }[],
      ): Promise<RedactionRect[]> {
        callOrder.push('getRedactionRects');
        // Simulate Vue/React dynamic "Show Password" replacement node discovery
        baseRedactor.addTaintedNode(88);
        if (oopifSessions) {
          seenOopifSessions.push(...oopifSessions);
          return oopifSessions.map((s) => ({
            x: 20 + (s.offsetX ?? 0),
            y: 30 + (s.offsetY ?? 0),
            width: 100,
            height: 30,
            frameId: s.frameId,
          }));
        }
        return [];
      },
    });

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: {
        frame: { id: 'main', url: 'https://example.com/' },
        childFrames: [
          { frame: { id: 'child-frame-real', parentId: 'main', url: 'https://auth.example.com/box' } },
        ],
      },
    }));
    cdp.onMethod('DOM.getFrameOwner', (params) => {
      if (params?.['frameId'] === 'child-frame-real') {
        return { backendNodeId: 600 };
      }
      return {};
    });
    cdp.onMethod('DOM.getContentQuads', (params) => {
      if (params?.['backendNodeId'] === 600) {
        return { quads: [[300, 400, 700, 400, 700, 600, 300, 600]] };
      }
      return { quads: [] };
    });
    cdp.onMethod('DOM.getNodeForLocation', (params) => {
      callOrder.push('DOM.getNodeForLocation');
      if (params?.['x'] === 50 && params?.['y'] === 50) {
        return { backendNodeId: 88 };
      }
      return { backendNodeId: 999 };
    });

    const driver = new BrowserActionDriver({
      sessionId: 'sess_oopif_taint',
      tabId: 'tab_oopif_01',
      cdp,
      redactor: oopifAwareRedactor,
      lock,
      getViewport: () => ({ width: 1280, height: 720 }),
    });

    // Attach OOPIF whose targetId !== frameId (matched via Page.getFrameTree child URL)
    cdp.emit('Target.attachedToTarget', {
      sessionId: 'oopif-auth-sess',
      targetInfo: {
        targetId: 'mismatched-target-id',
        type: 'iframe',
        url: 'https://auth.example.com/box',
      },
    });

    // 1. Clicking inside OOPIF tainted input at top-level (320..420, 430..460) MUST be blocked!
    await expect(driver.clickAt({ x: 350, y: 445 })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });
    expect(seenOopifSessions).toContainEqual({
      cdpSessionId: 'oopif-auth-sess',
      frameId: 'child-frame-real',
      offsetX: 300,
      offsetY: 400,
    });

    // 2. Clicking dynamically-tainted replacement node (node 88 at 50,50) MUST be blocked because
    //    getRedactionRects ran BEFORE DOM.getNodeForLocation!
    callOrder.length = 0;
    await expect(driver.clickAt({ x: 50, y: 50 })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });
    expect(callOrder).toEqual(['getRedactionRects', 'DOM.getNodeForLocation']);

    driver.dispose();
  });

  it('captures nested L2 OOPIFs in snapshots, resolves cumulative L2 viewport boxes & fail-closed redaction offsets, and uses OSR-safe OOPIF type/press/click/clickAt/move/scroll', async () => {
    const cdp = new MockCdpTransport();
    const redactor = new MockRedactorGuard();
    const lock = new SessionLockImpl();

    cdp.onMethod('Page.getFrameTree', () => ({
      frameTree: {
        frame: { id: 'main', url: 'https://origin-a.test/' },
        childFrames: [
          {
            frame: {
              id: 't-l1',
              parentId: 'main',
              url: 'https://origin-b.test/',
              name: 'OuterFrame',
            },
          },
        ],
      } satisfies CdpFrameTree,
    }));

    cdp.onMethod('Target.setAutoAttach', (_params, sessionId) => {
      if (sessionId === undefined) {
        cdp.emit('Target.attachedToTarget', {
          sessionId: 'sess-l1',
          targetInfo: { targetId: 't-l1', type: 'iframe', url: 'https://origin-b.test/', title: 'OuterFrame' },
        });
      } else if (sessionId === 'sess-l1') {
        cdp.emit(
          'Target.attachedToTarget',
          {
            sessionId: 'sess-l2',
            targetInfo: { targetId: 't-l2', type: 'iframe', url: 'https://origin-c.test/', title: 'InnerFrame' },
          },
          'sess-l1',
        );
      }
      return {};
    });

    cdp.onMethod('Accessibility.getFullAXTree', (_params, sessionId) => {
      if (sessionId === 'sess-l1') {
        return {
          nodes: [
            { nodeId: 'r1', role: { value: 'RootWebArea' }, childIds: ['b1'] },
            { nodeId: 'b1', role: { value: 'button' }, name: { value: 'L1 Action' }, backendDOMNodeId: 201 },
          ] satisfies CdpAXNode[],
        };
      }
      if (sessionId === 'sess-l2') {
        return {
          nodes: [
            { nodeId: 'r2', role: { value: 'RootWebArea' }, frameId: 'ax-l2-frame', childIds: ['i2', 'b2'] },
            { nodeId: 'i2', role: { value: 'textbox' }, name: { value: 'Nested Input' }, backendDOMNodeId: 301, frameId: 'ax-l2-frame' },
            { nodeId: 'b2', role: { value: 'button' }, name: { value: 'L2 Submit' }, backendDOMNodeId: 302, frameId: 'ax-l2-frame' },
          ] satisfies CdpAXNode[],
        };
      }
      return {
        nodes: [
          { nodeId: 'r0', role: { value: 'RootWebArea' }, childIds: ['b0'] },
          { nodeId: 'b0', role: { value: 'button' }, name: { value: 'Root Btn' }, backendDOMNodeId: 101 },
        ] satisfies CdpAXNode[],
      };
    });

    let failL1Owner = false;
    cdp.onMethod('DOM.getFrameOwner', (params, sessionId) => {
      if (sessionId === undefined && params?.['frameId'] === 't-l1') {
        return failL1Owner ? {} : { backendNodeId: 500 };
      }
      if (sessionId === 'sess-l1' && (params?.['frameId'] === 't-l2' || params?.['frameId'] === 'ax-l2-frame')) {
        return { backendNodeId: 600 };
      }
      return {};
    });

    cdp.onMethod('DOM.getBoxModel', (params, sessionId) => {
      if (sessionId === undefined && params?.['backendNodeId'] === 500) {
        return { model: { content: quadFromRect(100, 50, 500, 400) } };
      }
      if (sessionId === 'sess-l1' && params?.['backendNodeId'] === 600) {
        return { model: { content: quadFromRect(40, 30, 300, 200) } };
      }
      if (sessionId === 'sess-l2' && params?.['backendNodeId'] === 301) {
        return { model: { border: quadFromRect(10, 20, 120, 30) } };
      }
      if (sessionId === 'sess-l2' && params?.['backendNodeId'] === 302) {
        return { model: { border: quadFromRect(10, 70, 80, 30) } };
      }
      return {};
    });

    cdp.onMethod('DOM.getNodeForLocation', (_params, sessionId) => {
      if (sessionId === undefined) return { backendNodeId: 500 };
      if (sessionId === 'sess-l1') return { backendNodeId: 600 };
      if (sessionId === 'sess-l2') return { backendNodeId: 301 };
      return {};
    });

    cdp.onMethod('DOM.describeNode', (params, sessionId) => {
      if (sessionId === 'sess-l2' && params?.['backendNodeId'] === 301) {
        return { node: { backendNodeId: 301, localName: 'input', attributes: ['type', 'text'] } };
      }
      if (sessionId === 'sess-l2' && params?.['backendNodeId'] === 302) {
        return { node: { backendNodeId: 302, localName: 'button', attributes: [] } };
      }
      return { node: { backendNodeId: 1, localName: 'div', attributes: [] } };
    });

    const driver = new BrowserActionDriver({
      sessionId: 'sess_nested_l2',
      cdp,
      redactor,
      lock,
      getViewport: () => ({ width: 1280, height: 720 }),
    });

    // 1. Snapshot discovers L1 (@f1e1) and nested L2 (@f2e1, @f2e2) with AX frameId preferred
    const snap = await driver.snapshot({ mode: 'interactive', includeIframes: true });
    expect(snap.yaml).toContain('@f1e1');
    expect(snap.yaml).toContain('@f2e1');
    expect(snap.yaml).toContain('@f2e2');

    const l2InputRef = driver.snapshotEngine.resolveRef('@f2e1', snap.ariaEpoch);
    expect(l2InputRef.cdpSessionId).toBe('sess-l2');
    expect(l2InputRef.frameId).toBe('ax-l2-frame');

    // 2. Cumulative L2 resolveElementViewportBox: L1(100,50) + L2(40,30) + input(10,20) = (150, 100)
    const box = await resolveElementViewportBox(cdp, driver.snapshotEngine, l2InputRef);
    expect(box).toEqual({ x: 150, y: 100, width: 120, height: 30, cx: 210, cy: 115 });

    // 3. OSR-safe OOPIF type({ clear: true, submit: true }): execCommand clear + per-codepoint char + Enter rawKeyDown/char/keyUp (zero Input.insertText)
    cdp.calls.length = 0;
    await driver.type({ ref: '@f2e1', text: 'hi', clear: true, submit: true, epoch: snap.ariaEpoch });
    expect(cdp.calls.some((c) => c.method === 'Input.insertText')).toBe(false);
    expect(
      cdp.calls.some(
        (c) =>
          c.method === 'Runtime.evaluate' &&
          c.sessionId === 'sess-l2' &&
          String(c.params?.['expression']).includes("execCommand('selectAll')"),
      ),
    ).toBe(true);
    const typedEvents = cdp.calls
      .filter((c) => c.method === 'Input.dispatchKeyEvent' && c.sessionId === 'sess-l2')
      .map((c) => ({
        type: c.params?.['type'],
        text: c.params?.['text'],
        key: c.params?.['key'],
        vkey: c.params?.['windowsVirtualKeyCode'],
      }));
    expect(typedEvents).toEqual([
      { type: 'char', text: 'h', key: undefined, vkey: undefined },
      { type: 'char', text: 'i', key: undefined, vkey: undefined },
      { type: 'rawKeyDown', text: undefined, key: 'Enter', vkey: undefined },
      { type: 'char', text: '\r', key: undefined, vkey: undefined },
      { type: 'keyUp', text: undefined, key: 'Enter', vkey: undefined },
    ]);

    // 4. OSR-safe OOPIF press({ ref, key: 'Space' }) dispatches char ' '
    cdp.calls.length = 0;
    await driver.press({ ref: '@f2e1', key: 'Space', epoch: snap.ariaEpoch });
    expect(
      cdp.calls.filter((c) => c.method === 'Input.dispatchKeyEvent' && c.sessionId === 'sess-l2'),
    ).toEqual([
      expect.objectContaining({
        method: 'Input.dispatchKeyEvent',
        sessionId: 'sess-l2',
        params: { type: 'char', text: ' ' },
      }),
    ]);

    // 5. click() on editable OOPIF ref uses DOM.focus guard (zero Input.dispatchMouseEvent),
    //    while click() on non-editable OOPIF button (@f2e2) dispatches normal mouse events to sess-l2
    cdp.calls.length = 0;
    await driver.click({ ref: '@f2e1', epoch: snap.ariaEpoch });
    expect(cdp.calls.some((c) => c.method === 'DOM.focus' && c.params?.['backendNodeId'] === 301 && c.sessionId === 'sess-l2')).toBe(true);
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchMouseEvent')).toBe(false);

    cdp.calls.length = 0;
    await driver.click({ ref: '@f2e2', epoch: snap.ariaEpoch });
    expect(
      cdp.calls
        .filter((c) => c.method === 'Input.dispatchMouseEvent' && c.sessionId === 'sess-l2')
        .map((c) => c.params?.['type']),
    ).toEqual(['mouseMoved', 'mousePressed', 'mouseReleased']);

    // 6. clickAt() into L2 editable input uses hitTestPoint + DOM.focus guard; move() routes mouseMoved to sess-l2
    cdp.calls.length = 0;
    await driver.clickAt({ x: 180, y: 110 });
    expect(cdp.calls.some((c) => c.method === 'DOM.focus' && c.params?.['backendNodeId'] === 301 && c.sessionId === 'sess-l2')).toBe(true);
    expect(cdp.calls.some((c) => c.method === 'Input.dispatchMouseEvent')).toBe(false);

    cdp.calls.length = 0;
    await driver.move({ x: 180, y: 110 });
    expect(
      cdp.calls.find((c) => c.method === 'Input.dispatchMouseEvent'),
    ).toMatchObject({
      sessionId: 'sess-l2',
      params: { type: 'mouseMoved', x: 40, y: 30 },
    });

    // 7. scroll() invalidates OopifTargetRegistry geometry cache
    const invalidateSpy = vi.spyOn(driver.snapshotEngine.getOopifRegistry(), 'invalidateGeometryCache');
    await driver.scroll({ direction: 'down', amount: 200 });
    expect(invalidateSpy).toHaveBeenCalledTimes(1);

    // 8. Fail-closed L2 redaction offset: when L1 owner fails, tainted clickAt MUST throw SECRET_TAINTED_BLOCKED
    failL1Owner = true;
    redactor.markTainted();
    redactor.redactionRects = [{ x: 10, y: 20, width: 100, height: 30, frameId: 'ax-l2-frame' }];
    await expect(driver.clickAt({ x: 900, y: 600 })).rejects.toMatchObject({
      code: 'SECRET_TAINTED_BLOCKED',
    });

    driver.dispose();
  });
});
