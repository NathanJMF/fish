import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { PNG } from 'pngjs';
import type {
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
});
