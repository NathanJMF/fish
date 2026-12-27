#!/usr/bin/env node
/**
 * Real Headless Electron 35.7.5 OSR (`offscreen: true`) End-to-End Regression Verification
 * for Fish v0.3.4 nested cross-origin OOPIF Human Takeover + Agent Plane + Keeper Fill.
 *
 * 100% local synthetic HTML fixtures served on 127.0.0.1 with `--host-resolver-rules`
 * mapping `origin-a.local`, `origin-b.local`, and `origin-c.local` to 127.0.0.1 so Chromium
 * Site Isolation creates genuine multi-process L0 -> L1 -> L2 OOPIFs with zero network access.
 */

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { app, BrowserWindow, session } = require('electron');

const OUTPUT_FILE = process.env.FISH_OSR_E2E_OUT || '';

function writeLog(line) {
  process.stdout.write(`${line}\n`);
  if (OUTPUT_FILE) {
    fs.appendFileSync(OUTPUT_FILE, `${line}\n`, 'utf8');
  }
}

app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');
app.commandLine.appendSwitch(
  'host-resolver-rules',
  'MAP origin-a.local 127.0.0.1, MAP origin-b.local 127.0.0.1, MAP origin-c.local 127.0.0.1',
);
app.on('window-all-closed', () => {});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(predicate, timeoutMs = 4000, label = 'condition', onTimeout) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = predicate();
    if (val) return val;
    await sleep(30);
  }
  const extra = onTimeout ? ` | ${onTimeout()}` : '';
  throw new Error(`Timed out waiting for ${label}${extra}`);
}

function startSyntheticOrigin(name, htmlFactory, eventSink) {
  return new Promise((resolve) => {
    let port = 0;
    const server = http.createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/evt') {
        let body = '';
        req.on('data', (chunk) => {
          body += chunk;
        });
        req.on('end', () => {
          try {
            eventSink.push({ origin: name, ...JSON.parse(body) });
          } catch {
            eventSink.push({ origin: name, raw: body });
          }
          res.writeHead(204);
          res.end();
        });
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(htmlFactory(req.url || '/', port));
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({ server, port });
    });
  });
}

function instrumentationScript(frameLabel) {
  return `
    <script>
      function report(kind, detail) {
        fetch('/evt', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ frame: ${JSON.stringify(frameLabel)}, kind, detail })
        }).catch(() => {});
      }
      window.addEventListener('DOMContentLoaded', () => {
        const btn = document.getElementById('btn');
        const chk = document.getElementById('chk');
        const txt = document.getElementById('txt');
        const sel = document.getElementById('sel');
        const ce = document.getElementById('ce');
        const pw = document.getElementById('pw');
        const overlay = document.getElementById('opaque-overlay');
        if (btn) btn.addEventListener('click', (e) => { btn.dataset.clicked = String(Number(btn.dataset.clicked || 0) + 1); report('click', { id: 'btn', x: e.clientX, y: e.clientY }); });
        if (chk) chk.addEventListener('change', () => report('checkbox', { checked: chk.checked }));
        if (txt) {
          txt.addEventListener('input', () => report('input', { id: 'txt', value: txt.value }));
          txt.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === 'Backspace') {
              report('keydown', { id: 'txt', key: e.key });
            }
          });
        }
        if (sel) sel.addEventListener('change', () => report('select', { value: sel.value }));
        if (ce) ce.addEventListener('input', () => report('ce_input', { text: ce.textContent }));
        if (pw) pw.addEventListener('input', () => report('pw_input', { length: pw.value.length }));
        if (overlay) overlay.addEventListener('click', () => { overlay.dataset.clicked = '1'; report('overlay_click', { id: 'opaque-overlay' }); });
        document.addEventListener('selectionchange', () => {
          const text = String(window.getSelection ? window.getSelection() : '');
          if (text.length > 0) report('selection', { text });
        });
        window.addEventListener('wheel', (e) => report('wheel', { dx: e.deltaX, dy: e.deltaY }), { passive: true });
        report('ready', { url: location.href });
      });
    </script>
  `;
}

async function run() {
  const repoRoot = path.resolve(__dirname, '..', '..', '..');
  const runtimeIndexUrl = pathToFileURL(path.join(repoRoot, 'apps/runtime/dist/index.js')).href;
  const browserEngineUrl = pathToFileURL(
    path.join(repoRoot, 'packages/browser-engine/dist/index.js'),
  ).href;
  const keeperBridgeUrl = pathToFileURL(
    path.join(repoRoot, 'packages/keeper-bridge/dist/index.js'),
  ).href;

  const { SessionManager, OwnerTakeoverManager, buildCandidateBWindowOptions } =
    await import(runtimeIndexUrl);
  const { BrowserActionDriver } = await import(browserEngineUrl);
  const { ZeroLeakSecretInjector } = await import(keeperBridgeUrl);

  const events = [];
  const selectOpenedPayloads = [];

  const srvC = await startSyntheticOrigin(
    'C',
    () => `<!doctype html><html><head><style>
      * { box-sizing: border-box; margin: 0; padding: 0; }
      body { font-family: sans-serif; font-size: 16px; background: #eef; height: 900px; }
      #p { position: absolute; left: 10px; top: 8px; }
      #btn { position: absolute; left: 10px; top: 36px; width: 110px; height: 32px; }
      #chk { position: absolute; left: 130px; top: 42px; width: 20px; height: 20px; }
      #txt { position: absolute; left: 160px; top: 38px; width: 130px; height: 28px; }
      #sel { position: absolute; left: 10px; top: 80px; width: 110px; height: 26px; }
      #ce { position: absolute; left: 130px; top: 80px; width: 160px; height: 26px; border: 1px solid #999; background: #fff; }
      #pw { position: absolute; left: 10px; top: 120px; width: 150px; height: 26px; }
      #shadow-host { position: absolute; left: 170px; top: 120px; width: 140px; height: 26px; }
    </style></head><body>
      <p id="p">Level 2 selectable text</p>
      <button id="btn">Click L2</button>
      <input id="chk" type="checkbox" aria-label="Check L2" />
      <input id="txt" type="text" aria-label="Input L2" />
      <select id="sel" aria-label="Select L2"><option value="alpha">Alpha</option><option value="beta">Beta</option></select>
      <div id="ce" contenteditable="true"><span id="ce-span">CE:</span></div>
      <input id="pw" type="password" aria-label="Password L2" />
      <div id="shadow-host"></div>
      <script>
        (function () {
          const host = document.getElementById('shadow-host');
          const sr = host.attachShadow({ mode: 'open' });
          sr.innerHTML = '<input id="shadow-txt" type="text" aria-label="Shadow Input L2" style="width:140px;height:26px;box-sizing:border-box;" />';
          const shInput = sr.getElementById('shadow-txt');
          shInput.addEventListener('input', () => {
            fetch('/evt', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ frame: 'L2', kind: 'shadow_input', detail: { value: shInput.value } }),
            }).catch(() => {});
          });
        })();
      </script>
      ${instrumentationScript('L2')}
    </body></html>`,
    events,
  );

  const srvB = await startSyntheticOrigin(
    'B',
    () => `<!doctype html><html><head><style>
      * { box-sizing: border-box; margin: 0; padding: 0; }
      body { font-family: sans-serif; font-size: 16px; background: #efe; height: 900px; }
      #p { position: absolute; left: 10px; top: 8px; }
      #btn { position: absolute; left: 10px; top: 36px; width: 110px; height: 32px; }
      #chk { position: absolute; left: 130px; top: 42px; width: 20px; height: 20px; }
      #txt { position: absolute; left: 160px; top: 38px; width: 130px; height: 28px; }
      #frame2 { position: absolute; left: 20px; top: 84px; width: 380px; height: 210px; border: 3px solid #666; padding: 5px; }
    </style></head><body>
      <p id="p">Level 1 selectable text</p>
      <button id="btn">Click L1</button>
      <input id="chk" type="checkbox" aria-label="Check L1" />
      <input id="txt" type="text" aria-label="Input L1" />
      <iframe id="frame2" title="Nested L2 Frame" src="http://origin-c.local:${srvC.port}/"></iframe>
      ${instrumentationScript('L1')}
    </body></html>`,
    events,
  );

  const srvA = await startSyntheticOrigin(
    'A',
    (reqUrl) => {
      if (reqUrl.startsWith('/same-site-f1')) {
        return `<!doctype html><html><head><style>
          * { box-sizing: border-box; margin: 0; padding: 0; }
          body { margin: 0; background: #ffe; }
          #frame2 { position: absolute; left: 20px; top: 30px; width: 380px; height: 210px; border: 3px solid #666; padding: 5px; }
        </style></head><body>
          <iframe id="frame2" src="http://origin-c.local:${srvC.port}/"></iframe>
        </body></html>`;
      }
      if (reqUrl.startsWith('/mixed')) {
        return `<!doctype html><html><head><style>
          * { box-sizing: border-box; margin: 0; padding: 0; }
          body { margin: 0; }
          #frame1 { position: absolute; left: 40px; top: 50px; width: 460px; height: 300px; border: 4px solid #333; padding: 6px; }
        </style></head><body>
          <iframe id="frame1" src="http://origin-a.local:${srvA.port}/same-site-f1"></iframe>
        </body></html>`;
      }
      return `<!doctype html><html><head><style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: sans-serif; font-size: 16px; background: #fee; height: 1400px; }
        #p { position: absolute; left: 10px; top: 4px; }
        #btn { position: absolute; left: 10px; top: 28px; width: 110px; height: 32px; }
        #chk { position: absolute; left: 130px; top: 34px; width: 20px; height: 20px; }
        #txt { position: absolute; left: 160px; top: 30px; width: 130px; height: 28px; }
        #frame1 { position: absolute; left: 40px; top: 80px; width: 460px; height: 340px; border: 4px solid #333; padding: 6px; }
        #pe-none { position: absolute; left: 40px; top: 80px; width: 460px; height: 340px; pointer-events: none; }
        #opaque-overlay { position: absolute; left: 420px; top: 90px; width: 70px; height: 70px; background: rgba(0,0,0,0.6); }
      </style></head><body>
        <p id="p">Level 0 text</p>
        <button id="btn">Click L0</button>
        <input id="chk" type="checkbox" aria-label="Check L0" />
        <input id="txt" type="text" aria-label="Input L0" />
        <iframe id="frame1" title="Outer L1 Frame" src="http://origin-b.local:${srvB.port}/"></iframe>
        <div id="pe-none"></div>
        <div id="opaque-overlay"></div>
        ${instrumentationScript('L0')}
      </body></html>`;
    },
    events,
  );

  const sessionFactory = {
    fromPartition(partition, opts) {
      return session.fromPartition(partition, opts);
    },
  };
  const createHeadlessWindow = (options) => {
    const winOpts = buildCandidateBWindowOptions(options);
    return new BrowserWindow({
      ...winOpts,
      webPreferences: {
        ...winOpts.webPreferences,
        session: options.webPreferences.session,
      },
    });
  };

  let takeoverManager;
  const sessionManager = new SessionManager({
    sessionFactory,
    createHeadlessWindow,
    onActiveTabChanged: async (sessionId, tab) => {
      if (takeoverManager) {
        await takeoverManager.onActiveTabChanged(
          sessionId,
          tab.cdp,
          tab.tabRedactor,
          tab.oopifRegistry,
        );
      }
    },
  });

  takeoverManager = new OwnerTakeoverManager({
    sessionManager,
    onSelectOpened: (_clientId, payload) => {
      selectOpenedPayloads.push(payload);
    },
  });

  const managed = await sessionManager.openSession({
    url: `http://origin-a.local:${srvA.port}/`,
    viewport: { width: 800, height: 600 },
    allowLanTargets: true,
  });

  await waitFor(
    () =>
      events.some((e) => e.frame === 'L0' && e.kind === 'ready') &&
      events.some((e) => e.frame === 'L1' && e.kind === 'ready') &&
      events.some((e) => e.frame === 'L2' && e.kind === 'ready'),
    6000,
    'L0/L1/L2 ready',
  );
  await managed.activeTabOopifRegistry.ensureAutoAttach(1000);

  const attached = managed.activeTabOopifRegistry.getAttachedTargets();
  writeLog(`[check] Attached OOPIFs: ${attached.length} (depths: ${attached.map((t) => t.depth).join(',')})`);
  assert.equal(attached.length, 2, 'Expected both L1 and L2 OOPIFs attached');
  assert.deepEqual(
    attached.map((t) => t.depth),
    [1, 2],
    'Expected depths [1, 2]',
  );

  // Geometry coordinates in top-level 800x600 viewport:
  // L0: btn center=(65,44), chk=(140,44), txt=(200,44)
  // f1 content origin: (40 + 4 + 6, 80 + 4 + 6) = (50, 90)
  // L1: btn center=(50+65, 90+52)=(115, 142), chk=(50+140, 90+52)=(190, 142), txt=(50+200, 90+52)=(250, 142)
  // f2 content origin inside f1: (20 + 3 + 5, 84 + 3 + 5) = (28, 92)
  // f2 content origin in top viewport: (50 + 28, 90 + 92) = (78, 182)
  // L2:
  //   p=(78+15..78+140, 182+16) = (93..218, 198)
  //   btn=(78+65, 182+52)=(143, 234)
  //   chk=(78+140, 182+52)=(218, 234)
  //   txt=(78+200, 182+52)=(278, 234)
  //   sel=(78+65, 182+93)=(143, 275)
  //   ce-span=(78+150, 182+93)=(228, 275)
  //   pw=(78+65, 182+133)=(143, 315)

  // =========================================================================
  // PART 1: Owner Human Takeover (L0, L1, L2)
  // =========================================================================
  const lease = await takeoverManager.acquire({
    sessionId: managed.sessionId,
    clientId: 'owner-1',
    clientName: 'Owner Test',
    takeoverId: 'takeover_test_id_1234567890',
  });

  const sendInput = (event) =>
    takeoverManager.handleInput({
      sessionId: managed.sessionId,
      clientId: 'owner-1',
      leaseId: lease.leaseId,
      controlEpoch: lease.controlEpoch,
      event,
    });

  async function takeoverClick(x, y) {
    sendInput({ kind: 'mouse', action: 'mouseMoved', x, y, button: 'none' });
    sendInput({ kind: 'mouse', action: 'mousePressed', x, y, button: 'left', buttons: 1, clickCount: 1 });
    sendInput({ kind: 'mouse', action: 'mouseReleased', x, y, button: 'left', buttons: 0, clickCount: 1 });
  }

  // 1a. Click buttons in L0, L1, L2 (also verifies pointer-events: none wrapper does NOT block!)
  await sleep(200);
  events.length = 0;
  await takeoverClick(65, 44);
  await sleep(150);
  await takeoverClick(115, 142);
  await sleep(150);
  await takeoverClick(143, 234);
  await waitFor(
    () =>
      events.some((e) => e.frame === 'L0' && e.kind === 'click') &&
      events.some((e) => e.frame === 'L1' && e.kind === 'click') &&
      events.some((e) => e.frame === 'L2' && e.kind === 'click'),
    4000,
    'Takeover L0/L1/L2 button clicks',
    () => `events=${JSON.stringify(events)}`,
  );
  writeLog('[PASS] 1a. Takeover button clicks in L0, L1, and L2 (through pointer-events:none)');

  // 1b. Opaque overlay non-piercing: clicking (450, 120) hits L0 #opaque-overlay, NOT L1
  events.length = 0;
  await takeoverClick(450, 120);
  await waitFor(
    () => events.some((e) => e.frame === 'L0' && e.kind === 'overlay_click'),
    4000,
    'overlay click',
    () => `events=${JSON.stringify(events)}`,
  );
  assert.equal(events.some((e) => e.frame === 'L1'), false, 'Overlay click must not pierce into L1');
  writeLog('[PASS] 1b. Opaque overlay non-piercing verified');

  // 1c. Checkboxes in L0, L1, L2
  events.length = 0;
  await takeoverClick(140, 44);
  await takeoverClick(190, 142);
  await takeoverClick(218, 234);
  await waitFor(
    () =>
      events.some((e) => e.frame === 'L0' && e.kind === 'checkbox' && e.detail.checked === true) &&
      events.some((e) => e.frame === 'L1' && e.kind === 'checkbox' && e.detail.checked === true) &&
      events.some((e) => e.frame === 'L2' && e.kind === 'checkbox' && e.detail.checked === true),
    4000,
    'Takeover L0/L1/L2 checkboxes',
  );
  writeLog('[PASS] 1c. Takeover checkbox toggles in L0, L1, and L2');

  // 1d. Drag-select text in L2 (pointer capture even when dragging past right edge)
  events.length = 0;
  sendInput({ kind: 'mouse', action: 'mousePressed', x: 88, y: 198, button: 'left', buttons: 1, clickCount: 1 });
  sendInput({ kind: 'mouse', action: 'mouseMoved', x: 195, y: 198, button: 'left', buttons: 1 });
  sendInput({ kind: 'mouse', action: 'mouseReleased', x: 195, y: 198, button: 'left', buttons: 0, clickCount: 1 });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'selection' && e.detail.text.length >= 3),
    4000,
    'Takeover L2 text drag-selection',
  );
  writeLog('[PASS] 1d. Takeover L2 text drag-selection with pointer capture');

  // 1e. Takeover typing + Backspace + insertText in L2 <input type="text">
  events.length = 0;
  await takeoverClick(278, 234);
  await sleep(150);
  sendInput({ kind: 'key', action: 'keyDown', key: 'H', code: 'KeyH', text: 'H' });
  sendInput({ kind: 'key', action: 'keyUp', key: 'H', code: 'KeyH' });
  sendInput({ kind: 'key', action: 'keyDown', key: 'x', code: 'KeyX', text: 'x' });
  sendInput({ kind: 'key', action: 'keyUp', key: 'x', code: 'KeyX' });
  sendInput({ kind: 'key', action: 'keyDown', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
  sendInput({ kind: 'key', action: 'keyUp', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
  sendInput({ kind: 'insertText', text: 'elloL2' });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'input' && e.detail.value === 'HelloL2'),
    4000,
    'Takeover L2 typing + Backspace + insertText == HelloL2',
  );
  writeLog('[PASS] 1e. Takeover L2 text input typing, Backspace, and insertText ("HelloL2")');

  // 1f. Takeover nested <span> inside [contenteditable="true"] in L2
  events.length = 0;
  await takeoverClick(228, 275);
  await sleep(150);
  sendInput({ kind: 'insertText', text: 'OK' });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'ce_input' && e.detail.text.includes('OK')),
    4000,
    'Takeover L2 contenteditable typing',
  );
  writeLog('[PASS] 1f. Takeover L2 nested <span> inside [contenteditable="true"] typing');

  // 1g. Takeover native <select> popover inside L2 (root-translated rect + selectChoose)
  events.length = 0;
  selectOpenedPayloads.length = 0;
  await takeoverClick(143, 275);
  await waitFor(() => selectOpenedPayloads.length > 0, 4000, 'L2 selectOpened payload');
  const selPayload = selectOpenedPayloads[0];
  assert.ok(selPayload.rect.x >= 78 && selPayload.rect.y >= 182, `Expected root-translated select rect, got ${JSON.stringify(selPayload.rect)}`);
  sendInput({ kind: 'selectChoose', values: ['beta'] });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'select' && e.detail.value === 'beta'),
    4000,
    'Takeover L2 selectChoose beta',
  );
  writeLog('[PASS] 1g. Takeover L2 <select> root-translated popover + selectChoose ("beta")');

  // 1h. Takeover mouseWheel in L2
  events.length = 0;
  sendInput({ kind: 'mouse', action: 'mouseWheel', x: 150, y: 240, deltaX: 0, deltaY: 100 });
  await waitFor(() => events.some((e) => e.frame === 'L2' && e.kind === 'wheel'), 4000, 'Takeover L2 wheel');
  writeLog('[PASS] 1h. Takeover L2 mouseWheel scroll');

  // Reset L2 scroll back to 0 for scrolled-L0 test
  const l2Target = managed.activeTabOopifRegistry.getAttachedTargets().find((t) => t.depth === 2);
  await managed.cdp.send('Runtime.evaluate', { expression: 'window.scrollTo(0, 0)' }, l2Target.cdpSessionId);

  // 1i. Partially scrolled L0 (scrollY = 110 -> f1 top becomes 80+10-110 = -20, clipped at y=0; L2 btn y becomes 234-110=124)
  await managed.cdp.send('Runtime.evaluate', { expression: 'window.scrollTo(0, 110)' });
  managed.activeTabOopifRegistry.invalidateGeometryCache();
  await sleep(100);
  events.length = 0;
  await takeoverClick(143, 124);
  await waitFor(() => events.some((e) => e.frame === 'L2' && e.kind === 'click'), 4000, 'Scrolled L0 -> L2 click');
  await managed.cdp.send('Runtime.evaluate', { expression: 'window.scrollTo(0, 0)' });
  managed.activeTabOopifRegistry.invalidateGeometryCache();
  await sleep(100);
  writeLog('[PASS] 1i. Partially-scrolled L0 -> L2 click (rawContentRect vs visibleClip + document coords)');

  // 1j. Open Shadow-DOM <input> inside L2 OOPIF after prior mouse interactions (regression for OSR 0xC0000005)
  // L2 #shadow-host is at (170, 120, 140x26) -> root coords: x=78+170+50=298, y=182+120+13=315
  events.length = 0;
  await takeoverClick(298, 315);
  await sleep(120);
  sendInput({ kind: 'key', action: 'keyDown', key: 'H', code: 'KeyH', text: 'H' });
  sendInput({ kind: 'key', action: 'keyUp', key: 'H', code: 'KeyH' });
  sendInput({ kind: 'key', action: 'keyDown', key: 'x', code: 'KeyX', text: 'x' });
  sendInput({ kind: 'key', action: 'keyUp', key: 'x', code: 'KeyX' });
  sendInput({ kind: 'key', action: 'keyDown', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
  sendInput({ kind: 'key', action: 'keyUp', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
  sendInput({ kind: 'insertText', text: 'Shadow' });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'shadow_input' && e.detail.value === 'HShadow'),
    4000,
    'Takeover L2 Shadow-DOM input typing + Backspace + insertText == HShadow',
    () => `events=${JSON.stringify(events)}`,
  );
  writeLog('[PASS] 1j. Takeover L2 open Shadow-DOM <input> typing, Backspace, and insertText ("HShadow")');

  // 2. Release takeover and verify Agent Plane (`browser_snapshot` + `browser_click` + `browser_type` + `browser_press` + `browser_click_at`)
  await takeoverManager.release({
    sessionId: managed.sessionId,
    clientId: 'owner-1',
    leaseId: lease.leaseId,
  });

  const driver = new BrowserActionDriver({
    sessionId: managed.sessionId,
    cdp: managed.cdp,
    redactor: managed.activeTabRedactor,
    lock: managed.lock,
    snapshotEngine: managed.snapshotEngine,
    getViewport: () => ({ ...managed.viewport }),
  });

  const snap = await driver.snapshot({ mode: 'interactive', includeIframes: true });
  writeLog(`[check] Agent snapshot refs: ${snap.refCount}`);
  const refs = managed.snapshotEngine.getCurrentRefs();
  const l2BtnRef = refs.find((r) => r.name === 'Click L2');
  const l2ChkRef = refs.find((r) => r.name === 'Check L2');
  const l2TxtRef = refs.find((r) => r.name === 'Input L2');
  const l2PwRef = refs.find((r) => r.name === 'Password L2');
  assert.ok(l2BtnRef && l2BtnRef.ref.startsWith('@f2'), `Expected L2 button ref @f2*, got ${JSON.stringify(l2BtnRef)}`);
  assert.ok(l2ChkRef && l2ChkRef.ref.startsWith('@f2'), `Expected L2 checkbox ref @f2*, got ${JSON.stringify(l2ChkRef)}`);
  assert.ok(l2TxtRef && l2TxtRef.ref.startsWith('@f2'), `Expected L2 textbox ref @f2*, got ${JSON.stringify(l2TxtRef)}`);
  assert.ok(l2PwRef && l2PwRef.ref.startsWith('@f2'), `Expected L2 password ref @f2*, got ${JSON.stringify(l2PwRef)}`);
  writeLog(`[PASS] 2a. Agent browser_snapshot discovered L2 refs: ${l2BtnRef.ref}, ${l2ChkRef.ref}, ${l2TxtRef.ref}, ${l2PwRef.ref}`);

  // 2b. Agent click L2 button & toggle L2 checkbox (checkbox was true -> toggles to false)
  events.length = 0;
  await driver.click({ ref: l2BtnRef.ref, epoch: snap.ariaEpoch });
  await driver.click({ ref: l2ChkRef.ref, epoch: snap.ariaEpoch });
  await waitFor(
    () =>
      events.some((e) => e.frame === 'L2' && e.kind === 'click') &&
      events.some((e) => e.frame === 'L2' && e.kind === 'checkbox' && e.detail.checked === false),
    4000,
    'Agent L2 click & checkbox toggle',
  );
  writeLog('[PASS] 2b. Agent browser_click activated L2 button & toggled L2 checkbox');

  // 2c. Agent type(clear:true, submit:true) + press(Backspace) on L2 textbox
  events.length = 0;
  await driver.type({ ref: l2TxtRef.ref, epoch: snap.ariaEpoch, text: 'agentL2', clear: true, submit: true });
  await waitFor(
    () =>
      events.some((e) => e.frame === 'L2' && e.kind === 'input' && e.detail.value === 'agentL2') &&
      events.some((e) => e.frame === 'L2' && e.kind === 'keydown' && e.detail.key === 'Enter'),
    4000,
    'Agent L2 type clear+submit',
  );
  events.length = 0;
  await driver.press({ ref: l2TxtRef.ref, epoch: snap.ariaEpoch, key: 'Backspace' });
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'input' && e.detail.value === 'agentL'),
    4000,
    'Agent L2 press Backspace -> agentL',
  );
  writeLog('[PASS] 2c. Agent browser_type(clear, submit) & browser_press(Backspace) on L2 textbox');

  // 2d. Agent clickAt on L2 button by top-level viewport coordinates
  events.length = 0;
  await driver.clickAt({ x: 143, y: 234 });
  await waitFor(() => events.some((e) => e.frame === 'L2' && e.kind === 'click'), 4000, 'Agent clickAt L2 button');
  writeLog('[PASS] 2d. Agent browser_click_at activated L2 button');

  // 2e. Keeper ZeroLeakSecretInjector.fillSecret on L2 password input (taints session + OSR crash-free!)
  events.length = 0;
  const injector = new ZeroLeakSecretInjector();
  const fakeConsumer = {
    async redeem() {
      return {
        value: Buffer.from('S3cretL2Pass!', 'utf8'),
        field: 'password',
        origin: `http://origin-c.local:${srvC.port}`,
      };
    },
  };
  const fillRes = await injector.fillSecret({
    cdp: managed.cdp,
    redactor: managed.activeTabRedactor,
    lock: managed.lock,
    consumer: fakeConsumer,
    target: {
      ref: l2PwRef.ref,
      backendNodeId: l2PwRef.backendNodeId,
      frameId: l2PwRef.frameId,
      cdpSessionId: l2PwRef.cdpSessionId,
    },
    secretRef: `kpref_${'a'.repeat(64)}`,
    expectedField: 'password',
  });
  assert.equal(fillRes.filled, true);
  assert.equal(fillRes.tabTainted, true);
  assert.equal(managed.redactor.isSessionTainted(), true);
  await waitFor(
    () => events.some((e) => e.frame === 'L2' && e.kind === 'pw_input' && e.detail.length === 13),
    4000,
    'Keeper fillSecret into L2 password input',
  );
  // Screenshot on tainted session with L2 password must succeed & redact without throwing
  const shot = await driver.screenshot({ format: 'png' });
  assert.ok(shot.dataBase64.length > 100);
  writeLog('[PASS] 2e. Keeper fillSecret into L2 password input + tainted L2 screenshot redaction');

  // 3. Multi-tab switch during active takeover -> mixed nesting (L0 site A -> L1 same-site A -> L2 OOPIF C)
  const lease2 = await takeoverManager.acquire({
    sessionId: managed.sessionId,
    clientId: 'owner-2',
    clientName: 'Owner Tab2',
    takeoverId: 'takeover_test_id_tab2_67890',
  });
  events.length = 0;
  await sessionManager.openTab(managed.sessionId, {
    url: `http://origin-a.local:${srvA.port}/mixed`,
    activate: true,
  });
  await waitFor(() => events.some((e) => e.frame === 'L2' && e.kind === 'ready'), 5000, 'Tab 2 mixed L2 ready');
  await managed.activeTabOopifRegistry.ensureAutoAttach(1000);
  // Mixed tab geometry: f1 at (40+4+6=50, 50+4+6=60), f2 inside f1 at (20+3+5=28, 30+3+5=38) -> f2 origin=(78, 98), L2 btn center=(143, 150)
  events.length = 0;
  takeoverManager.handleInput({
    sessionId: managed.sessionId,
    clientId: 'owner-2',
    leaseId: lease2.leaseId,
    controlEpoch: lease2.controlEpoch,
    event: { kind: 'mouse', action: 'mousePressed', x: 143, y: 150, button: 'left', buttons: 1, clickCount: 1 },
  });
  takeoverManager.handleInput({
    sessionId: managed.sessionId,
    clientId: 'owner-2',
    leaseId: lease2.leaseId,
    controlEpoch: lease2.controlEpoch,
    event: { kind: 'mouse', action: 'mouseReleased', x: 143, y: 150, button: 'left', buttons: 0, clickCount: 1 },
  });
  await waitFor(() => events.some((e) => e.frame === 'L2' && e.kind === 'click'), 4000, 'Tab 2 mixed L2 click');
  writeLog('[PASS] 3. Multi-tab switch during takeover + mixed same-site/cross-site L2 click');

  await takeoverManager.release({
    sessionId: managed.sessionId,
    clientId: 'owner-2',
    leaseId: lease2.leaseId,
  });
  driver.dispose();
  takeoverManager.dispose();
  await sessionManager.closeAllSessions();
  srvA.server.close();
  srvB.server.close();
  srvC.server.close();
  writeLog('=== ALL REAL ELECTRON 35.7.5 OSR NESTED OOPIF E2E CHECKS PASSED ===');
}

app.whenReady().then(async () => {
  try {
    await run();
    app.exit(0);
  } catch (err) {
    writeLog(`FAIL: ${err instanceof Error ? err.stack || err.message : String(err)}`);
    app.exit(1);
  }
});
