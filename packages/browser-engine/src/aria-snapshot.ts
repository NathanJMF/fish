import {
  ELEMENT_REF_REGEX,
  type CdpEventHandler,
  type CdpSessionTransport,
  type RedactorGuard,
} from '@fish/protocol';
import { BrowserEngineError } from './session-lock.js';

export type SnapshotMode = 'interactive' | 'full' | 'diff';

export const REDACTED_VALUE_MARKER = '[REDACTED:keeper]';
const FISH_MASKED_ATTR = 'data-fish-masked';

export interface CdpAXValue {
  type?: string;
  value?: unknown;
}

export interface CdpAXProperty {
  name: string;
  value?: CdpAXValue;
}

export interface CdpAXNode {
  nodeId: string;
  ignored?: boolean;
  ignoredReasons?: CdpAXProperty[];
  role?: CdpAXValue;
  chromeRole?: CdpAXValue;
  name?: CdpAXValue;
  description?: CdpAXValue;
  value?: CdpAXValue;
  properties?: CdpAXProperty[];
  parentId?: string;
  childIds?: string[];
  backendDOMNodeId?: number;
  frameId?: string;
}

export interface CdpFrameInfo {
  id: string;
  parentId?: string;
  loaderId?: string;
  name?: string;
  url?: string;
  securityOrigin?: string;
}

export interface CdpFrameTree {
  frame: CdpFrameInfo;
  childFrames?: CdpFrameTree[];
}

export interface AriaRefEntry {
  ref: string;
  backendNodeId: number;
  frameId: string;
  cdpSessionId?: string;
  role: string;
  name: string;
  isPassword: boolean;
  tainted?: boolean;
  epoch: number;
}

export interface EpochSource {
  getEpoch(): number;
  nextEpoch(): number;
}

export interface AriaSnapshotOptions {
  mode?: SnapshotMode;
  maxChars?: number;
  includeIframes?: boolean;
}

export interface AriaSnapshotResult {
  yaml: string;
  epoch: number;
  mode: SnapshotMode;
  truncated: boolean;
  refCount: number;
  url: string;
  title: string;
  refs: ReadonlyMap<string, AriaRefEntry>;
}

interface AttachedIframeTarget {
  cdpSessionId: string;
  targetId: string;
  url: string;
  title: string;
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

interface DomSensitiveSets {
  passwordIds: Set<number>;
  maskedIds: Set<number>;
}

const INTERACTIVE_ROLES = new Set([
  'link',
  'button',
  'textbox',
  'searchbox',
  'combobox',
  'listbox',
  'option',
  'checkbox',
  'radio',
  'switch',
  'slider',
  'spinbutton',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'tab',
  'treeitem',
  'file',
  'password',
  'textfield',
  'textarea',
  'select',
]);

const LANDMARK_AND_STRUCTURE_ROLES = new Set([
  'main',
  'navigation',
  'banner',
  'contentinfo',
  'complementary',
  'form',
  'search',
  'region',
  'dialog',
  'alertdialog',
  'heading',
  'alert',
  'status',
  'progressbar',
  'tablist',
  'tabpanel',
  'menu',
  'menubar',
  'toolbar',
  'article',
  'iframe',
]);

const FULL_MODE_EXTRA_ROLES = new Set([
  'statictext',
  'paragraph',
  'list',
  'listitem',
  'table',
  'row',
  'rowgroup',
  'cell',
  'columnheader',
  'rowheader',
  'grid',
  'gridcell',
  'img',
  'image',
  'figure',
  'blockquote',
  'code',
  'term',
  'definition',
  'caption',
  'labeltext',
  'time',
  'separator',
]);

const WRAPPER_ROLES = new Set([
  'generic',
  'none',
  'presentation',
  'inlinetextbox',
  'linebreak',
  'layouttable',
  'layouttablerow',
  'layouttablecell',
  'group',
  'section',
  'div',
  'span',
  'rootwebarea',
  'webarea',
  'document',
]);

const HIDDEN_IGNORED_REASONS = new Set([
  'hidden',
  'ariahidden',
  'ariahiddenroot',
  'notvisible',
  'invisiblenode',
  'inert',
]);

const IMPORTANT_BOOLEAN_PROPS = new Set([
  'disabled',
  'checked',
  'selected',
  'expanded',
  'pressed',
  'required',
  'readonly',
  'invalid',
  'focused',
  'multiselectable',
]);

function normalizeRole(raw: unknown): string {
  if (typeof raw !== 'string') {
    return '';
  }
  return raw.trim().toLowerCase();
}

function extractString(val?: CdpAXValue): string {
  if (!val || val.value === undefined || val.value === null) {
    return '';
  }
  if (typeof val.value === 'string') {
    return val.value;
  }
  if (typeof val.value === 'number' || typeof val.value === 'boolean') {
    return String(val.value);
  }
  return '';
}

function getProperty(node: CdpAXNode, propName: string): unknown {
  if (!node.properties) {
    return undefined;
  }
  const target = propName.toLowerCase();
  for (const prop of node.properties) {
    if (prop.name.toLowerCase() === target) {
      return prop.value?.value;
    }
  }
  return undefined;
}

function getDomAttribute(
  attributes: readonly string[] | undefined,
  name: string,
): string | null {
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

function collectSensitiveBackendIds(
  node: CdpDomNode | undefined,
  out: DomSensitiveSets,
): void {
  if (!node) {
    return;
  }
  const tag = (node.localName ?? node.nodeName ?? '').toLowerCase();
  if (typeof node.backendNodeId === 'number') {
    if (tag === 'input') {
      const inputType = getDomAttribute(node.attributes, 'type')?.trim().toLowerCase();
      if (inputType === 'password') {
        out.passwordIds.add(node.backendNodeId);
      }
    }
    if (getDomAttribute(node.attributes, FISH_MASKED_ATTR)?.trim() === '1') {
      out.maskedIds.add(node.backendNodeId);
    }
  }
  if (node.children) {
    for (const child of node.children) {
      collectSensitiveBackendIds(child, out);
    }
  }
  if (node.shadowRoots) {
    for (const root of node.shadowRoots) {
      collectSensitiveBackendIds(root, out);
    }
  }
  if (node.contentDocument) {
    collectSensitiveBackendIds(node.contentDocument, out);
  }
}

/**
 * Determines whether a CDP AXNode represents a password input.
 *
 * Accepts an optional `passwordBackendNodeIds` set collected from `DOM.getDocument`
 * because real Chromium/Electron 35 `Accessibility.getFullAXTree` omits `isPassword` /
 * `protected` / `secret` / `inputType` properties on `<input type="password">`.
 */
export function isPasswordAXNode(
  node: CdpAXNode,
  passwordBackendNodeIds?: ReadonlySet<number>,
): boolean {
  if (
    passwordBackendNodeIds !== undefined &&
    node.backendDOMNodeId !== undefined &&
    passwordBackendNodeIds.has(node.backendDOMNodeId)
  ) {
    return true;
  }
  const role = normalizeRole(node.role?.value);
  const chromeRole = normalizeRole(node.chromeRole?.value);
  if (role.includes('password') || chromeRole.includes('password')) {
    return true;
  }
  if (getProperty(node, 'isPassword') === true) {
    return true;
  }
  if (getProperty(node, 'protected') === true) {
    return true;
  }
  if (getProperty(node, 'secret') === true) {
    return true;
  }
  const inputType = getProperty(node, 'inputType') ?? getProperty(node, 'type');
  if (typeof inputType === 'string' && inputType.toLowerCase() === 'password') {
    return true;
  }
  return false;
}

function isHiddenIgnoredNode(node: CdpAXNode): boolean {
  if (!node.ignored) {
    return false;
  }
  if (!node.ignoredReasons || node.ignoredReasons.length === 0) {
    return false;
  }
  for (const reason of node.ignoredReasons) {
    const name = reason.name.toLowerCase();
    if (HIDDEN_IGNORED_REASONS.has(name) && reason.value?.value !== false) {
      return true;
    }
  }
  return false;
}

function isInteractiveNode(node: CdpAXNode, role: string, isPassword: boolean): boolean {
  if (isPassword) {
    return true;
  }
  if (INTERACTIVE_ROLES.has(role)) {
    return true;
  }
  if (getProperty(node, 'focusable') === true && node.backendDOMNodeId !== undefined) {
    // Avoid assigning refs to root document containers that happen to be focusable.
    if (!WRAPPER_ROLES.has(role) && role !== 'rootwebarea' && role !== 'webarea') {
      return true;
    }
  }
  return false;
}

function escapeYamlString(input: string): string {
  return JSON.stringify(input.replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim());
}

function collectChildFrames(tree: CdpFrameTree | undefined, out: CdpFrameInfo[]): void {
  if (!tree?.childFrames) {
    return;
  }
  for (const child of tree.childFrames) {
    out.push(child.frame);
    collectChildFrames(child, out);
  }
}

/**
 * Computes a compact line-level delta between two YAML snapshot bodies.
 */
function computeCompactDiff(
  previousLines: readonly string[],
  currentLines: readonly string[],
): string[] {
  const n = previousLines.length;
  const m = currentLines.length;

  // Fast bounded LCS for typical snapshots; fallback to set/positional diff if huge.
  if (n * m > 250_000) {
    const prevSet = new Set(previousLines);
    const currSet = new Set(currentLines);
    const diff: string[] = [];
    for (const line of previousLines) {
      if (!currSet.has(line)) {
        diff.push(`- ${line}`);
      }
    }
    for (const line of currentLines) {
      if (!prevSet.has(line)) {
        diff.push(`+ ${line}`);
      }
    }
    return diff.length === 0 ? ['# (no changes)'] : diff;
  }

  // Standard DP LCS table using compact Uint32Array rows.
  const dp: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    const row = dp[i]!;
    const nextRow = dp[i + 1]!;
    const prevLine = previousLines[i];
    for (let j = m - 1; j >= 0; j -= 1) {
      if (prevLine === currentLines[j]) {
        row[j] = (nextRow[j + 1] ?? 0) + 1;
      } else {
        const down = nextRow[j] ?? 0;
        const right = row[j + 1] ?? 0;
        row[j] = down >= right ? down : right;
      }
    }
  }

  const ops: Array<{ kind: 'same' | 'add' | 'del'; line: string }> = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (previousLines[i] === currentLines[j]) {
      ops.push({ kind: 'same', line: currentLines[j]! });
      i += 1;
      j += 1;
    } else if ((dp[i + 1]?.[j] ?? 0) >= (dp[i]?.[j + 1] ?? 0)) {
      ops.push({ kind: 'del', line: previousLines[i]! });
      i += 1;
    } else {
      ops.push({ kind: 'add', line: currentLines[j]! });
      j += 1;
    }
  }
  while (i < n) {
    ops.push({ kind: 'del', line: previousLines[i]! });
    i += 1;
  }
  while (j < m) {
    ops.push({ kind: 'add', line: currentLines[j]! });
    j += 1;
  }

  const hasChanges = ops.some((op) => op.kind !== 'same');
  if (!hasChanges) {
    return ['# (no changes)'];
  }

  const result: string[] = [];
  let unchangedRun = 0;
  const flushUnchanged = (): void => {
    if (unchangedRun > 0) {
      result.push(`# ... (${unchangedRun} unchanged)`);
      unchangedRun = 0;
    }
  };

  for (const op of ops) {
    if (op.kind === 'same') {
      unchangedRun += 1;
    } else {
      flushUnchanged();
      result.push(`${op.kind === 'add' ? '+' : '-'} ${op.line}`);
    }
  }
  flushUnchanged();
  return result;
}

/**
 * Compact, token-efficient ARIA YAML snapshot engine driving `CdpSessionTransport`.
 *
 * Security & correctness invariants:
 * - Assigns short refs `@e1`, `@e2` (and `@f1e4` for subframes) bound to a monotonic `snapshotEpoch`.
 * - Rejects stale refs immediately with `BrowserEngineError('STALE_REF', ...)`.
 * - Runs every node `name`, `value`, `description`, URL, and title through `RedactorGuard.scrubText(...)`.
 * - Emits length-blind `value: "[REDACTED:keeper]"` for every password, masked, or tainted node.
 */
export class AriaSnapshotEngine {
  private readonly cdp: CdpSessionTransport;
  private readonly redactor: RedactorGuard;
  private readonly epochSource: EpochSource;
  private capturedAtEpoch = 0;
  private invalidated = false;
  private autoAttachEnabled = false;
  private refs = new Map<string, AriaRefEntry>();
  private retiredRefs = new Set<string>();
  private previousBodyLines: string[] | null = null;
  private previousEpoch = 0;
  private readonly attachedIframes = new Map<string, AttachedIframeTarget>();

  private readonly onAttachedToTarget: CdpEventHandler = (params) => {
    const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : undefined;
    const targetInfo = params['targetInfo'] as Record<string, unknown> | undefined;
    if (!sessionId || !targetInfo) {
      return;
    }
    if (targetInfo['type'] === 'iframe') {
      const targetId = typeof targetInfo['targetId'] === 'string' ? targetInfo['targetId'] : sessionId;
      const url = typeof targetInfo['url'] === 'string' ? targetInfo['url'] : '';
      const title = typeof targetInfo['title'] === 'string' ? targetInfo['title'] : '';
      this.attachedIframes.set(sessionId, {
        cdpSessionId: sessionId,
        targetId,
        url,
        title,
      });
    }
  };

  private readonly onDetachedFromTarget: CdpEventHandler = (params) => {
    const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : undefined;
    if (sessionId) {
      this.attachedIframes.delete(sessionId);
    }
  };

  public constructor(
    cdp: CdpSessionTransport,
    redactor: RedactorGuard,
    epochSource?: EpochSource,
  ) {
    this.cdp = cdp;
    this.redactor = redactor;
    if (epochSource) {
      this.epochSource = epochSource;
    } else {
      let localEpoch = 0;
      this.epochSource = {
        getEpoch: () => localEpoch,
        nextEpoch: () => {
          localEpoch += 1;
          return localEpoch;
        },
      };
    }
    this.cdp.on('Target.attachedToTarget', this.onAttachedToTarget);
    this.cdp.on('Target.detachedFromTarget', this.onDetachedFromTarget);
  }

  public dispose(): void {
    this.cdp.off('Target.attachedToTarget', this.onAttachedToTarget);
    this.cdp.off('Target.detachedFromTarget', this.onDetachedFromTarget);
    this.attachedIframes.clear();
  }

  public getEpoch(): number {
    return this.epochSource.getEpoch();
  }

  /**
   * Invalidates all active refs on this engine WITHOUT advancing the shared `epochSource`.
   * Used when a background tab navigates so the active tab's `ariaEpoch` and refs stay valid.
   */
  public invalidate(): void {
    for (const ref of this.refs.keys()) {
      this.retiredRefs.add(ref);
    }
    this.refs.clear();
    this.invalidated = true;
  }

  /**
   * Increments the monotonic snapshot epoch and invalidates all active refs.
   * Called on human handback, active tab switch, or active page navigation so stale refs fail fast with `STALE_REF`.
   */
  public bumpEpoch(): number {
    this.invalidate();
    return this.epochSource.nextEpoch();
  }

  /**
   * Returns all currently valid refs from the latest snapshot.
   */
  public getCurrentRefs(): AriaRefEntry[] {
    return Array.from(this.refs.values());
  }

  /**
   * Returns all currently attached OOPIF iframe target descriptors.
   */
  public getAttachedIframeTargets(): ReadonlyArray<{
    cdpSessionId: string;
    targetId: string;
    url: string;
    title: string;
  }> {
    return Array.from(this.attachedIframes.values()).map((t) => ({ ...t }));
  }

  /**
   * Resolves a compact element ref (`@e1`, `@f1e4`), enforcing epoch freshness.
   * Fails fast with `STALE_REF` when the epoch does not match or refs were invalidated.
   */
  public resolveRef(ref: string, expectedEpoch?: number): AriaRefEntry {
    if (!ELEMENT_REF_REGEX.test(ref)) {
      throw new BrowserEngineError('INVALID_INPUT', `Invalid element ref format: "${ref}"`, {
        ref,
      });
    }

    const currentEpoch = this.epochSource.getEpoch();

    if (
      expectedEpoch !== undefined &&
      (expectedEpoch !== currentEpoch || expectedEpoch !== this.capturedAtEpoch)
    ) {
      throw new BrowserEngineError(
        'STALE_REF',
        `Stale ref "${ref}": expected epoch ${expectedEpoch}, current epoch is ${currentEpoch}. Capture a fresh snapshot first.`,
        { ref, expectedEpoch, currentEpoch, capturedAtEpoch: this.capturedAtEpoch },
      );
    }

    if (this.invalidated || this.capturedAtEpoch !== currentEpoch) {
      throw new BrowserEngineError(
        'STALE_REF',
        `Stale ref "${ref}": snapshot epoch ${currentEpoch} was invalidated (e.g., navigation, tab switch, or human handback). Capture a fresh snapshot first.`,
        { ref, currentEpoch, capturedAtEpoch: this.capturedAtEpoch },
      );
    }

    const entry = this.refs.get(ref);
    if (!entry) {
      if (this.retiredRefs.has(ref)) {
        throw new BrowserEngineError(
          'STALE_REF',
          `Stale ref "${ref}" is no longer present in snapshot epoch ${currentEpoch}.`,
          { ref, currentEpoch },
        );
      }
      throw new BrowserEngineError(
        'ELEMENT_NOT_FOUND',
        `Element ref "${ref}" was not found in snapshot epoch ${currentEpoch}.`,
        { ref, currentEpoch },
      );
    }

    return entry;
  }

  /**
   * Enables flattened `Target.setAutoAttach` so cross-origin OOPIF iframes attach automatically.
   */
  public async ensureIframeAutoAttach(): Promise<void> {
    if (this.autoAttachEnabled) {
      return;
    }
    try {
      await this.cdp.send('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      });
      this.autoAttachEnabled = true;
    } catch {
      // Some minimal mock transports or restricted targets may not implement Target.setAutoAttach.
    }
  }

  public async capture(options?: AriaSnapshotOptions): Promise<AriaSnapshotResult> {
    const requestedMode: SnapshotMode = options?.mode ?? 'interactive';
    const includeIframes = options?.includeIframes ?? true;
    const maxChars = options?.maxChars ?? 32_000;

    if (includeIframes) {
      await this.ensureIframeAutoAttach();
    }

    const frameTreeResp = await this.safeGetFrameTree();
    const mainFrame = frameTreeResp?.frame;
    const mainFrameId = mainFrame?.id ?? 'main';
    const rawMainUrl = mainFrame?.url ?? '';

    // Retire previous refs and allocate next monotonic snapshot epoch.
    for (const oldRef of this.refs.keys()) {
      this.retiredRefs.add(oldRef);
    }
    const currentEpoch = this.epochSource.nextEpoch();
    const newRefs = new Map<string, AriaRefEntry>();

    // Determine effective rendering mode ('diff' renders an 'interactive' tree then computes delta).
    const renderMode: 'interactive' | 'full' = requestedMode === 'full' ? 'full' : 'interactive';

    const mainSensitive = await this.safeCollectSensitiveBackendNodeIds(undefined);
    const mainAx = await this.fetchAXTree(mainFrame?.id, undefined);
    const bodyLines: string[] = [];

    const mainTitle = this.extractDocumentTitle(mainAx) || mainFrame?.name || '';
    const scrubbedUrl = this.redactor.scrubText(rawMainUrl);
    const scrubbedTitle = this.redactor.scrubText(mainTitle);

    this.renderFrameNodes({
      nodes: mainAx,
      frameId: mainFrameId,
      cdpSessionId: undefined,
      passwordBackendNodeIds: mainSensitive.passwordIds,
      maskedBackendNodeIds: mainSensitive.maskedIds,
      refPrefix: '',
      mode: renderMode,
      epoch: currentEpoch,
      indent: 0,
      skipForeignFrameIds: includeIframes,
      refsOut: newRefs,
      linesOut: bodyLines,
    });

    if (includeIframes) {
      const childFrames: CdpFrameInfo[] = [];
      collectChildFrames(frameTreeResp, childFrames);

      const usedAttachedSessions = new Set<string>();
      let iframeIndex = 0;

      for (const childFrame of childFrames) {
        iframeIndex += 1;
        const attached = this.findAttachedSessionForFrame(childFrame, usedAttachedSessions);
        if (attached) {
          usedAttachedSessions.add(attached.cdpSessionId);
        }

        const childSensitive = attached
          ? await this.safeCollectSensitiveBackendNodeIds(attached.cdpSessionId)
          : mainSensitive;
        const childNodes = await this.safeFetchChildAXTree(
          childFrame.id,
          attached?.cdpSessionId,
        );
        const frameLabel = this.redactor.scrubText(
          childFrame.name || attached?.title || childFrame.url || attached?.url || childFrame.id,
        );
        const refPrefix = `f${iframeIndex}`;

        const childLines: string[] = [];
        this.renderFrameNodes({
          nodes: childNodes,
          frameId: childFrame.id,
          cdpSessionId: attached?.cdpSessionId,
          passwordBackendNodeIds: childSensitive.passwordIds,
          maskedBackendNodeIds: childSensitive.maskedIds,
          refPrefix,
          mode: renderMode,
          epoch: currentEpoch,
          indent: 1,
          skipForeignFrameIds: false,
          refsOut: newRefs,
          linesOut: childLines,
        });

        bodyLines.push(`- iframe [${refPrefix}] ${escapeYamlString(frameLabel)}:`);
        if (childLines.length > 0) {
          bodyLines.push(...childLines);
        } else {
          bodyLines.push('  # (empty)');
        }
      }

      // Include any OOPIF targets attached via Target.attachedToTarget that were not in Page.getFrameTree.
      for (const attached of this.attachedIframes.values()) {
        if (usedAttachedSessions.has(attached.cdpSessionId)) {
          continue;
        }
        iframeIndex += 1;
        const refPrefix = `f${iframeIndex}`;
        const oopifSensitive = await this.safeCollectSensitiveBackendNodeIds(
          attached.cdpSessionId,
        );
        const childNodes = await this.safeFetchChildAXTree(
          attached.targetId,
          attached.cdpSessionId,
        );
        const frameLabel = this.redactor.scrubText(
          attached.title || attached.url || attached.targetId,
        );

        const childLines: string[] = [];
        this.renderFrameNodes({
          nodes: childNodes,
          frameId: attached.targetId,
          cdpSessionId: attached.cdpSessionId,
          passwordBackendNodeIds: oopifSensitive.passwordIds,
          maskedBackendNodeIds: oopifSensitive.maskedIds,
          refPrefix,
          mode: renderMode,
          epoch: currentEpoch,
          indent: 1,
          skipForeignFrameIds: false,
          refsOut: newRefs,
          linesOut: childLines,
        });

        bodyLines.push(`- iframe [${refPrefix}] ${escapeYamlString(frameLabel)}:`);
        if (childLines.length > 0) {
          bodyLines.push(...childLines);
        } else {
          bodyLines.push('  # (empty)');
        }
      }
    }

    this.refs = newRefs;
    this.capturedAtEpoch = currentEpoch;
    this.invalidated = false;

    let finalLines: string[];
    let effectiveMode: SnapshotMode = requestedMode;

    if (requestedMode === 'diff' && this.previousBodyLines !== null) {
      const header = `# diff epoch=${currentEpoch} from=${this.previousEpoch} url=${escapeYamlString(scrubbedUrl)} title=${escapeYamlString(scrubbedTitle)}`;
      const diffLines = computeCompactDiff(this.previousBodyLines, bodyLines);
      finalLines = [header, ...diffLines];
    } else {
      if (requestedMode === 'diff') {
        effectiveMode = 'interactive';
      }
      const header = `# page ${escapeYamlString(scrubbedTitle)} (${scrubbedUrl}) epoch=${currentEpoch} mode=${effectiveMode}`;
      finalLines = [header, ...(bodyLines.length > 0 ? bodyLines : ['# (empty)'])];
    }

    this.previousBodyLines = bodyLines;
    this.previousEpoch = currentEpoch;

    const { yaml, truncated } = this.applyMaxChars(finalLines, maxChars);

    return {
      yaml,
      epoch: currentEpoch,
      mode: effectiveMode,
      truncated,
      refCount: newRefs.size,
      url: scrubbedUrl,
      title: scrubbedTitle,
      refs: new Map(newRefs),
    };
  }

  private async safeCollectSensitiveBackendNodeIds(cdpSessionId?: string): Promise<DomSensitiveSets> {
    const sets: DomSensitiveSets = {
      passwordIds: new Set<number>(),
      maskedIds: new Set<number>(),
    };
    try {
      const resp = await this.cdp.send<{ root?: CdpDomNode }>(
        'DOM.getDocument',
        { depth: -1, pierce: true },
        cdpSessionId,
      );
      if (resp?.root) {
        collectSensitiveBackendIds(resp.root, sets);
      }
    } catch {
      // Mock transports or restricted targets may not implement DOM.getDocument.
    }
    return sets;
  }

  private async safeGetFrameTree(): Promise<CdpFrameTree | undefined> {
    try {
      const resp = await this.cdp.send<{ frameTree?: CdpFrameTree }>('Page.getFrameTree', {});
      return resp.frameTree;
    } catch {
      return undefined;
    }
  }

  private async fetchAXTree(frameId?: string, cdpSessionId?: string): Promise<CdpAXNode[]> {
    const params = cdpSessionId ? {} : frameId ? { frameId } : {};
    const resp = await this.cdp.send<{ nodes?: CdpAXNode[] }>(
      'Accessibility.getFullAXTree',
      params,
      cdpSessionId,
    );
    return Array.isArray(resp.nodes) ? resp.nodes : [];
  }

  private async safeFetchChildAXTree(
    frameId: string,
    cdpSessionId?: string,
  ): Promise<CdpAXNode[]> {
    try {
      if (cdpSessionId) {
        return await this.fetchAXTree(frameId, cdpSessionId);
      }
      const resp = await this.cdp.send<{ nodes?: CdpAXNode[] }>('Accessibility.getFullAXTree', {
        frameId,
      });
      return Array.isArray(resp.nodes) ? resp.nodes : [];
    } catch {
      return [];
    }
  }

  private findAttachedSessionForFrame(
    frame: CdpFrameInfo,
    used: ReadonlySet<string>,
  ): AttachedIframeTarget | undefined {
    for (const target of this.attachedIframes.values()) {
      if (used.has(target.cdpSessionId)) {
        continue;
      }
      if (target.targetId === frame.id) {
        return target;
      }
    }
    if (frame.url) {
      for (const target of this.attachedIframes.values()) {
        if (used.has(target.cdpSessionId)) {
          continue;
        }
        if (target.url && target.url === frame.url) {
          return target;
        }
      }
    }
    return undefined;
  }

  private extractDocumentTitle(nodes: readonly CdpAXNode[]): string {
    for (const node of nodes) {
      const role = normalizeRole(node.role?.value);
      if (role === 'rootwebarea' || role === 'webarea' || role === 'document') {
        const name = extractString(node.name).trim();
        if (name) {
          return name;
        }
      }
    }
    return '';
  }

  private renderFrameNodes(ctx: {
    nodes: readonly CdpAXNode[];
    frameId: string;
    cdpSessionId?: string;
    passwordBackendNodeIds?: ReadonlySet<number>;
    maskedBackendNodeIds?: ReadonlySet<number>;
    refPrefix: string;
    mode: 'interactive' | 'full';
    epoch: number;
    indent: number;
    skipForeignFrameIds: boolean;
    refsOut: Map<string, AriaRefEntry>;
    linesOut: string[];
  }): void {
    const { nodes, frameId, cdpSessionId, refPrefix, mode, epoch, indent, refsOut, linesOut } = ctx;
    if (nodes.length === 0) {
      return;
    }

    const byId = new Map<string, CdpAXNode>();
    const childrenMap = new Map<string, string[]>();

    for (const node of nodes) {
      byId.set(node.nodeId, node);
      if (node.childIds && node.childIds.length > 0) {
        childrenMap.set(node.nodeId, [...node.childIds]);
      }
    }

    // Supplement parent->child links when a mock or CDP payload only populates `parentId`.
    for (const node of nodes) {
      if (node.parentId && byId.has(node.parentId)) {
        let list = childrenMap.get(node.parentId);
        if (!list) {
          list = [];
          childrenMap.set(node.parentId, list);
        }
        if (!list.includes(node.nodeId)) {
          list.push(node.nodeId);
        }
      }
    }

    const roots = nodes.filter((n) => !n.parentId || !byId.has(n.parentId));
    const visited = new Set<string>();
    let refCounter = 0;

    const visit = (
      nodeId: string,
      depth: number,
      parentIsHeadingOrInteractive: boolean,
      insideRedactedSubtree: boolean,
    ): void => {
      if (visited.has(nodeId)) {
        return;
      }
      visited.add(nodeId);

      const node = byId.get(nodeId);
      if (!node) {
        return;
      }

      if (ctx.skipForeignFrameIds && node.frameId && frameId && node.frameId !== frameId) {
        return;
      }

      if (isHiddenIgnoredNode(node)) {
        return;
      }

      const role = normalizeRole(node.role?.value);
      const childIds = childrenMap.get(node.nodeId) ?? [];

      // Privacy invariant: inside a password or secret-tainted node subtree, NEVER emit
      // shadow-DOM StaticText / InlineTextBox bullet characters (e.g. "••••••••...")
      // or non-interactive text descendants that would expose exact password length.
      if (
        insideRedactedSubtree &&
        (role === 'statictext' || role === 'inlinetextbox' || role === 'linebreak')
      ) {
        return;
      }

      // Ignored non-hidden structural wrappers: hoist their children without emitting noise.
      if (node.ignored) {
        for (const cid of childIds) {
          visit(cid, depth, parentIsHeadingOrInteractive, insideRedactedSubtree);
        }
        return;
      }

      const isPassword = isPasswordAXNode(node, ctx.passwordBackendNodeIds);
      const backendNodeId = node.backendDOMNodeId;
      const isMasked =
        backendNodeId !== undefined && ctx.maskedBackendNodeIds?.has(backendNodeId) === true;
      const isTainted =
        isPassword ||
        isMasked ||
        (backendNodeId !== undefined && this.redactor.isTaintedNode(backendNodeId));
      const interactive = isInteractiveNode(node, role, isPassword);
      const nextInsideRedactedSubtree = insideRedactedSubtree || isTainted;

      if (insideRedactedSubtree && !interactive && !WRAPPER_ROLES.has(role)) {
        return;
      }

      const rawName = extractString(node.name).trim();
      const rawValue = extractString(node.value);
      const rawDescription = extractString(node.description).trim();

      const scrubbedName = rawName ? this.redactor.scrubText(rawName) : '';
      const scrubbedDescription = rawDescription ? this.redactor.scrubText(rawDescription) : '';
      // Length-blind redaction invariant: NEVER emit original value or length for password/tainted nodes!
      const renderedValue = isTainted
        ? REDACTED_VALUE_MARKER
        : rawValue
          ? this.redactor.scrubText(rawValue)
          : undefined;

      // Decide whether this node should be emitted or hoisted as a transparent wrapper.
      const shouldEmit = this.shouldEmitNode({
        mode,
        role,
        interactive,
        isTainted,
        scrubbedName,
        renderedValue,
        parentIsHeadingOrInteractive,
      });

      if (!shouldEmit) {
        for (const cid of childIds) {
          visit(cid, depth, parentIsHeadingOrInteractive, nextInsideRedactedSubtree);
        }
        return;
      }

      let assignedRef: string | undefined;
      if (interactive && backendNodeId !== undefined) {
        refCounter += 1;
        assignedRef = `@${refPrefix}e${refCounter}`;
        const entry: AriaRefEntry = {
          ref: assignedRef,
          backendNodeId,
          frameId: node.frameId ?? frameId,
          role: role || 'element',
          name: scrubbedName,
          isPassword,
          tainted: isTainted,
          epoch,
        };
        if (cdpSessionId !== undefined) {
          entry.cdpSessionId = cdpSessionId;
        }
        refsOut.set(assignedRef, entry);
      }

      const pad = '  '.repeat(depth);
      const attrs = this.collectCompactAttributes(node, role, isPassword, isTainted);
      const parts: string[] = [`- ${role || 'node'}`];
      if (scrubbedName) {
        parts.push(escapeYamlString(scrubbedName));
      }
      if (assignedRef) {
        parts.push(assignedRef);
      }
      if (attrs.length > 0) {
        parts.push(`[${attrs.join(', ')}]`);
      }

      const childLinesStart = linesOut.length;
      const hasDetailLines = renderedValue !== undefined || scrubbedDescription.length > 0;

      // Render children into a temporary buffer so we know whether to terminate header with `:`.
      const nestedLines: string[] = [];
      const savedLength = linesOut.length;
      const isHeadingOrInteractive = interactive || role === 'heading' || role === 'alert';

      // Avoid repeating StaticText inside buttons/links/headings when name already captures it,
      // and suppress child StaticText inside password/secret-tainted subtrees.
      for (const cid of childIds) {
        const childNode = byId.get(cid);
        if (
          childNode &&
          normalizeRole(childNode.role?.value) === 'statictext' &&
          (nextInsideRedactedSubtree ||
            (isHeadingOrInteractive &&
              scrubbedName &&
              extractString(childNode.name).trim() === rawName))
        ) {
          visited.add(cid);
          continue;
        }
        visit(cid, depth + 1, isHeadingOrInteractive, nextInsideRedactedSubtree);
      }

      if (linesOut.length > savedLength) {
        nestedLines.push(...linesOut.splice(savedLength));
      }

      const hasNested = hasDetailLines || nestedLines.length > 0;
      linesOut.splice(childLinesStart, 0, `${pad}${parts.join(' ')}${hasNested ? ':' : ''}`);

      const detailPad = '  '.repeat(depth + 1);
      if (renderedValue !== undefined) {
        // Guaranteed length-blind `value: "[REDACTED:keeper]"` for password / tainted nodes.
        linesOut.push(`${detailPad}value: ${escapeYamlString(renderedValue)}`);
      }
      if (scrubbedDescription) {
        linesOut.push(`${detailPad}description: ${escapeYamlString(scrubbedDescription)}`);
      }
      if (nestedLines.length > 0) {
        linesOut.push(...nestedLines);
      }
    };

    for (const root of roots) {
      visit(root.nodeId, indent, false, false);
    }
  }

  private shouldEmitNode(args: {
    mode: 'interactive' | 'full';
    role: string;
    interactive: boolean;
    isTainted: boolean;
    scrubbedName: string;
    renderedValue: string | undefined;
    parentIsHeadingOrInteractive: boolean;
  }): boolean {
    const { mode, role, interactive, isTainted, scrubbedName, renderedValue } = args;

    if (!role || WRAPPER_ROLES.has(role)) {
      // Never drop a tainted node even if its role was rewritten to generic.
      return isTainted;
    }

    // Iframe placeholders are rendered by the dedicated child-frame pass.
    if (role === 'iframe') {
      return false;
    }

    if (interactive || isTainted) {
      return true;
    }

    if (LANDMARK_AND_STRUCTURE_ROLES.has(role)) {
      return true;
    }

    if (mode === 'full') {
      if (FULL_MODE_EXTRA_ROLES.has(role)) {
        return Boolean(scrubbedName || renderedValue);
      }
      return Boolean(scrubbedName || renderedValue);
    }

    // Interactive mode: omit noisy non-interactive static text & generic layout nodes.
    return false;
  }

  private collectCompactAttributes(
    node: CdpAXNode,
    role: string,
    isPassword: boolean,
    isTainted: boolean,
  ): string[] {
    const attrs: string[] = [];

    if (role === 'heading') {
      const level = getProperty(node, 'level');
      if (typeof level === 'number') {
        attrs.push(`level=${level}`);
      }
    }

    if (isPassword) {
      attrs.push('password');
    } else if (isTainted) {
      attrs.push('tainted');
    }

    if (node.properties) {
      for (const prop of node.properties) {
        const lower = prop.name.toLowerCase();
        if (!IMPORTANT_BOOLEAN_PROPS.has(lower)) {
          continue;
        }
        const val = prop.value?.value;
        if (val === true) {
          attrs.push(lower);
        } else if (val === 'mixed') {
          attrs.push(`${lower}=mixed`);
        }
      }
    }

    return attrs;
  }

  private applyMaxChars(
    lines: readonly string[],
    maxChars: number,
  ): { yaml: string; truncated: boolean } {
    const full = lines.join('\n');
    if (full.length <= maxChars) {
      return { yaml: full, truncated: false };
    }

    const out: string[] = [];
    const suffixReserve = 64;
    const budget = Math.max(64, maxChars - suffixReserve);
    let used = 0;

    for (const line of lines) {
      const nextLen = used + (out.length > 0 ? 1 : 0) + line.length;
      if (nextLen > budget) {
        break;
      }
      out.push(line);
      used = nextLen;
    }

    const omitted = Math.max(0, full.length - used);
    out.push(`# ... truncated (${omitted} chars omitted)`);
    return { yaml: out.join('\n'), truncated: true };
  }
}
