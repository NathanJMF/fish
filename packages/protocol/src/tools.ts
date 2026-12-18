import { z } from 'zod';
import {
  HttpOriginSchema,
  SecretFieldSchema,
  SecretRefTokenSchema,
} from './keeper.js';
import {
  DialogTypeSchema,
  NeedsHumanReasonSchema,
  SessionIdSchema,
  SessionStateSchema,
  SessionSummarySchema,
  TabIdSchema,
  TabSummarySchema,
  type DialogType,
} from './session.js';

export { DialogTypeSchema, type DialogType };

/**
 * Strict navigation URL allowlist: ONLY `http:`, `https:`, and `about:blank`.
 * Rejects `javascript:`, `data:`, `file:`, `mailto:`, `blob:`, `chrome:`, `view-source:`,
 * `ftp:`, control characters, and leading/trailing whitespace.
 */
export function isAllowedNavigationUrl(raw: string): boolean {
  if (raw.length === 0 || raw.length > 8192 || raw.trim() !== raw) {
    return false;
  }
  if (/[\u0000-\u001F\u007F]/.test(raw)) {
    return false;
  }
  if (raw === 'about:blank') {
    return true;
  }
  try {
    const parsed = new URL(raw);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.hostname.length > 0
    );
  } catch {
    return false;
  }
}

export const AllowedNavigationUrlSchema = z
  .string()
  .min(1)
  .max(8192)
  .refine(
    isAllowedNavigationUrl,
    'URL must use an allowed scheme (http:, https:, or about:blank)',
  );

export type AllowedNavigationUrl = z.infer<typeof AllowedNavigationUrlSchema>;

/**
 * Compact ARIA snapshot element reference (`@e1`, `@f1e4`).
 */
export const ELEMENT_REF_REGEX = /^@(?:f\d+)?e\d+$/;

export const ElementRefSchema = z
  .string()
  .regex(ELEMENT_REF_REGEX, 'Expected compact element ref such as @e1 or @f1e4');

export type ElementRef = z.infer<typeof ElementRefSchema>;

/**
 * Compact post-action state delta returned by interactive browser tools.
 */
export const ActionDeltaSchema = z.object({
  sessionId: SessionIdSchema,
  url: z.string(),
  title: z.string(),
  state: SessionStateSchema,
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
  urlChanged: z.boolean(),
  titleChanged: z.boolean(),
  dialogOpen: z.boolean().default(false),
  secretTainted: z.boolean(),
});

export type ActionDelta = z.infer<typeof ActionDeltaSchema>;

export const ToolErrorCodeSchema = z.enum([
  'invalid_input',
  'session_not_found',
  'session_closed',
  'session_paused',
  'keeper_fill_active',
  'adblock_malware_blocked',
  'stale_ref',
  'element_not_found',
  'human_control_active',
  'needs_human',
  'secret_tainted_blocked',
  'tls_untrusted',
  'navigation_blocked',
  'keeper_error',
  'scope_denied',
  'timeout',
  'internal_error',
]);

export type ToolErrorCode = z.infer<typeof ToolErrorCodeSchema>;

export const ToolErrorSchema = z.object({
  code: ToolErrorCodeSchema,
  message: z.string(),
  retryable: z.boolean().default(false),
  details: z.record(z.string(), z.unknown()).optional(),
});

export type ToolError = z.infer<typeof ToolErrorSchema>;

// 1. browser_open
export const ViewportSchema = z.object({
  width: z.number().int().min(320).max(3840),
  height: z.number().int().min(240).max(2160),
});

export type Viewport = z.infer<typeof ViewportSchema>;

export const BrowserOpenRequestSchema = z.object({
  url: AllowedNavigationUrlSchema.optional(),
  label: z.string().min(1).max(120).optional(),
  viewport: ViewportSchema.optional(),
});

export const BrowserOpenResponseSchema = z.object({
  session: SessionSummarySchema,
});

// 2. browser_close
export const BrowserCloseRequestSchema = z.object({
  sessionId: SessionIdSchema,
});

export const BrowserCloseResponseSchema = z.object({
  sessionId: SessionIdSchema,
  closed: z.literal(true),
});

// 3. browser_list
export const BrowserListRequestSchema = z.object({
  includeClosed: z.boolean().default(false),
});

export const BrowserListResponseSchema = z.object({
  sessions: z.array(SessionSummarySchema),
});

// 4. browser_navigate
export const WaitUntilSchema = z.enum(['commit', 'domcontentloaded', 'load', 'networkidle']);

export type WaitUntil = z.infer<typeof WaitUntilSchema>;

export const BrowserNavigateRequestSchema = z.object({
  sessionId: SessionIdSchema,
  url: AllowedNavigationUrlSchema,
  waitUntil: WaitUntilSchema.default('load'),
  timeoutMs: z.number().int().min(1000).max(120_000).default(30_000),
});

export const BrowserNavigateResponseSchema = z.object({
  sessionId: SessionIdSchema,
  url: z.string(),
  title: z.string(),
  status: z.number().int().nullable(),
  state: SessionStateSchema,
  needsHumanReason: NeedsHumanReasonSchema.nullable().default(null),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 5. browser_snapshot
export const BrowserSnapshotRequestSchema = z.object({
  sessionId: SessionIdSchema,
  interactiveOnly: z.boolean().default(false),
  maxChars: z.number().int().min(256).max(200_000).default(32_000),
  includeIframes: z.boolean().default(true),
});

export const BrowserSnapshotResponseSchema = z.object({
  sessionId: SessionIdSchema,
  url: z.string(),
  title: z.string(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
  secretTainted: z.boolean(),
  truncated: z.boolean(),
  yaml: z.string(),
});

// 6. browser_click
export const BrowserClickRequestSchema = z.object({
  sessionId: SessionIdSchema,
  ref: ElementRefSchema,
  epoch: z.number().int().nonnegative().optional(),
  button: z.enum(['left', 'middle', 'right']).default('left'),
  clickCount: z.number().int().min(1).max(3).default(1),
});

export const BrowserClickResponseSchema = ActionDeltaSchema;

// 7. browser_type
export const BrowserTypeRequestSchema = z.object({
  sessionId: SessionIdSchema,
  ref: ElementRefSchema,
  text: z.string().max(100_000),
  epoch: z.number().int().nonnegative().optional(),
  clear: z.boolean().default(false),
  submit: z.boolean().default(false),
});

export const BrowserTypeResponseSchema = ActionDeltaSchema;

// 8. browser_select
export const BrowserSelectRequestSchema = z.object({
  sessionId: SessionIdSchema,
  ref: ElementRefSchema,
  values: z.array(z.string()).min(1).max(100),
  epoch: z.number().int().nonnegative().optional(),
});

export const BrowserSelectResponseSchema = ActionDeltaSchema;

// 9. browser_press
export const KeyModifierSchema = z.enum(['Alt', 'Control', 'Meta', 'Shift']);

export type KeyModifier = z.infer<typeof KeyModifierSchema>;

export const BrowserPressRequestSchema = z.object({
  sessionId: SessionIdSchema,
  key: z.string().min(1).max(64),
  ref: ElementRefSchema.optional(),
  epoch: z.number().int().nonnegative().optional(),
  modifiers: z.array(KeyModifierSchema).default([]),
});

export const BrowserPressResponseSchema = ActionDeltaSchema;

// 10. browser_scroll
export const BrowserScrollRequestSchema = z.object({
  sessionId: SessionIdSchema,
  direction: z.enum(['up', 'down', 'left', 'right']).optional(),
  amount: z.number().int().min(1).max(20_000).default(600),
  ref: ElementRefSchema.optional(),
  epoch: z.number().int().nonnegative().optional(),
});

export const BrowserScrollResponseSchema = ActionDeltaSchema;

// 11. browser_wait
export const WaitConditionSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('time'),
    ms: z.number().int().min(50).max(30_000),
  }),
  z.object({
    kind: z.literal('text'),
    text: z.string().min(1).max(512),
  }),
  z.object({
    kind: z.literal('url'),
    pattern: z.string().min(1).max(1024),
  }),
  z.object({
    kind: z.literal('load'),
    state: z.enum(['domcontentloaded', 'load', 'networkidle']),
  }),
  z.object({
    kind: z.literal('ref'),
    ref: ElementRefSchema,
  }),
]);

export type WaitCondition = z.infer<typeof WaitConditionSchema>;

export const BrowserWaitRequestSchema = z.object({
  sessionId: SessionIdSchema,
  condition: WaitConditionSchema,
  timeoutMs: z.number().int().min(500).max(60_000).default(15_000),
});

export const BrowserWaitResponseSchema = z.object({
  sessionId: SessionIdSchema,
  matched: z.boolean(),
  elapsedMs: z.number().int().nonnegative(),
  url: z.string(),
  title: z.string(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 12. browser_screenshot
export const BrowserScreenshotRequestSchema = z.object({
  sessionId: SessionIdSchema,
  fullPage: z.boolean().default(false),
  annotated: z.boolean().default(false),
  format: z.enum(['png', 'jpeg']).default('png'),
  quality: z.number().int().min(1).max(100).optional(),
});

export const BrowserScreenshotResponseSchema = z.object({
  sessionId: SessionIdSchema,
  mimeType: z.enum(['image/png', 'image/jpeg']),
  dataBase64: z.string().min(1),
  width: z.number().int().positive(),
  height: z.number().int().positive(),
  annotated: z.boolean(),
  redacted: z.boolean(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 13. browser_evaluate (hard-blocked permanently once session.secretTainted === true)
export const BrowserEvaluateRequestSchema = z.object({
  sessionId: SessionIdSchema,
  expression: z.string().min(1).max(64_000),
  awaitPromise: z.boolean().default(true),
});

export const BrowserEvaluateResponseSchema = z.object({
  sessionId: SessionIdSchema,
  value: z.unknown(),
  truncated: z.boolean().default(false),
});

// 14. browser_fill_secret (Keeper Tier 3 opaque secretRef injection)
export const BrowserFillSecretRequestSchema = z.object({
  sessionId: SessionIdSchema,
  ref: ElementRefSchema,
  secretRef: SecretRefTokenSchema,
  epoch: z.number().int().nonnegative().optional(),
  clear: z.boolean().default(true),
  submitRef: ElementRefSchema.optional(),
  expectedField: SecretFieldSchema.optional(),
});

export const BrowserFillSecretResponseSchema = z.object({
  sessionId: SessionIdSchema,
  filled: z.literal(true),
  submitted: z.boolean(),
  field: SecretFieldSchema,
  origin: HttpOriginSchema,
  secretTainted: z.literal(true),
  url: z.string(),
  title: z.string(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 15. browser_ask_human
export const BrowserAskHumanRequestSchema = z.object({
  sessionId: SessionIdSchema,
  reason: NeedsHumanReasonSchema.default('agent_request'),
  message: z.string().min(1).max(2000),
  timeoutMs: z.number().int().min(5000).max(600_000).default(300_000),
});

export const BrowserAskHumanResponseSchema = z.object({
  sessionId: SessionIdSchema,
  resolved: z.boolean(),
  state: SessionStateSchema,
  humanNote: z.string().nullable().default(null),
  url: z.string(),
  title: z.string(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 16. browser_handle_dialog
export const BrowserHandleDialogRequestSchema = z.object({
  sessionId: SessionIdSchema,
  accept: z.boolean(),
  promptText: z.string().max(4096).optional(),
});

export const BrowserHandleDialogResponseSchema = z.object({
  sessionId: SessionIdSchema,
  handled: z.boolean(),
  dialogType: DialogTypeSchema.nullable(),
  message: z.string().nullable(),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 17. browser_upload_file
export const BrowserUploadFileRequestSchema = z.object({
  sessionId: SessionIdSchema,
  ref: ElementRefSchema,
  filePaths: z.array(z.string().min(1).max(4096)).min(1).max(20),
  epoch: z.number().int().nonnegative().optional(),
});

export const BrowserUploadFileResponseSchema = z.object({
  sessionId: SessionIdSchema,
  uploadedCount: z.number().int().positive(),
  fileNames: z.array(z.string()),
  ariaEpoch: z.number().int().nonnegative(),
  controlEpoch: z.number().int().nonnegative(),
});

// 18. browser_tabs
export const BrowserTabsRequestSchema = z.object({
  sessionId: SessionIdSchema,
});

export const BrowserTabsResponseSchema = z.object({
  sessionId: SessionIdSchema,
  activeTabId: TabIdSchema,
  tabs: z.array(TabSummarySchema),
});

// 19. browser_tab_new
export const BrowserTabNewRequestSchema = z.object({
  sessionId: SessionIdSchema,
  url: AllowedNavigationUrlSchema.optional(),
  activate: z.boolean().optional(),
});

export const BrowserTabNewResponseSchema = z.object({
  sessionId: SessionIdSchema,
  tab: TabSummarySchema,
  activeTabId: TabIdSchema,
  tabs: z.array(TabSummarySchema),
  ariaEpoch: z.number().int().min(0),
  controlEpoch: z.number().int().min(0),
});

// 20. browser_tab_switch
export const BrowserTabSwitchRequestSchema = z.object({
  sessionId: SessionIdSchema,
  tabId: TabIdSchema,
});

export const BrowserTabSwitchResponseSchema = z.object({
  sessionId: SessionIdSchema,
  tab: TabSummarySchema,
  activeTabId: TabIdSchema,
  tabs: z.array(TabSummarySchema),
  ariaEpoch: z.number().int().min(0),
  controlEpoch: z.number().int().min(0),
});

// 21. browser_tab_close
export const BrowserTabCloseRequestSchema = z.object({
  sessionId: SessionIdSchema,
  tabId: TabIdSchema,
});

export const BrowserTabCloseResponseSchema = z.object({
  sessionId: SessionIdSchema,
  closedTabId: TabIdSchema,
  activeTabId: TabIdSchema,
  tabs: z.array(TabSummarySchema),
  ariaEpoch: z.number().int().min(0),
  controlEpoch: z.number().int().min(0),
});

/**
 * Exhaustive list of compact MCP / Agent Plane tool names.
 */
export const ToolNameSchema = z.enum([
  'browser_open',
  'browser_close',
  'browser_list',
  'browser_navigate',
  'browser_snapshot',
  'browser_click',
  'browser_type',
  'browser_select',
  'browser_press',
  'browser_scroll',
  'browser_wait',
  'browser_screenshot',
  'browser_evaluate',
  'browser_fill_secret',
  'browser_ask_human',
  'browser_handle_dialog',
  'browser_upload_file',
  'browser_tabs',
  'browser_tab_new',
  'browser_tab_switch',
  'browser_tab_close',
]);

export type ToolName = z.infer<typeof ToolNameSchema>;

/**
 * Runtime registry mapping each tool name to its request and response Zod schemas.
 */
export const TOOL_SCHEMAS = {
  browser_open: {
    request: BrowserOpenRequestSchema,
    response: BrowserOpenResponseSchema,
  },
  browser_close: {
    request: BrowserCloseRequestSchema,
    response: BrowserCloseResponseSchema,
  },
  browser_list: {
    request: BrowserListRequestSchema,
    response: BrowserListResponseSchema,
  },
  browser_navigate: {
    request: BrowserNavigateRequestSchema,
    response: BrowserNavigateResponseSchema,
  },
  browser_snapshot: {
    request: BrowserSnapshotRequestSchema,
    response: BrowserSnapshotResponseSchema,
  },
  browser_click: {
    request: BrowserClickRequestSchema,
    response: BrowserClickResponseSchema,
  },
  browser_type: {
    request: BrowserTypeRequestSchema,
    response: BrowserTypeResponseSchema,
  },
  browser_select: {
    request: BrowserSelectRequestSchema,
    response: BrowserSelectResponseSchema,
  },
  browser_press: {
    request: BrowserPressRequestSchema,
    response: BrowserPressResponseSchema,
  },
  browser_scroll: {
    request: BrowserScrollRequestSchema,
    response: BrowserScrollResponseSchema,
  },
  browser_wait: {
    request: BrowserWaitRequestSchema,
    response: BrowserWaitResponseSchema,
  },
  browser_screenshot: {
    request: BrowserScreenshotRequestSchema,
    response: BrowserScreenshotResponseSchema,
  },
  browser_evaluate: {
    request: BrowserEvaluateRequestSchema,
    response: BrowserEvaluateResponseSchema,
  },
  browser_fill_secret: {
    request: BrowserFillSecretRequestSchema,
    response: BrowserFillSecretResponseSchema,
  },
  browser_ask_human: {
    request: BrowserAskHumanRequestSchema,
    response: BrowserAskHumanResponseSchema,
  },
  browser_handle_dialog: {
    request: BrowserHandleDialogRequestSchema,
    response: BrowserHandleDialogResponseSchema,
  },
  browser_upload_file: {
    request: BrowserUploadFileRequestSchema,
    response: BrowserUploadFileResponseSchema,
  },
  browser_tabs: {
    request: BrowserTabsRequestSchema,
    response: BrowserTabsResponseSchema,
  },
  browser_tab_new: {
    request: BrowserTabNewRequestSchema,
    response: BrowserTabNewResponseSchema,
  },
  browser_tab_switch: {
    request: BrowserTabSwitchRequestSchema,
    response: BrowserTabSwitchResponseSchema,
  },
  browser_tab_close: {
    request: BrowserTabCloseRequestSchema,
    response: BrowserTabCloseResponseSchema,
  },
} as const;

export type BrowserOpenRequest = z.infer<typeof BrowserOpenRequestSchema>;
export type BrowserOpenResponse = z.infer<typeof BrowserOpenResponseSchema>;
export type BrowserCloseRequest = z.infer<typeof BrowserCloseRequestSchema>;
export type BrowserCloseResponse = z.infer<typeof BrowserCloseResponseSchema>;
export type BrowserListRequest = z.infer<typeof BrowserListRequestSchema>;
export type BrowserListResponse = z.infer<typeof BrowserListResponseSchema>;
export type BrowserNavigateRequest = z.infer<typeof BrowserNavigateRequestSchema>;
export type BrowserNavigateResponse = z.infer<typeof BrowserNavigateResponseSchema>;
export type BrowserSnapshotRequest = z.infer<typeof BrowserSnapshotRequestSchema>;
export type BrowserSnapshotResponse = z.infer<typeof BrowserSnapshotResponseSchema>;
export type BrowserClickRequest = z.infer<typeof BrowserClickRequestSchema>;
export type BrowserClickResponse = z.infer<typeof BrowserClickResponseSchema>;
export type BrowserTypeRequest = z.infer<typeof BrowserTypeRequestSchema>;
export type BrowserTypeResponse = z.infer<typeof BrowserTypeResponseSchema>;
export type BrowserSelectRequest = z.infer<typeof BrowserSelectRequestSchema>;
export type BrowserSelectResponse = z.infer<typeof BrowserSelectResponseSchema>;
export type BrowserPressRequest = z.infer<typeof BrowserPressRequestSchema>;
export type BrowserPressResponse = z.infer<typeof BrowserPressResponseSchema>;
export type BrowserScrollRequest = z.infer<typeof BrowserScrollRequestSchema>;
export type BrowserScrollResponse = z.infer<typeof BrowserScrollResponseSchema>;
export type BrowserWaitRequest = z.infer<typeof BrowserWaitRequestSchema>;
export type BrowserWaitResponse = z.infer<typeof BrowserWaitResponseSchema>;
export type BrowserScreenshotRequest = z.infer<typeof BrowserScreenshotRequestSchema>;
export type BrowserScreenshotResponse = z.infer<typeof BrowserScreenshotResponseSchema>;
export type BrowserEvaluateRequest = z.infer<typeof BrowserEvaluateRequestSchema>;
export type BrowserEvaluateResponse = z.infer<typeof BrowserEvaluateResponseSchema>;
export type BrowserFillSecretRequest = z.infer<typeof BrowserFillSecretRequestSchema>;
export type BrowserFillSecretResponse = z.infer<typeof BrowserFillSecretResponseSchema>;
export type BrowserAskHumanRequest = z.infer<typeof BrowserAskHumanRequestSchema>;
export type BrowserAskHumanResponse = z.infer<typeof BrowserAskHumanResponseSchema>;
export type BrowserHandleDialogRequest = z.infer<typeof BrowserHandleDialogRequestSchema>;
export type BrowserHandleDialogResponse = z.infer<typeof BrowserHandleDialogResponseSchema>;
export type BrowserUploadFileRequest = z.infer<typeof BrowserUploadFileRequestSchema>;
export type BrowserUploadFileResponse = z.infer<typeof BrowserUploadFileResponseSchema>;
export type BrowserTabsRequest = z.infer<typeof BrowserTabsRequestSchema>;
export type BrowserTabsResponse = z.infer<typeof BrowserTabsResponseSchema>;
export type BrowserTabNewRequest = z.infer<typeof BrowserTabNewRequestSchema>;
export type BrowserTabNewResponse = z.infer<typeof BrowserTabNewResponseSchema>;
export type BrowserTabSwitchRequest = z.infer<typeof BrowserTabSwitchRequestSchema>;
export type BrowserTabSwitchResponse = z.infer<typeof BrowserTabSwitchResponseSchema>;
export type BrowserTabCloseRequest = z.infer<typeof BrowserTabCloseRequestSchema>;
export type BrowserTabCloseResponse = z.infer<typeof BrowserTabCloseResponseSchema>;

export type ToolRequestMap = {
  [K in ToolName]: z.infer<(typeof TOOL_SCHEMAS)[K]['request']>;
};

export type ToolResponseMap = {
  [K in ToolName]: z.infer<(typeof TOOL_SCHEMAS)[K]['response']>;
};
