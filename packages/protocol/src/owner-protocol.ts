import { z } from 'zod';
import { AdblockStatsSchema } from './adblock.js';
import { ConsumerPairStatusSchema } from './keeper.js';
import {
  AgentTokenScopeSchema,
  OpenActivityEventSchema,
  PendingAuthSummarySchema,
  PendingDialogSummarySchema,
  SessionIdSchema,
  SessionSummarySchema,
  TabIdSchema,
  TabSummarySchema,
} from './session.js';
import {
  LanTlsPinSchema,
  PendingTlsApprovalSchema,
  TrustedLanCidrsSchema,
} from './tls.js';
import {
  AllowedNavigationUrlSchema,
  ViewportSchema,
} from './tools.js';

export * from './binary-frame.js';

export const OWNER_PROTOCOL_MAJOR = 1;
export const OWNER_PROTOCOL_MINOR = 2;
export const OWNER_PROTOCOL_HEADER = 'x-fish-protocol';
export const OWNER_WS_SUBPROTOCOL = 'fish-owner.v1';
export const AGENT_POINTER_CAPABILITY = 'pointer.v1';

export const OWNER_TOKEN_PREFIX = 'fown_';
export const AGENT_TOKEN_PREFIX = 'ftk_';
export const OWNER_TOKEN_REGEX = /^fown_[0-9a-f]{64}$/;
export const AGENT_TOKEN_REGEX = /^ftk_[0-9a-f]{64}$/;

export const OwnerTokenSchema = z
  .string()
  .regex(OWNER_TOKEN_REGEX, 'Expected Owner bearer token (fown_<64 lowercase hex chars>)');

export type OwnerToken = z.infer<typeof OwnerTokenSchema>;

export const AgentTokenSchema = z
  .string()
  .regex(AGENT_TOKEN_REGEX, 'Expected Agent bearer token (ftk_<64 lowercase hex chars>)');

export type AgentToken = z.infer<typeof AgentTokenSchema>;

/**
 * CDP Input modifier bitmask flags (`Input.dispatchMouseEvent` / `Input.dispatchKeyEvent`).
 */
export const INPUT_MODIFIER_ALT = 1;
export const INPUT_MODIFIER_CTRL = 2;
export const INPUT_MODIFIER_META = 4;
export const INPUT_MODIFIER_SHIFT = 8;

export const OwnerErrorCodeSchema = z.enum([
  'invalid_input',
  'unauthorized',
  'forbidden',
  'not_found',
  'session_not_found',
  'session_closed',
  'keeper_fill_active',
  'human_control_active',
  'takeover_already_held',
  'already_resolved',
  'protocol_version_mismatch',
  'rate_limited',
  'internal_error',
]);

export type OwnerErrorCode = z.infer<typeof OwnerErrorCodeSchema>;

export const OwnerErrorSchema = z.object({
  code: OwnerErrorCodeSchema,
  message: z.string(),
  retryable: z.boolean().default(false),
  details: z.record(z.string(), z.unknown()).optional(),
});

export type OwnerError = z.infer<typeof OwnerErrorSchema>;

export const StreamTierSchema = z.enum(['none', 'thumb', 'watch', 'takeover']);

export type StreamTier = z.infer<typeof StreamTierSchema>;

/**
 * Node metadata snapshot returned by `GET /api/v1/owner/info` and `welcome.nodeInfo`.
 * Wire DTO: intentionally non-strict for forward compatibility.
 */
export const OwnerNodeInfoSchema = z.object({
  nodeId: z.string().min(1).max(64),
  nodeName: z.string().min(1).max(120),
  fishVersion: z.string().min(1).max(64),
  protocolMajor: z.number().int().positive(),
  protocolMinor: z.number().int().nonnegative(),
  capabilities: z.array(z.string()).default([]),
  hostname: z.string().min(1).max(255),
  platform: z.string().min(1).max(64),
  arch: z.string().min(1).max(64),
  keeperStatus: ConsumerPairStatusSchema,
  trustedLanCidrs: TrustedLanCidrsSchema,
  adblock: AdblockStatsSchema,
  uptimeSec: z.number().nonnegative(),
  activeSessions: z.number().int().nonnegative(),
  maxSessions: z.number().int().positive(),
});

export type OwnerNodeInfo = z.infer<typeof OwnerNodeInfoSchema>;

/**
 * `POST /api/v1/owner/sessions` request payload.
 * Owner sessions default to `ownerOnly: true` unless explicitly shared with agents.
 */
export const OwnerSessionCreateRequestSchema = z.object({
  url: AllowedNavigationUrlSchema.optional(),
  label: z.string().min(1).max(120).optional(),
  viewport: ViewportSchema.optional(),
  ownerOnly: z.boolean().default(true),
  shareWithAgents: z.boolean().default(false),
});

export type OwnerSessionCreateRequest = z.infer<typeof OwnerSessionCreateRequestSchema>;

export const OwnerSessionCreateResponseSchema = z.object({
  session: SessionSummarySchema,
});

export type OwnerSessionCreateResponse = z.infer<typeof OwnerSessionCreateResponseSchema>;

export const OwnerSessionListResponseSchema = z.object({
  sessions: z.array(SessionSummarySchema),
});

export type OwnerSessionListResponse = z.infer<typeof OwnerSessionListResponseSchema>;

export const OwnerSessionPauseRequestSchema = z.object({
  reason: z.string().max(500).optional(),
});

export type OwnerSessionPauseRequest = z.infer<typeof OwnerSessionPauseRequestSchema>;

export const OwnerSessionPauseResponseSchema = z.object({
  session: SessionSummarySchema,
});

export type OwnerSessionPauseResponse = z.infer<typeof OwnerSessionPauseResponseSchema>;

export const OwnerSessionResumeResponseSchema = z.object({
  session: SessionSummarySchema,
});

export type OwnerSessionResumeResponse = z.infer<typeof OwnerSessionResumeResponseSchema>;

// --- Owner Plane Multi-Tab & Navigation HTTP Schemas (v1.1) ---

export const OwnerTabListResponseSchema = z.object({
  tabs: z.array(TabSummarySchema),
  activeTabId: TabIdSchema,
  controlEpoch: z.number().int().min(0),
});

export type OwnerTabListResponse = z.infer<typeof OwnerTabListResponseSchema>;

export const OwnerTabCreateRequestSchema = z.object({
  url: AllowedNavigationUrlSchema.default('about:blank'),
  activate: z.boolean().default(true),
});

export type OwnerTabCreateRequest = z.infer<typeof OwnerTabCreateRequestSchema>;
export type OwnerTabCreateRequestInput = z.input<typeof OwnerTabCreateRequestSchema>;

export const OwnerTabCreateResponseSchema = z.object({
  tab: TabSummarySchema,
  tabs: z.array(TabSummarySchema),
  activeTabId: TabIdSchema,
  session: SessionSummarySchema,
});

export type OwnerTabCreateResponse = z.infer<typeof OwnerTabCreateResponseSchema>;

export const OwnerTabActivateResponseSchema = z.object({
  tab: TabSummarySchema,
  tabs: z.array(TabSummarySchema),
  activeTabId: TabIdSchema,
  session: SessionSummarySchema,
});

export type OwnerTabActivateResponse = z.infer<typeof OwnerTabActivateResponseSchema>;

export const OwnerTabCloseResponseSchema = z.object({
  closedTabId: TabIdSchema,
  activeTabId: TabIdSchema,
  tabs: z.array(TabSummarySchema),
  session: SessionSummarySchema,
});

export type OwnerTabCloseResponse = z.infer<typeof OwnerTabCloseResponseSchema>;

export const OwnerNavigateRequestSchema = z
  .object({
    action: z.enum(['back', 'forward', 'reload', 'goto']),
    url: AllowedNavigationUrlSchema.optional(),
  })
  .superRefine((val, ctx) => {
    if (val.action === 'goto' && !val.url) {
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: 'url is required when navigate action is "goto"',
      });
    }
  });

export type OwnerNavigateRequest = z.infer<typeof OwnerNavigateRequestSchema>;

export const OwnerNavigateResponseSchema = z.object({
  session: SessionSummarySchema,
});

export type OwnerNavigateResponse = z.infer<typeof OwnerNavigateResponseSchema>;

export const OwnerTokenKindSchema = z.enum(['agent', 'owner']);

export type OwnerTokenKind = z.infer<typeof OwnerTokenKindSchema>;

export const OwnerTokenInfoSchema = z.object({
  tokenId: z.string().min(1).max(128),
  kind: OwnerTokenKindSchema,
  label: z.string().max(120).optional(),
  scope: AgentTokenScopeSchema.optional(),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime().nullable().default(null),
  lastUsedAt: z.string().datetime().nullable().default(null),
  revoked: z.boolean().default(false),
});

export type OwnerTokenInfo = z.infer<typeof OwnerTokenInfoSchema>;

export const OwnerTokenCreateRequestSchema = z.object({
  kind: OwnerTokenKindSchema,
  label: z.string().min(1).max(120).optional(),
  scope: AgentTokenScopeSchema.optional(),
  ttlSec: z.number().int().min(60).max(365 * 24 * 3600).optional(),
});

export type OwnerTokenCreateRequest = z.infer<typeof OwnerTokenCreateRequestSchema>;

export const OwnerTokenCreateResponseSchema = z.object({
  token: z
    .string()
    .refine(
      (val) => OWNER_TOKEN_REGEX.test(val) || AGENT_TOKEN_REGEX.test(val),
      'Token must match fown_<64-hex> or ftk_<64-hex>',
    ),
  info: OwnerTokenInfoSchema,
});

export type OwnerTokenCreateResponse = z.infer<typeof OwnerTokenCreateResponseSchema>;

// --- Remote Interactive Input Schemas ---

export const RemoteMouseActionSchema = z.enum([
  'mousePressed',
  'mouseReleased',
  'mouseMoved',
  'mouseWheel',
]);

export type RemoteMouseAction = z.infer<typeof RemoteMouseActionSchema>;

export const RemoteMouseButtonSchema = z.enum([
  'none',
  'left',
  'middle',
  'right',
  'back',
  'forward',
]);

export type RemoteMouseButton = z.infer<typeof RemoteMouseButtonSchema>;

export const RemoteKeyActionSchema = z.enum(['keyDown', 'keyUp']);

export type RemoteKeyAction = z.infer<typeof RemoteKeyActionSchema>;

export const RemoteNavigateActionSchema = z.enum(['back', 'forward', 'reload', 'goto']);

export type RemoteNavigateAction = z.infer<typeof RemoteNavigateActionSchema>;

const InputModifiersSchema = z.number().int().min(0).max(15).default(0);

export const RemoteMouseEventSchema = z.object({
  kind: z.literal('mouse'),
  action: RemoteMouseActionSchema,
  x: z.number().finite(),
  y: z.number().finite(),
  button: RemoteMouseButtonSchema.optional(),
  buttons: z.number().int().min(0).max(63).optional(),
  clickCount: z.number().int().min(0).max(4).optional(),
  deltaX: z.number().finite().optional(),
  deltaY: z.number().finite().optional(),
  modifiers: InputModifiersSchema,
});

export type RemoteMouseEvent = z.infer<typeof RemoteMouseEventSchema>;

export const RemoteKeyEventSchema = z.object({
  kind: z.literal('key'),
  action: RemoteKeyActionSchema,
  key: z.string().min(1).max(64),
  code: z.string().max(64),
  text: z.string().max(32).optional(),
  windowsVirtualKeyCode: z.number().int().min(0).max(255).optional(),
  location: z.number().int().min(0).max(3).optional(),
  isKeypad: z.boolean().optional(),
  autoRepeat: z.boolean().optional(),
  modifiers: InputModifiersSchema,
});

export type RemoteKeyEvent = z.infer<typeof RemoteKeyEventSchema>;

export const RemoteInsertTextEventSchema = z.object({
  kind: z.literal('insertText'),
  text: z.string().min(1).max(100_000),
});

export type RemoteInsertTextEvent = z.infer<typeof RemoteInsertTextEventSchema>;

const RemoteNavigateEventObjectSchema = z.object({
  kind: z.literal('navigate'),
  action: RemoteNavigateActionSchema,
  url: AllowedNavigationUrlSchema.optional(),
});

export const RemoteNavigateEventSchema = RemoteNavigateEventObjectSchema.superRefine((val, ctx) => {
  if (val.action === 'goto' && !val.url) {
    ctx.addIssue({
      code: 'custom',
      path: ['url'],
      message: 'url is required when navigate action is "goto"',
    });
  }
});

export type RemoteNavigateEvent = z.infer<typeof RemoteNavigateEventSchema>;

export const RemoteViewportEventSchema = z.object({
  kind: z.literal('viewport'),
  width: z.number().int().min(320).max(3840),
  height: z.number().int().min(240).max(2160),
  deviceScaleFactor: z.number().min(0.5).max(4).optional(),
});

export type RemoteViewportEvent = z.infer<typeof RemoteViewportEventSchema>;

export const RemoteSelectChooseEventSchema = z.object({
  kind: z.literal('selectChoose'),
  values: z.array(z.string()).max(200),
});

export type RemoteSelectChooseEvent = z.infer<typeof RemoteSelectChooseEventSchema>;

export const RemoteInputEventSchema = z
  .discriminatedUnion('kind', [
    RemoteMouseEventSchema,
    RemoteKeyEventSchema,
    RemoteInsertTextEventSchema,
    RemoteNavigateEventObjectSchema,
    RemoteViewportEventSchema,
    RemoteSelectChooseEventSchema,
  ])
  .superRefine((val, ctx) => {
    if (val.kind === 'navigate' && val.action === 'goto' && !val.url) {
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: 'url is required when navigate action is "goto"',
      });
    }
  });

export type RemoteInputEvent = z.infer<typeof RemoteInputEventSchema>;

// --- Takeover Overlay, Lease & Node Metrics Payloads ---

export const SelectOptionSchema = z.object({
  value: z.string(),
  label: z.string(),
  disabled: z.boolean().default(false),
  selected: z.boolean().default(false),
  group: z.string().optional(),
});

export type SelectOption = z.infer<typeof SelectOptionSchema>;

export const SelectRectSchema = z.object({
  x: z.number().finite(),
  y: z.number().finite(),
  width: z.number().finite().nonnegative(),
  height: z.number().finite().nonnegative(),
});

export type SelectRect = z.infer<typeof SelectRectSchema>;

export const TakeoverSelectOpenedPayloadSchema = z.object({
  sessionId: SessionIdSchema,
  rect: SelectRectSchema,
  options: z.array(SelectOptionSchema),
  selectedValues: z.array(z.string()),
  multiple: z.boolean().default(false),
});

export type TakeoverSelectOpenedPayload = z.infer<typeof TakeoverSelectOpenedPayloadSchema>;

export const TakeoverFileChooserOpenedPayloadSchema = z.object({
  sessionId: SessionIdSchema,
  mode: z.enum(['selectSingle', 'selectMultiple']).default('selectSingle'),
  frameId: z.string().optional(),
  backendNodeId: z.number().int().optional(),
});

export type TakeoverFileChooserOpenedPayload = z.infer<
  typeof TakeoverFileChooserOpenedPayloadSchema
>;

export const TakeoverStatusSchema = z.enum(['idle', 'acquiring', 'active', 'grace_disconnected']);

export type TakeoverStatus = z.infer<typeof TakeoverStatusSchema>;

export const TakeoverStatePayloadSchema = z.object({
  sessionId: SessionIdSchema,
  status: TakeoverStatusSchema,
  holderClientId: z.string().nullable().default(null),
  holderClientName: z.string().nullable().default(null),
  leaseId: z.string().nullable().default(null),
  controlEpoch: z.number().int().nonnegative(),
  leaseExpiresAt: z.string().datetime().nullable().default(null),
  graceExpiresAt: z.string().datetime().nullable().default(null),
});

export type TakeoverStatePayload = z.infer<typeof TakeoverStatePayloadSchema>;

export const TakeoverRevokedReasonSchema = z.enum([
  'forced_transfer',
  'lease_expired',
  'session_closed',
  'grace_expired',
  'admin_revoked',
]);

export type TakeoverRevokedReason = z.infer<typeof TakeoverRevokedReasonSchema>;

export const TakeoverRevokedPayloadSchema = z.object({
  sessionId: SessionIdSchema,
  leaseId: z.string().min(1),
  reason: TakeoverRevokedReasonSchema,
  newHolderClientId: z.string().nullable().optional(),
});

export type TakeoverRevokedPayload = z.infer<typeof TakeoverRevokedPayloadSchema>;

export const TakeoverCursorPayloadSchema = z.object({
  sessionId: SessionIdSchema,
  cursor: z.string().min(1).max(64),
});

export type TakeoverCursorPayload = z.infer<typeof TakeoverCursorPayloadSchema>;

// --- Live Agent Pointer & Click Telemetry (pointer.v1 / Owner Protocol v1.2) ---

export const AgentPointerActionSchema = z.enum([
  'move',
  'click',
  'dblclick',
  'hover',
  'fill',
  'fill_secret',
  'type',
  'select',
  'scroll',
]);

export type AgentPointerAction = z.infer<typeof AgentPointerActionSchema>;

export const AgentPointerBoxSchema = z.object({
  x: z.number().finite().min(0),
  y: z.number().finite().min(0),
  width: z.number().finite().positive(),
  height: z.number().finite().positive(),
});

export type AgentPointerBox = z.infer<typeof AgentPointerBoxSchema>;

const AgentPointerPayloadObjectSchema = z.object({
  sessionId: SessionIdSchema,
  tabId: TabIdSchema,
  x: z.number().finite().min(0),
  y: z.number().finite().min(0),
  viewportWidth: z.number().finite().positive(),
  viewportHeight: z.number().finite().positive(),
  action: AgentPointerActionSchema,
  box: AgentPointerBoxSchema.optional(),
  ts: z.number().finite().nonnegative(),
});

const POINTER_BOUNDS_EPSILON = 1e-6;

function validateAgentPointerBounds(
  val: z.infer<typeof AgentPointerPayloadObjectSchema>,
  ctx: z.RefinementCtx,
): void {
  if (val.x > val.viewportWidth + POINTER_BOUNDS_EPSILON) {
    ctx.addIssue({
      code: 'custom',
      path: ['x'],
      message: 'x must be within [0, viewportWidth]',
    });
  }
  if (val.y > val.viewportHeight + POINTER_BOUNDS_EPSILON) {
    ctx.addIssue({
      code: 'custom',
      path: ['y'],
      message: 'y must be within [0, viewportHeight]',
    });
  }
  if (val.box) {
    if (val.box.x + val.box.width > val.viewportWidth + POINTER_BOUNDS_EPSILON) {
      ctx.addIssue({
        code: 'custom',
        path: ['box', 'width'],
        message: 'box.x + box.width must be within viewportWidth',
      });
    }
    if (val.box.y + val.box.height > val.viewportHeight + POINTER_BOUNDS_EPSILON) {
      ctx.addIssue({
        code: 'custom',
        path: ['box', 'height'],
        message: 'box.y + box.height must be within viewportHeight',
      });
    }
  }
}

/**
 * Scrubbed, strictly non-secret live agent cursor & click telemetry payload (`pointer.v1`).
 *
 * Security invariant: MUST NEVER include typed text, form values, `secretRef`, element values,
 * key names, or sensitive labels — strictly coordinates, viewport dimensions, optional clipped
 * bounding box, `sessionId`, `tabId`, `action` enum, and epoch timestamp.
 */
export const AgentPointerPayloadSchema = AgentPointerPayloadObjectSchema.superRefine(
  validateAgentPointerBounds,
);

export type AgentPointerPayload = z.infer<typeof AgentPointerPayloadSchema>;

export interface NormalizeAgentPointerInput {
  readonly sessionId: string;
  readonly tabId: string;
  readonly action: AgentPointerAction;
  readonly x: number;
  readonly y: number;
  readonly viewportWidth: number;
  readonly viewportHeight: number;
  readonly box?: {
    readonly x: number;
    readonly y: number;
    readonly width: number;
    readonly height: number;
  } | null;
  readonly ts?: number;
}

function roundPointerCoord(value: number): number {
  const rounded = Math.round(value * 100) / 100;
  return rounded === 0 ? 0 : rounded;
}

function clampFinite(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

/**
 * Normalizes and clamps raw CSS viewport coordinates and an optional element bounding box
 * into a schema-validated, strictly allowlisted `AgentPointerPayload`.
 *
 * Returns `null` if coordinates, viewport dimensions, `sessionId`, or `tabId` are invalid.
 */
export function normalizeAgentPointer(
  input: NormalizeAgentPointerInput,
): AgentPointerPayload | null {
  const { viewportWidth, viewportHeight } = input;
  if (
    !Number.isFinite(viewportWidth) ||
    viewportWidth <= 0 ||
    !Number.isFinite(viewportHeight) ||
    viewportHeight <= 0
  ) {
    return null;
  }
  if (!Number.isFinite(input.x) || !Number.isFinite(input.y)) {
    return null;
  }

  const ts = input.ts ?? Date.now();
  if (!Number.isFinite(ts) || ts < 0) {
    return null;
  }

  const vw = viewportWidth;
  const vh = viewportHeight;
  const x = clampFinite(roundPointerCoord(clampFinite(input.x, 0, vw)), 0, vw);
  const y = clampFinite(roundPointerCoord(clampFinite(input.y, 0, vh)), 0, vh);

  let normalizedBox: AgentPointerBox | undefined;
  const rawBox = input.box;
  if (
    rawBox &&
    Number.isFinite(rawBox.x) &&
    Number.isFinite(rawBox.y) &&
    Number.isFinite(rawBox.width) &&
    Number.isFinite(rawBox.height) &&
    rawBox.width >= 0 &&
    rawBox.height >= 0
  ) {
    const bx1 = clampFinite(roundPointerCoord(clampFinite(rawBox.x, 0, vw)), 0, vw);
    const by1 = clampFinite(roundPointerCoord(clampFinite(rawBox.y, 0, vh)), 0, vh);
    const bx2 = clampFinite(
      roundPointerCoord(clampFinite(rawBox.x + rawBox.width, 0, vw)),
      0,
      vw,
    );
    const by2 = clampFinite(
      roundPointerCoord(clampFinite(rawBox.y + rawBox.height, 0, vh)),
      0,
      vh,
    );
    const maxBw = Math.max(0, Math.floor((vw - bx1 + 1e-9) * 100) / 100);
    const maxBh = Math.max(0, Math.floor((vh - by1 + 1e-9) * 100) / 100);
    const bw = Math.min(roundPointerCoord(bx2 - bx1), maxBw);
    const bh = Math.min(roundPointerCoord(by2 - by1), maxBh);
    if (bw > 0 && bh > 0) {
      normalizedBox = { x: bx1, y: by1, width: bw, height: bh };
    }
  }

  // Strictly allowlisted literal — zero DOM text, values, labels, or secretRef fields can enter.
  const candidate = {
    sessionId: input.sessionId,
    tabId: input.tabId,
    x,
    y,
    viewportWidth: vw,
    viewportHeight: vh,
    action: input.action,
    ...(normalizedBox ? { box: normalizedBox } : {}),
    ts,
  };

  const parsed = AgentPointerPayloadSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export const NodeMetricsPayloadSchema = z.object({
  nodeId: z.string().min(1).max(64),
  timestamp: z.string().datetime(),
  cpuPercent: z.number().min(0).optional(),
  rssBytes: z.number().int().nonnegative(),
  activeSessions: z.number().int().nonnegative(),
  connectedOwners: z.number().int().nonnegative(),
  adblockTotalBlocked: z.number().int().nonnegative().optional(),
  uptimeSec: z.number().nonnegative(),
});

export type NodeMetricsPayload = z.infer<typeof NodeMetricsPayloadSchema>;

// --- Owner WebSocket Client -> Server Messages ---

const LeaseIdSchema = z.string().min(1).max(128);
const ControlEpochSchema = z.number().int().nonnegative();

const WsClientHelloSchema = z.object({
  type: z.literal('hello'),
  clientId: z.string().min(1).max(128),
  clientName: z.string().min(1).max(120),
  clientVersion: z.string().min(1).max(64),
  protocolMajor: z.number().int().positive(),
  protocolMinor: z.number().int().nonnegative(),
  capabilities: z.array(z.string()).optional(),
});

const WsClientPingSchema = z.object({
  type: z.literal('ping'),
  ts: z.number().finite().optional(),
});

const WsClientStreamSubscribeSchema = z.object({
  type: z.literal('stream.subscribe'),
  subscriptions: z.record(SessionIdSchema, StreamTierSchema),
});

const WsClientStreamAckSchema = z.object({
  type: z.literal('stream.ack'),
  sessionId: SessionIdSchema,
  seq: z.number().int().positive(),
});

const WsClientTakeoverAcquireSchema = z.object({
  type: z.literal('takeover.acquire'),
  sessionId: SessionIdSchema,
  takeoverId: z.string().min(16).max(128),
  force: z.boolean().optional(),
});

const WsClientTakeoverHeartbeatSchema = z.object({
  type: z.literal('takeover.heartbeat'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
});

const WsClientTakeoverReleaseSchema = z.object({
  type: z.literal('takeover.release'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  humanNote: z.string().max(1000).optional(),
  keepViewport: z.boolean().optional(),
  pause: z.boolean().optional(),
});

const WsClientTakeoverSelectChooseSchema = z.object({
  type: z.literal('takeover.select_choose'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  values: z.array(z.string()).max(200),
});

const WsClientInputMouseSchema = z.object({
  type: z.literal('input.mouse'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  action: RemoteMouseActionSchema,
  x: z.number().finite(),
  y: z.number().finite(),
  button: RemoteMouseButtonSchema.optional(),
  buttons: z.number().int().min(0).max(63).optional(),
  clickCount: z.number().int().min(0).max(4).optional(),
  deltaX: z.number().finite().optional(),
  deltaY: z.number().finite().optional(),
  modifiers: InputModifiersSchema,
});

const WsClientInputKeySchema = z.object({
  type: z.literal('input.key'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  action: RemoteKeyActionSchema,
  key: z.string().min(1).max(64),
  code: z.string().max(64),
  text: z.string().max(32).optional(),
  windowsVirtualKeyCode: z.number().int().min(0).max(255).optional(),
  location: z.number().int().min(0).max(3).optional(),
  isKeypad: z.boolean().optional(),
  autoRepeat: z.boolean().optional(),
  modifiers: InputModifiersSchema,
});

const WsClientInputInsertTextSchema = z.object({
  type: z.literal('input.insertText'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  text: z.string().min(1).max(100_000),
});

const WsClientInputNavigateSchema = z.object({
  type: z.literal('input.navigate'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  action: RemoteNavigateActionSchema,
  url: AllowedNavigationUrlSchema.optional(),
});

const WsClientInputViewportSchema = z.object({
  type: z.literal('input.viewport'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  width: z.number().int().min(320).max(3840),
  height: z.number().int().min(240).max(2160),
  deviceScaleFactor: z.number().min(0.5).max(4).optional(),
});

const WsClientDialogHandleSchema = z.object({
  type: z.literal('dialog.handle'),
  sessionId: SessionIdSchema,
  accept: z.boolean(),
  promptText: z.string().max(4096).optional(),
});

const WsClientAuth401RespondSchema = z.object({
  type: z.literal('auth401.respond'),
  sessionId: SessionIdSchema,
  username: z.string().max(1024),
  password: z.string().max(4096),
});

const WsClientAuth401CancelSchema = z.object({
  type: z.literal('auth401.cancel'),
  sessionId: SessionIdSchema,
});

export const WsClientTabNewSchema = z.object({
  type: z.literal('tab.new'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  url: AllowedNavigationUrlSchema.optional(),
  activate: z.boolean().optional(),
});

export type WsClientTabNew = z.infer<typeof WsClientTabNewSchema>;

export const WsClientTabSwitchSchema = z.object({
  type: z.literal('tab.switch'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  tabId: TabIdSchema,
});

export type WsClientTabSwitch = z.infer<typeof WsClientTabSwitchSchema>;

export const WsClientTabCloseSchema = z.object({
  type: z.literal('tab.close'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  tabId: TabIdSchema,
});

export type WsClientTabClose = z.infer<typeof WsClientTabCloseSchema>;

export const OwnerWsClientMessageSchema = z
  .discriminatedUnion('type', [
    WsClientHelloSchema,
    WsClientPingSchema,
    WsClientStreamSubscribeSchema,
    WsClientStreamAckSchema,
    WsClientTakeoverAcquireSchema,
    WsClientTakeoverHeartbeatSchema,
    WsClientTakeoverReleaseSchema,
    WsClientTakeoverSelectChooseSchema,
    WsClientInputMouseSchema,
    WsClientInputKeySchema,
    WsClientInputInsertTextSchema,
    WsClientInputNavigateSchema,
    WsClientInputViewportSchema,
    WsClientDialogHandleSchema,
    WsClientAuth401RespondSchema,
    WsClientAuth401CancelSchema,
    WsClientTabNewSchema,
    WsClientTabSwitchSchema,
    WsClientTabCloseSchema,
  ])
  .superRefine((msg, ctx) => {
    if (msg.type === 'input.navigate' && msg.action === 'goto' && !msg.url) {
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: 'url is required when input.navigate action is "goto"',
      });
    }
  });

export type OwnerWsClientMessage = z.infer<typeof OwnerWsClientMessageSchema>;

// --- Owner WebSocket Server -> Client Messages ---

const WsServerWelcomeSchema = z.object({
  type: z.literal('welcome'),
  protocolMajor: z.number().int().positive(),
  protocolMinor: z.number().int().nonnegative(),
  capabilities: z.array(z.string()).default([]),
  nodeInfo: OwnerNodeInfoSchema,
  sessions: z.array(SessionSummarySchema),
  pendingTls: z.array(PendingTlsApprovalSchema),
  tlsPins: z.array(LanTlsPinSchema),
  recentActivity: z.array(OpenActivityEventSchema),
});

const WsServerPongSchema = z.object({
  type: z.literal('pong'),
  ts: z.number().finite().optional(),
  serverTs: z.number().finite(),
});

const WsServerErrorSchema = z.object({
  type: z.literal('error'),
  code: OwnerErrorCodeSchema,
  message: z.string(),
  retryable: z.boolean().default(false),
  requestType: z.string().optional(),
  sessionId: SessionIdSchema.optional(),
  details: z.record(z.string(), z.unknown()).optional(),
});

const WsServerTakeoverAcquiredSchema = z.object({
  type: z.literal('takeover.acquired'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
  leaseExpiresAt: z.string().datetime(),
  viewport: ViewportSchema,
});

const WsServerTakeoverReleasedSchema = z.object({
  type: z.literal('takeover.released'),
  sessionId: SessionIdSchema,
  leaseId: LeaseIdSchema,
  controlEpoch: ControlEpochSchema,
});

const WsServerSessionsSnapshotSchema = z.object({
  type: z.literal('sessions.snapshot'),
  sessions: z.array(SessionSummarySchema),
});

const WsServerSessionUpdatedSchema = z.object({
  type: z.literal('session.updated'),
  session: SessionSummarySchema,
});

const WsServerSessionClosedSchema = z.object({
  type: z.literal('session.closed'),
  sessionId: SessionIdSchema,
  reason: z.string().optional(),
});

const WsServerPrivacyMaskSchema = z.object({
  type: z.literal('privacy.mask'),
  sessionId: SessionIdSchema,
  active: z.boolean(),
  reason: z.string().optional(),
});

const WsServerTlsPendingSchema = z.object({
  type: z.literal('tls.pending'),
  approval: PendingTlsApprovalSchema,
});

const WsServerTlsResolvedSchema = z.object({
  type: z.literal('tls.resolved'),
  approvalId: z.string().min(1),
  sessionId: SessionIdSchema,
  approved: z.boolean(),
  pin: LanTlsPinSchema.nullable().optional(),
});

const WsServerDialogOpenedSchema = z.object({
  type: z.literal('dialog.opened'),
  sessionId: SessionIdSchema,
  dialog: PendingDialogSummarySchema,
});

const WsServerDialogClosedSchema = z.object({
  type: z.literal('dialog.closed'),
  sessionId: SessionIdSchema,
  accepted: z.boolean().optional(),
});

const WsServerAuth401PendingSchema = z.object({
  type: z.literal('auth401.pending'),
  sessionId: SessionIdSchema,
  auth: PendingAuthSummarySchema,
});

const WsServerAuth401ResolvedSchema = z.object({
  type: z.literal('auth401.resolved'),
  sessionId: SessionIdSchema,
  cancelled: z.boolean(),
});

const WsServerActivityEventSchema = z.object({
  type: z.literal('activity.event'),
  event: OpenActivityEventSchema,
});

const WsServerTakeoverStateSchema = TakeoverStatePayloadSchema.extend({
  type: z.literal('takeover.state'),
});

const WsServerTakeoverRevokedSchema = TakeoverRevokedPayloadSchema.extend({
  type: z.literal('takeover.revoked'),
});

const WsServerTakeoverCursorSchema = TakeoverCursorPayloadSchema.extend({
  type: z.literal('takeover.cursor'),
});

const WsServerTakeoverSelectOpenedSchema = TakeoverSelectOpenedPayloadSchema.extend({
  type: z.literal('takeover.select_opened'),
});

const WsServerTakeoverFileChooserOpenedSchema = TakeoverFileChooserOpenedPayloadSchema.extend({
  type: z.literal('takeover.file_chooser_opened'),
});

const WsServerNodeMetricsSchema = NodeMetricsPayloadSchema.extend({
  type: z.literal('node.metrics'),
});

const WsServerAgentPointerObjectSchema = AgentPointerPayloadObjectSchema.extend({
  type: z.literal('agent.pointer'),
});

export const WsServerAgentPointerSchema = WsServerAgentPointerObjectSchema.superRefine(
  validateAgentPointerBounds,
);

export type WsServerAgentPointer = z.infer<typeof WsServerAgentPointerSchema>;

export const OwnerWsServerMessageSchema = z
  .discriminatedUnion('type', [
    WsServerWelcomeSchema,
    WsServerPongSchema,
    WsServerErrorSchema,
    WsServerTakeoverAcquiredSchema,
    WsServerTakeoverReleasedSchema,
    WsServerSessionsSnapshotSchema,
    WsServerSessionUpdatedSchema,
    WsServerSessionClosedSchema,
    WsServerPrivacyMaskSchema,
    WsServerTlsPendingSchema,
    WsServerTlsResolvedSchema,
    WsServerDialogOpenedSchema,
    WsServerDialogClosedSchema,
    WsServerAuth401PendingSchema,
    WsServerAuth401ResolvedSchema,
    WsServerActivityEventSchema,
    WsServerTakeoverStateSchema,
    WsServerTakeoverRevokedSchema,
    WsServerTakeoverCursorSchema,
    WsServerTakeoverSelectOpenedSchema,
    WsServerTakeoverFileChooserOpenedSchema,
    WsServerNodeMetricsSchema,
    WsServerAgentPointerObjectSchema,
  ])
  .superRefine((msg, ctx) => {
    if (msg.type === 'agent.pointer') {
      validateAgentPointerBounds(msg, ctx);
    }
  });

export type OwnerWsServerMessage = z.infer<typeof OwnerWsServerMessageSchema>;

export const KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES: ReadonlySet<string> = new Set<string>([
  'welcome',
  'pong',
  'error',
  'takeover.acquired',
  'takeover.released',
  'sessions.snapshot',
  'session.updated',
  'session.closed',
  'privacy.mask',
  'tls.pending',
  'tls.resolved',
  'dialog.opened',
  'dialog.closed',
  'auth401.pending',
  'auth401.resolved',
  'activity.event',
  'takeover.state',
  'takeover.revoked',
  'takeover.cursor',
  'takeover.select_opened',
  'takeover.file_chooser_opened',
  'node.metrics',
  'agent.pointer',
]);

export type ParsedOwnerWsServerMessage =
  | { readonly known: true; readonly message: OwnerWsServerMessage }
  | { readonly known: false; readonly type: string; readonly raw: Record<string, unknown> };

const WsEnvelopeBaseSchema = z.object({
  type: z.string().min(1),
});

/**
 * Forward-compatible parser for Owner WebSocket server messages.
 *
 * - If `raw.type` is a known v1 message type, validates strictly against `OwnerWsServerMessageSchema`
 *   (stripping unknown extra fields for minor-version forward compatibility) and returns
 *   `{ known: true, message }`.
 * - If `raw.type` is an unknown future message type string, returns `{ known: false, type, raw }`
 *   so consumers can log and ignore it without throwing or disconnecting.
 * - Throws `ZodError` only if `raw` is not an object with a non-empty string `type`, or if a known
 *   message type fails schema validation.
 */
export function parseOwnerWsServerMessage(raw: unknown): ParsedOwnerWsServerMessage {
  const envelope = WsEnvelopeBaseSchema.parse(raw);
  if (!KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES.has(envelope.type)) {
    return {
      known: false,
      type: envelope.type,
      raw: raw as Record<string, unknown>,
    };
  }
  return {
    known: true,
    message: OwnerWsServerMessageSchema.parse(raw),
  };
}

export type SafeParsedOwnerWsServerMessage =
  | { readonly ok: true; readonly known: true; readonly message: OwnerWsServerMessage }
  | {
      readonly ok: true;
      readonly known: false;
      readonly type: string;
      readonly raw: Record<string, unknown>;
    }
  | { readonly ok: false; readonly error: z.ZodError };

/**
 * Non-throwing counterpart to `parseOwnerWsServerMessage`.
 */
export function safeParseOwnerWsServerMessage(raw: unknown): SafeParsedOwnerWsServerMessage {
  const envelope = WsEnvelopeBaseSchema.safeParse(raw);
  if (!envelope.success) {
    return { ok: false, error: envelope.error };
  }
  if (!KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES.has(envelope.data.type)) {
    return {
      ok: true,
      known: false,
      type: envelope.data.type,
      raw: raw as Record<string, unknown>,
    };
  }
  const parsed = OwnerWsServerMessageSchema.safeParse(raw);
  if (!parsed.success) {
    return { ok: false, error: parsed.error };
  }
  return { ok: true, known: true, message: parsed.data };
}
