import { z } from 'zod';

/**
 * Safe session identifier used in IPC, URLs, binary frame headers, and per-session quarantine directories.
 */
export const SESSION_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

export const SessionIdSchema = z
  .string()
  .regex(SESSION_ID_REGEX, 'Session ID must be 1..128 alphanumeric, underscore, or hyphen characters');

export type SessionId = z.infer<typeof SessionIdSchema>;

/**
 * Lifecycle & human-coordination state machine for an agent browser session.
 */
export const SessionStateSchema = z.enum([
  'idle',
  'working',
  'keeper_fill',
  'needs_human',
  'human_control',
  'paused',
  'closed',
]);

export type SessionState = z.infer<typeof SessionStateSchema>;

/**
 * Structured reasons why a session enters the `needs_human` state.
 */
export const NeedsHumanReasonSchema = z.enum([
  'tls_pin',
  'captcha',
  'mfa',
  'payment',
  'agent_request',
  'auth_401',
]);

export type NeedsHumanReason = z.infer<typeof NeedsHumanReasonSchema>;

/**
 * JavaScript modal dialog types surfaced via CDP and owner push events.
 */
export const DialogTypeSchema = z.enum(['alert', 'confirm', 'prompt', 'beforeunload']);

export type DialogType = z.infer<typeof DialogTypeSchema>;

/**
 * Scrubbed summary of an active JavaScript dialog awaiting handling.
 */
export const PendingDialogSummarySchema = z.object({
  type: DialogTypeSchema,
  message: z.string(),
  defaultPrompt: z.string().optional(),
});

export type PendingDialogSummary = z.infer<typeof PendingDialogSummarySchema>;

/**
 * Scrubbed summary of a pending HTTP 401/407 authentication challenge (never includes credentials).
 */
export const PendingAuthSummarySchema = z.object({
  host: z.string(),
  port: z.number().int(),
  realm: z.string(),
  scheme: z.string(),
  url: z.string(),
});

export type PendingAuthSummary = z.infer<typeof PendingAuthSummarySchema>;

/**
 * Public metadata describing a managed browser session tile.
 * Wire DTO: intentionally non-strict to support forward-compatible minor additions.
 */
export const SessionSummarySchema = z.object({
  sessionId: SessionIdSchema,
  title: z.string(),
  url: z.string(),
  origin: z.string().nullable(),
  state: SessionStateSchema,
  needsHumanReason: NeedsHumanReasonSchema.nullable().default(null),
  needsHumanMessage: z.string().nullable().default(null),
  secretTainted: z.boolean(),
  controlEpoch: z.number().int().nonnegative(),
  ariaEpoch: z.number().int().nonnegative(),
  parentSessionId: SessionIdSchema.nullable().default(null),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  label: z.string().max(120).optional(),
  adblockBlockedCount: z.number().int().nonnegative().optional(),
  pauseReason: z.string().nullable().optional(),
  ownerOnly: z.boolean().optional(),
  pendingDialog: PendingDialogSummarySchema.nullable().optional(),
  pendingAuth: PendingAuthSummarySchema.nullable().optional(),
});

export type SessionSummary = z.infer<typeof SessionSummarySchema>;

/**
 * Event categories streamed to Owner Plane subscribers and ActivityDrawer views.
 */
export const ActivityEventKindSchema = z.enum([
  'session_opened',
  'session_closed',
  'navigation',
  'tool_call',
  'tool_result',
  'tool_error',
  'keeper_fill',
  'tls_pin_requested',
  'tls_pin_resolved',
  'lan_trusted_cidr',
  'needs_human',
  'human_takeover',
  'human_handback',
  'dialog',
  'download',
  'security_block',
  'popup_opened',
  'adblock_blocked',
  'session_paused',
  'session_resumed',
]);

export type ActivityEventKind = z.infer<typeof ActivityEventKindSchema>;

/**
 * Forward-compatible activity event kind schema for consumers parsing newer minor server versions.
 */
export const OpenActivityEventKindSchema = z.union([ActivityEventKindSchema, z.string()]);

export type OpenActivityEventKind = z.infer<typeof OpenActivityEventKindSchema>;

/**
 * Single scrubbed audit/activity event associated with a session.
 * All free-form text fields MUST be passed through `RedactorGuard.scrubText` before emission.
 */
export const ActivityEventSchema = z.object({
  id: z.string().min(1),
  sessionId: SessionIdSchema,
  timestamp: z.string().datetime(),
  kind: ActivityEventKindSchema,
  summary: z.string(),
  toolName: z.string().optional(),
  controlEpoch: z.number().int().nonnegative().optional(),
  ok: z.boolean().optional(),
  details: z.record(z.string(), z.unknown()).optional(),
});

export type ActivityEvent = z.infer<typeof ActivityEventSchema>;

/**
 * Forward-compatible activity event DTO accepting future `kind` strings on the consumer side.
 */
export const OpenActivityEventSchema = ActivityEventSchema.extend({
  kind: OpenActivityEventKindSchema,
});

export type OpenActivityEvent = z.infer<typeof OpenActivityEventSchema>;

/**
 * Per-agent bearer token capability scope for the Agent Plane.
 * All elevated capabilities default to `false` (fail-closed).
 */
export const AgentTokenScopeSchema = z.object({
  allowKeeperFill: z.boolean().default(false),
  allowLanTargets: z.boolean().default(false),
  allowFileUpload: z.boolean().default(false),
});

export type AgentTokenScope = z.infer<typeof AgentTokenScopeSchema>;
