import {
  PROTOCOL_VERSION,
  TOOL_SCHEMAS,
  ToolErrorCodeSchema,
  ToolErrorSchema,
  ToolNameSchema,
  type AgentTokenScope,
  type BrowserListResponse,
  type BrowserOpenResponse,
  type BrowserScreenshotResponse,
  type SessionId,
  type SessionSummary,
  type ToolError,
  type ToolErrorCode,
  type ToolName,
  type ToolRequestMap,
  type ToolResponseMap,
} from '@fish/protocol';
import type { z } from 'zod';
import {
  isLanOrLocalTargetUrl,
  type AgentTokenStore,
  type AuthenticatedAgent,
} from './auth.js';

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  '2025-03-26',
  '2024-11-05',
] as const;

export const DEFAULT_MCP_PROTOCOL_VERSION = SUPPORTED_MCP_PROTOCOL_VERSIONS[0];

export interface ToolExecutionContext {
  agentId: string;
  tokenId: string;
  scopes: AgentTokenScope;
  isRemoteLan: boolean;
  isAdmin: boolean;
}

/**
 * Clean backend contract implemented by `@fish/runtime` (or test mocks) and plugged
 * into `@fish/control-plane`'s Agent Plane.
 */
export interface ControlPlaneBackend {
  invokeTool<K extends ToolName>(
    toolName: K,
    input: ToolRequestMap[K],
    ctx: ToolExecutionContext,
  ): Promise<ToolResponseMap[K]>;
  listSessions?(ctx: ToolExecutionContext, includeClosed?: boolean): Promise<SessionSummary[]>;
  /**
   * Optional fast check used to prevent agent tokens (including admin agents) from ever accessing
   * `ownerOnly: true` sessions before dispatching tool invocations.
   */
  isOwnerOnlySession?(sessionId: SessionId): boolean | Promise<boolean>;
  /**
   * Optional session summary lookup used for `ownerOnly` and parent-session ownership checks.
   */
  getSessionSummary?(sessionId: SessionId): SessionSummary | null | Promise<SessionSummary | null>;
}

/**
 * Structured tool error that carries both a protocol `ToolErrorCode` and HTTP status mapping.
 */
export class ControlPlaneToolError extends Error {
  public readonly code: ToolErrorCode;
  public readonly httpStatus: number;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  public constructor(
    code: ToolErrorCode,
    message: string,
    options?: {
      httpStatus?: number;
      retryable?: boolean;
      details?: Record<string, unknown>;
    },
  ) {
    super(message);
    this.name = 'ControlPlaneToolError';
    this.code = code;
    this.httpStatus = options?.httpStatus ?? defaultHttpStatusForToolError(code);
    this.retryable = options?.retryable ?? defaultRetryableForToolError(code);
    this.details = options?.details;
  }

  public toToolError(): ToolError {
    return {
      code: this.code,
      message: this.message,
      retryable: this.retryable,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

export function defaultRetryableForToolError(code: ToolErrorCode): boolean {
  switch (code) {
    case 'session_paused':
    case 'human_control_active':
    case 'keeper_fill_active':
    case 'stale_ref':
    case 'timeout':
      return true;
    default:
      return false;
  }
}

export function defaultHttpStatusForToolError(code: ToolErrorCode): number {
  switch (code) {
    case 'invalid_input':
      return 400;
    case 'scope_denied':
    case 'secret_tainted_blocked':
    case 'navigation_blocked':
    case 'adblock_malware_blocked':
      return 403;
    case 'session_not_found':
    case 'element_not_found':
      return 404;
    case 'session_closed':
    case 'session_paused':
    case 'keeper_fill_active':
    case 'stale_ref':
    case 'human_control_active':
    case 'needs_human':
      return 409;
    case 'tls_untrusted':
    case 'keeper_error':
      return 502;
    case 'timeout':
      return 504;
    case 'internal_error':
    default:
      return 500;
  }
}

const UPPERCASE_LOCK_CODE_MAP: Readonly<Record<string, ToolErrorCode>> = {
  SESSION_PAUSED: 'session_paused',
  PAUSED: 'session_paused',
  HUMAN_CONTROL: 'human_control_active',
  HUMAN_CONTROL_ACTIVE: 'human_control_active',
  KEEPER_FILL_ACTIVE: 'keeper_fill_active',
  NON_PREEMPTIBLE_ACTIVE: 'keeper_fill_active',
  STALE_REF: 'stale_ref',
  SECRET_TAINTED_BLOCKED: 'secret_tainted_blocked',
  NAVIGATION_BLOCKED: 'navigation_blocked',
  ADBLOCK_MALWARE_BLOCKED: 'adblock_malware_blocked',
  ELEMENT_NOT_FOUND: 'element_not_found',
  SESSION_NOT_FOUND: 'session_not_found',
  SESSION_CLOSED: 'session_closed',
  TIMEOUT: 'timeout',
};

/**
 * Normalizes backend errors (including `SessionLockError` and `BrowserEngineError` shapes)
 * into a structured `ControlPlaneToolError` with proper HTTP status (e.g. `409` for
 * `session_paused`, `human_control_active`, and `keeper_fill_active`).
 */
export function normalizeBackendErrorToToolError(err: unknown): ControlPlaneToolError {
  if (err instanceof ControlPlaneToolError) {
    return err;
  }

  if (typeof err === 'object' && err !== null) {
    const candidate = err as Record<string, unknown>;

    if (typeof candidate.toToolError === 'function') {
      try {
        const rawToolError = (candidate.toToolError as () => unknown)();
        const parsed = ToolErrorSchema.safeParse(rawToolError);
        if (parsed.success) {
          return new ControlPlaneToolError(parsed.data.code, parsed.data.message, {
            retryable: parsed.data.retryable,
            details: parsed.data.details,
          });
        }
      } catch {
        // Fall through to structured field inspection.
      }
    }

    const message =
      err instanceof Error
        ? err.message
        : typeof candidate.message === 'string'
          ? candidate.message
          : String(err);

    const details =
      typeof candidate.details === 'object' &&
      candidate.details !== null &&
      !Array.isArray(candidate.details)
        ? (candidate.details as Record<string, unknown>)
        : undefined;

    const retryable = typeof candidate.retryable === 'boolean' ? candidate.retryable : undefined;

    if (typeof candidate.toolErrorCode === 'string') {
      const parsedCode = ToolErrorCodeSchema.safeParse(candidate.toolErrorCode);
      if (parsedCode.success) {
        return new ControlPlaneToolError(parsedCode.data, message, { retryable, details });
      }
    }

    if (typeof candidate.code === 'string') {
      const directCode = ToolErrorCodeSchema.safeParse(candidate.code);
      if (directCode.success) {
        return new ControlPlaneToolError(directCode.data, message, { retryable, details });
      }
      const mappedUpper = UPPERCASE_LOCK_CODE_MAP[candidate.code.toUpperCase()];
      if (mappedUpper) {
        return new ControlPlaneToolError(mappedUpper, message, { retryable, details });
      }
    }

    // Handle SessionLockError subclasses identified primarily by class name.
    if (candidate.name === 'HumanControlError') {
      return new ControlPlaneToolError('human_control_active', message, {
        retryable: true,
        details,
      });
    }
    if (candidate.name === 'SessionPausedError') {
      return new ControlPlaneToolError('session_paused', message, {
        retryable: true,
        details,
      });
    }
    if (candidate.name === 'KeeperFillActiveError') {
      return new ControlPlaneToolError('keeper_fill_active', message, {
        retryable: true,
        details,
      });
    }
  }

  const message = err instanceof Error ? err.message : String(err);
  return new ControlPlaneToolError('internal_error', message, { httpStatus: 500 });
}

const TOOL_DESCRIPTIONS: Record<ToolName, string> = {
  browser_open: 'Open a new managed Fish browser session, optionally navigating to an initial URL.',
  browser_close: 'Close an owned browser session and zeroize its in-memory state and redactor.',
  browser_list: 'List browser sessions owned by the authenticated agent token.',
  browser_navigate: 'Navigate an owned session to an allowed http://, https://, or about:blank URL.',
  browser_snapshot: 'Capture a compact YAML ARIA accessibility snapshot with @e1/@f1e4 element refs and epoch.',
  browser_click: 'Click an element referenced by compact ARIA ref (@e1 or @f1e4) in an owned session.',
  browser_type: 'Type non-secret text into an element referenced by compact ARIA ref.',
  browser_select: 'Select one or more option values on a select element referenced by ARIA ref.',
  browser_press: 'Press a keyboard key (with optional modifiers) on the page or a referenced element.',
  browser_scroll: 'Scroll the viewport or a referenced element in a direction.',
  browser_wait: 'Wait for a time delay, visible text, URL pattern, load state, or ARIA ref.',
  browser_screenshot: 'Capture a redacted PNG or JPEG screenshot (optionally with Set-of-Mark annotations).',
  browser_evaluate: 'Evaluate JavaScript in the page (permanently blocked once session.secretTainted is true).',
  browser_fill_secret: 'Fill an input using an opaque single-use Keeper secretRef (kpref_...) without exposing the secret.',
  browser_ask_human: 'Pause the session in needs_human state and wait for human takeover/resolution.',
  browser_handle_dialog: 'Accept or dismiss an active JavaScript alert, confirm, prompt, or beforeunload dialog.',
  browser_upload_file: 'Attach local file paths to a file input referenced by compact ARIA ref.',
  browser_tabs: 'List all open tabs in an owned browser session and identify the active tab.',
  browser_tab_new: 'Open a new tab inside an owned browser session, optionally navigating to an allowed URL.',
  browser_tab_switch: 'Switch the active tab in an owned browser session by tabId.',
  browser_tab_close: 'Close a tab in an owned browser session by tabId (replaces the last remaining tab with about:blank).',
};

type JsonSchemaObject = Record<string, unknown>;

interface ZodDefLike {
  typeName?: string;
  innerType?: z.ZodTypeAny;
  schema?: z.ZodTypeAny;
  type?: z.ZodTypeAny;
  valueType?: z.ZodTypeAny;
  values?: readonly string[];
  value?: unknown;
  shape?: () => Record<string, z.ZodTypeAny>;
  options?: readonly z.ZodTypeAny[];
  checks?: ReadonlyArray<{ kind: string; value?: number; regex?: RegExp }>;
  defaultValue?: () => unknown;
}

function getZodDef(schema: z.ZodTypeAny): ZodDefLike {
  return (schema as unknown as { _def: ZodDefLike })._def ?? {};
}

function isZodOptionalOrDefault(schema: z.ZodTypeAny): boolean {
  const typeName = getZodDef(schema).typeName;
  return typeName === 'ZodOptional' || typeName === 'ZodDefault';
}

/**
 * Lightweight Zod v3 -> JSON Schema converter covering all schemas in `@fish/protocol`.
 */
export function zodToJsonSchema(schema: z.ZodTypeAny): JsonSchemaObject {
  const def = getZodDef(schema);

  switch (def.typeName) {
    case 'ZodOptional':
      return def.innerType ? zodToJsonSchema(def.innerType) : {};
    case 'ZodDefault': {
      const inner = def.innerType ? zodToJsonSchema(def.innerType) : {};
      if (typeof def.defaultValue === 'function') {
        return { ...inner, default: def.defaultValue() };
      }
      return inner;
    }
    case 'ZodNullable': {
      const inner = def.innerType ? zodToJsonSchema(def.innerType) : {};
      return { anyOf: [inner, { type: 'null' }] };
    }
    case 'ZodEffects':
      return def.schema ? zodToJsonSchema(def.schema) : {};
    case 'ZodString': {
      const out: JsonSchemaObject = { type: 'string' };
      for (const check of def.checks ?? []) {
        if (check.kind === 'min' && typeof check.value === 'number') {
          out.minLength = check.value;
        } else if (check.kind === 'max' && typeof check.value === 'number') {
          out.maxLength = check.value;
        } else if (check.kind === 'regex' && check.regex instanceof RegExp) {
          out.pattern = check.regex.source;
        }
      }
      return out;
    }
    case 'ZodNumber': {
      let isInt = false;
      const out: JsonSchemaObject = { type: 'number' };
      for (const check of def.checks ?? []) {
        if (check.kind === 'int') {
          isInt = true;
        } else if (check.kind === 'min' && typeof check.value === 'number') {
          out.minimum = check.value;
        } else if (check.kind === 'max' && typeof check.value === 'number') {
          out.maximum = check.value;
        }
      }
      if (isInt) {
        out.type = 'integer';
      }
      return out;
    }
    case 'ZodBoolean':
      return { type: 'boolean' };
    case 'ZodEnum':
      return { type: 'string', enum: [...(def.values ?? [])] };
    case 'ZodLiteral':
      return { const: def.value };
    case 'ZodArray': {
      const out: JsonSchemaObject = {
        type: 'array',
        items: def.type ? zodToJsonSchema(def.type) : {},
      };
      const arrayDef = def as unknown as {
        minLength?: { value: number } | null;
        maxLength?: { value: number } | null;
      };
      if (arrayDef.minLength && typeof arrayDef.minLength.value === 'number') {
        out.minItems = arrayDef.minLength.value;
      }
      if (arrayDef.maxLength && typeof arrayDef.maxLength.value === 'number') {
        out.maxItems = arrayDef.maxLength.value;
      }
      return out;
    }
    case 'ZodObject': {
      const shape = typeof def.shape === 'function' ? def.shape() : {};
      const properties: Record<string, JsonSchemaObject> = {};
      const required: string[] = [];
      for (const [key, fieldSchema] of Object.entries(shape)) {
        properties[key] = zodToJsonSchema(fieldSchema);
        if (!isZodOptionalOrDefault(fieldSchema)) {
          required.push(key);
        }
      }
      const out: JsonSchemaObject = {
        type: 'object',
        properties,
        additionalProperties: false,
      };
      if (required.length > 0) {
        out.required = required;
      }
      return out;
    }
    case 'ZodDiscriminatedUnion':
    case 'ZodUnion': {
      const opts = (def.options ?? []).map((opt) => zodToJsonSchema(opt));
      return { oneOf: opts };
    }
    case 'ZodRecord':
      return {
        type: 'object',
        additionalProperties: def.valueType ? zodToJsonSchema(def.valueType) : true,
      };
    case 'ZodUnknown':
    default:
      return {};
  }
}

export interface McpToolDefinition {
  name: ToolName;
  description: string;
  inputSchema: JsonSchemaObject;
}

let cachedToolDefinitions: McpToolDefinition[] | null = null;

export function getMcpToolDefinitions(): McpToolDefinition[] {
  if (!cachedToolDefinitions) {
    const names = Object.keys(TOOL_SCHEMAS) as ToolName[];
    cachedToolDefinitions = names.map((name) => ({
      name,
      description: TOOL_DESCRIPTIONS[name],
      inputSchema: zodToJsonSchema(TOOL_SCHEMAS[name].request),
    }));
  }
  return cachedToolDefinitions;
}

function getSessionIdFromRequest(input: unknown): SessionId | null {
  if (typeof input === 'object' && input !== null && 'sessionId' in input) {
    const candidate = (input as { sessionId?: unknown }).sessionId;
    if (typeof candidate === 'string') {
      return candidate;
    }
  }
  return null;
}

function enforceScopePolicy(
  toolName: ToolName,
  parsedInput: unknown,
  agent: AuthenticatedAgent,
): void {
  if (toolName === 'browser_fill_secret' && !agent.scopes.allowKeeperFill) {
    throw new ControlPlaneToolError(
      'scope_denied',
      'Token scope does not grant allowKeeperFill for browser_fill_secret',
      { httpStatus: 403 },
    );
  }

  if (toolName === 'browser_upload_file' && !agent.scopes.allowFileUpload) {
    throw new ControlPlaneToolError(
      'scope_denied',
      'Token scope does not grant allowFileUpload for browser_upload_file',
      { httpStatus: 403 },
    );
  }

  if (
    toolName === 'browser_open' ||
    toolName === 'browser_navigate' ||
    toolName === 'browser_tab_new'
  ) {
    const url = (parsedInput as { url?: string }).url;
    if (typeof url === 'string' && isLanOrLocalTargetUrl(url) && !agent.scopes.allowLanTargets) {
      throw new ControlPlaneToolError(
        'scope_denied',
        `Token scope does not grant allowLanTargets for LAN/local URL "${url}"`,
        { httpStatus: 403 },
      );
    }
  }
}

/**
 * Validates input, enforces `AgentTokenScope`, `ownerOnly` session isolation, and per-token
 * session ownership BEFORE dispatching to `ControlPlaneBackend`, and maps `SessionLockError`
 * cleanly into structured `ToolError`s (`409`).
 */
export async function executeAuthorizedTool(
  rawToolName: string,
  rawArgs: unknown,
  agent: AuthenticatedAgent,
  tokenStore: AgentTokenStore,
  backend: ControlPlaneBackend,
): Promise<{ toolName: ToolName; result: ToolResponseMap[ToolName] }> {
  const parsedToolName = ToolNameSchema.safeParse(rawToolName);
  if (!parsedToolName.success) {
    throw new ControlPlaneToolError('invalid_input', `Unknown tool: ${rawToolName}`, {
      httpStatus: 404,
    });
  }

  const toolName = parsedToolName.data;
  const schemaEntry = TOOL_SCHEMAS[toolName];
  const parsedArgs = schemaEntry.request.safeParse(rawArgs ?? {});
  if (!parsedArgs.success) {
    throw new ControlPlaneToolError(
      'invalid_input',
      `Invalid arguments for ${toolName}: ${parsedArgs.error.issues
        .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
        .join('; ')}`,
      {
        httpStatus: 400,
        details: { issues: parsedArgs.error.issues },
      },
    );
  }

  const validatedInput = parsedArgs.data as ToolRequestMap[typeof toolName];

  // 1. Enforce capability scopes BEFORE dispatch.
  enforceScopePolicy(toolName, validatedInput, agent);

  // 2. Enforce `ownerOnly` isolation AND per-token session ownership BEFORE dispatch.
  const sessionId = getSessionIdFromRequest(validatedInput);
  if (sessionId !== null) {
    let ownerOnly = tokenStore.isOwnerOnlySession(sessionId);
    let parentSessionId: SessionId | null | undefined;

    if (!ownerOnly && backend.isOwnerOnlySession) {
      ownerOnly = await backend.isOwnerOnlySession(sessionId);
    }
    if (!ownerOnly && backend.getSessionSummary) {
      const summary = await backend.getSessionSummary(sessionId);
      if (summary) {
        ownerOnly = summary.ownerOnly === true;
        parentSessionId = summary.parentSessionId;
      }
    }

    if (ownerOnly) {
      tokenStore.markOwnerOnlySession(sessionId, true);
      throw new ControlPlaneToolError(
        'scope_denied',
        `Session "${sessionId}" is owner-only and inaccessible on the Agent Plane`,
        { httpStatus: 403 },
      );
    }

    if (!tokenStore.canAccessSession(agent, sessionId, parentSessionId, false)) {
      throw new ControlPlaneToolError(
        'scope_denied',
        `Token "${agent.agentId}" does not have ownership access to session "${sessionId}"`,
        { httpStatus: 403 },
      );
    }
  }

  const ctx: ToolExecutionContext = {
    agentId: agent.agentId,
    tokenId: agent.tokenId,
    scopes: { ...agent.scopes },
    isRemoteLan: agent.isRemoteLan,
    isAdmin: agent.isAdmin,
  };

  let rawResult: ToolResponseMap[ToolName];
  try {
    rawResult = await backend.invokeTool(toolName, validatedInput as never, ctx);
  } catch (err) {
    throw normalizeBackendErrorToToolError(err);
  }

  // 3. Update / filter session ownership bookkeeping (strictly excluding ownerOnly sessions).
  if (toolName === 'browser_open') {
    const openResult = rawResult as BrowserOpenResponse;
    if (openResult.session.ownerOnly === true) {
      tokenStore.markOwnerOnlySession(openResult.session.sessionId, true);
    } else {
      tokenStore.registerOwnedSession(agent.tokenId, openResult.session.sessionId);
    }
  } else if (toolName === 'browser_close' && sessionId !== null) {
    tokenStore.releaseOwnedSession(sessionId);
  } else if (toolName === 'browser_list') {
    const listResult = rawResult as BrowserListResponse;
    rawResult = {
      sessions: listResult.sessions.filter(
        (session) =>
          session.ownerOnly !== true &&
          tokenStore.canAccessSession(
            agent,
            session.sessionId,
            session.parentSessionId,
            session.ownerOnly,
          ),
      ),
    };
  }

  return { toolName, result: rawResult };
}

// --- Pure JSON-RPC 2.0 MCP Handler ---

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpHttpResponse {
  statusCode: number;
  body: JsonRpcSuccessResponse | JsonRpcErrorResponse | null;
}

function makeRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function formatMcpToolSuccess(toolName: ToolName, result: ToolResponseMap[ToolName]): {
  content: Array<
    | { type: 'text'; text: string }
    | { type: 'image'; data: string; mimeType: string }
  >;
  structuredContent: unknown;
  isError: false;
} {
  if (toolName === 'browser_screenshot') {
    const shot = result as BrowserScreenshotResponse;
    const { dataBase64, ...meta } = shot;
    return {
      content: [
        { type: 'image', data: dataBase64, mimeType: shot.mimeType },
        { type: 'text', text: JSON.stringify(meta) },
      ],
      structuredContent: result,
      isError: false,
    };
  }

  return {
    content: [{ type: 'text', text: JSON.stringify(result) }],
    structuredContent: result,
    isError: false,
  };
}

export interface McpHandlerOptions {
  tokenStore: AgentTokenStore;
  backend: ControlPlaneBackend;
  serverName?: string;
  version?: string;
}

export class McpHandler {
  private readonly tokenStore: AgentTokenStore;
  private readonly backend: ControlPlaneBackend;
  private readonly serverName: string;
  private readonly version: string;

  public constructor(options: McpHandlerOptions) {
    this.tokenStore = options.tokenStore;
    this.backend = options.backend;
    this.serverName = options.serverName ?? 'fish-agent-plane';
    this.version = options.version ?? PROTOCOL_VERSION;
  }

  public async handleMessage(
    rawPayload: unknown,
    agent: AuthenticatedAgent,
  ): Promise<McpHttpResponse> {
    if (
      typeof rawPayload !== 'object' ||
      rawPayload === null ||
      Array.isArray(rawPayload)
    ) {
      return {
        statusCode: 400,
        body: makeRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object'),
      };
    }

    const msg = rawPayload as Record<string, unknown>;
    const hasId = 'id' in msg && msg.id !== undefined;
    const id: JsonRpcId =
      typeof msg.id === 'string' || typeof msg.id === 'number' || msg.id === null
        ? msg.id
        : null;

    if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || msg.method.length === 0) {
      return {
        statusCode: 400,
        body: makeRpcError(
          id,
          -32600,
          'Invalid Request: jsonrpc must be "2.0" and method must be a string',
        ),
      };
    }

    const method = msg.method;
    const params =
      typeof msg.params === 'object' && msg.params !== null && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : {};

    // JSON-RPC Notification (no `id`): acknowledge with 202 Accepted and no body.
    if (!hasId) {
      return { statusCode: 202, body: null };
    }

    switch (method) {
      case 'initialize': {
        const requestedVersion =
          typeof params.protocolVersion === 'string' ? params.protocolVersion : undefined;
        const negotiatedVersion =
          requestedVersion &&
          (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
            ? requestedVersion
            : DEFAULT_MCP_PROTOCOL_VERSION;

        return {
          statusCode: 200,
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: negotiatedVersion,
              capabilities: {
                tools: {
                  listChanged: false,
                },
              },
              serverInfo: {
                name: this.serverName,
                version: this.version,
              },
            },
          },
        };
      }

      case 'ping':
        return {
          statusCode: 200,
          body: {
            jsonrpc: '2.0',
            id,
            result: {},
          },
        };

      case 'tools/list':
        return {
          statusCode: 200,
          body: {
            jsonrpc: '2.0',
            id,
            result: {
              tools: getMcpToolDefinitions(),
            },
          },
        };

      case 'tools/call': {
        const toolName = params.name;
        if (typeof toolName !== 'string' || toolName.length === 0) {
          return {
            statusCode: 200,
            body: makeRpcError(
              id,
              -32602,
              'Invalid params: tools/call requires a non-empty string "name"',
            ),
          };
        }

        const toolArgs = params.arguments ?? {};

        try {
          const { toolName: resolvedName, result } = await executeAuthorizedTool(
            toolName,
            toolArgs,
            agent,
            this.tokenStore,
            this.backend,
          );
          return {
            statusCode: 200,
            body: {
              jsonrpc: '2.0',
              id,
              result: formatMcpToolSuccess(resolvedName, result),
            },
          };
        } catch (err) {
          const toolErr = normalizeBackendErrorToToolError(err);
          if (toolErr.code === 'scope_denied') {
            return {
              statusCode: 403,
              body: makeRpcError(id, -32003, toolErr.message, toolErr.toToolError()),
            };
          }
          if (toolErr.code === 'invalid_input') {
            return {
              statusCode: 200,
              body: makeRpcError(id, -32602, toolErr.message, toolErr.toToolError()),
            };
          }
          const payload = toolErr.toToolError();
          return {
            statusCode: 200,
            body: {
              jsonrpc: '2.0',
              id,
              result: {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify(payload) }],
                structuredContent: payload,
              },
            },
          };
        }
      }

      default:
        return {
          statusCode: 200,
          body: makeRpcError(id, -32601, `Method not found: ${method}`),
        };
    }
  }
}
