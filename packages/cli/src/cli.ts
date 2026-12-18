#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
  HttpsOriginSchema,
  PROTOCOL_VERSION,
  SESSION_ID_REGEX,
  isValidAdblockDomain,
  type ActionDelta,
  type AdblockStats,
  type BrowserAskHumanResponse,
  type BrowserCloseResponse,
  type BrowserFillSecretResponse,
  type BrowserListResponse,
  type BrowserNavigateResponse,
  type BrowserOpenResponse,
  type BrowserScreenshotResponse,
  type BrowserSnapshotResponse,
  type BrowserTabCloseResponse,
  type BrowserTabNewResponse,
  type BrowserTabSwitchResponse,
  type BrowserTabsResponse,
  type LanTlsPin,
  type OwnerNodeInfo,
  type OwnerSessionPauseResponse,
  type OwnerSessionResumeResponse,
  type OwnerTabListResponse,
  type OwnerTokenCreateRequest,
  type OwnerTokenCreateResponse,
  type OwnerTokenInfo,
  type ToolName,
} from '@fish/protocol';
import { resolveCliConfig, resolveOwnerCliConfig } from './config.js';
import { runMcpStdioBridge } from './mcp-stdio.js';
import { requestOwnerPlane, type OwnerRequestFn } from './owner-client.js';

export type OwnerCliAction =
  | { op: 'status' }
  | { op: 'node_info' }
  | { op: 'token_list' }
  | { op: 'token_create'; body: OwnerTokenCreateRequest }
  | { op: 'token_revoke'; tokenId: string }
  | { op: 'adblock_stats' }
  | { op: 'adblock_policy'; body: { enabled?: boolean; bypassDomains?: string[] } }
  | { op: 'session_pause'; sessionId: string; reason?: string }
  | { op: 'session_resume'; sessionId: string }
  | { op: 'session_tabs'; sessionId: string }
  | { op: 'tls_pins' }
  | { op: 'tls_revoke'; origin: string };

export type ParsedCliCommand =
  | { kind: 'help' }
  | { kind: 'version' }
  | { kind: 'mcp'; urlOverride?: string }
  | {
      kind: 'tool';
      toolName: ToolName;
      args: Record<string, unknown>;
      jsonOutput: boolean;
      urlOverride?: string;
      outFile?: string;
    }
  | {
      kind: 'owner';
      action: OwnerCliAction;
      jsonOutput: boolean;
      urlOverride?: string;
      caCertPathOverride?: string;
      certSha256Override?: string;
    };

export class CliUsageError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'CliUsageError';
  }
}

export const CLI_HELP_TEXT = `fish ${PROTOCOL_VERSION} — Ultra-low-token Fish browser CLI, stdio MCP bridge & Owner admin CLI

Usage:
  fish [--url <url>] [--json] <command> [args...]

Agent Plane Commands (FISH_URL / FISH_TOKEN):
  open [url] [--label <name>] [--width <n>] [--height <n>]
  list [--all]
  close <sessionId>
  tabs <sessionId>
  tab-new <sessionId> [url] [--no-activate]
  tab-switch <sessionId> <tabId>
  tab-close <sessionId> <tabId>
  navigate|goto <sessionId> <url> [--wait <commit|domcontentloaded|load|networkidle>] [--timeout <ms>]
  snapshot|snap <sessionId> [--interactive] [--max-chars <n>] [--no-iframes]
  click <sessionId> <ref> [--epoch <n>] [--button <left|middle|right>] [--count <n>]
  type <sessionId> <ref> <text> [--epoch <n>] [--clear] [--submit]
  press <sessionId> <key> [--ref <ref>] [--epoch <n>] [--mod <Alt|Control|Meta|Shift>]
  screenshot <sessionId> [--out <path>] [--full-page] [--annotated] [--format <png|jpeg>] [--quality <n>]
  fill-secret <sessionId> <ref> <secretRef> [--epoch <n>] [--no-clear] [--submit-ref <ref>] [--field <kind>]
  ask-human <sessionId> <message> [--reason <kind>] [--timeout <ms>]
  mcp

Owner Plane Admin Commands (FISH_OWNER_URL / FISH_OWNER_TOKEN, TLS 1.3):
  status [--json]
  node info [--json]
  token list [--json]
  token create --kind <agent|owner> [--label <name>] [--allow-keeper-fill] [--allow-lan-targets] [--allow-file-upload] [--ttl <sec>] [--json]
  token revoke <tokenId> [--json]
  adblock stats [--json]
  adblock enable [--json]
  adblock disable [--json]
  adblock bypass <domains...> [--clear] [--json]
  session pause <sessionId> [--reason <text>] [--json]
  session resume <sessionId> [--json]
  session tabs <sessionId> [--json]
  tls pins [--json]
  tls revoke <origin> [--json]

Environment:
  FISH_URL                 Agent Plane base URL (default: http://127.0.0.1:17420)
  FISH_TOKEN               Agent bearer token (fallback: owner-only ~/.fish/token)
  FISH_OWNER_URL           Owner Plane HTTPS URL (default: https://127.0.0.1:17421)
  FISH_OWNER_TOKEN         Owner bearer token (fallback: owner-only ~/.fish/owner-token)
  FISH_OWNER_CA_CERT       Optional Owner Plane CA PEM path
  FISH_OWNER_CERT_SHA256   Optional Owner Plane leaf SHA-256 pin (auto-detected from ~/.fish/runtime.json for local loopback)
`;

function parseIntFlag(flagName: string, raw: string | undefined): number {
  if (raw === undefined || !/^-?\d+$/.test(raw)) {
    throw new CliUsageError(`Flag ${flagName} requires an integer value`);
  }
  return Number.parseInt(raw, 10);
}

function requireFlagValue(flagName: string, raw: string | undefined): string {
  if (raw === undefined || raw.length === 0) {
    throw new CliUsageError(`Flag ${flagName} requires a value`);
  }
  return raw;
}

function validateSessionId(sessionId: string): string {
  if (!SESSION_ID_REGEX.test(sessionId)) {
    throw new CliUsageError(
      `Invalid sessionId "${sessionId}": expected 1..128 alphanumeric, underscore, or hyphen characters`,
    );
  }
  return sessionId;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  let urlOverride: string | undefined;
  let ownerUrlOverride: string | undefined;
  let caCertPathOverride: string | undefined;
  let certSha256Override: string | undefined;
  let jsonOutput = false;
  const remaining: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (token === '--url') {
      urlOverride = requireFlagValue('--url', argv[++i]);
    } else if (token.startsWith('--url=')) {
      urlOverride = requireFlagValue('--url', token.slice('--url='.length));
    } else if (token === '--owner-url') {
      ownerUrlOverride = requireFlagValue('--owner-url', argv[++i]);
    } else if (token.startsWith('--owner-url=')) {
      ownerUrlOverride = requireFlagValue('--owner-url', token.slice('--owner-url='.length));
    } else if (token === '--ca-cert') {
      caCertPathOverride = requireFlagValue('--ca-cert', argv[++i]);
    } else if (token.startsWith('--ca-cert=')) {
      caCertPathOverride = requireFlagValue('--ca-cert', token.slice('--ca-cert='.length));
    } else if (token === '--cert-sha256') {
      certSha256Override = requireFlagValue('--cert-sha256', argv[++i]);
    } else if (token.startsWith('--cert-sha256=')) {
      certSha256Override = requireFlagValue('--cert-sha256', token.slice('--cert-sha256='.length));
    } else if (token === '--json') {
      jsonOutput = true;
    } else if (token === '--help' || token === '-h') {
      return { kind: 'help' };
    } else if (token === '--version' || token === '-v') {
      return { kind: 'version' };
    } else {
      remaining.push(token);
    }
  }

  const command = remaining[0];
  if (!command) {
    return { kind: 'help' };
  }

  const rest = remaining.slice(1);
  const resolvedOwnerUrlOverride = ownerUrlOverride ?? urlOverride;

  const ownerCmd = (action: OwnerCliAction): ParsedCliCommand => ({
    kind: 'owner',
    action,
    jsonOutput,
    urlOverride: resolvedOwnerUrlOverride,
    caCertPathOverride,
    certSha256Override,
  });

  switch (command) {
    case 'help':
      return { kind: 'help' };

    case 'mcp':
      return { kind: 'mcp', urlOverride };

    // --- Agent Plane browser commands ---

    case 'open': {
      let url: string | undefined;
      let label: string | undefined;
      let width: number | undefined;
      let height: number | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--label') {
          label = requireFlagValue('--label', rest[++i]);
        } else if (arg === '--width') {
          width = parseIntFlag('--width', rest[++i]);
        } else if (arg === '--height') {
          height = parseIntFlag('--height', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for open: ${arg}`);
        } else if (!url) {
          url = arg;
        } else {
          throw new CliUsageError(`Unexpected positional argument for open: ${arg}`);
        }
      }

      if ((width !== undefined) !== (height !== undefined)) {
        throw new CliUsageError('open requires both --width and --height when specifying viewport');
      }

      const args: Record<string, unknown> = {};
      if (url !== undefined) args.url = url;
      if (label !== undefined) args.label = label;
      if (width !== undefined && height !== undefined) args.viewport = { width, height };

      return { kind: 'tool', toolName: 'browser_open', args, jsonOutput, urlOverride };
    }

    case 'list': {
      let includeClosed = false;
      for (const arg of rest) {
        if (arg === '--all' || arg === '--include-closed') {
          includeClosed = true;
        } else {
          throw new CliUsageError(`Unknown argument for list: ${arg}`);
        }
      }
      return {
        kind: 'tool',
        toolName: 'browser_list',
        args: { includeClosed },
        jsonOutput,
        urlOverride,
      };
    }

    case 'close': {
      const sessionId = rest[0];
      if (!sessionId || rest.length !== 1) {
        throw new CliUsageError('Usage: fish close <sessionId>');
      }
      return {
        kind: 'tool',
        toolName: 'browser_close',
        args: { sessionId },
        jsonOutput,
        urlOverride,
      };
    }

    case 'tabs': {
      const sessionId = rest[0];
      if (!sessionId || rest.length !== 1 || sessionId.startsWith('-')) {
        throw new CliUsageError('Usage: fish tabs <sessionId> [--json]');
      }
      return {
        kind: 'tool',
        toolName: 'browser_tabs',
        args: { sessionId },
        jsonOutput,
        urlOverride,
      };
    }

    case 'tab-new': {
      const positionals: string[] = [];
      let noActivate = false;

      for (const arg of rest) {
        if (arg === '--no-activate') {
          noActivate = true;
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for tab-new: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length < 1 || positionals.length > 2) {
        throw new CliUsageError('Usage: fish tab-new <sessionId> [url] [--no-activate] [--json]');
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
      };
      if (positionals[1] !== undefined) {
        args.url = positionals[1];
      }
      if (noActivate) {
        args.activate = false;
      }

      return { kind: 'tool', toolName: 'browser_tab_new', args, jsonOutput, urlOverride };
    }

    case 'tab-switch': {
      if (rest.length !== 2 || rest[0]!.startsWith('-') || rest[1]!.startsWith('-')) {
        throw new CliUsageError('Usage: fish tab-switch <sessionId> <tabId> [--json]');
      }
      return {
        kind: 'tool',
        toolName: 'browser_tab_switch',
        args: { sessionId: rest[0]!, tabId: rest[1]! },
        jsonOutput,
        urlOverride,
      };
    }

    case 'tab-close': {
      if (rest.length !== 2 || rest[0]!.startsWith('-') || rest[1]!.startsWith('-')) {
        throw new CliUsageError('Usage: fish tab-close <sessionId> <tabId> [--json]');
      }
      return {
        kind: 'tool',
        toolName: 'browser_tab_close',
        args: { sessionId: rest[0]!, tabId: rest[1]! },
        jsonOutput,
        urlOverride,
      };
    }

    case 'navigate':
    case 'goto': {
      const positionals: string[] = [];
      let waitUntil: string | undefined;
      let timeoutMs: number | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--wait') {
          waitUntil = requireFlagValue('--wait', rest[++i]);
        } else if (arg === '--timeout') {
          timeoutMs = parseIntFlag('--timeout', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for ${command}: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 2) {
        throw new CliUsageError(
          `Usage: fish ${command} <sessionId> <url> [--wait <state>] [--timeout <ms>]`,
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        url: positionals[1]!,
      };
      if (waitUntil !== undefined) args.waitUntil = waitUntil;
      if (timeoutMs !== undefined) args.timeoutMs = timeoutMs;

      return { kind: 'tool', toolName: 'browser_navigate', args, jsonOutput, urlOverride };
    }

    case 'snapshot':
    case 'snap': {
      const positionals: string[] = [];
      let interactiveOnly = false;
      let maxChars: number | undefined;
      let includeIframes = true;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--interactive' || arg === '-i') {
          interactiveOnly = true;
        } else if (arg === '--max-chars') {
          maxChars = parseIntFlag('--max-chars', rest[++i]);
        } else if (arg === '--no-iframes') {
          includeIframes = false;
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for ${command}: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 1) {
        throw new CliUsageError(
          `Usage: fish ${command} <sessionId> [--interactive] [--max-chars <n>] [--no-iframes]`,
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        interactiveOnly,
        includeIframes,
      };
      if (maxChars !== undefined) args.maxChars = maxChars;

      return { kind: 'tool', toolName: 'browser_snapshot', args, jsonOutput, urlOverride };
    }

    case 'click': {
      const positionals: string[] = [];
      let epoch: number | undefined;
      let button: string | undefined;
      let clickCount: number | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--epoch') {
          epoch = parseIntFlag('--epoch', rest[++i]);
        } else if (arg === '--button') {
          button = requireFlagValue('--button', rest[++i]);
        } else if (arg === '--count') {
          clickCount = parseIntFlag('--count', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for click: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 2) {
        throw new CliUsageError(
          'Usage: fish click <sessionId> <ref> [--epoch <n>] [--button <btn>] [--count <n>]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        ref: positionals[1]!,
      };
      if (epoch !== undefined) args.epoch = epoch;
      if (button !== undefined) args.button = button;
      if (clickCount !== undefined) args.clickCount = clickCount;

      return { kind: 'tool', toolName: 'browser_click', args, jsonOutput, urlOverride };
    }

    case 'type': {
      const positionals: string[] = [];
      let epoch: number | undefined;
      let clear = false;
      let submit = false;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--epoch') {
          epoch = parseIntFlag('--epoch', rest[++i]);
        } else if (arg === '--clear') {
          clear = true;
        } else if (arg === '--submit') {
          submit = true;
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for type: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length < 3) {
        throw new CliUsageError(
          'Usage: fish type <sessionId> <ref> <text> [--epoch <n>] [--clear] [--submit]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        ref: positionals[1]!,
        text: positionals.slice(2).join(' '),
        clear,
        submit,
      };
      if (epoch !== undefined) args.epoch = epoch;

      return { kind: 'tool', toolName: 'browser_type', args, jsonOutput, urlOverride };
    }

    case 'press': {
      const positionals: string[] = [];
      let ref: string | undefined;
      let epoch: number | undefined;
      const modifiers: string[] = [];

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--ref') {
          ref = requireFlagValue('--ref', rest[++i]);
        } else if (arg === '--epoch') {
          epoch = parseIntFlag('--epoch', rest[++i]);
        } else if (arg === '--mod') {
          modifiers.push(requireFlagValue('--mod', rest[++i]));
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for press: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 2) {
        throw new CliUsageError(
          'Usage: fish press <sessionId> <key> [--ref <ref>] [--epoch <n>] [--mod <mod>]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        key: positionals[1]!,
        modifiers,
      };
      if (ref !== undefined) args.ref = ref;
      if (epoch !== undefined) args.epoch = epoch;

      return { kind: 'tool', toolName: 'browser_press', args, jsonOutput, urlOverride };
    }

    case 'screenshot': {
      const positionals: string[] = [];
      let outFile: string | undefined;
      let fullPage = false;
      let annotated = false;
      let format: string | undefined;
      let quality: number | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--out' || arg === '-o') {
          outFile = requireFlagValue('--out', rest[++i]);
        } else if (arg === '--full-page') {
          fullPage = true;
        } else if (arg === '--annotated') {
          annotated = true;
        } else if (arg === '--format') {
          format = requireFlagValue('--format', rest[++i]);
        } else if (arg === '--quality') {
          quality = parseIntFlag('--quality', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for screenshot: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 1) {
        throw new CliUsageError(
          'Usage: fish screenshot <sessionId> [--out <path>] [--full-page] [--annotated] [--format <png|jpeg>] [--quality <n>]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        fullPage,
        annotated,
      };
      if (format !== undefined) args.format = format;
      if (quality !== undefined) args.quality = quality;

      return {
        kind: 'tool',
        toolName: 'browser_screenshot',
        args,
        jsonOutput,
        urlOverride,
        outFile,
      };
    }

    case 'fill-secret': {
      const positionals: string[] = [];
      let epoch: number | undefined;
      let clear = true;
      let submitRef: string | undefined;
      let expectedField: string | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--epoch') {
          epoch = parseIntFlag('--epoch', rest[++i]);
        } else if (arg === '--no-clear') {
          clear = false;
        } else if (arg === '--submit-ref') {
          submitRef = requireFlagValue('--submit-ref', rest[++i]);
        } else if (arg === '--field') {
          expectedField = requireFlagValue('--field', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for fill-secret: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length !== 3) {
        throw new CliUsageError(
          'Usage: fish fill-secret <sessionId> <ref> <secretRef> [--epoch <n>] [--no-clear] [--submit-ref <ref>] [--field <kind>]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        ref: positionals[1]!,
        secretRef: positionals[2]!,
        clear,
      };
      if (epoch !== undefined) args.epoch = epoch;
      if (submitRef !== undefined) args.submitRef = submitRef;
      if (expectedField !== undefined) args.expectedField = expectedField;

      return { kind: 'tool', toolName: 'browser_fill_secret', args, jsonOutput, urlOverride };
    }

    case 'ask-human': {
      const positionals: string[] = [];
      let reason: string | undefined;
      let timeoutMs: number | undefined;

      for (let i = 0; i < rest.length; i += 1) {
        const arg = rest[i]!;
        if (arg === '--reason') {
          reason = requireFlagValue('--reason', rest[++i]);
        } else if (arg === '--timeout') {
          timeoutMs = parseIntFlag('--timeout', rest[++i]);
        } else if (arg.startsWith('-')) {
          throw new CliUsageError(`Unknown flag for ask-human: ${arg}`);
        } else {
          positionals.push(arg);
        }
      }

      if (positionals.length < 2) {
        throw new CliUsageError(
          'Usage: fish ask-human <sessionId> <message> [--reason <kind>] [--timeout <ms>]',
        );
      }

      const args: Record<string, unknown> = {
        sessionId: positionals[0]!,
        message: positionals.slice(1).join(' '),
      };
      if (reason !== undefined) args.reason = reason;
      if (timeoutMs !== undefined) args.timeoutMs = timeoutMs;

      return { kind: 'tool', toolName: 'browser_ask_human', args, jsonOutput, urlOverride };
    }

    // --- Owner Plane admin commands ---

    case 'status': {
      if (rest.length > 0) {
        throw new CliUsageError(`Unexpected arguments for status: ${rest.join(' ')}`);
      }
      return ownerCmd({ op: 'status' });
    }

    case 'node': {
      const sub = rest[0];
      if (sub === 'info' && rest.length === 1) {
        return ownerCmd({ op: 'node_info' });
      }
      throw new CliUsageError('Usage: fish node info [--json]');
    }

    case 'token': {
      const sub = rest[0];
      const subArgs = rest.slice(1);
      if (sub === 'list') {
        if (subArgs.length > 0) {
          throw new CliUsageError(`Unexpected arguments for token list: ${subArgs.join(' ')}`);
        }
        return ownerCmd({ op: 'token_list' });
      }
      if (sub === 'create') {
        let kind: 'agent' | 'owner' | undefined;
        let label: string | undefined;
        let allowKeeperFill = false;
        let allowLanTargets = false;
        let allowFileUpload = false;
        let anyAgentScopeFlag = false;
        let ttlSec: number | undefined;

        for (let i = 0; i < subArgs.length; i += 1) {
          const arg = subArgs[i]!;
          if (arg === '--kind') {
            const rawKind = requireFlagValue('--kind', subArgs[++i]);
            if (rawKind !== 'agent' && rawKind !== 'owner') {
              throw new CliUsageError(
                `Invalid --kind "${rawKind}": expected "agent" or "owner"`,
              );
            }
            kind = rawKind;
          } else if (arg === '--label') {
            label = requireFlagValue('--label', subArgs[++i]);
          } else if (arg === '--allow-keeper-fill') {
            allowKeeperFill = true;
            anyAgentScopeFlag = true;
          } else if (arg === '--allow-lan-targets') {
            allowLanTargets = true;
            anyAgentScopeFlag = true;
          } else if (arg === '--allow-file-upload') {
            allowFileUpload = true;
            anyAgentScopeFlag = true;
          } else if (arg === '--ttl') {
            ttlSec = parseIntFlag('--ttl', subArgs[++i]);
            if (ttlSec < 60) {
              throw new CliUsageError('Flag --ttl must be at least 60 seconds');
            }
          } else {
            throw new CliUsageError(`Unknown argument for token create: ${arg}`);
          }
        }

        if (!kind) {
          throw new CliUsageError(
            'Usage: fish token create --kind <agent|owner> [--label <name>] [--allow-keeper-fill] [--allow-lan-targets] [--allow-file-upload] [--ttl <sec>] [--json]',
          );
        }

        if (kind === 'owner' && anyAgentScopeFlag) {
          throw new CliUsageError(
            'Agent scope flags (--allow-keeper-fill, --allow-lan-targets, --allow-file-upload) cannot be used with --kind owner',
          );
        }

        const body: OwnerTokenCreateRequest = {
          kind,
          ...(label !== undefined ? { label } : {}),
          ...(ttlSec !== undefined ? { ttlSec } : {}),
          ...(kind === 'agent'
            ? {
                scope: {
                  allowKeeperFill,
                  allowLanTargets,
                  allowFileUpload,
                },
              }
            : {}),
        };

        return ownerCmd({ op: 'token_create', body });
      }
      if (sub === 'revoke') {
        const tokenId = subArgs[0];
        if (!tokenId || subArgs.length !== 1 || tokenId.startsWith('-')) {
          throw new CliUsageError('Usage: fish token revoke <tokenId> [--json]');
        }
        return ownerCmd({ op: 'token_revoke', tokenId });
      }
      throw new CliUsageError('Usage: fish token <list|create|revoke> ...');
    }

    case 'adblock': {
      const sub = rest[0];
      const subArgs = rest.slice(1);
      if (sub === 'stats') {
        if (subArgs.length > 0) {
          throw new CliUsageError(`Unexpected arguments for adblock stats: ${subArgs.join(' ')}`);
        }
        return ownerCmd({ op: 'adblock_stats' });
      }
      if (sub === 'enable') {
        if (subArgs.length > 0) {
          throw new CliUsageError(`Unexpected arguments for adblock enable: ${subArgs.join(' ')}`);
        }
        return ownerCmd({ op: 'adblock_policy', body: { enabled: true } });
      }
      if (sub === 'disable') {
        if (subArgs.length > 0) {
          throw new CliUsageError(
            `Unexpected arguments for adblock disable: ${subArgs.join(' ')}`,
          );
        }
        return ownerCmd({ op: 'adblock_policy', body: { enabled: false } });
      }
      if (sub === 'bypass') {
        let clear = false;
        const domains: string[] = [];
        for (const arg of subArgs) {
          if (arg === '--clear') {
            clear = true;
          } else if (arg.startsWith('-')) {
            throw new CliUsageError(`Unknown flag for adblock bypass: ${arg}`);
          } else {
            if (!isValidAdblockDomain(arg)) {
              throw new CliUsageError(
                `Invalid adblock bypass domain "${arg}": expected exact hostname (example.com) or leading-dot suffix (.example.com)`,
              );
            }
            domains.push(arg);
          }
        }
        if (clear && domains.length > 0) {
          throw new CliUsageError('adblock bypass cannot combine --clear with domain arguments');
        }
        if (!clear && domains.length === 0) {
          throw new CliUsageError('Usage: fish adblock bypass <domains...> [--clear] [--json]');
        }
        return ownerCmd({ op: 'adblock_policy', body: { bypassDomains: domains } });
      }
      throw new CliUsageError('Usage: fish adblock <stats|enable|disable|bypass> ...');
    }

    case 'session': {
      const sub = rest[0];
      const subArgs = rest.slice(1);
      if (sub === 'pause') {
        const positionals: string[] = [];
        let reason: string | undefined;
        for (let i = 0; i < subArgs.length; i += 1) {
          const arg = subArgs[i]!;
          if (arg === '--reason') {
            reason = requireFlagValue('--reason', subArgs[++i]);
          } else if (arg.startsWith('-')) {
            throw new CliUsageError(`Unknown flag for session pause: ${arg}`);
          } else {
            positionals.push(arg);
          }
        }
        if (positionals.length !== 1) {
          throw new CliUsageError('Usage: fish session pause <sessionId> [--reason <text>] [--json]');
        }
        return ownerCmd({
          op: 'session_pause',
          sessionId: validateSessionId(positionals[0]!),
          ...(reason !== undefined ? { reason } : {}),
        });
      }
      if (sub === 'resume') {
        const sessionId = subArgs[0];
        if (!sessionId || subArgs.length !== 1 || sessionId.startsWith('-')) {
          throw new CliUsageError('Usage: fish session resume <sessionId> [--json]');
        }
        return ownerCmd({
          op: 'session_resume',
          sessionId: validateSessionId(sessionId),
        });
      }
      if (sub === 'tabs') {
        const sessionId = subArgs[0];
        if (!sessionId || subArgs.length !== 1 || sessionId.startsWith('-')) {
          throw new CliUsageError('Usage: fish session tabs <sessionId> [--json]');
        }
        return ownerCmd({
          op: 'session_tabs',
          sessionId: validateSessionId(sessionId),
        });
      }
      throw new CliUsageError('Usage: fish session <pause|resume|tabs> <sessionId> ...');
    }

    case 'tls': {
      const sub = rest[0];
      const subArgs = rest.slice(1);
      if (sub === 'pins') {
        if (subArgs.length > 0) {
          throw new CliUsageError(`Unexpected arguments for tls pins: ${subArgs.join(' ')}`);
        }
        return ownerCmd({ op: 'tls_pins' });
      }
      if (sub === 'revoke') {
        const origin = subArgs[0];
        if (!origin || subArgs.length !== 1 || origin.startsWith('-')) {
          throw new CliUsageError('Usage: fish tls revoke <https://host[:port]> [--json]');
        }
        const parsedOrigin = HttpsOriginSchema.safeParse(origin);
        if (!parsedOrigin.success) {
          throw new CliUsageError(
            `Invalid TLS pin origin "${origin}": expected canonical https://host[:port] origin`,
          );
        }
        return ownerCmd({ op: 'tls_revoke', origin: parsedOrigin.data });
      }
      throw new CliUsageError('Usage: fish tls <pins|revoke> ...');
    }

    default:
      throw new CliUsageError(`Unknown command "${command}". Run "fish --help" for usage.`);
  }
}

function formatCompactResult(toolName: ToolName, result: unknown, outFile?: string): string {
  switch (toolName) {
    case 'browser_open': {
      const r = result as BrowserOpenResponse;
      return `${r.session.sessionId} state=${r.session.state} epoch=${r.session.ariaEpoch} url=${r.session.url}`;
    }
    case 'browser_close': {
      const r = result as BrowserCloseResponse;
      return `closed ${r.sessionId}`;
    }
    case 'browser_list': {
      const r = result as BrowserListResponse;
      if (r.sessions.length === 0) {
        return 'no sessions';
      }
      return r.sessions
        .map(
          (s) =>
            `${s.sessionId}\t${s.state}\tepoch=${s.ariaEpoch}\ttainted=${s.secretTainted}\t${s.url}`,
        )
        .join('\n');
    }
    case 'browser_navigate': {
      const r = result as BrowserNavigateResponse;
      return `${r.sessionId} status=${r.status ?? '-'} state=${r.state} epoch=${r.ariaEpoch} url=${r.url} title=${JSON.stringify(r.title)}`;
    }
    case 'browser_snapshot': {
      const r = result as BrowserSnapshotResponse;
      return `# ${r.sessionId} epoch=${r.ariaEpoch} controlEpoch=${r.controlEpoch} tainted=${r.secretTainted} url=${r.url}\n${r.yaml.trimEnd()}`;
    }
    case 'browser_click':
    case 'browser_type':
    case 'browser_press': {
      const r = result as ActionDelta;
      return `${r.sessionId} state=${r.state} epoch=${r.ariaEpoch} urlChanged=${r.urlChanged} url=${r.url}`;
    }
    case 'browser_fill_secret': {
      const r = result as BrowserFillSecretResponse;
      return `${r.sessionId} filled=${r.filled} submitted=${r.submitted} field=${r.field} origin=${r.origin} tainted=${r.secretTainted} epoch=${r.ariaEpoch}`;
    }
    case 'browser_ask_human': {
      const r = result as BrowserAskHumanResponse;
      const note = r.humanNote ? ` note=${JSON.stringify(r.humanNote)}` : '';
      return `${r.sessionId} resolved=${r.resolved} state=${r.state} epoch=${r.ariaEpoch} controlEpoch=${r.controlEpoch}${note}`;
    }
    case 'browser_screenshot': {
      const r = result as BrowserScreenshotResponse;
      if (outFile) {
        return `saved ${outFile} (${r.width}x${r.height} ${r.mimeType} redacted=${r.redacted} annotated=${r.annotated} epoch=${r.ariaEpoch})`;
      }
      return JSON.stringify(r);
    }
    case 'browser_tabs': {
      const r = result as BrowserTabsResponse;
      if (r.tabs.length === 0) {
        return 'no tabs';
      }
      return r.tabs
        .map(
          (t) =>
            `${t.active ? '*' : ' '}[${t.index}] ${t.tabId}\tloading=${t.loading}\t${t.url}\t${JSON.stringify(t.title)}`,
        )
        .join('\n');
    }
    case 'browser_tab_new': {
      const r = result as BrowserTabNewResponse;
      return `${r.sessionId} tab=${r.tab.tabId} active=${r.activeTabId} count=${r.tabs.length} epoch=${r.ariaEpoch} url=${r.tab.url}`;
    }
    case 'browser_tab_switch': {
      const r = result as BrowserTabSwitchResponse;
      return `${r.sessionId} active=${r.activeTabId} epoch=${r.ariaEpoch} url=${r.tab.url} title=${JSON.stringify(r.tab.title)}`;
    }
    case 'browser_tab_close': {
      const r = result as BrowserTabCloseResponse;
      return `${r.sessionId} closed=${r.closedTabId} active=${r.activeTabId} count=${r.tabs.length} epoch=${r.ariaEpoch}`;
    }
    default:
      return JSON.stringify(result);
  }
}

function unwrapAdblockStats(result: unknown): AdblockStats {
  if (
    typeof result === 'object' &&
    result !== null &&
    'stats' in result &&
    typeof (result as { stats?: unknown }).stats === 'object'
  ) {
    return (result as { stats: AdblockStats }).stats;
  }
  return result as AdblockStats;
}

function formatOwnerResult(action: OwnerCliAction, result: unknown): string {
  switch (action.op) {
    case 'status': {
      const info = result as OwnerNodeInfo;
      const adblockState = info.adblock.enabled ? info.adblock.status : 'disabled';
      return [
        `node=${info.nodeId}`,
        `version=${info.fishVersion}`,
        `sessions=${info.activeSessions}/${info.maxSessions}`,
        `keeper=${info.keeperStatus.state}`,
        `adblock=${adblockState}`,
        `blocked=${info.adblock.totalBlocked}(malware=${info.adblock.malwareBlocked},ads=${info.adblock.adsBlocked})`,
      ].join(' ');
    }

    case 'node_info': {
      const info = result as OwnerNodeInfo;
      const cidrs = info.trustedLanCidrs.length > 0 ? info.trustedLanCidrs.join(', ') : '-';
      const caps = info.capabilities.length > 0 ? info.capabilities.join(', ') : '-';
      return [
        `nodeId: ${info.nodeId}`,
        `nodeName: ${info.nodeName}`,
        `version: ${info.fishVersion} (protocol v${info.protocolMajor}.${info.protocolMinor})`,
        `host: ${info.hostname} (${info.platform}/${info.arch})`,
        `uptimeSec: ${Math.floor(info.uptimeSec)}`,
        `sessions: ${info.activeSessions}/${info.maxSessions}`,
        `keeper: ${info.keeperStatus.state}${info.keeperStatus.consumerId ? ` (consumer=${info.keeperStatus.consumerId})` : ''}`,
        `trustedLanCidrs: ${cidrs}`,
        `adblock: enabled=${info.adblock.enabled} status=${info.adblock.status} blocked=${info.adblock.totalBlocked} (malware=${info.adblock.malwareBlocked}, ads=${info.adblock.adsBlocked})`,
        `capabilities: ${caps}`,
      ].join('\n');
    }

    case 'token_list': {
      const tokens: OwnerTokenInfo[] = Array.isArray(result)
        ? (result as OwnerTokenInfo[])
        : ((result as { tokens?: OwnerTokenInfo[] }).tokens ?? []);
      if (tokens.length === 0) {
        return 'no tokens';
      }
      return tokens
        .map((t) => {
          const scopes: string[] = [];
          if (t.scope?.allowKeeperFill) scopes.push('keeper');
          if (t.scope?.allowLanTargets) scopes.push('lan');
          if (t.scope?.allowFileUpload) scopes.push('upload');
          const scopePart = t.kind === 'agent' ? `\tscopes=${scopes.join(',') || 'none'}` : '';
          return `${t.tokenId}\t${t.kind}\tlabel=${t.label ?? '-'}\trevoked=${t.revoked}${scopePart}`;
        })
        .join('\n');
    }

    case 'token_create': {
      const created = result as OwnerTokenCreateResponse;
      return `created ${created.info.tokenId} kind=${created.info.kind}${
        created.info.label ? ` label=${JSON.stringify(created.info.label)}` : ''
      }\ntoken=${created.token}`;
    }

    case 'token_revoke': {
      return `revoked ${action.tokenId}`;
    }

    case 'adblock_stats':
    case 'adblock_policy': {
      const s = unwrapAdblockStats(result);
      const bypass = s.bypassDomains.length > 0 ? s.bypassDomains.join(',') : '-';
      return `adblock enabled=${s.enabled} status=${s.status} total=${s.totalBlocked} malware=${s.malwareBlocked} ads=${s.adsBlocked} rules=${s.malwareRuleCount}+${s.adsRuleCount} bypass=${bypass}`;
    }

    case 'session_pause': {
      const r = result as OwnerSessionPauseResponse;
      const reason = r.session.pauseReason ? ` reason=${JSON.stringify(r.session.pauseReason)}` : '';
      return `${r.session.sessionId} state=${r.session.state} controlEpoch=${r.session.controlEpoch} ariaEpoch=${r.session.ariaEpoch}${reason}`;
    }

    case 'session_resume': {
      const r = result as OwnerSessionResumeResponse;
      return `${r.session.sessionId} state=${r.session.state} controlEpoch=${r.session.controlEpoch} ariaEpoch=${r.session.ariaEpoch}`;
    }

    case 'session_tabs': {
      const r = result as OwnerTabListResponse;
      if (r.tabs.length === 0) {
        return 'no tabs';
      }
      return r.tabs
        .map(
          (t) =>
            `${t.active ? '*' : ' '}[${t.index}] ${t.tabId}\tloading=${t.loading}\t${t.url}\t${JSON.stringify(t.title)}`,
        )
        .join('\n');
    }

    case 'tls_pins': {
      const pins: LanTlsPin[] = Array.isArray(result)
        ? (result as LanTlsPin[])
        : ((result as { pins?: LanTlsPin[] }).pins ?? []);
      if (pins.length === 0) {
        return 'no tls pins';
      }
      return pins
        .map(
          (p) =>
            `${p.origin}\t${p.scope}\tip=${p.resolvedPrivateIp}\tsha256=${p.leafSha256}\texpires=${p.expiresAt ?? 'session'}`,
        )
        .join('\n');
    }

    case 'tls_revoke': {
      return `revoked tls pin ${action.origin}`;
    }
  }
}

function buildOwnerHttpRequest(action: OwnerCliAction): {
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  body?: unknown;
} {
  switch (action.op) {
    case 'status':
    case 'node_info':
      return { method: 'GET', path: '/api/v1/owner/info' };
    case 'token_list':
      return { method: 'GET', path: '/api/v1/owner/tokens' };
    case 'token_create':
      return { method: 'POST', path: '/api/v1/owner/tokens', body: action.body };
    case 'token_revoke':
      return {
        method: 'DELETE',
        path: `/api/v1/owner/tokens/${encodeURIComponent(action.tokenId)}`,
      };
    case 'adblock_stats':
      return { method: 'GET', path: '/api/v1/owner/adblock/stats' };
    case 'adblock_policy':
      return { method: 'POST', path: '/api/v1/owner/adblock/policy', body: action.body };
    case 'session_pause':
      return {
        method: 'POST',
        path: `/api/v1/owner/sessions/${encodeURIComponent(action.sessionId)}/pause`,
        body: action.reason !== undefined ? { reason: action.reason } : {},
      };
    case 'session_resume':
      return {
        method: 'POST',
        path: `/api/v1/owner/sessions/${encodeURIComponent(action.sessionId)}/resume`,
        body: {},
      };
    case 'session_tabs':
      return {
        method: 'GET',
        path: `/api/v1/owner/sessions/${encodeURIComponent(action.sessionId)}/tabs`,
      };
    case 'tls_pins':
      return { method: 'GET', path: '/api/v1/owner/tls/pins' };
    case 'tls_revoke':
      return {
        method: 'DELETE',
        path: '/api/v1/owner/tls/pins',
        body: { origin: action.origin },
      };
  }
}

export interface RunCliDeps {
  env?: NodeJS.ProcessEnv;
  tokenFilePath?: string;
  ownerTokenFilePath?: string;
  runtimeFilePath?: string;
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  fetchImpl?: typeof fetch;
  ownerRequestImpl?: OwnerRequestFn;
}

export async function runCli(argv: readonly string[], deps?: RunCliDeps): Promise<number> {
  const stdout = deps?.stdout ?? process.stdout;
  const stderr = deps?.stderr ?? process.stderr;
  const fetchImpl = deps?.fetchImpl ?? globalThis.fetch;
  const ownerRequestImpl = deps?.ownerRequestImpl ?? requestOwnerPlane;

  let parsed: ParsedCliCommand;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (parsed.kind === 'help') {
    stdout.write(CLI_HELP_TEXT);
    return 0;
  }

  if (parsed.kind === 'version') {
    stdout.write(`${PROTOCOL_VERSION}\n`);
    return 0;
  }

  if (parsed.kind === 'owner') {
    let ownerConfig;
    try {
      ownerConfig = resolveOwnerCliConfig({
        urlOverride: parsed.urlOverride,
        caCertPathOverride: parsed.caCertPathOverride,
        certSha256Override: parsed.certSha256Override,
        env: deps?.env,
        ownerTokenFilePath: deps?.ownerTokenFilePath,
        runtimeFilePath: deps?.runtimeFilePath,
      });
    } catch (err) {
      stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const req = buildOwnerHttpRequest(parsed.action);
    const endpoint = `${ownerConfig.url}${req.path}`;

    try {
      const response = await ownerRequestImpl(ownerConfig, req);
      let payload: unknown;
      try {
        payload = response.rawBody.length > 0 ? JSON.parse(response.rawBody) : {};
      } catch {
        stderr.write(`Error: HTTP ${response.status} non-JSON response: ${response.rawBody}\n`);
        return 1;
      }

      if (!response.ok) {
        const errObj =
          typeof payload === 'object' && payload !== null && 'error' in payload
            ? (payload as { error?: { code?: string; message?: string } }).error
            : undefined;
        if (parsed.jsonOutput) {
          stdout.write(`${JSON.stringify(payload)}\n`);
        } else {
          const code = errObj?.code ?? `http_${response.status}`;
          const msg = errObj?.message ?? `Request failed with HTTP ${response.status}`;
          stderr.write(`Error [${code}]: ${msg}\n`);
        }
        return 1;
      }

      const result =
        typeof payload === 'object' && payload !== null && 'result' in payload
          ? (payload as { result: unknown }).result
          : payload;

      if (parsed.jsonOutput) {
        stdout.write(`${JSON.stringify(result)}\n`);
      } else {
        stdout.write(`${formatOwnerResult(parsed.action, result)}\n`);
      }
      return 0;
    } catch (err) {
      stderr.write(
        `Error: failed to contact Fish Owner Plane (${endpoint}): ${
          err instanceof Error ? err.message : String(err)
        }\n`,
      );
      return 1;
    }
  }

  let config: { url: string; token: string };
  try {
    config = resolveCliConfig({
      urlOverride: parsed.urlOverride,
      env: deps?.env,
      tokenFilePath: deps?.tokenFilePath,
    });
  } catch (err) {
    stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  if (parsed.kind === 'mcp') {
    await runMcpStdioBridge({
      url: config.url,
      token: config.token,
      stdin: deps?.stdin,
      stdout,
      stderr,
      fetchImpl,
    });
    return 0;
  }

  const endpoint = `${config.url}/api/v1/tools/${parsed.toolName}`;
  try {
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${config.token}`,
      },
      body: JSON.stringify(parsed.args),
    });

    const text = await response.text();
    let payload: unknown;
    try {
      payload = text.length > 0 ? JSON.parse(text) : {};
    } catch {
      stderr.write(`Error: HTTP ${response.status} non-JSON response: ${text}\n`);
      return 1;
    }

    if (!response.ok) {
      const errObj =
        typeof payload === 'object' && payload !== null && 'error' in payload
          ? (payload as { error?: { code?: string; message?: string } }).error
          : undefined;
      if (parsed.jsonOutput) {
        stdout.write(`${JSON.stringify(payload)}\n`);
      } else {
        const code = errObj?.code ?? `http_${response.status}`;
        const msg = errObj?.message ?? `Request failed with HTTP ${response.status}`;
        stderr.write(`Error [${code}]: ${msg}\n`);
      }
      return 1;
    }

    const result =
      typeof payload === 'object' && payload !== null && 'result' in payload
        ? (payload as { result: unknown }).result
        : payload;

    if (parsed.toolName === 'browser_screenshot' && parsed.outFile) {
      const shot = result as BrowserScreenshotResponse;
      const resolvedPath = path.resolve(parsed.outFile);
      fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
      fs.writeFileSync(resolvedPath, Buffer.from(shot.dataBase64, 'base64'));
    }

    if (parsed.jsonOutput) {
      stdout.write(`${JSON.stringify(result)}\n`);
    } else {
      stdout.write(`${formatCompactResult(parsed.toolName, result, parsed.outFile)}\n`);
    }
    return 0;
  } catch (err) {
    stderr.write(
      `Error: failed to contact Fish Agent Plane (${endpoint}): ${
        err instanceof Error ? err.message : String(err)
      }\n`,
    );
    return 1;
  }
}

function isDirectEntrypoint(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) {
    return false;
  }
  try {
    const currentFile = fs.realpathSync(fileURLToPath(import.meta.url));
    const entryFile = fs.realpathSync(argv1);
    return currentFile === entryFile;
  } catch {
    return false;
  }
}

if (isDirectEntrypoint()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
