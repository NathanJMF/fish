import crypto from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import net from 'node:net';
import type tls from 'node:tls';
import {
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  AgentTokenScopeSchema,
  OWNER_PROTOCOL_HEADER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_TOKEN_PREFIX,
  OWNER_TOKEN_REGEX,
  SHA256_HEX_REGEX,
  SessionIdSchema,
  isIpInCidr,
  parseCidr,
  type AgentTokenScope,
  type OwnerTokenInfo,
  type ParsedCidr,
  type SessionId,
} from '@fish/protocol';

export {
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  OWNER_PROTOCOL_HEADER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_TOKEN_PREFIX,
  OWNER_TOKEN_REGEX,
};

export * from './sensitive-fs.js';

export const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES = 10;
export const DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS = 60_000;
export const DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS = 10_000;

const LAN_HOSTNAME_SUFFIXES = ['.lan', '.local', '.home.arpa', '.internal', '.localhost'] as const;
const ROUTER_HOSTNAMES = new Set<string>([
  'localhost',
  'tplinkwifi.net',
  'tplinkrepeater.net',
  'routerlogin.net',
  'routerlogin.com',
  'mywifiext.net',
  'fritz.box',
  'orbilogin.com',
  'orbilogin.net',
  'router.asus.com',
  'linksyssmartwifi.com',
]);

const QUERY_TOKEN_PARAM_NAMES = new Set<string>([
  'token',
  'access_token',
  'bearer',
  'auth',
  'owner_token',
  'api_key',
]);

function sha256Buffer(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function normalizeAgentScopes(
  rawScopes: Partial<AgentTokenScope> | undefined,
  isRemoteLan: boolean,
): AgentTokenScope {
  const parsed = AgentTokenScopeSchema.parse(rawScopes ?? {});
  return {
    allowKeeperFill: isRemoteLan ? rawScopes?.allowKeeperFill === true : parsed.allowKeeperFill,
    allowLanTargets: parsed.allowLanTargets,
    allowFileUpload: parsed.allowFileUpload,
  };
}

function computeExpiresAt(ttlSec: number | undefined, nowMs: number): string | null {
  if (ttlSec === undefined) {
    return null;
  }
  if (!Number.isInteger(ttlSec) || ttlSec < 1) {
    throw new Error('ttlSec must be a positive integer');
  }
  return new Date(nowMs + ttlSec * 1000).toISOString();
}

function isTimestampExpired(expiresAt: string | null, nowMs: number): boolean {
  if (!expiresAt) {
    return false;
  }
  const expiresMs = Date.parse(expiresAt);
  return Number.isNaN(expiresMs) || nowMs >= expiresMs;
}

// ============================================================================
// 1. Agent Plane Token Store (`ftk_<64-hex>`)
// ============================================================================

export interface AgentTokenStoreOptions {
  /** Optional pre-seeded local agent token (must match `ftk_<64-hex>`). */
  preSeededLocalToken?: string;
  localAgentId?: string;
  localLabel?: string;
  localScopes?: Partial<AgentTokenScope>;
  localIsAdmin?: boolean;
}

export interface IssueAgentTokenOptions {
  agentId: string;
  label?: string;
  scopes?: Partial<AgentTokenScope>;
  isRemoteLan?: boolean;
  isAdmin?: boolean;
  tokenId?: string;
  ttlSec?: number;
}

export interface AgentTokenRecordSummary {
  tokenId: string;
  agentId: string;
  label?: string;
  scopes: AgentTokenScope;
  isRemoteLan: boolean;
  isAdmin: boolean;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revoked: boolean;
}

export interface AuthenticatedAgent {
  tokenId: string;
  agentId: string;
  scopes: AgentTokenScope;
  isRemoteLan: boolean;
  isAdmin: boolean;
}

interface StoredAgentTokenEntry {
  tokenId: string;
  agentId: string;
  label?: string;
  /** SHA-256 digest of the bearer token (plaintext is NEVER stored). */
  tokenHash: Buffer;
  scopes: AgentTokenScope;
  isRemoteLan: boolean;
  isAdmin: boolean;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revoked: boolean;
  ownedSessionIds: Set<SessionId>;
}

/**
 * Agent Plane bearer token store holding ONLY SHA-256 hashes of `ftk_<64-hex>` tokens,
 * with constant-time verification, strict cross-plane isolation, least-privilege scopes,
 * and per-token session ownership (strictly excluding `ownerOnly` sessions).
 */
export class AgentTokenStore {
  private readonly entries: StoredAgentTokenEntry[] = [];
  private readonly byId = new Map<string, StoredAgentTokenEntry>();
  private readonly ownerOnlySessionIds = new Set<SessionId>();

  public constructor(options?: AgentTokenStoreOptions) {
    if (options?.preSeededLocalToken !== undefined) {
      this.registerToken(options.preSeededLocalToken, {
        agentId: options.localAgentId ?? 'local-agent',
        label: options.localLabel ?? 'local-agent',
        scopes: options.localScopes,
        isAdmin: options.localIsAdmin ?? false,
        isRemoteLan: false,
      });
    }
  }

  public issueToken(options: IssueAgentTokenOptions): {
    token: string;
    record: AgentTokenRecordSummary;
    info: OwnerTokenInfo;
  } {
    const token = `${AGENT_TOKEN_PREFIX}${crypto.randomBytes(32).toString('hex')}`;
    const record = this.registerToken(token, options);
    return { token, record, info: this.recordToOwnerTokenInfo(record) };
  }

  public registerToken(
    plaintextToken: string,
    options: IssueAgentTokenOptions,
  ): AgentTokenRecordSummary {
    if (typeof plaintextToken !== 'string' || !AGENT_TOKEN_REGEX.test(plaintextToken)) {
      throw new Error(
        `Agent bearer token must match strict format ${AGENT_TOKEN_PREFIX}<64 lowercase hex chars>`,
      );
    }

    const agentId = options.agentId.trim();
    if (agentId.length === 0 || agentId.length > 128) {
      throw new Error('agentId must be a non-empty string up to 128 characters');
    }

    const tokenId = options.tokenId?.trim() || `atok_${crypto.randomBytes(12).toString('hex')}`;
    if (this.byId.has(tokenId)) {
      throw new Error(`Duplicate agent tokenId: ${tokenId}`);
    }

    const isRemoteLan = options.isRemoteLan === true;
    const isAdmin = options.isAdmin === true;
    const scopes = normalizeAgentScopes(options.scopes, isRemoteLan);
    const nowMs = Date.now();
    const label = options.label?.trim();

    const entry: StoredAgentTokenEntry = {
      tokenId,
      agentId,
      ...(label ? { label } : {}),
      tokenHash: sha256Buffer(plaintextToken),
      scopes,
      isRemoteLan,
      isAdmin,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: computeExpiresAt(options.ttlSec, nowMs),
      lastUsedAt: null,
      revoked: false,
      ownedSessionIds: new Set<SessionId>(),
    };

    this.entries.push(entry);
    this.byId.set(tokenId, entry);

    return this.toSummary(entry);
  }

  /**
   * Constant-time SHA-256 verification across all stored Agent tokens.
   * Strictly enforces `ftk_<64-hex>` prefix so `fown_` Owner tokens NEVER authenticate here.
   */
  public verifyToken(plaintextToken: string, nowMs = Date.now()): AuthenticatedAgent | null {
    if (typeof plaintextToken !== 'string' || !AGENT_TOKEN_REGEX.test(plaintextToken)) {
      return null;
    }

    const candidateHash = sha256Buffer(plaintextToken);
    let matched: StoredAgentTokenEntry | null = null;

    for (const entry of this.entries) {
      const hashMatches =
        entry.tokenHash.length === candidateHash.length &&
        crypto.timingSafeEqual(entry.tokenHash, candidateHash);
      if (hashMatches && !entry.revoked && !isTimestampExpired(entry.expiresAt, nowMs)) {
        matched = entry;
      }
    }

    if (!matched) {
      return null;
    }

    matched.lastUsedAt = new Date(nowMs).toISOString();

    return {
      tokenId: matched.tokenId,
      agentId: matched.agentId,
      scopes: { ...matched.scopes },
      isRemoteLan: matched.isRemoteLan,
      isAdmin: matched.isAdmin,
    };
  }

  public revokeToken(tokenId: string): boolean {
    const entry = this.byId.get(tokenId);
    if (!entry) {
      return false;
    }
    entry.revoked = true;
    return true;
  }

  public hasTokenId(tokenId: string): boolean {
    return this.byId.has(tokenId);
  }

  public listTokens(): AgentTokenRecordSummary[] {
    return this.entries.map((entry) => this.toSummary(entry));
  }

  public listOwnerTokenInfos(): OwnerTokenInfo[] {
    return this.entries.map((entry) => this.recordToOwnerTokenInfo(this.toSummary(entry)));
  }

  public markOwnerOnlySession(sessionId: SessionId, ownerOnly = true): void {
    const parsedId = SessionIdSchema.parse(sessionId);
    if (ownerOnly) {
      this.ownerOnlySessionIds.add(parsedId);
      for (const entry of this.entries) {
        entry.ownedSessionIds.delete(parsedId);
      }
    } else {
      this.ownerOnlySessionIds.delete(parsedId);
    }
  }

  public isOwnerOnlySession(sessionId: SessionId): boolean {
    return this.ownerOnlySessionIds.has(sessionId);
  }

  public registerOwnedSession(tokenId: string, sessionId: SessionId): void {
    const parsedId = SessionIdSchema.parse(sessionId);
    if (this.ownerOnlySessionIds.has(parsedId)) {
      throw new Error(`Cannot assign ownerOnly session "${parsedId}" to an agent token`);
    }
    const entry = this.byId.get(tokenId);
    if (!entry) {
      throw new Error(`Unknown agent tokenId: ${tokenId}`);
    }
    entry.ownedSessionIds.add(parsedId);
  }

  public releaseOwnedSession(sessionId: SessionId): void {
    this.ownerOnlySessionIds.delete(sessionId);
    for (const entry of this.entries) {
      entry.ownedSessionIds.delete(sessionId);
    }
  }

  /**
   * Checks whether an authenticated agent may access `sessionId`.
   * Security invariant: `ownerOnly` sessions are NEVER accessible to any agent token,
   * even when `auth.isAdmin === true`.
   */
  public canAccessSession(
    auth: AuthenticatedAgent,
    sessionId: SessionId,
    parentSessionId?: SessionId | null,
    ownerOnly?: boolean,
  ): boolean {
    if (ownerOnly === true || this.ownerOnlySessionIds.has(sessionId)) {
      return false;
    }
    if (parentSessionId && this.ownerOnlySessionIds.has(parentSessionId)) {
      return false;
    }
    if (auth.isAdmin) {
      return true;
    }
    const entry = this.byId.get(auth.tokenId);
    if (!entry || entry.revoked) {
      return false;
    }
    if (entry.ownedSessionIds.has(sessionId)) {
      return true;
    }
    if (parentSessionId && entry.ownedSessionIds.has(parentSessionId)) {
      entry.ownedSessionIds.add(sessionId);
      return true;
    }
    return false;
  }

  public getOwnedSessionIds(tokenId: string): ReadonlySet<SessionId> {
    const entry = this.byId.get(tokenId);
    if (!entry) {
      return new Set<SessionId>();
    }
    return new Set(entry.ownedSessionIds);
  }

  private toSummary(entry: StoredAgentTokenEntry): AgentTokenRecordSummary {
    return {
      tokenId: entry.tokenId,
      agentId: entry.agentId,
      ...(entry.label ? { label: entry.label } : {}),
      scopes: { ...entry.scopes },
      isRemoteLan: entry.isRemoteLan,
      isAdmin: entry.isAdmin,
      createdAt: entry.createdAt,
      expiresAt: entry.expiresAt,
      lastUsedAt: entry.lastUsedAt,
      revoked: entry.revoked,
    };
  }

  private recordToOwnerTokenInfo(record: AgentTokenRecordSummary): OwnerTokenInfo {
    return {
      tokenId: record.tokenId,
      kind: 'agent',
      ...(record.label ? { label: record.label } : { label: record.agentId }),
      scope: { ...record.scopes },
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      lastUsedAt: record.lastUsedAt,
      revoked: record.revoked,
    };
  }
}

// ============================================================================
// 2. Owner Plane Token Store (`fown_<64-hex>`)
// ============================================================================

export interface OwnerTokenStoreOptions {
  /**
   * When `true`, Bearer `fown_` tokens are rejected unless accompanied by a verified mTLS client cert
   * (and `verifyToken` returns `null` for Bearer-only checks).
   */
  mtlsOnly?: boolean;
  /** Optional pre-seeded local Owner token (must match `fown_<64-hex>`). */
  preSeededOwnerToken?: string;
  preSeededLabel?: string;
}

export interface IssueOwnerTokenOptions {
  label?: string;
  tokenId?: string;
  ttlSec?: number;
}

export interface OwnerTokenRecordSummary {
  tokenId: string;
  label?: string;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revoked: boolean;
}

export interface AuthenticatedOwnerToken {
  tokenId: string;
  label?: string;
}

interface StoredOwnerTokenEntry {
  tokenId: string;
  label?: string;
  /** SHA-256 digest of the owner token (plaintext is NEVER stored). */
  tokenHash: Buffer;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revoked: boolean;
}

/**
 * Separate Owner Plane bearer token store holding ONLY SHA-256 hashes of `fown_<64-hex>` tokens,
 * with constant-time verification, strict cross-plane isolation, and optional `mtlsOnly` mode.
 */
export class OwnerTokenStore {
  public readonly mtlsOnly: boolean;
  private readonly entries: StoredOwnerTokenEntry[] = [];
  private readonly byId = new Map<string, StoredOwnerTokenEntry>();

  public constructor(options?: OwnerTokenStoreOptions) {
    this.mtlsOnly = options?.mtlsOnly === true;
    if (options?.preSeededOwnerToken !== undefined) {
      this.registerToken(options.preSeededOwnerToken, {
        label: options.preSeededLabel ?? 'local-owner',
      });
    }
  }

  public issueToken(options?: IssueOwnerTokenOptions): {
    token: string;
    record: OwnerTokenRecordSummary;
    info: OwnerTokenInfo;
  } {
    const token = `${OWNER_TOKEN_PREFIX}${crypto.randomBytes(32).toString('hex')}`;
    const record = this.registerToken(token, options);
    return { token, record, info: this.recordToOwnerTokenInfo(record) };
  }

  public registerToken(
    plaintextToken: string,
    options?: IssueOwnerTokenOptions,
  ): OwnerTokenRecordSummary {
    if (typeof plaintextToken !== 'string' || !OWNER_TOKEN_REGEX.test(plaintextToken)) {
      throw new Error(
        `Owner bearer token must match strict format ${OWNER_TOKEN_PREFIX}<64 lowercase hex chars>`,
      );
    }

    const tokenId = options?.tokenId?.trim() || `otok_${crypto.randomBytes(12).toString('hex')}`;
    if (this.byId.has(tokenId)) {
      throw new Error(`Duplicate owner tokenId: ${tokenId}`);
    }

    const nowMs = Date.now();
    const label = options?.label?.trim();

    const entry: StoredOwnerTokenEntry = {
      tokenId,
      ...(label ? { label } : {}),
      tokenHash: sha256Buffer(plaintextToken),
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: computeExpiresAt(options?.ttlSec, nowMs),
      lastUsedAt: null,
      revoked: false,
    };

    this.entries.push(entry);
    this.byId.set(tokenId, entry);

    return this.toSummary(entry);
  }

  /**
   * Constant-time SHA-256 verification across all stored Owner tokens.
   * Strictly enforces `fown_<64-hex>` prefix so `ftk_` Agent tokens NEVER authenticate here.
   * Rejects Bearer-only verification when `mtlsOnly` is enabled unless `options.mtlsVerified === true`.
   */
  public verifyToken(
    plaintextToken: string,
    options?: { nowMs?: number; mtlsVerified?: boolean },
  ): AuthenticatedOwnerToken | null {
    if (this.mtlsOnly && options?.mtlsVerified !== true) {
      return null;
    }
    if (typeof plaintextToken !== 'string' || !OWNER_TOKEN_REGEX.test(plaintextToken)) {
      return null;
    }

    const nowMs = options?.nowMs ?? Date.now();
    const candidateHash = sha256Buffer(plaintextToken);
    let matched: StoredOwnerTokenEntry | null = null;

    for (const entry of this.entries) {
      const hashMatches =
        entry.tokenHash.length === candidateHash.length &&
        crypto.timingSafeEqual(entry.tokenHash, candidateHash);
      if (hashMatches && !entry.revoked && !isTimestampExpired(entry.expiresAt, nowMs)) {
        matched = entry;
      }
    }

    if (!matched) {
      return null;
    }

    matched.lastUsedAt = new Date(nowMs).toISOString();

    return {
      tokenId: matched.tokenId,
      ...(matched.label ? { label: matched.label } : {}),
    };
  }

  public revokeToken(tokenId: string): boolean {
    const entry = this.byId.get(tokenId);
    if (!entry) {
      return false;
    }
    entry.revoked = true;
    return true;
  }

  public hasTokenId(tokenId: string): boolean {
    return this.byId.has(tokenId);
  }

  public listTokens(): OwnerTokenRecordSummary[] {
    return this.entries.map((entry) => this.toSummary(entry));
  }

  public listOwnerTokenInfos(): OwnerTokenInfo[] {
    return this.entries.map((entry) => this.recordToOwnerTokenInfo(this.toSummary(entry)));
  }

  private toSummary(entry: StoredOwnerTokenEntry): OwnerTokenRecordSummary {
    return {
      tokenId: entry.tokenId,
      ...(entry.label ? { label: entry.label } : {}),
      createdAt: entry.createdAt,
      expiresAt: entry.expiresAt,
      lastUsedAt: entry.lastUsedAt,
      revoked: entry.revoked,
    };
  }

  private recordToOwnerTokenInfo(record: OwnerTokenRecordSummary): OwnerTokenInfo {
    return {
      tokenId: record.tokenId,
      kind: 'owner',
      ...(record.label ? { label: record.label } : {}),
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      lastUsedAt: record.lastUsedAt,
      revoked: record.revoked,
    };
  }
}

// ============================================================================
// 3. Host Header, URL Scrubbing, IP & Fail-Closed CIDR Guards
// ============================================================================

export interface ParsedHostHeader {
  host: string;
  port: number | null;
}

/**
 * Strict RFC 9110 Host header parser to defeat DNS rebinding and malformed Host header injection.
 */
export function extractHostAndPortFromHostHeader(hostHeader: string): ParsedHostHeader | null {
  if (
    typeof hostHeader !== 'string' ||
    hostHeader.length === 0 ||
    hostHeader.length > 255 ||
    hostHeader.trim() !== hostHeader ||
    /[\s\u0000-\u001F\u007F/\\?#@]/.test(hostHeader)
  ) {
    return null;
  }

  let host: string;
  let portStr: string | null = null;

  if (hostHeader.startsWith('[')) {
    const closingIdx = hostHeader.indexOf(']');
    if (closingIdx <= 1) {
      return null;
    }
    host = hostHeader.slice(1, closingIdx).toLowerCase();
    if (net.isIP(host) !== 6) {
      return null;
    }
    const remainder = hostHeader.slice(closingIdx + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':')) {
        return null;
      }
      portStr = remainder.slice(1);
    }
  } else {
    const firstColon = hostHeader.indexOf(':');
    const lastColon = hostHeader.lastIndexOf(':');
    if (firstColon !== lastColon) {
      return null;
    }
    if (firstColon !== -1) {
      host = hostHeader.slice(0, firstColon).toLowerCase();
      portStr = hostHeader.slice(firstColon + 1);
    } else {
      host = hostHeader.toLowerCase();
    }
  }

  if (host.length === 0 || host.endsWith('.')) {
    return null;
  }

  let port: number | null = null;
  if (portStr !== null) {
    if (!/^\d{1,5}$/.test(portStr)) {
      return null;
    }
    port = Number.parseInt(portStr, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
  }

  return { host, port };
}

export function normalizeAllowedHost(rawHost: string): string {
  const trimmed = rawHost.trim().toLowerCase();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function buildAllowedHostSet(extraAllowedHosts?: readonly string[]): Set<string> {
  const set = new Set<string>(['127.0.0.1', 'localhost', '::1']);
  if (extraAllowedHosts) {
    for (const raw of extraAllowedHosts) {
      const normalized = normalizeAllowedHost(raw);
      if (normalized.length > 0) {
        set.add(normalized);
      }
    }
  }
  return set;
}

export function isAllowedHostHeader(
  hostHeader: string | undefined,
  allowedHosts: ReadonlySet<string>,
): boolean {
  if (!hostHeader) {
    return false;
  }
  const parsed = extractHostAndPortFromHostHeader(hostHeader);
  if (!parsed) {
    return false;
  }
  return allowedHosts.has(parsed.host);
}

/**
 * Strips all query parameters and fragments from a request URL before logging so tokens or sensitive
 * query strings can never leak into logs.
 */
export function scrubUrlForLog(rawUrl: string | undefined): string {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return '/';
  }
  const queryIdx = rawUrl.indexOf('?');
  const hashIdx = rawUrl.indexOf('#');
  let endIdx = rawUrl.length;
  if (queryIdx !== -1 && queryIdx < endIdx) {
    endIdx = queryIdx;
  }
  if (hashIdx !== -1 && hashIdx < endIdx) {
    endIdx = hashIdx;
  }
  return rawUrl.slice(0, endIdx) || '/';
}

const LOOPBACK_IPV4_CIDR = parseCidr('127.0.0.0/8')!;
const LOOPBACK_IPV6_CIDR = parseCidr('::1/128')!;

function ipv4ToUint32(ip: string): number | null {
  if (net.isIP(ip) !== 4) {
    return null;
  }
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    const n = Number.parseInt(part, 10);
    if (Number.isNaN(n) || n < 0 || n > 255) {
      return null;
    }
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc;
}

function expandIpv6ToBigInt(rawIp: string): bigint | null {
  const ip = rawIp.split('%')[0]!.toLowerCase();
  if (net.isIP(ip) !== 6) {
    return null;
  }

  let working = ip;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4Part = working.slice(lastColon + 1);
    const v4 = ipv4ToUint32(v4Part);
    if (v4 === null) {
      return null;
    }
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const sides = working.split('::');
  if (sides.length > 2) {
    return null;
  }
  const left = sides[0] ? sides[0].split(':').filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (sides.length === 1 && missing !== 0)) {
    return null;
  }
  const groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) {
    return null;
  }

  let acc = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    acc = (acc << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return acc;
}

function formatCanonicalIpv6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  let runLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (runStart === -1) {
        runStart = i;
        runLen = 1;
      } else {
        runLen += 1;
      }
      if (runLen > bestLen) {
        bestStart = runStart;
        bestLen = runLen;
      }
    } else {
      runStart = -1;
      runLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

/**
 * Canonicalizes an IP address: strips brackets and IPv6 zone IDs, lowercases,
 * unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1` -> `127.0.0.1`), and canonicalizes IPv6 compression.
 */
export function normalizeIpAddress(rawIp: string): string {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0]!.toLowerCase();
  if (net.isIP(cleaned) === 4) {
    return cleaned;
  }
  if (net.isIP(cleaned) === 6) {
    const v6 = expandIpv6ToBigInt(cleaned);
    if (v6 !== null) {
      if ((v6 >> 32n) === 0xffffn) {
        const v4 = Number(v6 & 0xffffffffn);
        return [
          (v4 >>> 24) & 0xff,
          (v4 >>> 16) & 0xff,
          (v4 >>> 8) & 0xff,
          v4 & 0xff,
        ].join('.');
      }
      return formatCanonicalIpv6(v6);
    }
    return cleaned;
  }
  return cleaned;
}

/**
 * Returns `true` strictly for IP loopback literals (`127.0.0.0/8`, `::1`, or `::ffff:127.x.x.x`).
 */
export function isLoopbackIp(rawIp: string): boolean {
  const normalized = normalizeIpAddress(rawIp);
  if (net.isIP(normalized) === 0) {
    return false;
  }
  return isIpInCidr(normalized, LOOPBACK_IPV4_CIDR) || isIpInCidr(normalized, LOOPBACK_IPV6_CIDR);
}

/**
 * Returns `true` for loopback bind hosts (`localhost`, `127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`).
 */
export function isLoopbackAddress(rawHost: string): boolean {
  const normalized = normalizeIpAddress(rawHost);
  if (normalized === 'localhost') {
    return true;
  }
  return isLoopbackIp(normalized);
}

export type RemoteIpCheckResult =
  | { readonly ok: true; readonly canonicalIp: string }
  | { readonly ok: false; readonly reason: string };

/**
 * Fail-closed socket peer IP & CIDR guard:
 * - Rejects missing/empty/unparseable `remoteAddress` unconditionally.
 * - On loopback bind: permits ONLY loopback IPs (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`).
 * - On non-loopback bind: permits loopback OR any IP matching `allowedCidrs` via `@fish/protocol`'s `isIpInCidr`.
 */
export function checkRemoteIpAllowed(
  remoteAddress: string | undefined,
  isLoopbackBind: boolean,
  allowedCidrs: readonly ParsedCidr[],
): RemoteIpCheckResult {
  if (typeof remoteAddress !== 'string' || remoteAddress.trim().length === 0) {
    return { ok: false, reason: 'Missing peer remoteAddress (fail-closed)' };
  }

  const canonicalIp = normalizeIpAddress(remoteAddress);
  if (net.isIP(canonicalIp) === 0) {
    return { ok: false, reason: 'Unparseable peer remoteAddress (fail-closed)' };
  }

  if (isLoopbackIp(canonicalIp)) {
    return { ok: true, canonicalIp };
  }

  if (isLoopbackBind) {
    return { ok: false, reason: 'Non-loopback peer IP rejected on loopback-bound server' };
  }

  const matched = allowedCidrs.some((cidr) => isIpInCidr(canonicalIp, cidr));
  if (!matched) {
    return { ok: false, reason: 'Client IP address is not permitted by allowed CIDRs' };
  }

  return { ok: true, canonicalIp };
}

const PRIVATE_OR_LOCAL_CIDRS: readonly ParsedCidr[] = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '100.64.0.0/10',
  '0.0.0.0/8',
  '::1/128',
  '::/128',
  'fc00::/7',
  'fe80::/10',
].map((c) => {
  const parsed = parseCidr(c);
  if (!parsed) {
    throw new Error(`Invalid built-in CIDR: ${c}`);
  }
  return parsed;
});

/**
 * Returns `true` if the URL targets a loopback, RFC1918, ULA, link-local, `.lan`/`.local`
 * or well-known LAN router hostname.
 */
export function isLanOrLocalTargetUrl(rawUrl: string): boolean {
  if (rawUrl === 'about:blank') {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  const hostname = normalizeIpAddress(parsed.hostname).replace(/\.+$/, '');
  if (net.isIP(hostname) !== 0) {
    return PRIVATE_OR_LOCAL_CIDRS.some((cidr) => isIpInCidr(hostname, cidr));
  }
  if (ROUTER_HOSTNAMES.has(hostname)) {
    return true;
  }
  if (LAN_HOSTNAME_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    return true;
  }
  if (!hostname.includes('.')) {
    return true;
  }
  return false;
}

export interface AgentBindValidationConfig {
  host: string;
  tokenStore?: AgentTokenStore;
}

/**
 * Validates Agent Plane bind configuration: strictly loopback-only with an explicit `AgentTokenStore`.
 */
export function validateAgentBindConfiguration(config: AgentBindValidationConfig): {
  isLoopbackBind: true;
} {
  if (!config.tokenStore) {
    throw new Error('Agent Plane requires an explicit AgentTokenStore');
  }
  if (!isLoopbackAddress(config.host)) {
    throw new Error(
      `Refusing to bind Agent Plane to non-loopback address "${config.host}"; Agent Plane is strictly loopback-only`,
    );
  }
  return { isLoopbackBind: true };
}

export interface OwnerBindValidationConfig {
  host: string;
  ownerTokenStore?: OwnerTokenStore;
  ownerAllowedCidrs?: readonly string[];
  hasClientCa?: boolean;
}

/**
 * Validates Owner Plane bind configuration:
 * - Parses all `ownerAllowedCidrs` using `@fish/protocol`'s strict `parseCidr` (explicitly rejecting `0.0.0.0/0` and `::/0`).
 * - Rejects non-loopback binds unless `ownerAllowedCidrs` is non-empty.
 * - Rejects `mtlsOnly` mode when no Owner Client CA is configured.
 */
export function validateOwnerBindConfiguration(config: OwnerBindValidationConfig): {
  isLoopbackBind: boolean;
  parsedCidrs: ParsedCidr[];
} {
  if (!config.ownerTokenStore) {
    throw new Error('Owner Plane requires an explicit OwnerTokenStore');
  }
  if (config.ownerTokenStore.mtlsOnly && !config.hasClientCa) {
    throw new Error('Owner Plane mtlsOnly mode requires ownerClientCaCert / clientCa configuration');
  }

  const isLoopbackBind = isLoopbackAddress(config.host);
  const parsedCidrs: ParsedCidr[] = [];

  if (config.ownerAllowedCidrs) {
    for (const rawCidr of config.ownerAllowedCidrs) {
      const parsed = parseCidr(rawCidr);
      if (!parsed) {
        throw new Error(
          `Invalid or disallowed CIDR in ownerAllowedCidrs: "${rawCidr}" (0.0.0.0/0 and ::/0 are forbidden)`,
        );
      }
      parsedCidrs.push(parsed);
    }
  }

  if (!isLoopbackBind && parsedCidrs.length === 0) {
    throw new Error(
      `Refusing to bind Owner Plane to non-loopback address "${config.host}" without explicit ownerAllowedCidrs`,
    );
  }

  return { isLoopbackBind, parsedCidrs };
}

// ============================================================================
// 4. Per-IP Auth Failure Rate Limiter (Sliding Window, Bounded Memory)
// ============================================================================

export interface AuthRateLimiterOptions {
  /** Maximum failures permitted within `windowMs` before returning `429` (default: 10). */
  maxFailures?: number;
  /** Sliding window duration in milliseconds (default: 60_000). */
  windowMs?: number;
  /** Maximum distinct IPs tracked concurrently to prevent memory DoS (default: 10_000). */
  maxTrackedIps?: number;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  retryAfterSec: number;
  remaining: number;
  failureCount: number;
}

/**
 * Sliding-window per-IP authentication failure rate limiter with canonicalized IP keys
 * and bounded map capacity to defend against brute-force and IP-churn memory DoS.
 */
export class AuthRateLimiter {
  public readonly maxFailures: number;
  public readonly windowMs: number;
  public readonly maxTrackedIps: number;
  private readonly buckets = new Map<string, number[]>();

  public constructor(options?: AuthRateLimiterOptions) {
    this.maxFailures = options?.maxFailures ?? DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES;
    this.windowMs = options?.windowMs ?? DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS;
    this.maxTrackedIps = options?.maxTrackedIps ?? DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS;

    if (!Number.isInteger(this.maxFailures) || this.maxFailures < 1) {
      throw new Error('AuthRateLimiter maxFailures must be a positive integer');
    }
    if (!Number.isInteger(this.windowMs) || this.windowMs < 100) {
      throw new Error('AuthRateLimiter windowMs must be an integer >= 100');
    }
    if (!Number.isInteger(this.maxTrackedIps) || this.maxTrackedIps < 1) {
      throw new Error('AuthRateLimiter maxTrackedIps must be a positive integer');
    }
  }

  public check(rawIp: string, nowMs = Date.now()): RateLimitCheckResult {
    const key = normalizeIpAddress(rawIp);
    const active = this.pruneBucket(key, nowMs);
    if (active.length >= this.maxFailures) {
      const oldest = active[0]!;
      const retryAfterMs = Math.max(1000, oldest + this.windowMs - nowMs);
      return {
        allowed: false,
        retryAfterSec: Math.ceil(retryAfterMs / 1000),
        remaining: 0,
        failureCount: active.length,
      };
    }
    return {
      allowed: true,
      retryAfterSec: 0,
      remaining: Math.max(0, this.maxFailures - active.length),
      failureCount: active.length,
    };
  }

  public recordFailure(rawIp: string, nowMs = Date.now()): {
    limited: boolean;
    retryAfterSec: number;
    failureCount: number;
  } {
    const key = normalizeIpAddress(rawIp);
    let active = this.pruneBucket(key, nowMs);

    if (!this.buckets.has(key)) {
      this.ensureCapacity(nowMs);
    }

    active = [...active, nowMs];
    // Refresh insertion order so active attackers stay tracked ahead of stale entries.
    this.buckets.delete(key);
    this.buckets.set(key, active);

    if (active.length >= this.maxFailures) {
      const oldest = active[0]!;
      const retryAfterMs = Math.max(1000, oldest + this.windowMs - nowMs);
      return {
        limited: true,
        retryAfterSec: Math.ceil(retryAfterMs / 1000),
        failureCount: active.length,
      };
    }

    return {
      limited: false,
      retryAfterSec: 0,
      failureCount: active.length,
    };
  }

  public reset(rawIp?: string): void {
    if (rawIp === undefined) {
      this.buckets.clear();
      return;
    }
    this.buckets.delete(normalizeIpAddress(rawIp));
  }

  public size(): number {
    return this.buckets.size;
  }

  private pruneBucket(key: string, nowMs: number): number[] {
    const existing = this.buckets.get(key);
    if (!existing) {
      return [];
    }
    const cutoff = nowMs - this.windowMs;
    const active = existing.filter((ts) => ts > cutoff);
    if (active.length === 0) {
      this.buckets.delete(key);
      return [];
    }
    if (active.length !== existing.length) {
      this.buckets.set(key, active);
    }
    return active;
  }

  private ensureCapacity(nowMs: number): void {
    if (this.buckets.size < this.maxTrackedIps) {
      return;
    }
    const cutoff = nowMs - this.windowMs;
    for (const [ip, timestamps] of this.buckets) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        this.buckets.delete(ip);
      } else if (active.length !== timestamps.length) {
        this.buckets.set(ip, active);
      }
    }
    while (this.buckets.size >= this.maxTrackedIps) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.buckets.delete(oldestKey);
    }
  }
}

// ============================================================================
// 5. mTLS Client Certificate Verification Helper
// ============================================================================

export interface MtlsVerificationPolicy {
  /** Optional allowlist of 64-character lowercase SHA-256 leaf fingerprints. */
  allowedFingerprints?: readonly string[];
  /** Optional allowlist of certificate subjects (e.g. `CN=owner-workstation` or `CN=owner, OU=ops`). */
  allowedSubjects?: readonly string[];
}

export interface AuthenticatedMtlsClient {
  fingerprint256: string;
  subject: string;
  commonName?: string;
}

export type MtlsVerificationResult =
  | { readonly state: 'no_cert' }
  | { readonly state: 'verified'; readonly client: AuthenticatedMtlsClient }
  | { readonly state: 'rejected'; readonly reason: string };

function formatPeerSubject(subject: tls.PeerCertificate['subject'] | undefined): string {
  if (!subject || typeof subject !== 'object') {
    return '';
  }
  const orderedKeys = ['CN', 'OU', 'O', 'L', 'ST', 'C'];
  const entries: string[] = [];
  const seen = new Set<string>();

  for (const key of orderedKeys) {
    const val = (subject as unknown as Record<string, string | string[] | undefined>)[key];
    if (typeof val === 'string' && val.length > 0) {
      entries.push(`${key}=${val}`);
      seen.add(key);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.length > 0) {
          entries.push(`${key}=${item}`);
        }
      }
      seen.add(key);
    }
  }

  for (const [key, val] of Object.entries(subject as unknown as Record<string, unknown>)) {
    if (seen.has(key)) {
      continue;
    }
    if (typeof val === 'string' && val.length > 0) {
      entries.push(`${key}=${val}`);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.length > 0) {
          entries.push(`${key}=${item}`);
        }
      }
    }
  }

  return entries.join(', ');
}

function getSubjectAttributeValues(
  subject: tls.PeerCertificate['subject'] | undefined,
  attrName: string,
): string[] {
  if (!subject || typeof subject !== 'object') {
    return [];
  }
  const record = subject as unknown as Record<string, unknown>;
  const direct = record[attrName];
  if (typeof direct === 'string') {
    return [direct];
  }
  if (Array.isArray(direct)) {
    return direct.filter((item): item is string => typeof item === 'string');
  }
  return [];
}

function matchesAllowedSubject(
  subjectObj: tls.PeerCertificate['subject'] | undefined,
  formattedSubject: string,
  allowedPattern: string,
): boolean {
  const trimmed = allowedPattern.trim();
  if (trimmed.length === 0) {
    return false;
  }

  if (trimmed === formattedSubject) {
    return true;
  }

  if (!trimmed.includes('=')) {
    const cns = getSubjectAttributeValues(subjectObj, 'CN');
    return cns.includes(trimmed);
  }

  const parts = trimmed.split(',').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) {
    return false;
  }

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0 || eqIdx === part.length - 1) {
      return false;
    }
    const key = part.slice(0, eqIdx).trim();
    const expectedValue = part.slice(eqIdx + 1).trim();
    const actualValues = getSubjectAttributeValues(subjectObj, key);
    if (!actualValues.includes(expectedValue)) {
      return false;
    }
  }

  return true;
}

/**
 * Verifies a client certificate presented on an Owner Plane `tls.TLSSocket`.
 * Fail-closed: if a client presents an untrusted certificate, or one not matching configured
 * `allowedFingerprints` / `allowedSubjects`, returns `{ state: 'rejected', reason }`.
 */
export function verifyMtlsClientCertificate(
  socket: tls.TLSSocket | net.Socket,
  policy: MtlsVerificationPolicy,
): MtlsVerificationResult {
  const tlsSocket = socket as Partial<tls.TLSSocket>;
  if (typeof tlsSocket.getPeerCertificate !== 'function') {
    return { state: 'no_cert' };
  }

  const peerCert = tlsSocket.getPeerCertificate(false);
  const hasCert =
    peerCert !== null &&
    typeof peerCert === 'object' &&
    Object.keys(peerCert).length > 0 &&
    typeof peerCert.fingerprint256 === 'string' &&
    peerCert.fingerprint256.length > 0;

  if (!hasCert) {
    return { state: 'no_cert' };
  }

  if (tlsSocket.authorized !== true) {
    const authErr =
      tlsSocket.authorizationError instanceof Error
        ? tlsSocket.authorizationError.message
        : typeof tlsSocket.authorizationError === 'string'
          ? tlsSocket.authorizationError
          : 'Client certificate is not trusted by the Owner Client CA';
    return { state: 'rejected', reason: authErr };
  }

  const normalizedFingerprint = peerCert.fingerprint256.replaceAll(':', '').toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalizedFingerprint)) {
    return { state: 'rejected', reason: 'Invalid client certificate SHA-256 fingerprint' };
  }

  if (policy.allowedFingerprints && policy.allowedFingerprints.length > 0) {
    const candidateBuf = Buffer.from(normalizedFingerprint, 'utf8');
    let fpMatched = false;
    for (const allowedRaw of policy.allowedFingerprints) {
      const allowed = allowedRaw.replaceAll(':', '').toLowerCase();
      if (allowed.length === candidateBuf.length) {
        const allowedBuf = Buffer.from(allowed, 'utf8');
        if (crypto.timingSafeEqual(candidateBuf, allowedBuf)) {
          fpMatched = true;
        }
      }
    }
    if (!fpMatched) {
      return {
        state: 'rejected',
        reason: 'Client certificate fingerprint is not in ownerClientAllowedFingerprints',
      };
    }
  }

  const formattedSubject = formatPeerSubject(peerCert.subject);
  if (policy.allowedSubjects && policy.allowedSubjects.length > 0) {
    const subjectMatched = policy.allowedSubjects.some((allowed) =>
      matchesAllowedSubject(peerCert.subject, formattedSubject, allowed),
    );
    if (!subjectMatched) {
      return {
        state: 'rejected',
        reason: 'Client certificate subject is not in ownerClientAllowedSubjects',
      };
    }
  }

  const commonName = getSubjectAttributeValues(peerCert.subject, 'CN')[0];
  return {
    state: 'verified',
    client: {
      fingerprint256: normalizedFingerprint,
      subject: formattedSubject,
      ...(commonName ? { commonName } : {}),
    },
  };
}

// ============================================================================
// 6. Common Request Guards & Plane Authenticators
// ============================================================================

export function hasQueryTokenParam(url: URL): boolean {
  for (const key of url.searchParams.keys()) {
    if (QUERY_TOKEN_PARAM_NAMES.has(key.toLowerCase())) {
      return true;
    }
  }
  return false;
}

export function parseBearerToken(authHeader: string | string[] | undefined): string | null {
  if (typeof authHeader !== 'string') {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match || !match[1]) {
    return null;
  }
  return match[1];
}

export function isJsonContentType(contentTypeHeader: string | string[] | undefined): boolean {
  if (typeof contentTypeHeader !== 'string') {
    return false;
  }
  const mediaType = contentTypeHeader.split(';')[0]?.trim().toLowerCase();
  return mediaType === 'application/json';
}

export function checkContentLengthHeader(
  contentLengthHeader: string | string[] | undefined,
  maxBodyBytes: number,
):
  | { ok: true; declaredLength: number | null }
  | { ok: false; statusCode: 400 | 413; errorCode: string; message: string } {
  if (typeof contentLengthHeader !== 'string' || contentLengthHeader.trim().length === 0) {
    return { ok: true, declaredLength: null };
  }
  if (!/^\d+$/.test(contentLengthHeader.trim())) {
    return {
      ok: false,
      statusCode: 400,
      errorCode: 'invalid_content_length',
      message: 'Invalid Content-Length header',
    };
  }
  const declaredLength = Number.parseInt(contentLengthHeader.trim(), 10);
  if (!Number.isSafeInteger(declaredLength) || declaredLength < 0) {
    return {
      ok: false,
      statusCode: 400,
      errorCode: 'invalid_content_length',
      message: 'Invalid Content-Length header',
    };
  }
  if (declaredLength > maxBodyBytes) {
    return {
      ok: false,
      statusCode: 413,
      errorCode: 'payload_too_large',
      message: `Request body exceeds maximum size of ${maxBodyBytes} bytes`,
    };
  }
  return { ok: true, declaredLength };
}

export interface AgentHttpSecurityPolicy {
  tokenStore: AgentTokenStore;
  allowedHosts: ReadonlySet<string>;
  isLoopbackBind: true;
  maxBodyBytes: number;
  rateLimiter: AuthRateLimiter;
}

export type AgentAuthResult =
  | {
      ok: true;
      agent: AuthenticatedAgent;
      url: URL;
      remoteAddress: string;
    }
  | {
      ok: false;
      statusCode: 400 | 401 | 403 | 413 | 415 | 429;
      errorCode: string;
      message: string;
      wwwAuthenticate?: string;
      retryAfterSec?: number;
    };

/**
 * Enforces all Agent Plane HTTP security invariants:
 * - Fail-closed remote IP check (rejects missing `remoteAddress` and non-loopback peers)
 * - Strict Host header allowlist (anti-DNS-rebinding)
 * - Zero `Origin` header allowed & zero `Sec-Fetch-Site` header allowed
 * - Zero `?token=` query parameters
 * - Per-IP sliding-window auth rate limiting (`429 Too Many Requests` + `Retry-After`)
 * - Strict `Authorization: Bearer ftk_<64-hex>` (`AgentTokenStore` only)
 * - `Content-Type: application/json` + Content-Length cap on POST/PUT/PATCH
 */
export function authenticateAgentRequest(
  req: IncomingMessage,
  policy: AgentHttpSecurityPolicy,
  options?: { requireJsonContentType?: boolean },
): AgentAuthResult {
  const ipCheck = checkRemoteIpAllowed(req.socket?.remoteAddress, true, []);
  if (!ipCheck.ok) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden_client_ip',
      message: ipCheck.reason,
    };
  }

  const hostHeader = typeof req.headers.host === 'string' ? req.headers.host : undefined;
  if (!isAllowedHostHeader(hostHeader, policy.allowedHosts)) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden_host',
      message: 'Request Host header is not in the Agent Plane allowlist',
    };
  }

  if (req.headers.origin !== undefined) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden_origin',
      message: 'Requests carrying an Origin header are rejected by Agent Plane',
    };
  }

  if (req.headers['sec-fetch-site'] !== undefined) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden_sec_fetch_site',
      message: 'Requests carrying a Sec-Fetch-Site header are rejected by Agent Plane',
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(req.url ?? '/', `http://${hostHeader}`);
  } catch {
    return {
      ok: false,
      statusCode: 400,
      errorCode: 'invalid_url',
      message: 'Malformed request URL',
    };
  }

  if (hasQueryTokenParam(parsedUrl)) {
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'query_token_rejected',
      message: 'Query string tokens are forbidden; send Authorization: Bearer <token>',
      wwwAuthenticate: 'Bearer realm="fish-agent"',
    };
  }

  const rateCheck = policy.rateLimiter.check(ipCheck.canonicalIp);
  if (!rateCheck.allowed) {
    return {
      ok: false,
      statusCode: 429,
      errorCode: 'rate_limited',
      message: 'Too many authentication failures; retry later',
      retryAfterSec: rateCheck.retryAfterSec,
    };
  }

  const bearerToken = parseBearerToken(req.headers.authorization);
  if (!bearerToken) {
    policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'missing_bearer_token',
      message: 'Missing or malformed Authorization: Bearer token',
      wwwAuthenticate: 'Bearer realm="fish-agent"',
    };
  }

  const agent = policy.tokenStore.verifyToken(bearerToken);
  if (!agent) {
    policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'invalid_bearer_token',
      message: 'Invalid, cross-plane, expired, or revoked Agent bearer token',
      wwwAuthenticate: 'Bearer realm="fish-agent", error="invalid_token"',
    };
  }

  const method = (req.method ?? 'GET').toUpperCase();
  const mustCheckJson =
    options?.requireJsonContentType ?? (method === 'POST' || method === 'PUT' || method === 'PATCH');

  if (mustCheckJson) {
    if (!isJsonContentType(req.headers['content-type'])) {
      return {
        ok: false,
        statusCode: 415,
        errorCode: 'unsupported_media_type',
        message: 'Content-Type must be application/json',
      };
    }

    const lenCheck = checkContentLengthHeader(req.headers['content-length'], policy.maxBodyBytes);
    if (!lenCheck.ok) {
      return lenCheck;
    }
  }

  return {
    ok: true,
    agent,
    url: parsedUrl,
    remoteAddress: ipCheck.canonicalIp,
  };
}

export interface OwnerAuthContext {
  method: 'bearer' | 'mtls' | 'mtls+bearer';
  remoteAddress: string;
  token?: AuthenticatedOwnerToken;
  mtlsClient?: AuthenticatedMtlsClient;
}

export interface OwnerHttpSecurityPolicy {
  ownerTokenStore: OwnerTokenStore;
  allowedHosts: ReadonlySet<string>;
  isLoopbackBind: boolean;
  ownerAllowedCidrs: readonly ParsedCidr[];
  maxBodyBytes: number;
  rateLimiter: AuthRateLimiter;
  clientCaConfigured: boolean;
  mtlsPolicy: MtlsVerificationPolicy;
}

export type OwnerAuthResult =
  | {
      ok: true;
      auth: OwnerAuthContext;
      url: URL;
    }
  | {
      ok: false;
      statusCode: 400 | 401 | 403 | 413 | 415 | 426 | 429;
      errorCode: string;
      message: string;
      wwwAuthenticate?: string;
      retryAfterSec?: number;
      details?: Record<string, unknown>;
    };

export function validateOwnerProtocolHeader(
  headerValue: string | string[] | undefined,
): { ok: true; major: number } | { ok: false; received: string | null } {
  if (typeof headerValue !== 'string') {
    return { ok: false, received: null };
  }
  const trimmed = headerValue.trim();
  if (!/^\d+$/.test(trimmed)) {
    return { ok: false, received: trimmed || null };
  }
  const major = Number.parseInt(trimmed, 10);
  if (major !== OWNER_PROTOCOL_MAJOR) {
    return { ok: false, received: trimmed };
  }
  return { ok: true, major };
}

/**
 * Enforces all Owner Plane HTTP and WS upgrade security invariants:
 * - Fail-closed remote IP & CIDR guard (`!remoteAddress` rejected)
 * - Strict Host header allowlist
 * - Zero `Origin` header & zero `Sec-Fetch-Site` header
 * - Zero `?token=` query parameters
 * - Optional mandatory `X-Fish-Protocol: 1` check (enabled for HTTP, disabled for WS where `Sec-WebSocket-Protocol` is enforced)
 * - Per-IP sliding-window auth failure rate limiting (`429` + `Retry-After`)
 * - Strict `OwnerTokenStore` (`fown_<64-hex>`) and/or verified mTLS client cert (`mtlsOnly` enforced)
 */
export function authenticateOwnerRequest(
  req: IncomingMessage,
  policy: OwnerHttpSecurityPolicy,
  options?: { requireProtocolHeader?: boolean },
): OwnerAuthResult {
  const ipCheck = checkRemoteIpAllowed(
    req.socket?.remoteAddress,
    policy.isLoopbackBind,
    policy.ownerAllowedCidrs,
  );
  if (!ipCheck.ok) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden',
      message: ipCheck.reason,
    };
  }

  const hostHeader = typeof req.headers.host === 'string' ? req.headers.host : undefined;
  if (!isAllowedHostHeader(hostHeader, policy.allowedHosts)) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden',
      message: 'Request Host header is not in the Owner Plane allowlist',
    };
  }

  if (req.headers.origin !== undefined) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden',
      message: 'Requests carrying an Origin header are rejected by Owner Plane',
    };
  }

  if (req.headers['sec-fetch-site'] !== undefined) {
    return {
      ok: false,
      statusCode: 403,
      errorCode: 'forbidden',
      message: 'Requests carrying a Sec-Fetch-Site header are rejected by Owner Plane',
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(req.url ?? '/', `https://${hostHeader}`);
  } catch {
    return {
      ok: false,
      statusCode: 400,
      errorCode: 'invalid_input',
      message: 'Malformed request URL',
    };
  }

  if (hasQueryTokenParam(parsedUrl)) {
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'unauthorized',
      message: 'Query string tokens are forbidden; send Authorization: Bearer <token>',
      wwwAuthenticate: 'Bearer realm="fish-owner"',
    };
  }

  if (options?.requireProtocolHeader !== false) {
    const protoCheck = validateOwnerProtocolHeader(req.headers[OWNER_PROTOCOL_HEADER]);
    if (!protoCheck.ok) {
      return {
        ok: false,
        statusCode: 426,
        errorCode: 'protocol_version_mismatch',
        message: `Header ${OWNER_PROTOCOL_HEADER}: ${OWNER_PROTOCOL_MAJOR} is required`,
        details: {
          supportedMajor: OWNER_PROTOCOL_MAJOR,
          received: protoCheck.received,
        },
      };
    }
  }

  const rateCheck = policy.rateLimiter.check(ipCheck.canonicalIp);
  if (!rateCheck.allowed) {
    return {
      ok: false,
      statusCode: 429,
      errorCode: 'rate_limited',
      message: 'Too many authentication failures; retry later',
      retryAfterSec: rateCheck.retryAfterSec,
    };
  }

  // Evaluate mTLS client certificate whenever a Client CA is configured.
  let verifiedMtlsClient: AuthenticatedMtlsClient | undefined;
  if (policy.clientCaConfigured) {
    const mtlsResult = verifyMtlsClientCertificate(req.socket, policy.mtlsPolicy);
    if (mtlsResult.state === 'rejected') {
      policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
      return {
        ok: false,
        statusCode: 403,
        errorCode: 'forbidden',
        message: mtlsResult.reason,
      };
    }
    if (mtlsResult.state === 'verified') {
      verifiedMtlsClient = mtlsResult.client;
    }
  }

  const mtlsVerified = verifiedMtlsClient !== undefined;
  const authHeaderPresent = req.headers.authorization !== undefined;
  const bearerToken = parseBearerToken(req.headers.authorization);

  // If mtlsOnly is enabled, fail closed if no verified mTLS client cert is present.
  if (policy.ownerTokenStore.mtlsOnly && !mtlsVerified) {
    policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'unauthorized',
      message: 'Owner Plane requires a verified mTLS client certificate (mtlsOnly mode)',
    };
  }

  // If an Authorization header was supplied, it MUST be a valid Owner `fown_` token (never ignore a bad Bearer header).
  let verifiedToken: AuthenticatedOwnerToken | undefined;
  if (authHeaderPresent) {
    if (!bearerToken) {
      policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
      return {
        ok: false,
        statusCode: 401,
        errorCode: 'unauthorized',
        message: 'Malformed Authorization header; expected Bearer fown_<64-hex>',
        wwwAuthenticate: 'Bearer realm="fish-owner"',
      };
    }
    const tokenMatch = policy.ownerTokenStore.verifyToken(bearerToken, { mtlsVerified });
    if (!tokenMatch) {
      policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
      return {
        ok: false,
        statusCode: 401,
        errorCode: 'unauthorized',
        message: 'Invalid, cross-plane, expired, or revoked Owner bearer token',
        wwwAuthenticate: 'Bearer realm="fish-owner", error="invalid_token"',
      };
    }
    verifiedToken = tokenMatch;
  }

  if (!verifiedMtlsClient && !verifiedToken) {
    policy.rateLimiter.recordFailure(ipCheck.canonicalIp);
    return {
      ok: false,
      statusCode: 401,
      errorCode: 'unauthorized',
      message: 'Missing Owner authentication (Authorization: Bearer fown_... or mTLS client certificate)',
      wwwAuthenticate: 'Bearer realm="fish-owner"',
    };
  }

  const method: OwnerAuthContext['method'] =
    verifiedMtlsClient && verifiedToken
      ? 'mtls+bearer'
      : verifiedMtlsClient
        ? 'mtls'
        : 'bearer';

  return {
    ok: true,
    auth: {
      method,
      remoteAddress: ipCheck.canonicalIp,
      ...(verifiedToken ? { token: verifiedToken } : {}),
      ...(verifiedMtlsClient ? { mtlsClient: verifiedMtlsClient } : {}),
    },
    url: parsedUrl,
  };
}
