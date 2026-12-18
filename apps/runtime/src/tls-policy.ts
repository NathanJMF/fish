import crypto from 'node:crypto';
import net from 'node:net';
import os from 'node:os';
import {
  HttpsOriginSchema,
  LanTlsPinSchema,
  MAX_PERSISTENT_TLS_PIN_TTL_DAYS,
  MAX_PERSISTENT_TLS_PIN_TTL_MS,
  PendingTlsApprovalSchema,
  Sha256HexSchema,
  TlsPinDecisionSchema,
  isAllowedNavigationUrl,
  type HttpsOrigin,
  type LanTlsPin,
  type ParsedRfc1918Cidr,
  type PendingTlsApproval,
  type SessionId,
  type Sha256Hex,
  type TabId,
  type TlsPinDecision,
  type TlsPinScope,
} from '@fish/protocol';
import { parseTrustedLanCidrs } from './config.js';
import type {
  CertificateVerifyProcRequest,
  OnBeforeRequestListenerDetails,
  OnBeforeRequestResponse,
  OnResponseStartedListenerDetails,
  SessionLike,
  WebContentsLike,
  WebFrameMainLike,
} from './electron-types.js';

/**
 * Built-in LAN hostname suffixes eligible for pinned self-signed TLS approval
 * (when DNS resolution also confirms all endpoints are RFC1918 / RFC4193 ULA).
 */
export const DEFAULT_LAN_HOSTNAME_SUFFIXES = [
  '.lan',
  '.local',
  '.home.arpa',
  '.internal',
] as const;

/**
 * Explicit well-known consumer/homelab router hostnames eligible for LAN TLS
 * pinning ONLY when `session.resolveHost` confirms every resolved IP is RFC1918/ULA.
 */
export const DEFAULT_ROUTER_HOSTNAMES = [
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
] as const;

export const MAX_FRAME_ANCESTOR_DEPTH = 32;

export interface ParsedX509Metadata {
  leafSha256: Sha256Hex;
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  isSelfSigned: boolean;
  isCa: boolean;
  sanList: string[];
}

export interface LanClassificationOptions {
  extraRouterHostnames?: readonly string[];
  extraLanSuffixes?: readonly string[];
}

export type LanTargetKind =
  | 'literal_private_ip'
  | 'lan_suffix'
  | 'router_hostname'
  | 'excluded_loopback'
  | 'excluded_link_local'
  | 'public_or_ineligible';

export interface LanTargetClassification {
  eligible: boolean;
  kind: LanTargetKind;
  normalizedHost: string;
  requiresDnsPrivateCheck: boolean;
}

export interface VerifiedLanTarget {
  eligible: boolean;
  kind: LanTargetKind;
  resolvedPrivateIp?: string;
  resolvedIps: string[];
  reason?: string;
}

export interface AddLanTlsPinInput {
  origin: HttpsOrigin;
  leafSha256: Sha256Hex;
  resolvedPrivateIp: string;
  scope?: TlsPinScope;
  ttlDays?: number;
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
}

export interface TlsSecurityBlockEvent {
  reason:
    | 'public_to_private_pna'
    | 'control_plane_ssrf'
    | 'disallowed_scheme'
    | 'lan_target_denied';
  url: string;
  initiator?: string;
  resourceType: string;
  webContentsId?: number;
}

export interface DnsRebindingEvent {
  origin: string;
  url: string;
  hostname: string;
  ip: string;
  webContentsId?: number;
}

export interface TrustedLanCidrAuditEvent {
  sessionId: SessionId;
  origin: HttpsOrigin;
  url: string;
  resolvedPrivateIp: string;
  matchedCidr: string;
  leafSha256: Sha256Hex;
  errorCode: number;
  errorDescription: string;
  isMainFrame: boolean;
}

/**
 * Computes the canonical lowercase 64-char hex SHA-256 of the leaf certificate DER,
 * matching Keeper's `certificate_sha256` format.
 */
export function computeLeafSha256(pemOrDer: string | Uint8Array): Sha256Hex {
  const cert = new crypto.X509Certificate(pemOrDer);
  const digest = cert.fingerprint256.replaceAll(':', '').toLowerCase();
  return Sha256HexSchema.parse(digest);
}

/**
 * Parses an X.509 PEM/DER certificate using Node's native `crypto.X509Certificate`.
 */
export function parseX509CertificateMetadata(
  pemOrDer: string | Uint8Array,
): ParsedX509Metadata {
  const cert = new crypto.X509Certificate(pemOrDer);
  const leafSha256 = Sha256HexSchema.parse(
    cert.fingerprint256.replaceAll(':', '').toLowerCase(),
  );

  const validFromDate = new Date(cert.validFrom);
  const validToDate = new Date(cert.validTo);
  const validFrom = Number.isNaN(validFromDate.getTime())
    ? new Date(0).toISOString()
    : validFromDate.toISOString();
  const validTo = Number.isNaN(validToDate.getTime())
    ? new Date(0).toISOString()
    : validToDate.toISOString();

  const sanList = cert.subjectAltName
    ? cert.subjectAltName
        .split(',')
        .map((entry) => entry.trim())
        .filter((entry) => entry.length > 0)
    : [];

  let isSelfSigned = cert.subject === cert.issuer;
  if (!isSelfSigned) {
    try {
      isSelfSigned = cert.checkIssued(cert);
    } catch {
      isSelfSigned = false;
    }
  }

  return {
    leafSha256,
    subject: cert.subject || '',
    issuer: cert.issuer || '',
    validFrom,
    validTo,
    isSelfSigned,
    isCa: cert.ca,
    sanList,
  };
}

/**
 * Strips brackets (`[::1]`) and IPv6 zone suffixes (`fe80::1%eth0`).
 */
export function normalizeIpString(raw: string): string {
  let trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    trimmed = trimmed.slice(1, -1);
  }
  const zoneIdx = trimmed.indexOf('%');
  if (zoneIdx !== -1) {
    trimmed = trimmed.slice(0, zoneIdx);
  }
  return trimmed;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  if (net.isIPv4(ip) === false) {
    return null;
  }
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

/**
 * Parses a canonical or compressed IPv6 address (including embedded IPv4 like
 * `::ffff:192.168.10.1`) into 8 big-endian 16-bit hextets.
 */
function parseIpv6Hextets(ip: string): number[] | null {
  if (net.isIPv6(ip) === false) {
    return null;
  }

  let normalized = ip.toLowerCase();
  const lastColon = normalized.lastIndexOf(':');
  const tail = lastColon >= 0 ? normalized.slice(lastColon + 1) : '';
  if (tail.includes('.')) {
    const octets = parseIpv4Octets(tail);
    if (!octets) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':').filter(Boolean) : [];
  const right =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(':').filter(Boolean)
      : [];

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    if (left.length !== 8) {
      return null;
    }
    groups = left;
  }

  const hextets: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    hextets.push(Number.parseInt(group, 16));
  }
  return hextets;
}

/**
 * Extracts an IPv4 address if `ip` is either a direct IPv4 address or an
 * IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
 */
function unwrapIpv4Octets(rawIp: string): [number, number, number, number] | null {
  const ip = normalizeIpString(rawIp);
  const direct = parseIpv4Octets(ip);
  if (direct) {
    return direct;
  }
  const hextets = parseIpv6Hextets(ip);
  if (
    hextets &&
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const hi = hextets[6]!;
    const lo = hextets[7]!;
    return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  }
  return null;
}

/**
 * Returns `true` for loopback (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`) and
 * unspecified (`0.0.0.0/8`, `::`) addresses.
 */
export function isLoopbackIp(rawIp: string): boolean {
  const ip = normalizeIpString(rawIp);
  const v4 = unwrapIpv4Octets(ip);
  if (v4) {
    return v4[0] === 127 || v4[0] === 0;
  }
  const v6 = parseIpv6Hextets(ip);
  if (!v6) {
    return false;
  }
  const allZeroPrefix =
    v6[0] === 0 &&
    v6[1] === 0 &&
    v6[2] === 0 &&
    v6[3] === 0 &&
    v6[4] === 0 &&
    v6[5] === 0 &&
    v6[6] === 0;
  return allZeroPrefix && (v6[7] === 1 || v6[7] === 0);
}

/**
 * Returns `true` for IPv4 link-local / cloud metadata (`169.254.0.0/16`) or
 * IPv6 link-local (`fe80::/10`).
 */
export function isLinkLocalOrMetadataIp(rawIp: string): boolean {
  const ip = normalizeIpString(rawIp);
  const v4 = unwrapIpv4Octets(ip);
  if (v4) {
    return v4[0] === 169 && v4[1] === 254;
  }
  const v6 = parseIpv6Hextets(ip);
  if (!v6) {
    return false;
  }
  return (v6[0]! & 0xffc0) === 0xfe80;
}

/**
 * Returns `true` ONLY for literal RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`,
 * `192.168.0.0/16`) or RFC4193 ULA (`fc00::/7`) addresses.
 * Explicitly returns `false` for loopback (`127.0.0.0/8`, `::1`) and
 * link-local/cloud-metadata (`169.254.0.0/16`, `fe80::/10`).
 */
export function isPrivateLanIp(rawIp: string): boolean {
  const ip = normalizeIpString(rawIp);
  if (isLoopbackIp(ip) || isLinkLocalOrMetadataIp(ip)) {
    return false;
  }

  const v4 = unwrapIpv4Octets(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 10) {
      return true;
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return true;
    }
    if (a === 192 && b === 168) {
      return true;
    }
    return false;
  }

  const v6 = parseIpv6Hextets(ip);
  if (v6) {
    // RFC4193 ULA: fc00::/7 (fc00:: through fdff::)
    return (v6[0]! & 0xfe00) === 0xfc00;
  }

  return false;
}

/**
 * Returns `true` for ANY non-public network IP (RFC1918, ULA, loopback,
 * link-local/cloud-metadata, or CGNAT 100.64.0.0/10) for strict Private Network
 * Access blocking of public-origin subresources.
 */
export function isPrivateOrLocalNetworkIp(rawIp: string): boolean {
  const ip = normalizeIpString(rawIp);
  if (isPrivateLanIp(ip) || isLoopbackIp(ip) || isLinkLocalOrMetadataIp(ip)) {
    return true;
  }
  const v4 = unwrapIpv4Octets(ip);
  if (v4) {
    // CGNAT 100.64.0.0/10
    if (v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127) {
      return true;
    }
  }
  return false;
}

/**
 * Matches a literal IPv4 (or IPv4-mapped IPv6 `::ffff:a.b.c.d`) private LAN IP
 * against validated owner-configured RFC1918 `trustedLanCidrs`.
 * Returns the first matching `ParsedRfc1918Cidr`, or `null` if unmatched.
 */
export function matchTrustedLanCidr(
  rawIp: string,
  trustedCidrs: readonly ParsedRfc1918Cidr[],
): ParsedRfc1918Cidr | null {
  if (trustedCidrs.length === 0) {
    return null;
  }
  const ip = normalizeIpString(rawIp);
  if (!isPrivateLanIp(ip)) {
    return null;
  }
  const v4 = unwrapIpv4Octets(ip);
  if (!v4) {
    return null;
  }
  const ipUint32 = (((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0);
  for (const cidr of trustedCidrs) {
    if (((ipUint32 & cidr.mask) >>> 0) === cidr.network) {
      return cidr;
    }
  }
  return null;
}

/**
 * Returns the primary matching `ParsedRfc1918Cidr` ONLY when `rawIps` is non-empty
 * and EVERY resolved IP matches at least one configured RFC1918 trusted LAN CIDR.
 */
export function matchAllIpsToTrustedLanCidrs(
  rawIps: readonly string[],
  trustedCidrs: readonly ParsedRfc1918Cidr[],
): ParsedRfc1918Cidr | null {
  if (rawIps.length === 0 || trustedCidrs.length === 0) {
    return null;
  }
  let primaryMatch: ParsedRfc1918Cidr | null = null;
  for (const ip of rawIps) {
    const matched = matchTrustedLanCidr(ip, trustedCidrs);
    if (!matched) {
      return null;
    }
    if (!primaryMatch) {
      primaryMatch = matched;
    }
  }
  return primaryMatch;
}

export function normalizeHostname(rawHost: string): string {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  const zoneIdx = host.indexOf('%');
  if (zoneIdx !== -1 && net.isIPv6(host.slice(0, zoneIdx))) {
    host = host.slice(0, zoneIdx);
  }
  while (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

/**
 * Canonicalizes a hostname/IP for cross-representation lookups (unwrapping
 * IPv4-mapped IPv6 literals like `[::ffff:c0a8:a01]` or `::ffff:192.168.10.1` to
 * `192.168.10.1`) so explicit pins, CIDR tracking, and multi-NIC SSRF guards
 * cannot be bypassed via alternate IP literal encodings.
 */
export function canonicalizeHostForLookup(rawHost: string): string {
  const host = normalizeHostname(rawHost);
  if (host.length === 0) {
    return '';
  }
  const v4 = unwrapIpv4Octets(host);
  if (v4) {
    return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
  }
  return host;
}

/**
 * Collects all local hostnames & multi-NIC interface addresses (canonicalized)
 * for dual-port multi-NIC SSRF protection against Agent & Owner Plane ports.
 */
export function collectLocalControlHosts(extraHosts: readonly string[] = []): string[] {
  const hosts = new Set<string>(['localhost', '127.0.0.1', '::1']);
  const localHostname = canonicalizeHostForLookup(os.hostname());
  if (localHostname.length > 0) {
    hosts.add(localHostname);
  }

  try {
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
      if (!entries) continue;
      for (const entry of entries) {
        const canonical = canonicalizeHostForLookup(entry.address);
        if (canonical.length > 0) {
          hosts.add(canonical);
        }
      }
    }
  } catch {
    // Best-effort NIC enumeration; explicit hosts + loopback remain populated.
  }

  for (const extra of extraHosts) {
    const canonical = canonicalizeHostForLookup(extra);
    if (canonical.length > 0 && canonical !== '0.0.0.0' && canonical !== '::') {
      hosts.add(canonical);
    }
  }

  return Array.from(hosts);
}

export function isLanHostnameSuffix(
  hostname: string,
  extraSuffixes: readonly string[] = [],
): boolean {
  const host = normalizeHostname(hostname);
  if (host.length === 0) {
    return false;
  }
  const suffixes = [...DEFAULT_LAN_HOSTNAME_SUFFIXES, ...extraSuffixes];
  for (const rawSuffix of suffixes) {
    const suffix = rawSuffix.toLowerCase().startsWith('.')
      ? rawSuffix.toLowerCase()
      : `.${rawSuffix.toLowerCase()}`;
    if (host.endsWith(suffix) && host.length > suffix.length) {
      return true;
    }
  }
  return false;
}

export function isConfiguredRouterHostname(
  hostname: string,
  extraRouterHostnames: readonly string[] = [],
): boolean {
  const host = normalizeHostname(hostname);
  if (host.length === 0) {
    return false;
  }
  const allowed = new Set<string>([
    ...DEFAULT_ROUTER_HOSTNAMES,
    ...extraRouterHostnames.map((h) => normalizeHostname(h)),
  ]);
  return allowed.has(host);
}

/**
 * Classifies whether a hostname/IP is syntactically eligible for LAN TLS pinning.
 * Hostnames (`.lan`, `.local`, `.home.arpa`, `.internal`, and router hostnames like
 * `tplinkwifi.net`) STILL require `verifyLanTarget` DNS verification confirming all
 * resolved IPs are RFC1918/ULA.
 */
export function classifyLanTarget(
  rawHost: string,
  options?: LanClassificationOptions,
): LanTargetClassification {
  const normalizedHost = normalizeHostname(rawHost);
  if (normalizedHost.length === 0) {
    return {
      eligible: false,
      kind: 'public_or_ineligible',
      normalizedHost,
      requiresDnsPrivateCheck: false,
    };
  }

  if (normalizedHost === 'localhost' || normalizedHost.endsWith('.localhost')) {
    return {
      eligible: false,
      kind: 'excluded_loopback',
      normalizedHost,
      requiresDnsPrivateCheck: false,
    };
  }

  const ipVersion = net.isIP(normalizedHost);
  if (ipVersion === 4 || ipVersion === 6) {
    if (isLoopbackIp(normalizedHost)) {
      return {
        eligible: false,
        kind: 'excluded_loopback',
        normalizedHost,
        requiresDnsPrivateCheck: false,
      };
    }
    if (isLinkLocalOrMetadataIp(normalizedHost)) {
      return {
        eligible: false,
        kind: 'excluded_link_local',
        normalizedHost,
        requiresDnsPrivateCheck: false,
      };
    }
    if (isPrivateLanIp(normalizedHost)) {
      return {
        eligible: true,
        kind: 'literal_private_ip',
        normalizedHost,
        requiresDnsPrivateCheck: false,
      };
    }
    return {
      eligible: false,
      kind: 'public_or_ineligible',
      normalizedHost,
      requiresDnsPrivateCheck: false,
    };
  }

  if (isLanHostnameSuffix(normalizedHost, options?.extraLanSuffixes)) {
    return {
      eligible: true,
      kind: 'lan_suffix',
      normalizedHost,
      requiresDnsPrivateCheck: true,
    };
  }

  if (isConfiguredRouterHostname(normalizedHost, options?.extraRouterHostnames)) {
    return {
      eligible: true,
      kind: 'router_hostname',
      normalizedHost,
      requiresDnsPrivateCheck: true,
    };
  }

  return {
    eligible: false,
    kind: 'public_or_ineligible',
    normalizedHost,
    requiresDnsPrivateCheck: false,
  };
}

/**
 * Verifies LAN target eligibility including live `session.resolveHost` confirmation
 * that EVERY resolved IP is a private RFC1918 or RFC4193 ULA address.
 */
export async function verifyLanTarget(
  rawHost: string,
  resolveHost: SessionLike['resolveHost'],
  options?: LanClassificationOptions,
): Promise<VerifiedLanTarget> {
  const classification = classifyLanTarget(rawHost, options);
  if (!classification.eligible) {
    return {
      eligible: false,
      kind: classification.kind,
      resolvedIps: [],
      reason: `Host '${classification.normalizedHost}' is not an eligible LAN target (${classification.kind})`,
    };
  }

  if (!classification.requiresDnsPrivateCheck) {
    return {
      eligible: true,
      kind: classification.kind,
      resolvedPrivateIp: classification.normalizedHost,
      resolvedIps: [classification.normalizedHost],
    };
  }

  try {
    const resolved = await resolveHost(classification.normalizedHost);
    const ips = resolved.endpoints
      .map((ep) => normalizeIpString(ep.address))
      .filter((addr) => addr.length > 0);

    if (ips.length === 0) {
      return {
        eligible: false,
        kind: classification.kind,
        resolvedIps: [],
        reason: `DNS resolution returned no addresses for '${classification.normalizedHost}'`,
      };
    }

    for (const ip of ips) {
      if (!isPrivateLanIp(ip)) {
        return {
          eligible: false,
          kind: classification.kind,
          resolvedIps: ips,
          reason: `Host '${classification.normalizedHost}' resolved to non-private IP '${ip}'`,
        };
      }
    }

    return {
      eligible: true,
      kind: classification.kind,
      resolvedPrivateIp: ips[0],
      resolvedIps: ips,
    };
  } catch (err) {
    return {
      eligible: false,
      kind: classification.kind,
      resolvedIps: [],
      reason: `DNS resolution failed for '${classification.normalizedHost}': ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }
}

export function formatHttpsOrigin(hostname: string, port?: number | string): HttpsOrigin {
  const cleanHost = normalizeHostname(hostname);
  const formattedHost =
    net.isIPv6(cleanHost) && !cleanHost.startsWith('[') ? `[${cleanHost}]` : cleanHost;
  const portSuffix =
    port !== undefined && String(port) !== '' && String(port) !== '443' ? `:${port}` : '';
  return HttpsOriginSchema.parse(`https://${formattedHost}${portSuffix}`);
}

export function extractHttpsOriginFromUrl(rawUrl: string): HttpsOrigin | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'https:') {
      return HttpsOriginSchema.parse(parsed.origin);
    }
    if (parsed.protocol === 'wss:') {
      return formatHttpsOrigin(parsed.hostname, parsed.port);
    }
    return null;
  } catch {
    return null;
  }
}

interface TrackedHttpsRequest {
  url: string;
  origin: HttpsOrigin;
  hostname: string;
  isMainFrame: boolean;
  webContentsId?: number;
  timestamp: number;
  resolved: boolean;
}

export interface PendingNavigationTrackerOptions {
  maxAgeMs?: number;
  deferPrivateCommitUntilDidNavigate?: boolean;
}

/**
 * Correlates Electron's `webRequest.onBeforeRequest` entries with subsequent
 * `setCertificateVerifyProc` callbacks so Fish knows exact `(origin, url, isMainFrame)`.
 */
export class PendingNavigationTracker {
  private readonly byHostname = new Map<string, TrackedHttpsRequest[]>();
  private readonly mainFrameOriginByWebContents = new Map<number, string>();
  private readonly mainFramePublicIpByWebContents = new Map<number, boolean>();
  private readonly provisionalPrivateOriginByWebContents = new Map<number, string>();
  private readonly allowedProvisionalSubresources = new Map<
    number,
    { webContentsId: number; origin: string; timestamp: number }
  >();
  private readonly publicResolvedOrigins = new Set<string>();
  private readonly trustedCidrOrigins = new Set<HttpsOrigin>();
  private readonly trustedCidrHostnames = new Set<string>();
  private readonly maxAgeMs: number;
  private readonly deferPrivateCommitUntilDidNavigate: boolean;

  constructor(maxAgeMsOrOptions: number | PendingNavigationTrackerOptions = 30_000) {
    if (typeof maxAgeMsOrOptions === 'number') {
      this.maxAgeMs = maxAgeMsOrOptions;
      this.deferPrivateCommitUntilDidNavigate = false;
    } else {
      this.maxAgeMs = maxAgeMsOrOptions.maxAgeMs ?? 30_000;
      this.deferPrivateCommitUntilDidNavigate =
        maxAgeMsOrOptions.deferPrivateCommitUntilDidNavigate === true;
    }
  }

  shouldDeferPrivateCommit(): boolean {
    return this.deferPrivateCommitUntilDidNavigate;
  }

  recordRequest(
    details: OnBeforeRequestListenerDetails,
    now = Date.now(),
    options?: {
      currentMainFrameIsPublic?: boolean;
      newOriginIsPublic?: boolean;
    },
  ): void {
    let parsed: URL;
    try {
      parsed = new URL(details.url);
    } catch {
      return;
    }

    const isMainFrame = details.resourceType === 'mainFrame';
    if (
      isMainFrame &&
      details.webContentsId !== undefined &&
      (parsed.protocol === 'http:' || parsed.protocol === 'https:')
    ) {
      // A new top-level navigation supersedes any previously staged provisional private commit.
      this.clearProvisionalPrivateMainFrame(details.webContentsId);

      const prevOrigin = this.mainFrameOriginByWebContents.get(details.webContentsId);
      const alreadyPublicIp = this.isMainFramePublicIp(details.webContentsId);
      const prevIsPublic =
        alreadyPublicIp ||
        (options?.currentMainFrameIsPublic !== undefined
          ? options.currentMainFrameIsPublic
          : prevOrigin !== undefined &&
            isInitiatorPublicOrigin(prevOrigin, undefined, undefined, this));
      const nextIsPublic =
        options?.newOriginIsPublic !== undefined
          ? options.newOriginIsPublic
          : isInitiatorPublicOrigin(parsed.origin, undefined, undefined, this);

      // Never downgrade an already-public tab in onBeforeRequest before a private mainFrame
      // response actually commits (blocks window.stop() / failed-navigation PNA bypass).
      // Also NEVER optimistically clear mainFramePublicIpByWebContents here — only committed
      // navigation (`did-navigate` / `onResponseStarted` mainFrame) mutates it!
      if (prevOrigin === undefined || !prevIsPublic || nextIsPublic) {
        this.mainFrameOriginByWebContents.set(details.webContentsId, parsed.origin);
      }
    }

    if (parsed.protocol !== 'https:' && parsed.protocol !== 'wss:') {
      return;
    }

    const origin = extractHttpsOriginFromUrl(details.url);
    if (!origin) {
      return;
    }

    const hostname = canonicalizeHostForLookup(parsed.hostname);
    const list = this.byHostname.get(hostname) ?? [];
    const pruned = list.filter((entry) => now - entry.timestamp <= this.maxAgeMs);
    pruned.push({
      url: details.url,
      origin,
      hostname,
      isMainFrame,
      webContentsId: details.webContentsId,
      timestamp: now,
      resolved: false,
    });
    if (pruned.length > 32) {
      pruned.splice(0, pruned.length - 32);
    }
    this.byHostname.set(hostname, pruned);
  }

  getMainFrameOrigin(webContentsId?: number): string | undefined {
    if (webContentsId === undefined) {
      return undefined;
    }
    return this.mainFrameOriginByWebContents.get(webContentsId);
  }

  private clearAllowedProvisionalSubresourcesForWebContents(webContentsId: number): void {
    for (const [reqId, entry] of this.allowedProvisionalSubresources.entries()) {
      if (entry.webContentsId === webContentsId) {
        this.allowedProvisionalSubresources.delete(reqId);
      }
    }
  }

  clearWebContents(webContentsId: number): void {
    this.mainFrameOriginByWebContents.delete(webContentsId);
    this.mainFramePublicIpByWebContents.delete(webContentsId);
    this.provisionalPrivateOriginByWebContents.delete(webContentsId);
    this.clearAllowedProvisionalSubresourcesForWebContents(webContentsId);
  }

  setMainFramePublicIp(webContentsId: number | undefined, isPublicIp: boolean): void {
    if (webContentsId === undefined) {
      return;
    }
    this.mainFramePublicIpByWebContents.set(webContentsId, isPublicIp);
  }

  commitMainFrame(
    webContentsId: number | undefined,
    origin: string,
    isPublicIp: boolean,
  ): void {
    if (webContentsId === undefined) {
      return;
    }
    this.mainFrameOriginByWebContents.set(webContentsId, origin);
    this.mainFramePublicIpByWebContents.set(webContentsId, isPublicIp);
    this.provisionalPrivateOriginByWebContents.delete(webContentsId);
    this.clearAllowedProvisionalSubresourcesForWebContents(webContentsId);
  }

  stageProvisionalPrivateMainFrame(
    webContentsId: number | undefined,
    origin: string,
  ): void {
    if (webContentsId === undefined) {
      return;
    }
    this.clearAllowedProvisionalSubresourcesForWebContents(webContentsId);
    this.provisionalPrivateOriginByWebContents.set(webContentsId, origin);
  }

  getProvisionalPrivateOrigin(webContentsId?: number): string | undefined {
    if (webContentsId === undefined) {
      return undefined;
    }
    return this.provisionalPrivateOriginByWebContents.get(webContentsId);
  }

  clearProvisionalPrivateMainFrame(webContentsId?: number): void {
    if (webContentsId === undefined) {
      return;
    }
    this.provisionalPrivateOriginByWebContents.delete(webContentsId);
    this.clearAllowedProvisionalSubresourcesForWebContents(webContentsId);
  }

  markAllowedProvisionalSubresource(
    requestId: number,
    webContentsId: number,
    origin: string,
    now = Date.now(),
  ): void {
    for (const [id, entry] of this.allowedProvisionalSubresources.entries()) {
      if (now - entry.timestamp > this.maxAgeMs) {
        this.allowedProvisionalSubresources.delete(id);
      }
    }
    while (this.allowedProvisionalSubresources.size >= 256) {
      const oldestKey = this.allowedProvisionalSubresources.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.allowedProvisionalSubresources.delete(oldestKey);
    }
    this.allowedProvisionalSubresources.set(requestId, {
      webContentsId,
      origin,
      timestamp: now,
    });
  }

  isAllowedProvisionalSubresourceResponse(
    requestId: number,
    webContentsId?: number,
    now = Date.now(),
  ): boolean {
    const entry = this.allowedProvisionalSubresources.get(requestId);
    if (!entry) {
      return false;
    }
    this.allowedProvisionalSubresources.delete(requestId);
    if (webContentsId === undefined || entry.webContentsId !== webContentsId) {
      return false;
    }
    if (now - entry.timestamp > this.maxAgeMs) {
      return false;
    }
    return this.provisionalPrivateOriginByWebContents.get(webContentsId) === entry.origin;
  }

  markPublicResolvedOrigin(origin: string): void {
    if (origin.length > 0) {
      this.publicResolvedOrigins.add(origin);
    }
  }

  hasPublicResolvedOrigin(originOrUrl: string | undefined): boolean {
    if (!originOrUrl || originOrUrl === 'null') {
      return false;
    }
    if (this.publicResolvedOrigins.has(originOrUrl)) {
      return true;
    }
    try {
      return this.publicResolvedOrigins.has(new URL(originOrUrl).origin);
    } catch {
      return false;
    }
  }

  /**
   * Called from `WebContents.on('did-navigate')` once Chromium has actually committed
   * a top-level navigation, safely promoting any staged provisional private origin.
   */
  confirmMainFrameNavigation(webContentsId: number, rawUrl: string): void {
    if (!rawUrl || rawUrl === 'about:blank') {
      this.clearWebContents(webContentsId);
      return;
    }
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      this.clearProvisionalPrivateMainFrame(webContentsId);
      return;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      this.clearProvisionalPrivateMainFrame(webContentsId);
      return;
    }

    const staged = this.provisionalPrivateOriginByWebContents.get(webContentsId);
    if (staged !== undefined && staged === parsed.origin) {
      this.commitMainFrame(webContentsId, parsed.origin, false);
      return;
    }

    this.clearProvisionalPrivateMainFrame(webContentsId);
    // Allow bfcache history restoration back to a literal private RFC1918/ULA IP
    // (cannot resolve publicly via DNS), provided it was never observed on a public IP.
    if (
      classifyLanTarget(parsed.hostname).kind === 'literal_private_ip' &&
      !this.hasPublicResolvedOrigin(parsed.origin)
    ) {
      this.commitMainFrame(webContentsId, parsed.origin, false);
      return;
    }

    if (isInitiatorPublicOrigin(parsed.origin, undefined, undefined, this)) {
      this.mainFrameOriginByWebContents.set(webContentsId, parsed.origin);
    }
  }

  isMainFramePublicIp(webContentsId?: number): boolean {
    if (webContentsId === undefined) {
      return false;
    }
    return this.mainFramePublicIpByWebContents.get(webContentsId) === true;
  }

  markTrustedCidrOrigin(origin: HttpsOrigin): void {
    this.trustedCidrOrigins.add(origin);
    try {
      const host = canonicalizeHostForLookup(new URL(origin).hostname);
      if (host.length > 0) {
        this.trustedCidrHostnames.add(host);
      }
    } catch {
      // Ignore malformed origins
    }
  }

  markTrustedCidrHostname(rawHost: string): void {
    const host = canonicalizeHostForLookup(rawHost);
    if (host.length > 0) {
      this.trustedCidrHostnames.add(host);
    }
  }

  hasTrustedCidrOrigin(origin: HttpsOrigin): boolean {
    return this.trustedCidrOrigins.has(origin);
  }

  hasTrustedCidrHostname(rawHost: string): boolean {
    const host = canonicalizeHostForLookup(rawHost);
    return host.length > 0 && this.trustedCidrHostnames.has(host);
  }

  resolveForVerifyProc(
    request: CertificateVerifyProcRequest,
    now = Date.now(),
  ): { origin: HttpsOrigin; url: string; isMainFrame: boolean; webContentsId?: number } {
    if (request.url) {
      const explicitOrigin = extractHttpsOriginFromUrl(request.url);
      if (explicitOrigin) {
        const hostname = canonicalizeHostForLookup(request.hostname);
        const entries = (this.byHostname.get(hostname) ?? []).filter(
          (entry) => now - entry.timestamp <= this.maxAgeMs,
        );
        let matchedWcId: number | undefined;
        for (let i = entries.length - 1; i >= 0; i -= 1) {
          const entry = entries[i]!;
          if (entry.url === request.url || entry.origin === explicitOrigin) {
            matchedWcId = entry.webContentsId;
            break;
          }
        }
        return {
          origin: explicitOrigin,
          url: request.url,
          isMainFrame: request.isMainFrame === true,
          ...(matchedWcId !== undefined ? { webContentsId: matchedWcId } : {}),
        };
      }
    }

    const hostname = canonicalizeHostForLookup(request.hostname);
    const entries = (this.byHostname.get(hostname) ?? []).filter(
      (entry) => now - entry.timestamp <= this.maxAgeMs,
    );
    this.byHostname.set(hostname, entries);

    if (entries.length > 0) {
      let chosen: TrackedHttpsRequest | undefined;
      if (request.isMainFrame !== false) {
        for (let i = entries.length - 1; i >= 0; i -= 1) {
          const entry = entries[i]!;
          if (entry.isMainFrame && !entry.resolved) {
            chosen = entry;
            break;
          }
        }
      }

      if (!chosen) {
        for (let i = entries.length - 1; i >= 0; i -= 1) {
          const entry = entries[i]!;
          if (!entry.resolved) {
            chosen = entry;
            break;
          }
        }
      }

      if (!chosen) {
        chosen = entries[entries.length - 1]!;
      }

      chosen.resolved = true;
      return {
        origin: chosen.origin,
        url: chosen.url,
        isMainFrame:
          request.isMainFrame !== undefined ? request.isMainFrame : chosen.isMainFrame,
        ...(chosen.webContentsId !== undefined ? { webContentsId: chosen.webContentsId } : {}),
      };
    }

    const fallbackOrigin = formatHttpsOrigin(hostname);
    return {
      origin: fallbackOrigin,
      url: `${fallbackOrigin}/`,
      isMainFrame: request.isMainFrame === true,
    };
  }
}

export interface LanTlsPinStoreOptions {
  now?: () => number;
  onPersistPins?: (persistentPins: LanTlsPin[]) => void | Promise<void>;
}

/**
 * Stores approved LAN TLS leaf SHA-256 pins keyed by correlated HTTPS origin.
 *
 * Security invariants:
 * - Default scope is `'session'` (in-memory only).
 * - Persistent pins strictly enforce `<= 30d` TTL.
 * - Only pins bound to verified private RFC1918/ULA IPs are accepted.
 * - Pin add, revoke, or expiry re-applies the `setCertificateVerifyProc` callback (flushing
 *   Chromium's `CachingCertVerifier`), clears the host resolver cache, closes all connections,
 *   and clears the auth cache on every attached Electron session.
 */
export class LanTlsPinStore {
  private readonly pins = new Map<HttpsOrigin, LanTlsPin>();
  private readonly pendingApprovals = new Map<string, PendingTlsApproval>();
  private readonly attachedSessions = new Map<
    SessionLike,
    (() => Promise<void> | void) | undefined
  >();
  private readonly now: () => number;
  private readonly onPersistPins?: (persistentPins: LanTlsPin[]) => void | Promise<void>;

  constructor(options: LanTlsPinStoreOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.onPersistPins = options.onPersistPins;
  }

  attachSession(
    session: SessionLike,
    onFlush?: () => Promise<void> | void,
  ): () => void {
    this.attachedSessions.set(session, onFlush);
    return () => {
      this.attachedSessions.delete(session);
    };
  }

  async flushSessions(): Promise<void> {
    const tasks: Promise<unknown>[] = [];
    for (const [ses, onFlush] of this.attachedSessions.entries()) {
      tasks.push(
        (async () => {
          if (onFlush) {
            await onFlush();
          }
          const cacheTasks: Promise<unknown>[] = [
            ses.closeAllConnections(),
            ses.clearAuthCache(),
          ];
          if (typeof ses.clearHostResolverCache === 'function') {
            cacheTasks.unshift(ses.clearHostResolverCache());
          }
          await Promise.allSettled(cacheTasks);
        })(),
      );
    }
    await Promise.allSettled(tasks);
  }

  private async notifyPersistence(): Promise<void> {
    if (!this.onPersistPins) {
      return;
    }
    const persistent = this.listPins().filter((pin) => pin.scope === 'persistent');
    await this.onPersistPins(persistent);
  }

  loadPersistentPins(rawPins: readonly LanTlsPin[]): number {
    let loaded = 0;
    const nowMs = this.now();
    for (const raw of rawPins) {
      const parsed = LanTlsPinSchema.safeParse(raw);
      if (!parsed.success) {
        continue;
      }
      const pin = parsed.data;
      if (pin.scope !== 'persistent' || !isPrivateLanIp(pin.resolvedPrivateIp)) {
        continue;
      }
      if (pin.expiresAt && Date.parse(pin.expiresAt) <= nowMs) {
        continue;
      }
      this.pins.set(pin.origin, pin);
      loaded += 1;
    }
    return loaded;
  }

  async addPin(input: AddLanTlsPinInput): Promise<LanTlsPin> {
    const origin = HttpsOriginSchema.parse(input.origin);
    const leafSha256 = Sha256HexSchema.parse(input.leafSha256);
    const resolvedPrivateIp = normalizeIpString(input.resolvedPrivateIp);

    if (!isPrivateLanIp(resolvedPrivateIp)) {
      throw new Error(
        `Refusing to pin '${origin}': resolved IP '${resolvedPrivateIp}' is not RFC1918/ULA`,
      );
    }

    const scope: TlsPinScope = input.scope ?? 'session';
    const createdMs = this.now();
    const createdAt = new Date(createdMs).toISOString();

    let expiresAt: string | null = null;
    if (scope === 'persistent') {
      const ttlDays = input.ttlDays ?? MAX_PERSISTENT_TLS_PIN_TTL_DAYS;
      if (
        !Number.isInteger(ttlDays) ||
        ttlDays < 1 ||
        ttlDays > MAX_PERSISTENT_TLS_PIN_TTL_DAYS
      ) {
        throw new Error(
          `Persistent TLS pin TTL must be an integer between 1 and ${MAX_PERSISTENT_TLS_PIN_TTL_DAYS} days`,
        );
      }
      const ttlMs = ttlDays * 24 * 60 * 60 * 1000;
      if (ttlMs > MAX_PERSISTENT_TLS_PIN_TTL_MS) {
        throw new Error(
          `Persistent TLS pin TTL cannot exceed ${MAX_PERSISTENT_TLS_PIN_TTL_DAYS} days`,
        );
      }
      expiresAt = new Date(createdMs + ttlMs).toISOString();
    }

    const pin = LanTlsPinSchema.parse({
      origin,
      leafSha256,
      scope,
      resolvedPrivateIp,
      subject: input.subject,
      issuer: input.issuer,
      validFrom: input.validFrom,
      validTo: input.validTo,
      createdAt,
      expiresAt,
    });

    this.pins.set(origin, pin);
    await this.flushSessions();
    await this.notifyPersistence();
    return pin;
  }

  async revokePin(originRaw: string): Promise<boolean> {
    const origin = HttpsOriginSchema.parse(originRaw);
    const existed = this.pins.delete(origin);
    if (existed) {
      await this.flushSessions();
      await this.notifyPersistence();
    }
    return existed;
  }

  getPin(originRaw: string): LanTlsPin | null {
    const parsedOrigin = HttpsOriginSchema.safeParse(originRaw);
    if (!parsedOrigin.success) {
      return null;
    }
    const origin = parsedOrigin.data;
    const pin = this.pins.get(origin);
    if (!pin) {
      return null;
    }
    if (pin.expiresAt !== null && Date.parse(pin.expiresAt) <= this.now()) {
      this.pins.delete(origin);
      void this.flushSessions();
      void this.notifyPersistence();
      return null;
    }
    return pin;
  }

  hasPinnedOrigin(originRaw: string): boolean {
    return this.getPin(originRaw) !== null;
  }

  getPinsForHostname(normalizedHost: string): LanTlsPin[] {
    const targetHost = canonicalizeHostForLookup(normalizedHost);
    if (targetHost.length === 0) {
      return [];
    }
    const matching: LanTlsPin[] = [];
    for (const pin of this.listPins()) {
      try {
        const pinHost = canonicalizeHostForLookup(new URL(pin.origin).hostname);
        if (pinHost === targetHost) {
          matching.push(pin);
        }
      } catch {
        // Ignore malformed origins
      }
    }
    return matching;
  }

  async purgeExpired(): Promise<HttpsOrigin[]> {
    const nowMs = this.now();
    const expired: HttpsOrigin[] = [];
    for (const [origin, pin] of this.pins.entries()) {
      if (pin.expiresAt !== null && Date.parse(pin.expiresAt) <= nowMs) {
        this.pins.delete(origin);
        expired.push(origin);
      }
    }
    if (expired.length > 0) {
      await this.flushSessions();
      await this.notifyPersistence();
    }
    return expired;
  }

  listPins(): LanTlsPin[] {
    const nowMs = this.now();
    const active: LanTlsPin[] = [];
    let expiredAny = false;
    for (const [origin, pin] of this.pins.entries()) {
      if (pin.expiresAt !== null && Date.parse(pin.expiresAt) <= nowMs) {
        this.pins.delete(origin);
        expiredAny = true;
      } else {
        active.push(pin);
      }
    }
    if (expiredAny) {
      void this.flushSessions();
      void this.notifyPersistence();
    }
    return active;
  }

  async clearSessionPins(): Promise<void> {
    let removed = false;
    for (const [origin, pin] of this.pins.entries()) {
      if (pin.scope === 'session') {
        this.pins.delete(origin);
        removed = true;
      }
    }
    if (removed) {
      await this.flushSessions();
    }
  }

  registerPendingApproval(approval: PendingTlsApproval): PendingTlsApproval {
    const validated = PendingTlsApprovalSchema.parse(approval);
    this.pendingApprovals.set(validated.approvalId, validated);
    return validated;
  }

  getPendingApproval(approvalId: string): PendingTlsApproval | undefined {
    return this.pendingApprovals.get(approvalId);
  }

  listPendingApprovals(): PendingTlsApproval[] {
    return Array.from(this.pendingApprovals.values());
  }

  /**
   * Purges all pending TLS approvals belonging to `sessionId` (called on `closeSession`)
   * and returns the purged approvals so callers can broadcast `tls.resolved`.
   */
  purgePendingApprovalsForSession(sessionId: SessionId): PendingTlsApproval[] {
    const purged: PendingTlsApproval[] = [];
    for (const [approvalId, approval] of this.pendingApprovals.entries()) {
      if (approval.sessionId === sessionId) {
        this.pendingApprovals.delete(approvalId);
        purged.push(approval);
      }
    }
    return purged;
  }

  /**
   * Purges all pending TLS approvals belonging to `(sessionId, tabId)` (called on `closeTab`)
   * and returns the purged approvals so callers can broadcast `tls.resolved`.
   */
  purgePendingApprovalsForTab(sessionId: SessionId, tabId: TabId): PendingTlsApproval[] {
    const purged: PendingTlsApproval[] = [];
    for (const [approvalId, approval] of this.pendingApprovals.entries()) {
      if (approval.sessionId === sessionId && approval.tabId === tabId) {
        this.pendingApprovals.delete(approvalId);
        purged.push(approval);
      }
    }
    return purged;
  }

  hasPendingApprovalsForTab(sessionId: SessionId, tabId: TabId): boolean {
    for (const approval of this.pendingApprovals.values()) {
      if (approval.sessionId === sessionId && approval.tabId === tabId) {
        return true;
      }
    }
    return false;
  }

  hasPendingApprovalsForSession(sessionId: SessionId): boolean {
    for (const approval of this.pendingApprovals.values()) {
      if (approval.sessionId === sessionId) {
        return true;
      }
    }
    return false;
  }

  async resolvePendingApproval(
    rawDecision: TlsPinDecision,
  ): Promise<{ approval: PendingTlsApproval; pin: LanTlsPin | null }> {
    const decision = TlsPinDecisionSchema.parse(rawDecision);
    const approval = this.pendingApprovals.get(decision.approvalId);
    if (!approval) {
      throw new Error(`Unknown pending TLS approval '${decision.approvalId}'`);
    }
    this.pendingApprovals.delete(decision.approvalId);

    if (!decision.approved) {
      return { approval, pin: null };
    }

    const pin = await this.addPin({
      origin: approval.origin,
      leafSha256: approval.leafSha256,
      resolvedPrivateIp: approval.resolvedPrivateIp,
      scope: decision.scope,
      ttlDays: decision.ttlDays,
      subject: approval.subject,
      issuer: approval.issuer,
      validFrom: approval.validFrom,
      validTo: approval.validTo,
    });
    return { approval, pin };
  }
}

export interface CertificateVerifyProcOptions {
  sessionId: SessionId;
  /** Optional explicit tabId bound to a per-tab `certificate-error` handler. */
  tabId?: TabId;
  /** Optional resolver mapping correlated `webContentsId` -> `tabId` inside session-level `verifyProc`. */
  resolveTabIdForWebContents?: (webContentsId: number | undefined) => TabId | undefined;
  session: SessionLike;
  pinStore: LanTlsPinStore;
  navigationTracker: PendingNavigationTracker;
  allowLanTargets?: boolean;
  trustedLanCidrs?: readonly string[];
  classification?: LanClassificationOptions;
  /**
   * When `true` (paired with `webContents.on('certificate-error', createCertificateErrorHandler(...))`),
   * defers matched-pin and pending-approval self-signed LAN verdicts (`-3`) to Chromium's real cert
   * verification so Chromium's `CachingCertVerifier` never caches a sticky `0` or `-2` override that
   * blocks live same-session pin approval or instant revocation.
   */
  useCertErrorDeferral?: boolean;
  onPendingTlsApproval?: (approval: PendingTlsApproval) => void;
  onTrustedLanCidrAccepted?: (event: TrustedLanCidrAuditEvent) => void;
  onPinMismatch?: (info: {
    sessionId: SessionId;
    origin: HttpsOrigin;
    expectedSha256: Sha256Hex;
    actualSha256: Sha256Hex;
  }) => void;
  onDnsRebindingDetected?: (event: DnsRebindingEvent) => void;
  now?: () => number;
}

/**
 * Creates the hardened Electron `session.setCertificateVerifyProc` callback.
 *
 * Return codes per Electron documentation:
 * - `0`  : accept certificate (ONLY on exact LAN origin + leaf SHA-256 match + private IP verified,
 *          OR when explicitly matching an owner-configured RFC1918 `trustedLanCidrs` range)
 * - `-2` : fail-closed reject certificate
 * - `-3` : use Chromium's default certificate verification
 */
export function createCertificateVerifyProc(
  options: CertificateVerifyProcOptions,
): (request: CertificateVerifyProcRequest, callback: (verificationResult: number) => void) => void {
  const {
    sessionId,
    session,
    pinStore,
    navigationTracker,
    allowLanTargets = true,
    classification,
    useCertErrorDeferral = false,
    onPendingTlsApproval,
    onTrustedLanCidrAccepted,
    onPinMismatch,
    onDnsRebindingDetected,
  } = options;
  const parsedTrustedLanCidrs = parseTrustedLanCidrs(options.trustedLanCidrs ?? []);
  const now = options.now ?? (() => Date.now());

  return (request, callback) => {
    void (async () => {
      // 1. Parse leaf X.509 PEM certificate and compute canonical SHA-256.
      let certMeta: ParsedX509Metadata;
      try {
        certMeta = parseX509CertificateMetadata(request.certificate.data);
      } catch {
        callback(-2);
        return;
      }

      // 2. Syntactically classify hostname/IP.
      // Public internet hosts, loopback, and link-local/metadata are NEVER eligible for LAN pinning.
      const syntaxClass = classifyLanTarget(request.hostname, classification);
      if (!syntaxClass.eligible) {
        callback(-3);
        return;
      }

      // 2.5. Fail closed immediately when LAN targets are disabled for this session so
      // disabled-LAN sessions never match shared pinStore entries (Step 5) or register
      // spurious PendingTlsApproval prompts (Step 8).
      if (allowLanTargets === false) {
        callback(-2);
        return;
      }

      // 3. Correlate exact origin & mainFrame status from onBeforeRequest tracker.
      const correlated = navigationTracker.resolveForVerifyProc(request, now());

      // 4. Verify resolved IPs are ALL private RFC1918/ULA via session.resolveHost.
      const verified = await verifyLanTarget(
        request.hostname,
        (host, opts) => session.resolveHost(host, opts),
        classification,
      );

      if (!verified.eligible || !verified.resolvedPrivateIp) {
        // If this origin or hostname was previously pinned or auto-trusted via trustedLanCidrs
        // and DNS now resolves outside RFC1918/ULA, treat as DNS rebinding and fail-closed (-2)!
        if (
          pinStore.hasPinnedOrigin(correlated.origin) ||
          navigationTracker.hasTrustedCidrOrigin(correlated.origin) ||
          navigationTracker.hasTrustedCidrHostname(syntaxClass.normalizedHost)
        ) {
          const offendingIp =
            verified.resolvedIps.find((ip) => !isPrivateLanIp(ip)) ??
            verified.resolvedIps[0] ??
            'unresolved';
          onDnsRebindingDetected?.({
            origin: correlated.origin,
            url: correlated.url,
            hostname: syntaxClass.normalizedHost,
            ip: offendingIp,
          });
          await session.closeAllConnections().catch(() => undefined);
          callback(-2);
          return;
        }
        callback(-3);
        return;
      }

      // 5. Check active pin for correlated origin.
      const activePin = pinStore.getPin(correlated.origin);
      if (activePin) {
        if (activePin.leafSha256 === certMeta.leafSha256) {
          // When paired with `webContents.on('certificate-error')` on Electron 35+, defer untrusted
          // self-signed certs (`-3`) so Chromium's CachingCertVerifier never caches a sticky `0`
          // that survives pin revocation on the same session.
          callback(useCertErrorDeferral && request.errorCode !== 0 ? -3 : 0);
          return;
        }
        onPinMismatch?.({
          sessionId,
          origin: correlated.origin,
          expectedSha256: activePin.leafSha256,
          actualSha256: certMeta.leafSha256,
        });
        // Keep strict -2 when Chromium trusted the cert (errorCode === 0) so a public-CA cert
        // never slips past a mismatched pin; defer -3 when untrusted under useCertErrorDeferral
        // so same-session cert-rotation re-pinning is not blocked by CachingCertVerifier.
        callback(useCertErrorDeferral && request.errorCode !== 0 ? -3 : -2);
        return;
      }

      // 5.5. Hostname-scoped DNS rebinding protection for trustedLanCidrs (including intra-RFC1918 VLAN rebinds).
      if (
        navigationTracker.hasTrustedCidrOrigin(correlated.origin) ||
        navigationTracker.hasTrustedCidrHostname(syntaxClass.normalizedHost)
      ) {
        if (matchAllIpsToTrustedLanCidrs(verified.resolvedIps, parsedTrustedLanCidrs) === null) {
          const offendingIp =
            verified.resolvedIps.find(
              (ip) => matchTrustedLanCidr(ip, parsedTrustedLanCidrs) === null,
            ) ?? verified.resolvedPrivateIp;
          onDnsRebindingDetected?.({
            origin: correlated.origin,
            url: correlated.url,
            hostname: syntaxClass.normalizedHost,
            ip: offendingIp,
          });
          await session.closeAllConnections().catch(() => undefined);
          callback(-2);
          return;
        }
      }

      // 6. Unpinned eligible LAN host: allow valid public-CA LAN certs via Chromium (-3).
      if (request.errorCode === 0 && request.isIssuedByKnownRoot === true) {
        callback(-3);
        return;
      }

      // 7. Opt-in owner-configured trusted RFC1918 LAN CIDRs.
      if (request.errorCode !== 0 && parsedTrustedLanCidrs.length > 0) {
        const matchedCidr = matchAllIpsToTrustedLanCidrs(
          verified.resolvedIps,
          parsedTrustedLanCidrs,
        );
        if (matchedCidr) {
          const hostnamePins = pinStore.getPinsForHostname(syntaxClass.normalizedHost);
          if (hostnamePins.length > 0) {
            const expectedPin =
              hostnamePins.find((pin) => pin.leafSha256 !== certMeta.leafSha256) ??
              hostnamePins[0]!;
            onPinMismatch?.({
              sessionId,
              origin: correlated.origin,
              expectedSha256: expectedPin.leafSha256,
              actualSha256: certMeta.leafSha256,
            });
            callback(useCertErrorDeferral ? -3 : -2);
            return;
          }
          // When paired with `webContents.on('certificate-error')`, defer (`-3`) without caching
          // sticky `0` in CachingCertVerifier so every connection re-runs live DNS-rebinding and
          // hostname-pin precedence checks and emits a single `onTrustedLanCidrAccepted` event.
          if (useCertErrorDeferral) {
            callback(-3);
            return;
          }
          navigationTracker.markTrustedCidrOrigin(correlated.origin);
          navigationTracker.markTrustedCidrHostname(syntaxClass.normalizedHost);
          onTrustedLanCidrAccepted?.({
            sessionId,
            origin: correlated.origin,
            url: correlated.url,
            resolvedPrivateIp: verified.resolvedPrivateIp,
            matchedCidr: matchedCidr.cidr,
            leafSha256: certMeta.leafSha256,
            errorCode: request.errorCode,
            errorDescription:
              request.verificationResult || `ERR_CERT_${request.errorCode}`,
            isMainFrame: correlated.isMainFrame,
          });
          callback(0);
          return;
        }
      }

      // 8. Unpinned LAN cert failed verification: fail closed, raise PendingTlsApproval ONLY on mainFrame.
      if (request.errorCode !== 0) {
        if (correlated.isMainFrame) {
          const resolvedTabId =
            options.resolveTabIdForWebContents?.(correlated.webContentsId) ?? options.tabId;
          const existingPending = pinStore
            .listPendingApprovals()
            .find(
              (p) =>
                p.sessionId === sessionId &&
                p.origin === correlated.origin &&
                p.leafSha256 === certMeta.leafSha256 &&
                (p.tabId === resolvedTabId || p.tabId === undefined || resolvedTabId === undefined),
            );
          if (existingPending) {
            if (existingPending.tabId === undefined && resolvedTabId !== undefined) {
              pinStore.registerPendingApproval({ ...existingPending, tabId: resolvedTabId });
            }
          } else {
            const approval = pinStore.registerPendingApproval({
              approvalId: `tls_${crypto.randomBytes(12).toString('hex')}`,
              sessionId,
              ...(resolvedTabId !== undefined ? { tabId: resolvedTabId } : {}),
              origin: correlated.origin,
              url: correlated.url,
              resolvedPrivateIp: verified.resolvedPrivateIp,
              leafSha256: certMeta.leafSha256,
              subject: certMeta.subject || request.certificate.subjectName || request.hostname,
              issuer: certMeta.issuer || request.certificate.issuerName || '',
              validFrom: certMeta.validFrom,
              validTo: certMeta.validTo,
              errorCode: request.errorCode,
              errorDescription: request.verificationResult || `ERR_CERT_${request.errorCode}`,
              isSelfSigned: certMeta.isSelfSigned,
              sanList: certMeta.sanList,
              requestedAt: new Date(now()).toISOString(),
            });
            onPendingTlsApproval?.(approval);
          }
        }
        // When paired with `webContents.on('certificate-error')`, defer (`-3`) so Chromium's
        // CachingCertVerifier caches Chromium's real cert error (not sticky `-2`) and invokes
        // `certificate-error` live on subsequent reloads after the owner approves the pin.
        callback(useCertErrorDeferral ? -3 : -2);
        return;
      }

      callback(-3);
    })().catch(() => {
      callback(-2);
    });
  };
}

function mapCertificateErrorCode(error: string): number {
  if (/ERR_CERT_COMMON_NAME_INVALID/i.test(error)) return -200;
  if (/ERR_CERT_DATE_INVALID/i.test(error)) return -201;
  if (/ERR_CERT_AUTHORITY_INVALID/i.test(error)) return -202;
  if (/ERR_CERT_CONTAINS_ERRORS/i.test(error)) return -203;
  if (/ERR_CERT_NO_REVOCATION_MECHANISM/i.test(error)) return -204;
  if (/ERR_CERT_UNABLE_TO_CHECK_REVOCATION/i.test(error)) return -205;
  if (/ERR_CERT_REVOKED/i.test(error)) return -206;
  if (/ERR_CERT_INVALID/i.test(error)) return -207;
  if (/ERR_CERT_WEAK_SIGNATURE_ALGORITHM/i.test(error)) return -208;
  if (/ERR_CERT_WEAK_KEY/i.test(error)) return -211;
  if (/ERR_CERT_NAME_CONSTRAINT_VIOLATION/i.test(error)) return -212;
  if (/ERR_CERT_VALIDITY_TOO_LONG/i.test(error)) return -213;
  return -202;
}

/**
 * Companion `webContents.on('certificate-error')` handler for Electron 35+ live pin approval
 * and instant revocation without `CachingCertVerifier` cache poisoning.
 *
 * Always fails closed (`callback(false)`) unless the target is an eligible private LAN origin
 * (`https:` or `wss:` normalized to canonical `HttpsOrigin`) with ALL resolved IPs inside
 * RFC1918/ULA AND either an exact active leaf SHA-256 pin match or an opt-in `trustedLanCidrs`
 * match (with no conflicting hostname pin or DNS rebinding).
 */
export function createCertificateErrorHandler(
  options: CertificateVerifyProcOptions,
): (
  event: { preventDefault(): void },
  url: string,
  error: string,
  certificate: { data: string; subjectName?: string; issuerName?: string },
  callback: (isTrusted: boolean) => void,
  isMainFrame?: boolean,
) => void {
  const {
    sessionId,
    session,
    pinStore,
    navigationTracker,
    allowLanTargets = true,
    classification,
    onPendingTlsApproval,
    onTrustedLanCidrAccepted,
    onPinMismatch,
    onDnsRebindingDetected,
  } = options;
  const parsedTrustedLanCidrs = parseTrustedLanCidrs(options.trustedLanCidrs ?? []);
  const now = options.now ?? (() => Date.now());

  return (event, url, error, certificate, callback, isMainFrame) => {
    event.preventDefault();
    void (async () => {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(url);
      } catch {
        callback(false);
        return;
      }
      const origin = extractHttpsOriginFromUrl(url);
      if (!origin) {
        callback(false);
        return;
      }
      const hostname = parsedUrl.hostname;
      const isHttpsMainFrame = parsedUrl.protocol === 'https:' && isMainFrame === true;
      const mappedErrorCode = mapCertificateErrorCode(error || '');

      let certMeta: ParsedX509Metadata;
      try {
        certMeta = parseX509CertificateMetadata(certificate.data);
      } catch {
        callback(false);
        return;
      }

      const syntaxClass = classifyLanTarget(hostname, classification);
      if (!syntaxClass.eligible || allowLanTargets === false) {
        callback(false);
        return;
      }

      const verified = await verifyLanTarget(
        hostname,
        (host, opts) => session.resolveHost(host, opts),
        classification,
      );
      if (!verified.eligible || !verified.resolvedPrivateIp) {
        if (
          pinStore.hasPinnedOrigin(origin) ||
          navigationTracker.hasTrustedCidrOrigin(origin) ||
          navigationTracker.hasTrustedCidrHostname(syntaxClass.normalizedHost)
        ) {
          const offendingIp =
            verified.resolvedIps.find((ip) => !isPrivateLanIp(ip)) ??
            verified.resolvedIps[0] ??
            'unresolved';
          onDnsRebindingDetected?.({
            origin,
            url,
            hostname: syntaxClass.normalizedHost,
            ip: offendingIp,
          });
          await session.closeAllConnections().catch(() => undefined);
        }
        callback(false);
        return;
      }

      const activePin = pinStore.getPin(origin);
      if (activePin) {
        if (activePin.leafSha256 === certMeta.leafSha256) {
          callback(true);
          return;
        }
        onPinMismatch?.({
          sessionId,
          origin,
          expectedSha256: activePin.leafSha256,
          actualSha256: certMeta.leafSha256,
        });
        callback(false);
        return;
      }

      if (
        navigationTracker.hasTrustedCidrOrigin(origin) ||
        navigationTracker.hasTrustedCidrHostname(syntaxClass.normalizedHost)
      ) {
        if (matchAllIpsToTrustedLanCidrs(verified.resolvedIps, parsedTrustedLanCidrs) === null) {
          const offendingIp =
            verified.resolvedIps.find(
              (ip) => matchTrustedLanCidr(ip, parsedTrustedLanCidrs) === null,
            ) ?? verified.resolvedPrivateIp;
          onDnsRebindingDetected?.({
            origin,
            url,
            hostname: syntaxClass.normalizedHost,
            ip: offendingIp,
          });
          await session.closeAllConnections().catch(() => undefined);
          callback(false);
          return;
        }
      }

      if (parsedTrustedLanCidrs.length > 0) {
        const matchedCidr = matchAllIpsToTrustedLanCidrs(
          verified.resolvedIps,
          parsedTrustedLanCidrs,
        );
        if (matchedCidr) {
          const hostnamePins = pinStore.getPinsForHostname(syntaxClass.normalizedHost);
          if (hostnamePins.length > 0) {
            const expectedPin =
              hostnamePins.find((pin) => pin.leafSha256 !== certMeta.leafSha256) ??
              hostnamePins[0]!;
            onPinMismatch?.({
              sessionId,
              origin,
              expectedSha256: expectedPin.leafSha256,
              actualSha256: certMeta.leafSha256,
            });
            callback(false);
            return;
          }
          navigationTracker.markTrustedCidrOrigin(origin);
          navigationTracker.markTrustedCidrHostname(syntaxClass.normalizedHost);
          onTrustedLanCidrAccepted?.({
            sessionId,
            origin,
            url,
            resolvedPrivateIp: verified.resolvedPrivateIp,
            matchedCidr: matchedCidr.cidr,
            leafSha256: certMeta.leafSha256,
            errorCode: mappedErrorCode,
            errorDescription: error || 'ERR_CERT_AUTHORITY_INVALID',
            isMainFrame: isHttpsMainFrame,
          });
          callback(true);
          return;
        }
      }

      // Unpinned or revoked LAN cert strictly on https: mainFrame: raise PendingTlsApproval if not already pending.
      if (isHttpsMainFrame) {
        const tabId = options.tabId;
        const existingPending = pinStore
          .listPendingApprovals()
          .find(
            (p) =>
              p.sessionId === sessionId &&
              p.origin === origin &&
              p.leafSha256 === certMeta.leafSha256 &&
              (p.tabId === tabId || p.tabId === undefined),
          );
        if (existingPending) {
          if (existingPending.tabId === undefined && tabId !== undefined) {
            pinStore.registerPendingApproval({ ...existingPending, tabId });
          }
        } else {
          const approval = pinStore.registerPendingApproval({
            approvalId: `tls_${crypto.randomBytes(12).toString('hex')}`,
            sessionId,
            ...(tabId !== undefined ? { tabId } : {}),
            origin,
            url,
            resolvedPrivateIp: verified.resolvedPrivateIp,
            leafSha256: certMeta.leafSha256,
            subject: certMeta.subject || certificate.subjectName || hostname,
            issuer: certMeta.issuer || certificate.issuerName || '',
            validFrom: certMeta.validFrom,
            validTo: certMeta.validTo,
            errorCode: mappedErrorCode,
            errorDescription: error || 'ERR_CERT_AUTHORITY_INVALID',
            isSelfSigned: certMeta.isSelfSigned,
            sanList: certMeta.sanList,
            requestedAt: new Date(now()).toISOString(),
          });
          onPendingTlsApproval?.(approval);
        }
      }

      callback(false);
    })().catch(() => {
      callback(false);
    });
  };
}

export interface OnBeforeRequestGuardOptions {
  pinStore: LanTlsPinStore;
  navigationTracker: PendingNavigationTracker;
  allowLanTargets?: boolean;
  /** Dual-port SSRF block list (Agent Plane + Owner Plane ports). */
  blockedControlPorts?: readonly number[];
  /** Multi-NIC local hosts/IPs to guard on `blockedControlPorts`. */
  blockedControlHosts?: readonly string[];
  /** Legacy single-port alias (merged into `blockedControlPorts`). */
  controlPlanePort?: number;
  /** Legacy host list alias (merged into `blockedControlHosts`). */
  controlPlaneHosts?: readonly string[];
  classification?: LanClassificationOptions;
  onSecurityBlock?: (event: TlsSecurityBlockEvent) => void;
  now?: () => number;
}

function getEffectivePort(parsed: URL): number {
  if (parsed.port) {
    return Number.parseInt(parsed.port, 10);
  }
  if (parsed.protocol === 'https:' || parsed.protocol === 'wss:') {
    return 443;
  }
  if (parsed.protocol === 'http:' || parsed.protocol === 'ws:') {
    return 80;
  }
  return -1;
}

function resolveBlockedControlPorts(options: {
  blockedControlPorts?: readonly number[];
  controlPlanePort?: number;
}): Set<number> {
  const ports = new Set<number>();
  for (const p of options.blockedControlPorts ?? []) {
    if (Number.isInteger(p) && p > 0 && p <= 65535) {
      ports.add(p);
    }
  }
  if (
    options.controlPlanePort !== undefined &&
    Number.isInteger(options.controlPlanePort) &&
    options.controlPlanePort > 0 &&
    options.controlPlanePort <= 65535
  ) {
    ports.add(options.controlPlanePort);
  }
  return ports;
}

function resolveBlockedControlHosts(options: {
  blockedControlHosts?: readonly string[];
  controlPlaneHosts?: readonly string[];
}): Set<string> {
  const hosts = new Set<string>();
  for (const raw of [...(options.blockedControlHosts ?? []), ...(options.controlPlaneHosts ?? [])]) {
    const canonical = canonicalizeHostForLookup(raw);
    if (canonical.length > 0 && canonical !== '0.0.0.0' && canonical !== '::') {
      hosts.add(canonical);
    }
  }
  return hosts;
}

export function isTargetPrivateOrLan(
  parsedUrl: URL,
  pinStore?: LanTlsPinStore,
  classification?: LanClassificationOptions,
): boolean {
  const host = normalizeHostname(parsedUrl.hostname);
  if (host.length === 0) {
    return false;
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return true;
  }
  if (isPrivateOrLocalNetworkIp(host)) {
    return true;
  }
  if (net.isIP(host) === 0 && !host.includes('.')) {
    return true;
  }
  if (isLanHostnameSuffix(host, classification?.extraLanSuffixes)) {
    return true;
  }
  if (isConfiguredRouterHostname(host, classification?.extraRouterHostnames)) {
    return true;
  }
  // Check wss: alongside https: for pinned origins!
  if (pinStore && (parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'wss:')) {
    const origin = extractHttpsOriginFromUrl(parsedUrl.href);
    if (origin && pinStore.hasPinnedOrigin(origin)) {
      return true;
    }
  }
  return false;
}

/**
 * Stage 2 synchronous O(1) verified-LAN bypass for `@fish/adblock`.
 *
 * Returns `true` ONLY when:
 * (a) `hostname` is a literal private RFC1918/ULA or loopback IP (`isPrivateLanIp || isLoopbackIp`), OR
 * (b) the target is ALREADY verified private via `pinStore.hasPinnedOrigin(origin)` OR
 *     `navigationTracker.hasTrustedCidrOrigin(origin)` OR `navigationTracker.hasTrustedCidrHostname(host)`.
 *
 * Security invariant: NEVER returns `true` on unverified `DEFAULT_ROUTER_HOSTNAMES` or
 * `.lan`/`.local`/`.home.arpa`/`.internal` suffixes!
 */
export function isVerifiedLanTarget(
  url: string,
  origin: string | null | undefined,
  hostname: string,
  pinStore: LanTlsPinStore,
  navigationTracker: PendingNavigationTracker,
): boolean {
  const canonicalHost = canonicalizeHostForLookup(hostname);
  if (canonicalHost.length === 0) {
    return false;
  }

  // (a) Literal private RFC1918/ULA or loopback IP (O(1), zero DNS)
  if (net.isIP(canonicalHost) !== 0) {
    if (isPrivateLanIp(canonicalHost) || isLoopbackIp(canonicalHost)) {
      return true;
    }
  }

  // (b) Already-verified private origin or hostname from explicit pin or trustedLanCidrs
  const httpsOrigin =
    extractHttpsOriginFromUrl(url) ??
    (origin ? extractHttpsOriginFromUrl(origin) : null);

  if (httpsOrigin !== null) {
    if (pinStore.hasPinnedOrigin(httpsOrigin)) {
      return true;
    }
    if (navigationTracker.hasTrustedCidrOrigin(httpsOrigin)) {
      return true;
    }
  }

  if (navigationTracker.hasTrustedCidrHostname(canonicalHost)) {
    return true;
  }

  return false;
}

export function isInitiatorPublicOrigin(
  initiatorRaw: string | undefined,
  pinStore?: LanTlsPinStore,
  classification?: LanClassificationOptions,
  navigationTracker?: PendingNavigationTracker,
): boolean {
  if (!initiatorRaw || initiatorRaw === 'null') {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(initiatorRaw);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  if (navigationTracker?.hasPublicResolvedOrigin(parsed.origin)) {
    return true;
  }
  return !isTargetPrivateOrLan(parsed, pinStore, classification);
}

const COMMITTING_APPLICATION_MEDIA_TYPES: ReadonlySet<string> = new Set([
  'application/xhtml+xml',
  'application/xml',
  'application/json',
  'application/javascript',
  'application/ecmascript',
  'application/svg+xml',
  'application/rss+xml',
  'application/atom+xml',
]);

function isRenderableDocumentContentType(rawHeaderValue: string): boolean {
  const mediaType = rawHeaderValue.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (mediaType.length === 0) {
    return false;
  }
  if (
    mediaType.startsWith('text/') ||
    mediaType.startsWith('image/') ||
    mediaType.startsWith('audio/') ||
    mediaType.startsWith('video/')
  ) {
    return true;
  }
  if (COMMITTING_APPLICATION_MEDIA_TYPES.has(mediaType)) {
    return true;
  }
  if (
    mediaType.startsWith('application/') &&
    (mediaType.endsWith('+xml') || mediaType.endsWith('+json'))
  ) {
    return true;
  }
  return false;
}

function isCommittingMainFrameResponse(details: OnResponseStartedListenerDetails): boolean {
  const { statusCode } = details;
  if (
    statusCode < 200 ||
    statusCode === 204 ||
    statusCode === 205 ||
    (statusCode >= 300 && statusCode < 400)
  ) {
    return false;
  }
  if (details.responseHeaders) {
    let sawContentType = false;
    let hasRenderableContentType = false;
    for (const [rawKey, values] of Object.entries(details.responseHeaders)) {
      const key = rawKey.toLowerCase();
      if (key === 'content-disposition' && Array.isArray(values)) {
        for (const rawVal of values) {
          const dispositionType = rawVal.split(';', 1)[0]?.trim().toLowerCase();
          if (dispositionType === 'attachment') {
            return false;
          }
        }
      } else if (key === 'content-type' && Array.isArray(values) && values.length > 0) {
        sawContentType = true;
        if (values.some((v) => isRenderableDocumentContentType(v))) {
          hasRenderableContentType = true;
        }
      }
    }
    if (sawContentType && !hasRenderableContentType) {
      return false;
    }
  }
  return true;
}

function hasPublicOriginInFrameAncestry(
  frame: WebFrameMainLike | undefined,
  pinStore: LanTlsPinStore,
  classification?: LanClassificationOptions,
  navigationTracker?: PendingNavigationTracker,
): boolean {
  if (!frame) {
    return false;
  }
  const visited = new Set<WebFrameMainLike>();
  let current: WebFrameMainLike | null | undefined = frame;
  let hops = 0;
  while (current && !visited.has(current) && hops < MAX_FRAME_ANCESTOR_DEPTH) {
    visited.add(current);
    hops += 1;
    if (
      current.url &&
      isInitiatorPublicOrigin(current.url, pinStore, classification, navigationTracker)
    ) {
      return true;
    }
    const nextParent: WebFrameMainLike | null | undefined = current.parent;
    if (nextParent && !visited.has(nextParent)) {
      current = nextParent;
    } else if (current.top && !visited.has(current.top)) {
      current = current.top;
    } else {
      current = null;
      break;
    }
  }
  // Fail closed if MAX_FRAME_ANCESTOR_DEPTH was reached with unvisited ancestors remaining.
  if (current && !visited.has(current)) {
    return true;
  }
  return false;
}

export type OnBeforeRequestStage1Result =
  | { readonly action: 'allow_immediately' }
  | {
      readonly action: 'proceed';
      readonly targetUrl: URL;
      readonly isMainFrame: boolean;
      readonly currentMainFrameIsPublic: boolean;
      readonly newOriginIsPublic: boolean;
    }
  | { readonly action: 'cancel'; readonly reason?: TlsSecurityBlockEvent['reason'] };

export interface CompiledStage1Guard {
  evaluateStage1(details: OnBeforeRequestListenerDetails): OnBeforeRequestStage1Result;
  recordAllowedRequest(
    details: OnBeforeRequestListenerDetails,
    stage1: Extract<OnBeforeRequestStage1Result, { action: 'proceed' }>,
  ): void;
}

/**
 * Compiles Stage 1 (Immutable Security Guards) and Stage 4 (`PendingNavigationTracker.recordRequest`)
 * for the unified single-dispatcher `onBeforeRequest` pipeline.
 */
export function compileOnBeforeRequestSecurityGuard(
  options: OnBeforeRequestGuardOptions,
): CompiledStage1Guard {
  const {
    pinStore,
    navigationTracker,
    allowLanTargets = true,
    classification,
    onSecurityBlock,
  } = options;
  const now = options.now ?? (() => Date.now());
  const blockedPorts = resolveBlockedControlPorts(options);
  const normalizedControlHosts = resolveBlockedControlHosts(options);

  return {
    evaluateStage1(details: OnBeforeRequestListenerDetails): OnBeforeRequestStage1Result {
      const isMainFrame = details.resourceType === 'mainFrame';

      // 1. Strict scheme allowlist on main-frame navigations.
      if (isMainFrame && !isAllowedNavigationUrl(details.url)) {
        onSecurityBlock?.({
          reason: 'disallowed_scheme',
          url: details.url,
          initiator: details.initiator,
          resourceType: details.resourceType,
          webContentsId: details.webContentsId,
        });
        return { action: 'cancel', reason: 'disallowed_scheme' };
      }

      if (details.url === 'about:blank') {
        return { action: 'allow_immediately' };
      }

      let targetUrl: URL;
      try {
        targetUrl = new URL(details.url);
      } catch {
        return { action: 'cancel' };
      }

      const targetHost = canonicalizeHostForLookup(targetUrl.hostname);

      // 2. Dual-port multi-NIC canonicalized SSRF block (Agent Plane + Owner Plane ports).
      if (blockedPorts.size > 0) {
        const targetPort = getEffectivePort(targetUrl);
        if (blockedPorts.has(targetPort)) {
          const hitsControlPlaneHost =
            targetHost === 'localhost' ||
            targetHost.endsWith('.localhost') ||
            isLoopbackIp(targetHost) ||
            normalizedControlHosts.has(targetHost);
          if (hitsControlPlaneHost) {
            onSecurityBlock?.({
              reason: 'control_plane_ssrf',
              url: details.url,
              initiator: details.initiator,
              resourceType: details.resourceType,
              webContentsId: details.webContentsId,
            });
            return { action: 'cancel', reason: 'control_plane_ssrf' };
          }
        }
      }

      // 2.5. Enforce session `allowLanTargets === false` across all navigations, redirects, and subresources.
      if (
        allowLanTargets === false &&
        isTargetPrivateOrLan(targetUrl, pinStore, classification)
      ) {
        onSecurityBlock?.({
          reason: 'lan_target_denied',
          url: details.url,
          initiator: details.initiator,
          resourceType: details.resourceType,
          webContentsId: details.webContentsId,
        });
        return { action: 'cancel', reason: 'lan_target_denied' };
      }

      // 3. Strict Private Network Access: block public-origin -> RFC1918/LAN/local subresources & iframes.
      if (!isMainFrame) {
        const nonOpaqueInitiator =
          details.initiator && details.initiator !== 'null' ? details.initiator : undefined;
        const nonOpaqueReferrer =
          details.referrer && details.referrer !== 'null' ? details.referrer : undefined;
        const currentMainFrameOrigin = navigationTracker.getMainFrameOrigin(details.webContentsId);
        const initiator = nonOpaqueInitiator || nonOpaqueReferrer || currentMainFrameOrigin;

        const provisionalPrivateOrigin = navigationTracker.getProvisionalPrivateOrigin(
          details.webContentsId,
        );
        const isProvisionalPrivateSubresource =
          provisionalPrivateOrigin !== undefined &&
          nonOpaqueInitiator !== undefined &&
          nonOpaqueInitiator === provisionalPrivateOrigin &&
          nonOpaqueInitiator !== currentMainFrameOrigin;

        const frameAncestryIsPublic =
          (details.initiator === 'null' || isProvisionalPrivateSubresource) &&
          hasPublicOriginInFrameAncestry(details.frame, pinStore, classification, navigationTracker);

        const initiatorIsPublic =
          frameAncestryIsPublic ||
          (!isProvisionalPrivateSubresource &&
            navigationTracker.isMainFramePublicIp(details.webContentsId)) ||
          (details.initiator === 'null' && !initiator) ||
          isInitiatorPublicOrigin(initiator, pinStore, classification, navigationTracker);

        if (initiatorIsPublic && isTargetPrivateOrLan(targetUrl, pinStore, classification)) {
          onSecurityBlock?.({
            reason: 'public_to_private_pna',
            url: details.url,
            initiator: initiator ?? details.initiator,
            resourceType: details.resourceType,
            webContentsId: details.webContentsId,
          });
          return { action: 'cancel', reason: 'public_to_private_pna' };
        }

        if (
          isProvisionalPrivateSubresource &&
          !initiatorIsPublic &&
          details.webContentsId !== undefined &&
          provisionalPrivateOrigin !== undefined
        ) {
          navigationTracker.markAllowedProvisionalSubresource(
            details.id,
            details.webContentsId,
            provisionalPrivateOrigin,
            now(),
          );
        }
      }

      const prevMainFrameOrigin = navigationTracker.getMainFrameOrigin(details.webContentsId);
      const currentMainFrameIsPublic =
        navigationTracker.isMainFramePublicIp(details.webContentsId) ||
        isInitiatorPublicOrigin(prevMainFrameOrigin, pinStore, classification, navigationTracker);
      const newOriginIsPublic =
        isMainFrame &&
        (targetUrl.protocol === 'http:' || targetUrl.protocol === 'https:') &&
        isInitiatorPublicOrigin(targetUrl.origin, pinStore, classification, navigationTracker);

      return {
        action: 'proceed',
        targetUrl,
        isMainFrame,
        currentMainFrameIsPublic,
        newOriginIsPublic,
      };
    },

    recordAllowedRequest(
      details: OnBeforeRequestListenerDetails,
      stage1: Extract<OnBeforeRequestStage1Result, { action: 'proceed' }>,
    ): void {
      navigationTracker.recordRequest(details, now(), {
        currentMainFrameIsPublic: stage1.currentMainFrameIsPublic,
        newOriginIsPublic: stage1.newOriginIsPublic,
      });
    },
  };
}

/**
 * Creates a standalone Electron `webRequest.onBeforeRequest` security guard (Stage 1 + Stage 4).
 * `SessionManager` composes `compileOnBeforeRequestSecurityGuard` directly inside its
 * unified 4-stage dispatcher alongside Stage 2 (verified-LAN bypass) and Stage 3 (`@fish/adblock`).
 */
export function createOnBeforeRequestGuard(
  options: OnBeforeRequestGuardOptions,
): (
  details: OnBeforeRequestListenerDetails,
  callback: (response: OnBeforeRequestResponse) => void,
) => void {
  const compiled = compileOnBeforeRequestSecurityGuard(options);

  return (details, callback) => {
    const stage1 = compiled.evaluateStage1(details);
    if (stage1.action === 'cancel') {
      callback({ cancel: true });
      return;
    }
    if (stage1.action === 'allow_immediately') {
      callback({});
      return;
    }
    compiled.recordAllowedRequest(details, stage1);
    callback({});
  };
}

export interface OnResponseStartedGuardOptions {
  session: SessionLike;
  pinStore: LanTlsPinStore;
  navigationTracker?: PendingNavigationTracker;
  allowLanTargets?: boolean;
  trustedLanCidrs?: readonly string[];
  blockedControlPorts?: readonly number[];
  blockedControlHosts?: readonly string[];
  controlPlanePort?: number;
  controlPlaneHosts?: readonly string[];
  classification?: LanClassificationOptions;
  getWebContents?: (webContentsId?: number) => WebContentsLike | undefined;
  onDnsRebindingDetected?: (event: DnsRebindingEvent) => void;
}

/**
 * Creates the Electron `webRequest.onResponseStarted` DNS rebinding + dual-port SSRF defense guard.
 */
export function createOnResponseStartedGuard(
  options: OnResponseStartedGuardOptions,
): (details: OnResponseStartedListenerDetails) => void {
  const {
    session,
    pinStore,
    navigationTracker,
    allowLanTargets = true,
    classification,
    getWebContents,
    onDnsRebindingDetected,
  } = options;
  const parsedTrustedLanCidrs = parseTrustedLanCidrs(options.trustedLanCidrs ?? []);
  const blockedPorts = resolveBlockedControlPorts(options);
  const normalizedControlHosts = resolveBlockedControlHosts(options);

  return (details) => {
    if (!details.ip) {
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(details.url);
    } catch {
      return;
    }
    if (
      parsed.protocol !== 'http:' &&
      parsed.protocol !== 'https:' &&
      parsed.protocol !== 'ws:' &&
      parsed.protocol !== 'wss:'
    ) {
      return;
    }

    const normalizedIp = normalizeIpString(details.ip);
    const hostname = normalizeHostname(parsed.hostname);
    const origin = parsed.origin;
    const ipIsPublic = !isPrivateOrLocalNetworkIp(normalizedIp);

    if (ipIsPublic) {
      navigationTracker?.markPublicResolvedOrigin(origin);
      if (details.resourceType === 'mainFrame' && details.webContentsId !== undefined) {
        navigationTracker?.commitMainFrame(details.webContentsId, origin, true);
      }
    }

    const abortConnection = (): void => {
      const wc = getWebContents?.(details.webContentsId);
      wc?.stop?.();
      void session.closeAllConnections();
      onDnsRebindingDetected?.({
        origin,
        url: details.url,
        hostname,
        ip: normalizedIp,
        webContentsId: details.webContentsId,
      });
    };

    // 1. Pinned LAN origin must ONLY ever resolve to a private RFC1918/ULA IP (and requires allowLanTargets).
    const httpsOrigin = extractHttpsOriginFromUrl(details.url);
    if (httpsOrigin && pinStore.hasPinnedOrigin(httpsOrigin)) {
      if (allowLanTargets === false || !isPrivateLanIp(normalizedIp)) {
        abortConnection();
        return;
      }
    } else if (
      (httpsOrigin && navigationTracker?.hasTrustedCidrOrigin(httpsOrigin)) ||
      navigationTracker?.hasTrustedCidrHostname(hostname)
    ) {
      if (
        allowLanTargets === false ||
        matchTrustedLanCidr(normalizedIp, parsedTrustedLanCidrs) === null
      ) {
        abortConnection();
        return;
      }
    }

    // 2. Dual-port multi-NIC canonicalized SSRF block on resolved response IP.
    if (blockedPorts.size > 0) {
      const targetPort = getEffectivePort(parsed);
      if (blockedPorts.has(targetPort)) {
        const canonicalIp = canonicalizeHostForLookup(normalizedIp);
        const ipHitsControlPlane =
          isLoopbackIp(normalizedIp) || normalizedControlHosts.has(canonicalIp);
        if (ipHitsControlPlane) {
          abortConnection();
          return;
        }
      }
    }

    // 3. Check non-pinned responses resolving to private/LAN/local IPs.
    if (isPrivateOrLocalNetworkIp(normalizedIp)) {
      if (allowLanTargets === false) {
        abortConnection();
        return;
      }

      const mainFrameOrigin = navigationTracker?.getMainFrameOrigin(details.webContentsId);
      const targetLooksPublic = !isTargetPrivateOrLan(parsed, pinStore, classification);
      const allowedProvisionalSubresource =
        details.resourceType !== 'mainFrame' &&
        navigationTracker?.isAllowedProvisionalSubresourceResponse(
          details.id,
          details.webContentsId,
        ) === true;
      const mainFrameIsPublic =
        !allowedProvisionalSubresource &&
        (navigationTracker?.isMainFramePublicIp(details.webContentsId) === true ||
          isInitiatorPublicOrigin(mainFrameOrigin, pinStore, classification, navigationTracker));

      if (targetLooksPublic || (details.resourceType !== 'mainFrame' && mainFrameIsPublic)) {
        abortConnection();
        return;
      }
    }

    // Commit private-IP mainFrame only after passing all security guards AND only when committing.
    if (
      details.resourceType === 'mainFrame' &&
      details.webContentsId !== undefined &&
      !ipIsPublic &&
      isCommittingMainFrameResponse(details)
    ) {
      const currentMainFrameOrigin = navigationTracker?.getMainFrameOrigin(details.webContentsId);
      const tabCurrentlyPublic =
        navigationTracker?.isMainFramePublicIp(details.webContentsId) === true ||
        isInitiatorPublicOrigin(
          currentMainFrameOrigin,
          pinStore,
          classification,
          navigationTracker,
        );

      if (navigationTracker?.shouldDeferPrivateCommit() && tabCurrentlyPublic) {
        navigationTracker.stageProvisionalPrivateMainFrame(details.webContentsId, origin);
      } else {
        navigationTracker?.commitMainFrame(details.webContentsId, origin, false);
      }
    }
  };
}
