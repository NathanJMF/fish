import { z } from 'zod';
import { AdblockDomainSchema } from './adblock.js';
import { SessionIdSchema, TabIdSchema } from './session.js';

/**
 * Exact 64-character lowercase hexadecimal SHA-256 fingerprint (no colons, no uppercase).
 * Matches Keeper's canonical `certificate_sha256` and Node's
 * `new crypto.X509Certificate(der).fingerprint256.replaceAll(':', '').toLowerCase()`.
 */
export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export const Sha256HexSchema = z
  .string()
  .regex(
    SHA256_HEX_REGEX,
    'leafSha256 must be an exact 64-character lowercase hexadecimal SHA-256 digest',
  );

export type Sha256Hex = z.infer<typeof Sha256HexSchema>;

/**
 * Maximum TTL allowed for persistent LAN TLS certificate pins (30 days).
 */
export const MAX_PERSISTENT_TLS_PIN_TTL_DAYS = 30;
export const MAX_PERSISTENT_TLS_PIN_TTL_MS = MAX_PERSISTENT_TLS_PIN_TTL_DAYS * 24 * 60 * 60 * 1000;

/**
 * Persistence scope for an approved LAN TLS leaf pin.
 * Default in UX and decisions is `session`.
 */
export const TlsPinScopeSchema = z.enum(['session', 'persistent']);

export type TlsPinScope = z.infer<typeof TlsPinScopeSchema>;

/**
 * Canonical `https://host[:port]` origin (no path, query, fragment, or userinfo).
 */
export const HttpsOriginSchema = z
  .string()
  .min(1)
  .refine((val) => {
    if (val.trim() !== val || /[\u0000-\u001F\u007F]/.test(val)) {
      return false;
    }
    try {
      const parsed = new URL(val);
      return (
        parsed.protocol === 'https:' &&
        parsed.origin === val &&
        parsed.hostname.length > 0 &&
        parsed.username === '' &&
        parsed.password === ''
      );
    } catch {
      return false;
    }
  }, 'Expected canonical https://host[:port] origin');

export type HttpsOrigin = z.infer<typeof HttpsOriginSchema>;

/**
 * Approved LAN TLS certificate pin bound to a correlated HTTPS origin and private resolved IP.
 */
export const LanTlsPinSchema = z
  .object({
    origin: HttpsOriginSchema,
    leafSha256: Sha256HexSchema,
    scope: TlsPinScopeSchema,
    resolvedPrivateIp: z.string().min(1),
    subject: z.string().optional(),
    issuer: z.string().optional(),
    validFrom: z.string().datetime().optional(),
    validTo: z.string().datetime().optional(),
    createdAt: z.string().datetime(),
    expiresAt: z.string().datetime().nullable(),
  })
  .superRefine((pin, ctx) => {
    if (pin.scope === 'persistent') {
      if (!pin.expiresAt) {
        ctx.addIssue({
          code: 'custom',
          path: ['expiresAt'],
          message: 'Persistent TLS pins must specify an expiresAt timestamp (max 30 days)',
        });
        return;
      }
      const createdMs = Date.parse(pin.createdAt);
      const expiresMs = Date.parse(pin.expiresAt);
      if (Number.isNaN(createdMs) || Number.isNaN(expiresMs) || expiresMs <= createdMs) {
        ctx.addIssue({
          code: 'custom',
          path: ['expiresAt'],
          message: 'Persistent TLS pin expiresAt must be after createdAt',
        });
      } else if (expiresMs - createdMs > MAX_PERSISTENT_TLS_PIN_TTL_MS) {
        ctx.addIssue({
          code: 'custom',
          path: ['expiresAt'],
          message: `Persistent TLS pin TTL cannot exceed ${MAX_PERSISTENT_TLS_PIN_TTL_DAYS} days`,
        });
      }
    }
  });

export type LanTlsPin = z.infer<typeof LanTlsPinSchema>;

/**
 * Pending main-frame LAN TLS certificate approval presented in `TlsPinDialog`.
 */
export const PendingTlsApprovalSchema = z.object({
  approvalId: z.string().min(1),
  sessionId: SessionIdSchema,
  tabId: TabIdSchema.optional(),
  origin: HttpsOriginSchema,
  url: z.string().url(),
  resolvedPrivateIp: z.string().min(1),
  leafSha256: Sha256HexSchema,
  subject: z.string(),
  issuer: z.string(),
  validFrom: z.string().datetime(),
  validTo: z.string().datetime(),
  errorCode: z.number().int(),
  errorDescription: z.string(),
  isSelfSigned: z.boolean(),
  sanList: z.array(z.string()).default([]),
  requestedAt: z.string().datetime(),
});

export type PendingTlsApproval = z.infer<typeof PendingTlsApprovalSchema>;

/**
 * User approval or rejection payload sent from `TlsPinDialog` to Owner Plane.
 */
export const TlsPinDecisionSchema = z.object({
  approvalId: z.string().min(1),
  approved: z.boolean(),
  scope: TlsPinScopeSchema.default('session'),
  ttlDays: z.number().int().min(1).max(MAX_PERSISTENT_TLS_PIN_TTL_DAYS).optional(),
});

export type TlsPinDecision = z.infer<typeof TlsPinDecisionSchema>;

/**
 * Parsed, canonical RFC1918 private IPv4 CIDR block.
 */
export interface ParsedRfc1918Cidr {
  readonly cidr: string;
  readonly network: number;
  readonly mask: number;
  readonly broadcast: number;
  readonly prefixLength: number;
}

const RFC1918_IPV4_BLOCKS: ReadonlyArray<{
  readonly min: number;
  readonly max: number;
  readonly minPrefix: number;
}> = [
  // 10.0.0.0/8
  { min: 0x0a000000, max: 0x0affffff, minPrefix: 8 },
  // 172.16.0.0/12
  { min: 0xac100000, max: 0xac1fffff, minPrefix: 12 },
  // 192.168.0.0/16
  { min: 0xc0a80000, max: 0xc0a8ffff, minPrefix: 16 },
];

const STRICT_IPV4_OCTET_REGEX = /^(0|[1-9]\d{0,2})$/;
const STRICT_IPV4_PREFIX_REGEX = /^(0|[1-9]\d?)$/;
const STRICT_CIDR_PREFIX_REGEX = /^(0|[1-9]\d{0,2})$/;
const STRICT_IPV6_HEXTET_REGEX = /^[0-9a-fA-F]{1,4}$/;
const STRICT_ZONE_ID_REGEX = /^[a-zA-Z0-9_.-]{1,64}$/;

function parseIpv4ToUint32(ipPart: string): number | null {
  const octetParts = ipPart.split('.');
  if (octetParts.length !== 4) {
    return null;
  }

  const octets: [number, number, number, number] = [0, 0, 0, 0];
  for (let i = 0; i < 4; i += 1) {
    const part = octetParts[i]!;
    if (!STRICT_IPV4_OCTET_REGEX.test(part)) {
      return null;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    octets[i] = n;
  }

  return (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
}

function parseIpv6Half(side: string, allowEmbeddedIpv4: boolean): number[] | null {
  if (side.length === 0) {
    return [];
  }
  const parts = side.split(':');
  const groups: number[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i]!;
    if (part.includes('.')) {
      if (!allowEmbeddedIpv4 || i !== parts.length - 1) {
        return null;
      }
      const ipv4 = parseIpv4ToUint32(part);
      if (ipv4 === null) {
        return null;
      }
      groups.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
    } else {
      if (!STRICT_IPV6_HEXTET_REGEX.test(part)) {
        return null;
      }
      groups.push(Number.parseInt(part, 16));
    }
  }
  return groups;
}

function parseIpv6ToBigInt(rawIp: string): bigint | null {
  if (rawIp.length === 0 || rawIp.includes(':::')) {
    return null;
  }
  const doubleColonParts = rawIp.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let groups: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseIpv6Half(doubleColonParts[0]!, true);
    if (!parsed || parsed.length !== 8) {
      return null;
    }
    groups = parsed;
  } else {
    const leftSide = doubleColonParts[0]!;
    const rightSide = doubleColonParts[1]!;
    const left = parseIpv6Half(leftSide, false);
    const right = parseIpv6Half(rightSide, true);
    if (!left || !right) {
      return null;
    }
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let value = 0n;
  for (const group of groups) {
    value = (value << 16n) | BigInt(group);
  }
  return value;
}

function formatIpv6Canonical(value: bigint): string {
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

  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':');
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':');
  return `${left}::${right}`;
}

/**
 * Strictly parses and validates a canonical RFC1918 private IPv4 CIDR string
 * (sub-ranges of `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`).
 *
 * Rejects:
 * - Public IPv4 ranges (`0.0.0.0/0`, `8.8.8.0/24`, `1.0.0.0/8`, etc.)
 * - Loopback (`127.0.0.0/8`), link-local/metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`)
 * - Supernets escaping RFC1918 (e.g. `192.168.0.0/15`, `172.16.0.0/11`, `10.0.0.0/7`)
 * - Non-canonical host bits (e.g. `192.168.10.1/24`; use `192.168.10.0/24` or `192.168.10.1/32`)
 * - Wildcards, bare IPs without `/prefix`, leading zeros, whitespace, and IPv6
 */
export function parseRfc1918Ipv4Cidr(raw: string): ParsedRfc1918Cidr | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.trim() !== raw) {
    return null;
  }
  if (/[\s*\u0000-\u001F\u007F]/.test(raw)) {
    return null;
  }

  const slashParts = raw.split('/');
  if (slashParts.length !== 2) {
    return null;
  }

  const ipPart = slashParts[0]!;
  const prefixPart = slashParts[1]!;

  if (!STRICT_IPV4_PREFIX_REGEX.test(prefixPart)) {
    return null;
  }
  const prefixLength = Number(prefixPart);
  if (!Number.isInteger(prefixLength) || prefixLength < 8 || prefixLength > 32) {
    return null;
  }

  const ipUint32 = parseIpv4ToUint32(ipPart);
  if (ipUint32 === null) {
    return null;
  }

  const mask = (0xffffffff << (32 - prefixLength)) >>> 0;
  const network = (ipUint32 & mask) >>> 0;

  // Reject non-canonical host bits (e.g. 192.168.10.1/24 instead of 192.168.10.0/24 or 192.168.10.1/32).
  if (network !== ipUint32) {
    return null;
  }

  const broadcast = (network | (~mask >>> 0)) >>> 0;

  const insideRfc1918 = RFC1918_IPV4_BLOCKS.some(
    (block) =>
      prefixLength >= block.minPrefix &&
      network >= block.min &&
      broadcast <= block.max,
  );

  if (!insideRfc1918) {
    return null;
  }

  return {
    cidr: `${ipPart}/${prefixLength}`,
    network,
    mask,
    broadcast,
    prefixLength,
  };
}

export function isValidRfc1918Ipv4Cidr(raw: string): boolean {
  return parseRfc1918Ipv4Cidr(raw) !== null;
}

/**
 * Parsed, canonical IPv4 or IPv6 CIDR used for Owner Plane ACLs (`ownerAllowedCidrs`)
 * and node discovery ACLs (`allowedNodeCidrs`).
 */
export interface ParsedIpv4Cidr {
  readonly family: 4;
  readonly cidr: string;
  readonly network: number;
  readonly mask: number;
  readonly broadcast: number;
  readonly prefixLength: number;
}

export interface ParsedIpv6Cidr {
  readonly family: 6;
  readonly cidr: string;
  readonly network: bigint;
  readonly mask: bigint;
  readonly prefixLength: number;
}

export type ParsedCidr = ParsedIpv4Cidr | ParsedIpv6Cidr;

/**
 * Strictly parses a canonical IPv4 or IPv6 CIDR (supporting loopback `127.0.0.0/8`, `::1/128`,
 * RFC1918, CGNAT/Tailscale `100.64.0.0/10`, ULA `fc00::/7`, link-local `fe80::/10`, and canonical
 * host/subnet CIDRs).
 *
 * Explicitly rejects:
 * - Wildcard catch-all ranges `0.0.0.0/0` and `::/0`
 * - Non-canonical host bits (e.g. `10.10.0.1/24` or `fe80::1/10`)
 * - IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96` or subranges; use canonical IPv4 CIDRs instead)
 * - Zone IDs (`%eth0`), brackets, bare IPs without `/prefix`, leading zeros, whitespace
 */
export function parseCidr(raw: string): ParsedCidr | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.trim() !== raw) {
    return null;
  }
  if (/[\s*%[\]\u0000-\u001F\u007F]/.test(raw)) {
    return null;
  }

  const slashParts = raw.split('/');
  if (slashParts.length !== 2) {
    return null;
  }

  const ipPart = slashParts[0]!;
  const prefixPart = slashParts[1]!;

  if (!STRICT_CIDR_PREFIX_REGEX.test(prefixPart)) {
    return null;
  }
  const prefixLength = Number(prefixPart);
  if (!Number.isInteger(prefixLength) || prefixLength < 1) {
    // Explicitly rejects 0.0.0.0/0 and ::/0.
    return null;
  }

  if (ipPart.includes(':')) {
    if (prefixLength > 128) {
      return null;
    }
    const ipBigInt = parseIpv6ToBigInt(ipPart);
    if (ipBigInt === null) {
      return null;
    }
    // Reject IPv4-mapped IPv6 CIDRs (::ffff:0:0/96 and subranges); callers must specify canonical IPv4 CIDRs.
    if (prefixLength >= 96 && (ipBigInt >> 32n) === 0xffffn) {
      return null;
    }
    const mask = ((1n << BigInt(prefixLength)) - 1n) << BigInt(128 - prefixLength);
    const network = ipBigInt & mask;
    if (network !== ipBigInt) {
      return null;
    }
    return {
      family: 6,
      cidr: `${formatIpv6Canonical(network)}/${prefixLength}`,
      network,
      mask,
      prefixLength,
    };
  }

  if (prefixLength > 32) {
    return null;
  }
  const ipUint32 = parseIpv4ToUint32(ipPart);
  if (ipUint32 === null) {
    return null;
  }
  const mask = (0xffffffff << (32 - prefixLength)) >>> 0;
  const network = (ipUint32 & mask) >>> 0;
  if (network !== ipUint32) {
    return null;
  }
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return {
    family: 4,
    cidr: `${ipPart}/${prefixLength}`,
    network,
    mask,
    broadcast,
    prefixLength,
  };
}

export function isValidCidr(raw: string): boolean {
  return parseCidr(raw) !== null;
}

function canonicalizeIp(rawIp: string): { family: 4; value: number } | { family: 6; value: bigint } | null {
  if (typeof rawIp !== 'string' || rawIp.length === 0 || rawIp.trim() !== rawIp) {
    return null;
  }
  if (/[\s[\]\u0000-\u001F\u007F]/.test(rawIp)) {
    return null;
  }

  if (!rawIp.includes(':')) {
    const ipv4 = parseIpv4ToUint32(rawIp);
    return ipv4 === null ? null : { family: 4, value: ipv4 };
  }

  let ipv6Text = rawIp;
  const percentIdx = rawIp.indexOf('%');
  if (percentIdx !== -1) {
    const zone = rawIp.slice(percentIdx + 1);
    if (!STRICT_ZONE_ID_REGEX.test(zone)) {
      return null;
    }
    ipv6Text = rawIp.slice(0, percentIdx);
  }

  const ipv6 = parseIpv6ToBigInt(ipv6Text);
  if (ipv6 === null) {
    return null;
  }

  // Only permit zone IDs on IPv6 link-local addresses (fe80::/10).
  if (percentIdx !== -1) {
    const linkLocalPrefix = 0xfe80n << 112n;
    const linkLocalMask = 0xffc0n << 112n;
    if ((ipv6 & linkLocalMask) !== linkLocalPrefix) {
      return null;
    }
  }

  // Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d / ::ffff:xxxx:yyyy) to IPv4.
  if ((ipv6 >> 32n) === 0xffffn) {
    return { family: 4, value: Number(ipv6 & 0xffffffffn) };
  }

  return { family: 6, value: ipv6 };
}

/**
 * Evaluates whether `ip` falls within `parsed` CIDR.
 * Automatically canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`).
 */
export function isIpInCidr(ip: string, parsed: ParsedCidr): boolean {
  const canonical = canonicalizeIp(ip);
  if (!canonical || canonical.family !== parsed.family) {
    return false;
  }
  if (canonical.family === 4 && parsed.family === 4) {
    return ((canonical.value & parsed.mask) >>> 0) === parsed.network;
  }
  if (canonical.family === 6 && parsed.family === 6) {
    return (canonical.value & parsed.mask) === parsed.network;
  }
  return false;
}

/**
 * Zod schema validating a single canonical RFC1918 private IPv4 CIDR entry.
 */
export const TrustedLanCidrSchema = z
  .string()
  .min(1)
  .refine(
    (val) => isValidRfc1918Ipv4Cidr(val),
    'Must be a canonical RFC1918 private IPv4 CIDR within 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16 (e.g. 192.168.10.0/24)',
  );

export type TrustedLanCidr = z.infer<typeof TrustedLanCidrSchema>;

/**
 * Zod schema for the owner-configured `trustedLanCidrs` list (defaults to fail-closed `[]`).
 */
export const TrustedLanCidrsSchema = z.array(TrustedLanCidrSchema).default([]);

/**
 * Zod schema validating a single canonical IPv4 or IPv6 CIDR for Owner Plane / discovery ACLs.
 */
export const AllowedCidrSchema = z
  .string()
  .min(1)
  .refine(
    (val) => isValidCidr(val),
    'Must be a canonical IPv4 or IPv6 CIDR (wildcard 0.0.0.0/0 and ::/0 are rejected)',
  );

export type AllowedCidr = z.infer<typeof AllowedCidrSchema>;

export const AllowedCidrsSchema = z.array(AllowedCidrSchema).default([]);

const HttpsUrlSchema = z
  .string()
  .min(1)
  .max(2048)
  .refine((val) => {
    if (val.trim() !== val || /[\u0000-\u001F\u007F]/.test(val)) {
      return false;
    }
    try {
      const parsed = new URL(val);
      return parsed.protocol === 'https:' && parsed.hostname.length > 0;
    } catch {
      return false;
    }
  }, 'Expected a valid https:// URL');

export const FishAdblockConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
    bypassDomains: z.array(AdblockDomainSchema).max(500).default([]),
    allowMalwareDomains: z.array(AdblockDomainSchema).max(100).default([]),
    autoRefresh: z.boolean().default(false),
  })
  .strict();

export type FishAdblockConfig = z.infer<typeof FishAdblockConfigSchema>;

export const FishDiscoveryConfigSchema = z
  .object({
    enabled: z.boolean().default(false),
    registryUrl: HttpsUrlSchema.optional(),
    intervalMs: z.number().int().min(5_000).max(300_000).default(30_000),
    announceHost: z.string().min(1).max(255).optional(),
  })
  .strict();

export type FishDiscoveryConfig = z.infer<typeof FishDiscoveryConfigSchema>;

/**
 * Local daemon configuration file schema (`~/.fish/config.json`).
 * Local config schemas intentionally use `.strict()` to surface typos fail-closed.
 */
export const FishNodeConfigSchema = z
  .object({
    nodeId: z
      .string()
      .regex(/^[a-zA-Z0-9._-]{1,64}$/, 'nodeId must be 1..64 safe identifier characters')
      .optional(),
    nodeName: z.string().min(1).max(120).optional(),
    agentHost: z.string().min(1).max(255).optional(),
    agentPort: z.number().int().min(1).max(65535).optional(),
    ownerHost: z.string().min(1).max(255).optional(),
    ownerPort: z.number().int().min(1).max(65535).optional(),
    ownerAllowedCidrs: AllowedCidrsSchema.optional(),
    ownerTlsCertPath: z.string().min(1).max(4096).optional(),
    ownerTlsKeyPath: z.string().min(1).max(4096).optional(),
    ownerClientCaCertPath: z.string().min(1).max(4096).optional(),
    ownerClientAllowedFingerprints: z.array(Sha256HexSchema).optional(),
    ownerClientAllowedSubjects: z.array(z.string().min(1).max(512)).optional(),
    mtlsOnly: z.boolean().optional(),
    trustedLanCidrs: TrustedLanCidrsSchema,
    keeperConsumerId: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .refine((val) => !val.includes('\0'), 'keeperConsumerId cannot contain NUL bytes')
      .optional(),
    adblock: FishAdblockConfigSchema.optional(),
    discovery: FishDiscoveryConfigSchema.optional(),
  })
  .strict();

export type FishNodeConfig = z.infer<typeof FishNodeConfigSchema>;

/**
 * Compatibility alias for legacy desktop config files containing only `trustedLanCidrs`.
 */
export const DesktopConfigSchema = z
  .object({
    trustedLanCidrs: TrustedLanCidrsSchema,
  })
  .strict();

export type DesktopConfig = z.infer<typeof DesktopConfigSchema>;
