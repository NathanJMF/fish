import { z } from 'zod';

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

/**
 * Validates an exact hostname (`example.com`) or leading-dot suffix (`.example.com`)
 * for adblock domain bypass/override rules.
 *
 * Explicitly rejects URLs, schemes (`https://`), paths, wildcards (`*`), whitespace,
 * and control characters.
 */
export function isValidAdblockDomain(raw: string): boolean {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 253 || raw.trim() !== raw) {
    return false;
  }
  if (/[\s*/?:@#\\[\]\u0000-\u001F\u007F]/.test(raw)) {
    return false;
  }
  const normalized = raw.startsWith('.') ? raw.slice(1) : raw;
  if (normalized.length === 0 || normalized.startsWith('.') || normalized.endsWith('.')) {
    return false;
  }
  const labels = normalized.split('.');
  return labels.every((label) => DOMAIN_LABEL_REGEX.test(label));
}

export const AdblockDomainSchema = z
  .string()
  .min(1)
  .max(253)
  .refine(
    isValidAdblockDomain,
    'Expected a valid exact hostname (example.com) or leading-dot domain suffix (.example.com)',
  );

export type AdblockDomain = z.infer<typeof AdblockDomainSchema>;

/**
 * Built-in network-layer blocking categories enforced by `@fish/adblock`.
 */
export const AdblockCategorySchema = z.enum(['malware', 'ads']);

export type AdblockCategory = z.infer<typeof AdblockCategorySchema>;

/**
 * Operational state of the dual pre-serialized adblock engine.
 */
export const AdblockEngineStatusSchema = z.enum([
  'ready',
  'disabled',
  'refreshing',
  'degraded',
  'error',
]);

export type AdblockEngineStatus = z.infer<typeof AdblockEngineStatusSchema>;

/**
 * Runtime adblock metrics and active policy snapshot exposed via Owner Plane.
 * Wire DTO: intentionally non-strict for forward compatibility.
 */
export const AdblockStatsSchema = z.object({
  enabled: z.boolean(),
  status: AdblockEngineStatusSchema.default('ready'),
  totalBlocked: z.number().int().nonnegative(),
  malwareBlocked: z.number().int().nonnegative(),
  adsBlocked: z.number().int().nonnegative(),
  malwareRuleCount: z.number().int().nonnegative(),
  adsRuleCount: z.number().int().nonnegative(),
  lastRefreshedAt: z.string().datetime().nullable().default(null),
  bypassDomains: z.array(AdblockDomainSchema).default([]),
  allowMalwareDomains: z.array(AdblockDomainSchema).default([]),
});

export type AdblockStats = z.infer<typeof AdblockStatsSchema>;

/**
 * Full adblock configuration policy (local config file & runtime state).
 */
export const AdblockPolicySchema = z.object({
  enabled: z.boolean().default(true),
  bypassDomains: z.array(AdblockDomainSchema).max(500).default([]),
  allowMalwareDomains: z.array(AdblockDomainSchema).max(100).default([]),
  autoRefresh: z.boolean().default(false),
});

export type AdblockPolicy = z.infer<typeof AdblockPolicySchema>;

/**
 * Owner Plane mutable policy update payload (`POST /api/v1/owner/adblock/policy`).
 *
 * Security invariant:
 * - NEVER accepts arbitrary filter list URLs.
 * - NEVER allows weakening `allowMalwareDomains` remotely via the standard policy toggle.
 */
export const AdblockPolicyUpdateSchema = z.object({
  enabled: z.boolean().optional(),
  bypassDomains: z.array(AdblockDomainSchema).max(500).optional(),
});

export type AdblockPolicyUpdate = z.infer<typeof AdblockPolicyUpdateSchema>;
