import { z } from 'zod';

/**
 * Prefix for Keeper Tier 3 single-use opaque secretRef tokens (`kpref_<64-hex>`).
 */
export const SECRET_REF_PREFIX = 'kpref_';
export const SECRET_REF_REGEX = /^kpref_[0-9a-f]{64}$/;

export const SecretRefTokenSchema = z
  .string()
  .regex(SECRET_REF_REGEX, 'Expected opaque Keeper secretRef token (kpref_<64 lowercase hex chars>)');

export type SecretRefToken = z.infer<typeof SecretRefTokenSchema>;

/**
 * Canonical `http://host[:port]` or `https://host[:port]` origin (no path, query, fragment, or userinfo).
 */
export const HttpOriginSchema = z
  .string()
  .min(1)
  .refine((val) => {
    if (val.trim() !== val || /[\u0000-\u001F\u007F]/.test(val)) {
      return false;
    }
    try {
      const parsed = new URL(val);
      return (
        (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
        parsed.origin === val &&
        parsed.hostname.length > 0 &&
        parsed.username === '' &&
        parsed.password === ''
      );
    } catch {
      return false;
    }
  }, 'Expected canonical http:// or https:// origin');

export type HttpOrigin = z.infer<typeof HttpOriginSchema>;

/**
 * KeePass entry field selector bound to a Keeper Tier 3 secretRef.
 */
export const SecretFieldSchema = z.enum(['password', 'username', 'totp', 'url', 'attr', 'file']);

export type SecretField = z.infer<typeof SecretFieldSchema>;

/**
 * Keeper v0.3.1 owner-only Consumer Pipe request (`consumer_redeem_secret_ref`).
 * Sent over `\\.\pipe\keeper-consumer-<OwnerSID>` (Windows) or `$XDG_RUNTIME_DIR/keeper/consumer.sock` (Linux).
 */
export const ConsumerRedeemRequestSchema = z.object({
  op: z.literal('consumer_redeem_secret_ref').default('consumer_redeem_secret_ref'),
  consumer_id: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .refine((val) => !val.includes('\0'), 'consumer_id cannot contain NUL bytes'),
  consumer_secret: z.string().min(8, 'consumer_secret must be at least 8 bytes'),
  origin: HttpOriginSchema,
  secret_ref: SecretRefTokenSchema,
});

export type ConsumerRedeemRequest = z.infer<typeof ConsumerRedeemRequestSchema>;

/**
 * Structured error codes returned by Keeper v0.3.1 Consumer Pipe redemption.
 */
export const ConsumerRedeemErrorCodeSchema = z.enum([
  'unauthorized',
  'not_found',
  'expired',
  'scope_mismatch',
  'invalid_request',
  'peer_denied',
  'internal_error',
]);

export type ConsumerRedeemErrorCode = z.infer<typeof ConsumerRedeemErrorCodeSchema>;

const Base64Schema = z
  .string()
  .regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/, 'Invalid base64 payload');

export const ConsumerRedeemSuccessSchema = z.object({
  ok: z.literal(true),
  consumer_id: z.string().min(1).max(128),
  origin: HttpOriginSchema,
  vault_id: z.string().uuid(),
  entry_id: z.string().uuid(),
  field: SecretFieldSchema,
  field_name: z.string().min(1).max(256).optional(),
  value_b64: Base64Schema,
});

export type ConsumerRedeemSuccess = z.infer<typeof ConsumerRedeemSuccessSchema>;

export const ConsumerRedeemErrorSchema = z.object({
  ok: z.literal(false),
  error_code: ConsumerRedeemErrorCodeSchema,
  message: z.string(),
});

export type ConsumerRedeemError = z.infer<typeof ConsumerRedeemErrorSchema>;

/**
 * Discriminated union response from Keeper v0.3.1 Consumer Pipe `consumer_redeem_secret_ref`.
 */
export const ConsumerRedeemResponseSchema = z.discriminatedUnion('ok', [
  ConsumerRedeemSuccessSchema,
  ConsumerRedeemErrorSchema,
]);

export type ConsumerRedeemResponse = z.infer<typeof ConsumerRedeemResponseSchema>;

/**
 * Pairing and connectivity status between Fish and the local Keeper v0.3.1 Consumer Pipe.
 */
export const ConsumerPairStateSchema = z.enum([
  'unpaired',
  'paired_ram',
  'paired_keychain',
  'pipe_unreachable',
  'auth_failed',
]);

export type ConsumerPairState = z.infer<typeof ConsumerPairStateSchema>;

export const ConsumerPairStatusSchema = z.object({
  state: ConsumerPairStateSchema,
  consumerId: z.string().min(1).max(128).nullable(),
  pipePath: z.string().nullable(),
  keychainStorage: z.enum(['ram_only', 'os_keychain']).default('ram_only'),
  keeperVersion: z.string().nullable().default(null),
  lastCheckedAt: z.string().datetime().nullable().default(null),
  errorMessage: z.string().nullable().default(null),
});

export type ConsumerPairStatus = z.infer<typeof ConsumerPairStatusSchema>;
