import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_AGENT_PLANE_HOST,
  DEFAULT_AGENT_PLANE_PORT,
  DEFAULT_OWNER_PLANE_HOST,
  DEFAULT_OWNER_PLANE_PORT,
  readSensitiveTextFileSync,
  writeSensitiveFileSync,
  type SensitiveFsOptions,
} from '@fish/control-plane';
import { resolveDefaultKeeperConsumerId } from '@fish/keeper-bridge';
import {
  FishAdblockConfigSchema,
  FishNodeConfigSchema,
  parseRfc1918Ipv4Cidr,
  type FishAdblockConfig,
  type FishDiscoveryConfig,
  type FishNodeConfig,
  type ParsedRfc1918Cidr,
} from '@fish/protocol';

export const FISH_CONFIG_PATH_ENV = 'FISH_CONFIG_PATH';
export const FISH_AGENT_HOST_ENV = 'FISH_AGENT_HOST';
export const FISH_AGENT_PORT_ENV = 'FISH_AGENT_PORT';
export const FISH_OWNER_HOST_ENV = 'FISH_OWNER_HOST';
export const FISH_OWNER_PORT_ENV = 'FISH_OWNER_PORT';
export const FISH_TRUSTED_LAN_CIDRS_ENV = 'FISH_TRUSTED_LAN_CIDRS';
export const FISH_LOCAL_AGENT_TOKEN_ENV = 'FISH_LOCAL_AGENT_TOKEN';
export const FISH_OWNER_TOKEN_ENV = 'FISH_OWNER_TOKEN';
export const FISH_KEEPER_CONSUMER_ID_ENV = 'FISH_KEEPER_CONSUMER_ID';

/** Convenience alias matching legacy constant name. */
export const TRUSTED_LAN_CIDRS_ENV_VAR = FISH_TRUSTED_LAN_CIDRS_ENV;
export const CONFIG_PATH_ENV_VAR = FISH_CONFIG_PATH_ENV;

export const FORBIDDEN_STARTUP_FLAGS = [
  '--remote-debugging-port',
  '--remote-debugging-pipe',
  '--inspect',
  '--inspect-brk',
  '--inspect-port',
  '--inspect-publish-uid',
  '--remote-allow-origins',
  '--disable-web-security',
  '--ignore-certificate-errors',
] as const;

export class SecurityStartupError extends Error {
  readonly code = 'security_startup_violation';

  constructor(message: string) {
    super(message);
    this.name = 'SecurityStartupError';
  }
}

export class TrustedLanCidrConfigError extends Error {
  readonly code = 'invalid_trusted_lan_cidr_config';

  constructor(message: string) {
    super(message);
    this.name = 'TrustedLanCidrConfigError';
  }
}

export class FishConfigError extends Error {
  readonly code = 'invalid_fish_config';

  constructor(message: string) {
    super(message);
    this.name = 'FishConfigError';
  }
}

/**
 * Startup security guard (MUST execute pre-ready): rejects any Electron/Node launch
 * with remote debugging, Node inspector, or Chromium web-security-disabling flags.
 * Skips `argv[0]` (executable path) and normalizes single-dash `-` flags to `--`.
 */
export function assertSafeProcessArgv(argv: readonly string[] = process.argv): void {
  for (let i = 1; i < argv.length; i += 1) {
    const rawArg = argv[i] ?? '';
    const trimmed = rawArg.trim().toLowerCase();
    if (!trimmed.startsWith('-')) {
      continue;
    }
    const normalized = trimmed.startsWith('--') ? trimmed : `-${trimmed}`;
    for (const forbidden of FORBIDDEN_STARTUP_FLAGS) {
      if (normalized === forbidden || normalized.startsWith(`${forbidden}=`)) {
        throw new SecurityStartupError(
          `Refusing to start Fish with forbidden security/debug argument '${rawArg}'`,
        );
      }
    }
  }
}

export function getDefaultFishDir(homeDir: string = os.homedir()): string {
  return path.join(homeDir, '.fish');
}

export function getDefaultConfigFilePath(homeDir: string = os.homedir()): string {
  return path.join(getDefaultFishDir(homeDir), 'config.json');
}

/**
 * Strictly validates every entry as a canonical RFC1918 private IPv4 CIDR
 * (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` sub-ranges).
 * Throws `TrustedLanCidrConfigError` on any public range, `0.0.0.0/0`, wildcard,
 * loopback, link-local, non-canonical host bits, or malformed input.
 */
export function parseTrustedLanCidrs(rawEntries: readonly string[]): ParsedRfc1918Cidr[] {
  const seen = new Set<string>();
  const parsed: ParsedRfc1918Cidr[] = [];

  for (const raw of rawEntries) {
    const entry = parseRfc1918Ipv4Cidr(raw);
    if (!entry) {
      throw new TrustedLanCidrConfigError(
        `Invalid trustedLanCidrs entry ${JSON.stringify(raw)}: must be a canonical RFC1918 private IPv4 CIDR within 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16 (e.g. 192.168.10.0/24). Public ranges, 0.0.0.0/0, wildcards, loopback, and link-local ranges are strictly rejected.`,
      );
    }
    if (!seen.has(entry.cidr)) {
      seen.add(entry.cidr);
      parsed.push(entry);
    }
  }

  return parsed;
}

/**
 * Parses comma-separated `FISH_TRUSTED_LAN_CIDRS` environment variable value.
 * Returns `[]` (fail-closed) when unset or empty/whitespace-only.
 */
export function parseTrustedLanCidrsEnv(rawValue: string | undefined): ParsedRfc1918Cidr[] {
  if (rawValue === undefined || rawValue.trim() === '') {
    return [];
  }

  const tokens = rawValue.split(',').map((token) => token.trim());
  for (const token of tokens) {
    if (token.length === 0) {
      throw new TrustedLanCidrConfigError(
        `Invalid ${FISH_TRUSTED_LAN_CIDRS_ENV}: empty entry found in "${rawValue}"`,
      );
    }
  }

  return parseTrustedLanCidrs(tokens);
}

function parsePortEnv(envVarName: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d{1,5}$/.test(trimmed)) {
    throw new FishConfigError(`Invalid ${envVarName}: expected integer port 1..65535`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new FishConfigError(`Invalid ${envVarName}: port ${parsed} out of range 1..65535`);
  }
  return parsed;
}

function deriveDefaultNodeId(): string {
  const rawHost = os.hostname() || 'fish-node';
  const cleaned = rawHost
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 56);
  return cleaned.length > 0 ? cleaned : 'fish-node';
}

export interface LoadFishConfigOptions {
  env?: NodeJS.ProcessEnv;
  configPath?: string;
  homeDir?: string;
  sensitiveFsOptions?: SensitiveFsOptions;
}

export interface LoadedFishConfig {
  readonly nodeId: string;
  readonly nodeName: string;
  readonly agentHost: string;
  readonly agentPort: number;
  readonly ownerHost: string;
  readonly ownerPort: number;
  readonly ownerAllowedCidrs: readonly string[];
  readonly ownerTlsCertPath?: string;
  readonly ownerTlsKeyPath?: string;
  readonly ownerClientCaCertPath?: string;
  readonly ownerClientAllowedFingerprints?: readonly string[];
  readonly ownerClientAllowedSubjects?: readonly string[];
  readonly mtlsOnly: boolean;
  readonly trustedLanCidrs: readonly string[];
  readonly parsedTrustedLanCidrs: readonly ParsedRfc1918Cidr[];
  readonly keeperConsumerId: string;
  readonly localAgentTokenOverride?: string;
  readonly ownerTokenOverride?: string;
  readonly adblock: FishAdblockConfig;
  readonly discovery?: FishDiscoveryConfig;
  readonly fishDir: string;
  readonly configPath: string;
  readonly source: 'default' | 'config_file' | 'env';
}

function readConfigFileIfPresent(
  configPath: string,
  fsOptions?: SensitiveFsOptions,
): string | null {
  try {
    return readSensitiveTextFileSync(configPath, fsOptions);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      return null;
    }
    throw new TrustedLanCidrConfigError(
      `Failed to read Fish config "${configPath}": ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

/**
 * Loads and strictly validates Fish headless daemon configuration (`~/.fish/config.json`).
 *
 * Security invariants:
 * - Reads config via owner-only `readSensitiveTextFileSync` (rejects symlinks, non-regular files,
 *   foreign uid, and group/world permissions on POSIX).
 * - Strict schema validation via `FishNodeConfigSchema` (fail-closed `trustedLanCidrs: []`).
 * - Applies explicit `FISH_*` environment overrides (`FISH_AGENT_HOST`, `FISH_AGENT_PORT`,
 *   `FISH_OWNER_HOST`, `FISH_OWNER_PORT`, `FISH_TRUSTED_LAN_CIDRS`, `FISH_LOCAL_AGENT_TOKEN`,
 *   `FISH_OWNER_TOKEN`, `FISH_KEEPER_CONSUMER_ID`).
 */
export function loadFishConfig(options?: LoadFishConfigOptions): LoadedFishConfig {
  const env = options?.env ?? process.env;
  const fishDir = getDefaultFishDir(options?.homeDir);
  const envConfigPath = env[FISH_CONFIG_PATH_ENV]?.trim();
  const configPath =
    options?.configPath ??
    (envConfigPath && envConfigPath.length > 0
      ? envConfigPath
      : getDefaultConfigFilePath(options?.homeDir));

  let fileConfig: FishNodeConfig = { trustedLanCidrs: [] };
  let parsedTrustedFromFile: ParsedRfc1918Cidr[] = [];
  let loadedFromFile = false;

  const configText = readConfigFileIfPresent(configPath, options?.sensitiveFsOptions);
  if (configText !== null) {
    let rawJson: unknown;
    try {
      rawJson = JSON.parse(configText);
    } catch (err) {
      throw new TrustedLanCidrConfigError(
        `Failed to parse Fish config "${configPath}": ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }

    const validated = FishNodeConfigSchema.safeParse(rawJson);
    if (!validated.success) {
      const firstIssue = validated.error.issues[0];
      const detail = firstIssue
        ? `${firstIssue.path.join('.') || 'config'}: ${firstIssue.message}`
        : validated.error.message;
      throw new TrustedLanCidrConfigError(`Invalid Fish config "${configPath}": ${detail}`);
    }

    fileConfig = validated.data;
    parsedTrustedFromFile = parseTrustedLanCidrs(fileConfig.trustedLanCidrs);
    loadedFromFile = true;
  }

  const rawTrustedEnv = env[FISH_TRUSTED_LAN_CIDRS_ENV];
  const parsedTrustedLanCidrs =
    rawTrustedEnv !== undefined
      ? parseTrustedLanCidrsEnv(rawTrustedEnv)
      : parsedTrustedFromFile;

  const envAgentHost = env[FISH_AGENT_HOST_ENV]?.trim();
  const agentHost =
    envAgentHost && envAgentHost.length > 0
      ? envAgentHost
      : (fileConfig.agentHost ?? DEFAULT_AGENT_PLANE_HOST);
  const agentPort = parsePortEnv(
    FISH_AGENT_PORT_ENV,
    env[FISH_AGENT_PORT_ENV],
    fileConfig.agentPort ?? DEFAULT_AGENT_PLANE_PORT,
  );

  const envOwnerHost = env[FISH_OWNER_HOST_ENV]?.trim();
  const ownerHost =
    envOwnerHost && envOwnerHost.length > 0
      ? envOwnerHost
      : (fileConfig.ownerHost ?? DEFAULT_OWNER_PLANE_HOST);
  const ownerPort = parsePortEnv(
    FISH_OWNER_PORT_ENV,
    env[FISH_OWNER_PORT_ENV],
    fileConfig.ownerPort ?? DEFAULT_OWNER_PLANE_PORT,
  );

  const defaultNodeId = deriveDefaultNodeId();
  const nodeId = fileConfig.nodeId ?? defaultNodeId;
  const nodeName = fileConfig.nodeName ?? nodeId;

  const envKeeperConsumer = env[FISH_KEEPER_CONSUMER_ID_ENV]?.trim();
  const keeperConsumerId =
    envKeeperConsumer && envKeeperConsumer.length > 0
      ? envKeeperConsumer
      : (fileConfig.keeperConsumerId ?? resolveDefaultKeeperConsumerId(env));

  const envLocalAgentToken = env[FISH_LOCAL_AGENT_TOKEN_ENV]?.trim();
  const envOwnerToken = env[FISH_OWNER_TOKEN_ENV]?.trim();

  const adblock = FishAdblockConfigSchema.parse(fileConfig.adblock ?? {});

  const source: LoadedFishConfig['source'] =
    rawTrustedEnv !== undefined ? 'env' : loadedFromFile ? 'config_file' : 'default';

  return {
    nodeId,
    nodeName,
    agentHost,
    agentPort,
    ownerHost,
    ownerPort,
    ownerAllowedCidrs: [...(fileConfig.ownerAllowedCidrs ?? [])],
    ...(fileConfig.ownerTlsCertPath ? { ownerTlsCertPath: fileConfig.ownerTlsCertPath } : {}),
    ...(fileConfig.ownerTlsKeyPath ? { ownerTlsKeyPath: fileConfig.ownerTlsKeyPath } : {}),
    ...(fileConfig.ownerClientCaCertPath
      ? { ownerClientCaCertPath: fileConfig.ownerClientCaCertPath }
      : {}),
    ...(fileConfig.ownerClientAllowedFingerprints
      ? { ownerClientAllowedFingerprints: [...fileConfig.ownerClientAllowedFingerprints] }
      : {}),
    ...(fileConfig.ownerClientAllowedSubjects
      ? { ownerClientAllowedSubjects: [...fileConfig.ownerClientAllowedSubjects] }
      : {}),
    mtlsOnly: fileConfig.mtlsOnly === true,
    trustedLanCidrs: parsedTrustedLanCidrs.map((c) => c.cidr),
    parsedTrustedLanCidrs,
    keeperConsumerId,
    ...(envLocalAgentToken ? { localAgentTokenOverride: envLocalAgentToken } : {}),
    ...(envOwnerToken ? { ownerTokenOverride: envOwnerToken } : {}),
    adblock,
    ...(fileConfig.discovery ? { discovery: fileConfig.discovery } : {}),
    fishDir,
    configPath,
    source,
  };
}

/**
 * Persists a validated `FishNodeConfig` with owner-only ACLs (`0600` / NTFS `icacls`).
 */
export function saveFishConfig(
  configPath: string,
  config: FishNodeConfig,
  fsOptions?: SensitiveFsOptions,
): void {
  const validated = FishNodeConfigSchema.parse(config);
  writeSensitiveFileSync(configPath, `${JSON.stringify(validated, null, 2)}\n`, fsOptions);
}
