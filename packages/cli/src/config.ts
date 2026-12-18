import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SHA256_HEX_REGEX } from '@fish/protocol';

export const DEFAULT_FISH_URL = 'http://127.0.0.1:17420';
export const DEFAULT_FISH_OWNER_URL = 'https://127.0.0.1:17421';

export interface CliConfig {
  url: string;
  token: string;
}

export interface ResolveCliConfigOptions {
  urlOverride?: string;
  tokenOverride?: string;
  env?: NodeJS.ProcessEnv;
  tokenFilePath?: string;
}

export interface RuntimeDiscoveryInfo {
  nodeId?: string;
  ownerUrl?: string;
  certSha256?: string;
  pid?: number;
}

export interface OwnerCliConfig {
  url: string;
  token: string;
  caCertPath?: string;
  certSha256?: string;
}

export interface ResolveOwnerCliConfigOptions {
  urlOverride?: string;
  tokenOverride?: string;
  caCertPathOverride?: string;
  certSha256Override?: string;
  env?: NodeJS.ProcessEnv;
  ownerTokenFilePath?: string;
  runtimeFilePath?: string;
}

export function getDefaultFishDir(homeDir: string = os.homedir()): string {
  return path.join(homeDir, '.fish');
}

export function getDefaultTokenFilePath(homeDir: string = os.homedir()): string {
  return path.join(getDefaultFishDir(homeDir), 'token');
}

export function getDefaultOwnerTokenFilePath(homeDir: string = os.homedir()): string {
  return path.join(getDefaultFishDir(homeDir), 'owner-token');
}

export function getDefaultRuntimeFilePath(homeDir: string = os.homedir()): string {
  return path.join(getDefaultFishDir(homeDir), 'runtime.json');
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized.startsWith('127.')
  );
}

export function normalizeAgentPlaneUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid FISH_URL "${rawUrl}": expected http:// or https:// URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid FISH_URL "${rawUrl}": only http:// and https:// are allowed`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error(`Invalid FISH_URL "${rawUrl}": embedded credentials are not allowed`);
  }
  return trimmed;
}

export const normalizeControlPlaneUrl = normalizeAgentPlaneUrl;

export function normalizeOwnerPlaneUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid FISH_OWNER_URL "${rawUrl}": expected https:// URL`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(
      `Invalid FISH_OWNER_URL "${rawUrl}": Owner Plane requires https:// (mandatory TLS 1.3)`,
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error(`Invalid FISH_OWNER_URL "${rawUrl}": embedded credentials are not allowed`);
  }
  return trimmed;
}

export function normalizeSha256Fingerprint(raw: string): string {
  const normalized = raw.trim().replace(/:/g, '').toLowerCase();
  if (!SHA256_HEX_REGEX.test(normalized)) {
    throw new Error(
      `Invalid SHA-256 certificate fingerprint "${raw}": expected 64 hexadecimal characters`,
    );
  }
  return normalized;
}

function readSensitiveFile(filePath: string): string | null {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing to read "${filePath}": expected a regular file (symlinks rejected)`);
  }

  // On POSIX systems, enforce owner-only permissions (0600 / 0400) for sensitive files.
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
    throw new Error(
      `Refusing to read "${filePath}": file permissions are too broad (run chmod 600 "${filePath}")`,
    );
  }

  return fs.readFileSync(filePath, 'utf8');
}

export function readTokenFromFile(tokenFilePath: string): string | null {
  const raw = readSensitiveFile(tokenFilePath);
  if (raw === null) {
    return null;
  }
  const content = raw.trim();
  return content.length > 0 ? content : null;
}

export function readRuntimeDiscoveryFile(runtimeFilePath: string): RuntimeDiscoveryInfo | null {
  const raw = readSensitiveFile(runtimeFilePath);
  if (raw === null) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid runtime discovery file "${runtimeFilePath}": ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Invalid runtime discovery file "${runtimeFilePath}": expected JSON object`);
  }

  const obj = parsed as Record<string, unknown>;
  const info: RuntimeDiscoveryInfo = {};

  if (typeof obj.nodeId === 'string' && obj.nodeId.trim().length > 0) {
    info.nodeId = obj.nodeId.trim();
  }
  if (typeof obj.ownerUrl === 'string' && obj.ownerUrl.trim().length > 0) {
    info.ownerUrl = normalizeOwnerPlaneUrl(obj.ownerUrl);
  }
  if (typeof obj.certSha256 === 'string' && obj.certSha256.trim().length > 0) {
    info.certSha256 = normalizeSha256Fingerprint(obj.certSha256);
  }
  if (typeof obj.pid === 'number' && Number.isInteger(obj.pid) && obj.pid > 0) {
    info.pid = obj.pid;
  }

  return info;
}

export function resolveCliConfig(options?: ResolveCliConfigOptions): CliConfig {
  const env = options?.env ?? process.env;
  const rawUrl = options?.urlOverride ?? env.FISH_URL ?? DEFAULT_FISH_URL;
  const url = normalizeAgentPlaneUrl(rawUrl);

  const envToken = env.FISH_TOKEN?.trim();
  const explicitToken = options?.tokenOverride?.trim();
  const tokenFilePath = options?.tokenFilePath ?? getDefaultTokenFilePath();
  const token = explicitToken || envToken || readTokenFromFile(tokenFilePath);

  if (!token) {
    throw new Error(
      `Missing Fish Agent bearer token. Set FISH_TOKEN or create owner-only file "${tokenFilePath}".`,
    );
  }

  return { url, token };
}

export function resolveOwnerCliConfig(options?: ResolveOwnerCliConfigOptions): OwnerCliConfig {
  const env = options?.env ?? process.env;
  const runtimeFilePath = options?.runtimeFilePath ?? getDefaultRuntimeFilePath();
  const runtime = readRuntimeDiscoveryFile(runtimeFilePath);

  const rawUrl =
    options?.urlOverride ?? env.FISH_OWNER_URL ?? runtime?.ownerUrl ?? DEFAULT_FISH_OWNER_URL;
  const url = normalizeOwnerPlaneUrl(rawUrl);

  const envToken = env.FISH_OWNER_TOKEN?.trim();
  const explicitToken = options?.tokenOverride?.trim();
  const ownerTokenFilePath = options?.ownerTokenFilePath ?? getDefaultOwnerTokenFilePath();
  const token = explicitToken || envToken || readTokenFromFile(ownerTokenFilePath);

  if (!token) {
    throw new Error(
      `Missing Fish Owner bearer token. Set FISH_OWNER_TOKEN or create owner-only file "${ownerTokenFilePath}".`,
    );
  }

  const caCertPath = options?.caCertPathOverride?.trim() || env.FISH_OWNER_CA_CERT?.trim() || undefined;
  const explicitPin =
    options?.certSha256Override?.trim() || env.FISH_OWNER_CERT_SHA256?.trim() || undefined;

  let certSha256: string | undefined;
  if (explicitPin) {
    certSha256 = normalizeSha256Fingerprint(explicitPin);
  } else if (!caCertPath && runtime?.certSha256) {
    const targetUrl = new URL(url);
    const runtimeUrl = runtime.ownerUrl !== undefined ? new URL(runtime.ownerUrl) : null;
    const matchesExactRuntimeOrigin =
      runtimeUrl !== null && runtimeUrl.origin === targetUrl.origin;
    const targetPort = targetUrl.port || '443';
    const runtimePort = runtimeUrl ? runtimeUrl.port || '443' : null;
    const matchesLoopbackPort =
      isLoopbackHostname(targetUrl.hostname) &&
      (runtimeUrl === null ||
        (isLoopbackHostname(runtimeUrl.hostname) && runtimePort === targetPort));
    if (matchesExactRuntimeOrigin || matchesLoopbackPort) {
      certSha256 = runtime.certSha256;
    }
  }

  const resolved: OwnerCliConfig = { url, token };
  if (caCertPath !== undefined) {
    resolved.caCertPath = caCertPath;
  }
  if (certSha256 !== undefined) {
    resolved.certSha256 = certSha256;
  }
  return resolved;
}
