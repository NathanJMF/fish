import crypto from 'node:crypto';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  readSensitiveTextFileSync,
  writeSensitiveFileSync,
  type SensitiveFsOptions,
} from '@fish/control-plane';
import { Sha256HexSchema, type Sha256Hex } from '@fish/protocol';

export const MAX_OWNER_CERT_VALIDITY_DAYS = 365;
const RENEW_BEFORE_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

// ============================================================================
// Pure-TS ASN.1 DER X.509v3 ECDSA P-256 Certificate Builder (zero external openssl)
// ============================================================================

function derEncodeLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derEncodeLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(bytes: Buffer): Buffer {
  let buf = bytes;
  while (buf.length > 1 && buf[0] === 0 && (buf[1]! & 0x80) === 0) {
    buf = buf.subarray(1);
  }
  if ((buf[0]! & 0x80) !== 0) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number.parseInt(p, 10));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    const encoded: number[] = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(value: string): Buffer {
  return derTag(0x0c, Buffer.from(value, 'utf8'));
}

function derOctetString(content: Buffer): Buffer {
  return derTag(0x04, content);
}

function derBitString(content: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), content]));
}

function derBoolean(value: boolean): Buffer {
  return derTag(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derX509Time(date: Date): Buffer {
  const pad = (n: number, w = 2): string => String(n).padStart(w, '0');
  const year = date.getUTCFullYear();
  if (year >= 1950 && year <= 2049) {
    // RFC 5280 requires UTCTime for years through 2049
    const str =
      `${pad(year % 100)}` +
      `${pad(date.getUTCMonth() + 1)}` +
      `${pad(date.getUTCDate())}` +
      `${pad(date.getUTCHours())}` +
      `${pad(date.getUTCMinutes())}` +
      `${pad(date.getUTCSeconds())}Z`;
    return derTag(0x17, Buffer.from(str, 'ascii'));
  }
  const str =
    `${pad(year, 4)}` +
    `${pad(date.getUTCMonth() + 1)}` +
    `${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}` +
    `${pad(date.getUTCMinutes())}` +
    `${pad(date.getUTCSeconds())}Z`;
  return derTag(0x18, Buffer.from(str, 'ascii'));
}

function encodeIpSanBytes(rawIp: string): Buffer | null {
  const trimmed = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0]!;
  if (net.isIPv4(trimmed)) {
    const parts = trimmed.split('.').map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    return Buffer.from(parts);
  }
  if (net.isIPv6(trimmed)) {
    let working = trimmed.toLowerCase();
    const lastColon = working.lastIndexOf(':');
    const tail = lastColon >= 0 ? working.slice(lastColon + 1) : '';
    if (tail.includes('.')) {
      const v4 = encodeIpSanBytes(tail);
      if (!v4) return null;
      const hi = ((v4[0]! << 8) | v4[1]!).toString(16);
      const lo = ((v4[2]! << 8) | v4[3]!).toString(16);
      working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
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
    const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
    const out = Buffer.alloc(16);
    for (let i = 0; i < 8; i += 1) {
      const val = Number.parseInt(groups[i]!, 16);
      if (Number.isNaN(val) || val < 0 || val > 0xffff) {
        return null;
      }
      out.writeUInt16BE(val, i * 2);
    }
    return out;
  }
  return null;
}

function derToPem(label: string, der: Buffer): string {
  const b64 = der.toString('base64');
  const wrapped = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
  return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----\n`;
}

export interface GenerateSelfSignedOwnerCertOptions {
  commonName?: string;
  organizationalUnit?: string;
  sanDns?: readonly string[];
  sanIps?: readonly string[];
  validityDays?: number;
  now?: () => number;
}

export interface GeneratedOwnerCert {
  readonly certPem: string;
  readonly keyPem: string;
  readonly certSha256: Sha256Hex;
  readonly validFrom: string;
  readonly validTo: string;
}

/**
 * Generates a self-signed ECDSA P-256 X.509v3 TLS server certificate in pure TypeScript
 * using Node's native `crypto` module (ZERO external `openssl` binary required).
 */
export function generateSelfSignedOwnerCert(
  options: GenerateSelfSignedOwnerCertOptions = {},
): GeneratedOwnerCert {
  const nowMs = (options.now ?? Date.now)();
  const validityDays = Math.min(
    MAX_OWNER_CERT_VALIDITY_DAYS,
    Math.max(1, Math.round(options.validityDays ?? MAX_OWNER_CERT_VALIDITY_DAYS)),
  );

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) | 0x01; // positive non-zero 128-bit serial

  // RFC 5758: ecdsa-with-SHA256 OID 1.2.840.10045.4.3.2 has NO parameters field
  const ecdsaWithSha256Alg = derSequence([derOid('1.2.840.10045.4.3.2')]);

  const commonName = (options.commonName?.trim() || 'fish-node').slice(0, 64);
  const ou = (options.organizationalUnit?.trim() || 'fish-node').slice(0, 64);
  const name = derSequence([
    derSet([derSequence([derOid('2.5.4.11'), derUtf8String(ou)])]),
    derSet([derSequence([derOid('2.5.4.3'), derUtf8String(commonName)])]),
  ]);

  const notBefore = new Date(nowMs - 5 * 60 * 1000); // 5 min clock-skew allowance
  const notAfter = new Date(nowMs + validityDays * 24 * 60 * 60 * 1000);
  const validity = derSequence([derX509Time(notBefore), derX509Time(notAfter)]);

  // BasicConstraints (2.5.29.19), critical: CA:FALSE
  const basicConstraintsExt = derSequence([
    derOid('2.5.29.19'),
    derBoolean(true),
    derOctetString(derSequence([])),
  ]);

  // KeyUsage (2.5.29.15), critical: digitalSignature (bit 0 -> 0x80 with 7 unused bits)
  const keyUsageExt = derSequence([
    derOid('2.5.29.15'),
    derBoolean(true),
    derOctetString(derBitString(Buffer.from([0x80]), 7)),
  ]);

  // ExtendedKeyUsage (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
  const extKeyUsageExt = derSequence([
    derOid('2.5.29.37'),
    derOctetString(derSequence([derOid('1.3.6.1.5.5.7.3.1')])),
  ]);

  // SubjectAltName (2.5.29.17)
  const dnsSet = new Set<string>(['localhost']);
  for (const rawDns of options.sanDns ?? []) {
    const cleaned = rawDns.trim().toLowerCase();
    if (cleaned.length > 0 && net.isIP(cleaned) === 0 && !/[\s\u0000-\u001F\u007F]/.test(cleaned)) {
      dnsSet.add(cleaned);
    }
  }

  const ipMap = new Map<string, Buffer>();
  for (const rawIp of ['127.0.0.1', '::1', ...(options.sanIps ?? [])]) {
    const bytes = encodeIpSanBytes(rawIp);
    if (bytes) {
      ipMap.set(bytes.toString('hex'), bytes);
    }
  }

  const sanEntries: Buffer[] = [];
  for (const dns of dnsSet) {
    sanEntries.push(derTag(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const ipBytes of ipMap.values()) {
    sanEntries.push(derTag(0x87, ipBytes));
  }

  const sanExt = derSequence([
    derOid('2.5.29.17'),
    derOctetString(derSequence(sanEntries)),
  ]);

  const tbsCertificate = derSequence([
    derTag(0xa0, derInteger(Buffer.from([0x02]))), // X.509 v3
    derInteger(serial),
    ecdsaWithSha256Alg,
    name, // issuer
    validity,
    name, // subject (self-signed)
    spkiDer,
    derTag(0xa3, derSequence([basicConstraintsExt, keyUsageExt, extKeyUsageExt, sanExt])),
  ]);

  const signatureDer = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSequence([tbsCertificate, ecdsaWithSha256Alg, derBitString(signatureDer, 0)]);

  const certPem = derToPem('CERTIFICATE', certDer);
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const certSha256 = computeCertSha256(certPem);

  return {
    certPem,
    keyPem,
    certSha256,
    validFrom: notBefore.toISOString(),
    validTo: notAfter.toISOString(),
  };
}

/**
 * Computes exact lowercase 64-hex SHA-256 fingerprint matching Keeper / Fish protocol.
 */
export function computeCertSha256(certPemOrDer: string | Buffer): Sha256Hex {
  const x509 = new crypto.X509Certificate(certPemOrDer);
  const digest = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return Sha256HexSchema.parse(digest);
}

function collectRequiredSans(options: EnsureOwnerTlsIdentityOptions): {
  dnsNames: string[];
  ips: string[];
} {
  const dnsSet = new Set<string>(['localhost']);
  const ipSet = new Set<string>(['127.0.0.1', '::1']);

  const hostName = os.hostname().trim().toLowerCase();
  if (hostName && net.isIP(hostName) === 0 && /^[a-z0-9._-]+$/.test(hostName)) {
    dnsSet.add(hostName);
  }

  const addHostOrIp = (raw: string | undefined): void => {
    if (!raw) return;
    const cleaned = raw.trim().replace(/^\[|\]$/g, '').toLowerCase();
    if (!cleaned || cleaned === '0.0.0.0' || cleaned === '::') {
      return;
    }
    if (net.isIP(cleaned) !== 0) {
      ipSet.add(cleaned);
    } else if (/^[a-z0-9._-]+$/.test(cleaned)) {
      dnsSet.add(cleaned);
    }
  };

  addHostOrIp(options.ownerHost);
  for (const ip of options.extraSanIps ?? []) {
    addHostOrIp(ip);
  }
  for (const dns of options.extraSanDns ?? []) {
    addHostOrIp(dns);
  }

  return {
    dnsNames: Array.from(dnsSet),
    ips: Array.from(ipSet),
  };
}

function existingCertSatisfiesRequirements(
  certPem: string,
  keyPem: string,
  requiredDns: readonly string[],
  requiredIps: readonly string[],
  nowMs: number,
): boolean {
  try {
    const x509 = new crypto.X509Certificate(certPem);
    const keyObj = crypto.createPrivateKey(keyPem);
    if (!x509.checkPrivateKey(keyObj)) {
      return false;
    }

    const validFromMs = Date.parse(x509.validFrom);
    const validToMs = Date.parse(x509.validTo);
    if (Number.isNaN(validFromMs) || Number.isNaN(validToMs)) {
      return false;
    }
    if (nowMs < validFromMs || validToMs - nowMs < RENEW_BEFORE_EXPIRY_MS) {
      return false;
    }

    for (const dns of requiredDns) {
      if (!x509.checkHost(dns)) {
        return false;
      }
    }
    for (const ip of requiredIps) {
      if (!x509.checkIP(ip)) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

export interface EnsureOwnerTlsIdentityOptions {
  /** Base Fish config directory (default: `~/.fish`). Auto-certs live in `<fishDir>/tls/node.{crt,key}`. */
  fishDir?: string;
  /** Optional explicit TLS directory override. */
  tlsDir?: string;
  /** Optional externally issued certificate path (never overwritten). */
  ownerTlsCertPath?: string;
  /** Optional externally issued private key path (never overwritten). */
  ownerTlsKeyPath?: string;
  nodeId?: string;
  ownerHost?: string;
  extraSanIps?: readonly string[];
  extraSanDns?: readonly string[];
  validityDays?: number;
  now?: () => number;
  sensitiveFsOptions?: SensitiveFsOptions;
}

export interface OwnerTlsIdentity {
  readonly certPem: string;
  readonly keyPem: string;
  readonly certSha256: Sha256Hex;
  readonly certPath: string;
  readonly keyPath: string;
  readonly generated: boolean;
}

/**
 * Loads an externally configured Owner Plane TLS certificate/key pair OR ensures a
 * valid auto-generated ECDSA P-256 self-signed identity exists at `~/.fish/tls/node.{crt,key}`
 * with owner-only file ACLs (`0600` / NTFS `icacls`).
 */
export function ensureOwnerTlsIdentity(
  options: EnsureOwnerTlsIdentityOptions = {},
): OwnerTlsIdentity {
  const nowMs = (options.now ?? Date.now)();

  if (options.ownerTlsCertPath || options.ownerTlsKeyPath) {
    if (!options.ownerTlsCertPath || !options.ownerTlsKeyPath) {
      throw new Error(
        'Both ownerTlsCertPath and ownerTlsKeyPath must be configured together',
      );
    }
    const certPem = readSensitiveTextFileSync(options.ownerTlsCertPath, {
      ...options.sensitiveFsOptions,
      strictPosixPermissions: false,
    });
    const keyPem = readSensitiveTextFileSync(
      options.ownerTlsKeyPath,
      options.sensitiveFsOptions,
    );
    const x509 = new crypto.X509Certificate(certPem);
    const keyObj = crypto.createPrivateKey(keyPem);
    if (!x509.checkPrivateKey(keyObj)) {
      throw new Error('Configured ownerTlsKeyPath does not match ownerTlsCertPath');
    }
    return {
      certPem,
      keyPem,
      certSha256: computeCertSha256(certPem),
      certPath: path.resolve(options.ownerTlsCertPath),
      keyPath: path.resolve(options.ownerTlsKeyPath),
      generated: false,
    };
  }

  const fishDir = options.fishDir ?? path.join(os.homedir(), '.fish');
  const tlsDir = options.tlsDir ?? path.join(fishDir, 'tls');
  const certPath = path.join(tlsDir, 'node.crt');
  const keyPath = path.join(tlsDir, 'node.key');

  const { dnsNames, ips } = collectRequiredSans(options);

  try {
    const existingCert = readSensitiveTextFileSync(certPath, {
      ...options.sensitiveFsOptions,
      strictPosixPermissions: false,
    });
    const existingKey = readSensitiveTextFileSync(keyPath, options.sensitiveFsOptions);
    if (existingCertSatisfiesRequirements(existingCert, existingKey, dnsNames, ips, nowMs)) {
      return {
        certPem: existingCert,
        keyPem: existingKey,
        certSha256: computeCertSha256(existingCert),
        certPath,
        keyPath,
        generated: false,
      };
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT') {
      // If symlink / permission error on existing sensitive key, fail closed!
      const msg = err instanceof Error ? err.message : String(err);
      if (/symlink|reparse|overly permissive|owned by uid/i.test(msg)) {
        throw err;
      }
    }
  }

  const generated = generateSelfSignedOwnerCert({
    commonName: options.nodeId ?? 'fish-node',
    organizationalUnit: 'fish-node',
    sanDns: dnsNames,
    sanIps: ips,
    validityDays: options.validityDays ?? MAX_OWNER_CERT_VALIDITY_DAYS,
    now: () => nowMs,
  });

  writeSensitiveFileSync(certPath, generated.certPem, options.sensitiveFsOptions);
  writeSensitiveFileSync(keyPath, generated.keyPem, options.sensitiveFsOptions);

  return {
    certPem: generated.certPem,
    keyPem: generated.keyPem,
    certSha256: generated.certSha256,
    certPath,
    keyPath,
    generated: true,
  };
}
