import crypto from 'node:crypto';

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.length), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value: Buffer | number): Buffer {
  let bytes: Buffer;
  if (typeof value === 'number') {
    if (value === 0) {
      bytes = Buffer.from([0]);
    } else {
      const arr: number[] = [];
      let v = value;
      while (v > 0) {
        arr.unshift(v & 0xff);
        v = Math.floor(v / 256);
      }
      bytes = Buffer.from(arr);
    }
  } else {
    bytes = value;
  }
  // Strip leading 0x00 bytes while preserving positive sign bit.
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0 && (bytes[start + 1]! & 0x80) === 0) {
    start += 1;
  }
  const trimmed = bytes.subarray(start);
  if ((trimmed[0]! & 0x80) !== 0) {
    return derTag(0x02, Buffer.concat([Buffer.from([0x00]), trimmed]));
  }
  return derTag(0x02, trimmed);
}

function derBitString(bytes: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), bytes]));
}

function derOctetString(bytes: Buffer): Buffer {
  return derTag(0x04, bytes);
}

function derUtf8String(text: string): Buffer {
  return derTag(0x0c, Buffer.from(text, 'utf8'));
}

function derBool(value: boolean): Buffer {
  return derTag(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number.parseInt(p, 10));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    const encoded: number[] = [val & 0x7f];
    val >>>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derContextExplicit(tagNum: number, content: Buffer): Buffer {
  return derTag(0xa0 | tagNum, content);
}

function encodeName(fields: { CN: string; O?: string; OU?: string }): Buffer {
  const rdns: Buffer[] = [];
  if (fields.O) {
    rdns.push(derSet(derSeq(derOid('2.5.4.10'), derUtf8String(fields.O))));
  }
  if (fields.OU) {
    rdns.push(derSet(derSeq(derOid('2.5.4.11'), derUtf8String(fields.OU))));
  }
  rdns.push(derSet(derSeq(derOid('2.5.4.3'), derUtf8String(fields.CN))));
  return derSeq(...rdns);
}

function encodeSanExtension(dnsNames: string[], ipv4s: string[], ipv6s: string[]): Buffer {
  const names: Buffer[] = [];
  for (const dns of dnsNames) {
    names.push(derTag(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const ip4 of ipv4s) {
    const octets = ip4.split('.').map((p) => Number.parseInt(p, 10));
    names.push(derTag(0x87, Buffer.from(octets)));
  }
  for (const ip6 of ipv6s) {
    if (ip6 === '::1') {
      const buf = Buffer.alloc(16, 0);
      buf[15] = 1;
      names.push(derTag(0x87, buf));
    }
  }
  return derSeq(derOid('2.5.29.17'), derOctetString(derSeq(...names)));
}

function toPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64');
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export interface GeneratedCertBundle {
  certPem: string;
  keyPem: string;
  keyObject: crypto.KeyObject;
  fingerprint256: string;
}

const ECDSA_SHA256_ALG = derSeq(derOid('1.2.840.10045.4.3.2'));

function signX509Certificate(options: {
  subject: { CN: string; O?: string; OU?: string };
  issuer: { CN: string; O?: string; OU?: string };
  issuerKey: crypto.KeyObject;
  subjectPublicKey: crypto.KeyObject;
  isCa: boolean;
  dnsSans?: string[];
  ipv4Sans?: string[];
  ipv6Sans?: string[];
  extKeyUsageOids?: string[];
}): Buffer {
  const spkiDer = options.subjectPublicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const serial = crypto.randomBytes(16);
  serial[0] = serial[0]! & 0x7f;
  if (serial[0] === 0) {
    serial[0] = 1;
  }

  const now = Date.now();
  const notBefore = new Date(now - 60_000);
  const notAfter = new Date(now + 30 * 24 * 3600 * 1000);

  const extensions: Buffer[] = [];
  // BasicConstraints (2.5.29.19), critical = true
  extensions.push(
    derSeq(
      derOid('2.5.29.19'),
      derBool(true),
      derOctetString(options.isCa ? derSeq(derBool(true)) : derSeq()),
    ),
  );

  if (options.isCa) {
    // KeyUsage: keyCertSign (bit 5) + cRLSign (bit 6) => 0x06 with 1 unused bit
    extensions.push(
      derSeq(
        derOid('2.5.29.15'),
        derBool(true),
        derOctetString(derTag(0x03, Buffer.from([0x01, 0x06]))),
      ),
    );
  } else {
    // KeyUsage: digitalSignature (bit 0) => 0x80 with 7 unused bits
    extensions.push(
      derSeq(
        derOid('2.5.29.15'),
        derBool(true),
        derOctetString(derTag(0x03, Buffer.from([0x07, 0x80]))),
      ),
    );
  }

  if (options.extKeyUsageOids && options.extKeyUsageOids.length > 0) {
    extensions.push(
      derSeq(
        derOid('2.5.29.37'),
        derOctetString(derSeq(...options.extKeyUsageOids.map((oid) => derOid(oid)))),
      ),
    );
  }

  if (
    (options.dnsSans && options.dnsSans.length > 0) ||
    (options.ipv4Sans && options.ipv4Sans.length > 0) ||
    (options.ipv6Sans && options.ipv6Sans.length > 0)
  ) {
    extensions.push(
      encodeSanExtension(
        options.dnsSans ?? [],
        options.ipv4Sans ?? [],
        options.ipv6Sans ?? [],
      ),
    );
  }

  const tbsCertificate = derSeq(
    derContextExplicit(0, derInt(2)), // v3
    derInt(serial),
    ECDSA_SHA256_ALG,
    encodeName(options.issuer),
    derSeq(derUtcTime(notBefore), derUtcTime(notAfter)),
    encodeName(options.subject),
    spkiDer,
    derContextExplicit(3, derSeq(...extensions)),
  );

  const signature = crypto.sign('sha256', tbsCertificate, options.issuerKey);
  return derSeq(tbsCertificate, ECDSA_SHA256_ALG, derBitString(signature));
}

export function generateTestCa(cn = 'Test Fish CA'): GeneratedCertBundle {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const subject = { CN: cn, O: 'Fish Test PKI' };
  const certDer = signX509Certificate({
    subject,
    issuer: subject,
    issuerKey: privateKey,
    subjectPublicKey: publicKey,
    isCa: true,
  });
  const certPem = toPem(certDer, 'CERTIFICATE');
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const x509 = new crypto.X509Certificate(certPem);
  return {
    certPem,
    keyPem,
    keyObject: privateKey,
    fingerprint256: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
  };
}

export function generateTestServerCert(ca?: GeneratedCertBundle): GeneratedCertBundle {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const subject = { CN: 'node.example.local', O: 'Fish Test Runtime' };
  const issuer = ca ? { CN: new crypto.X509Certificate(ca.certPem).subject.match(/CN=([^\n]+)/)?.[1] ?? 'Test Fish CA', O: 'Fish Test PKI' } : subject;
  const certDer = signX509Certificate({
    subject,
    issuer,
    issuerKey: ca ? ca.keyObject : privateKey,
    subjectPublicKey: publicKey,
    isCa: false,
    dnsSans: ['localhost', 'node.example.local'],
    ipv4Sans: ['127.0.0.1'],
    ipv6Sans: ['::1'],
    extKeyUsageOids: ['1.3.6.1.5.5.7.3.1'], // id-kp-serverAuth
  });
  const certPem = toPem(certDer, 'CERTIFICATE');
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const x509 = new crypto.X509Certificate(certPem);
  return {
    certPem,
    keyPem,
    keyObject: privateKey,
    fingerprint256: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
  };
}

export function generateTestClientCert(
  ca: GeneratedCertBundle,
  subject: { CN: string; O?: string; OU?: string } = { CN: 'owner-client', OU: 'owners', O: 'Fish Test PKI' },
): GeneratedCertBundle {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const caCn = new crypto.X509Certificate(ca.certPem).subject.match(/CN=([^\n]+)/)?.[1] ?? 'Test Fish CA';
  const certDer = signX509Certificate({
    subject,
    issuer: { CN: caCn, O: 'Fish Test PKI' },
    issuerKey: ca.keyObject,
    subjectPublicKey: publicKey,
    isCa: false,
    extKeyUsageOids: ['1.3.6.1.5.5.7.3.2'], // id-kp-clientAuth
  });
  const certPem = toPem(certDer, 'CERTIFICATE');
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const x509 = new crypto.X509Certificate(certPem);
  return {
    certPem,
    keyPem,
    keyObject: privateKey,
    fingerprint256: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
  };
}
