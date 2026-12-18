import { SESSION_ID_REGEX } from './session.js';

export const BINARY_FRAME_MAGIC = 0x4654; // "FT"
export const BINARY_FRAME_VERSION = 1;
export const BINARY_FRAME_HEADER_FIXED_BYTES = 22;
export const BINARY_FRAME_MIN_SESSION_ID_BYTES = 1;
export const BINARY_FRAME_MAX_SESSION_ID_BYTES = 128;
export const BINARY_FRAME_MIN_BYTES =
  BINARY_FRAME_HEADER_FIXED_BYTES + BINARY_FRAME_MIN_SESSION_ID_BYTES + 2; // 25
export const BINARY_FRAME_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;

export const BINARY_FRAME_FLAG_IMMEDIATE = 1;
export const BINARY_FRAME_FLAG_WEBP = 2;
export const BINARY_FRAME_FLAG_TAKEOVER = 4;

const JPEG_SOI_BYTE_0 = 0xff;
const JPEG_SOI_BYTE_1 = 0xd8;

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export type BinaryFrameErrorCode =
  | 'frame_too_short'
  | 'invalid_magic'
  | 'unsupported_version'
  | 'invalid_flags'
  | 'invalid_seq'
  | 'invalid_timestamp'
  | 'invalid_dimensions'
  | 'invalid_session_id_length'
  | 'truncated_header'
  | 'invalid_session_id'
  | 'payload_too_small'
  | 'payload_too_large'
  | 'invalid_jpeg_magic';

export class BinaryFrameError extends Error {
  readonly code: BinaryFrameErrorCode;

  constructor(code: BinaryFrameErrorCode, message: string) {
    super(message);
    this.name = 'BinaryFrameError';
    this.code = code;
  }
}

export interface EncodeBinaryFrameInput {
  sessionId: string;
  seq: number;
  timestampMs: number;
  viewportWidth: number;
  viewportHeight: number;
  flags?: number;
  payload: Uint8Array;
  preEncodedSessionId?: Uint8Array;
}

export interface BinaryFrameHeader {
  version: number;
  flags: number;
  seq: number;
  timestampMs: number;
  viewportWidth: number;
  viewportHeight: number;
  sessionId: string;
  immediateCapture: boolean;
  takeoverTier: boolean;
}

export interface DecodedBinaryFrame extends BinaryFrameHeader {
  jpegBytes: Uint8Array;
}

/**
 * Encodes a v1 Owner Plane binary screencast frame into an unpooled exact-length `Uint8Array`.
 *
 * Wire layout (big-endian):
 * - `[0..1]`  uint16BE magic `0x4654` (`"FT"`)
 * - `[2]`     uint8    version `1`
 * - `[3]`     uint8    flags (`bit0=immediate`, `bit1=webp(reserved)`, `bit2=takeover`)
 * - `[4..7]`  uint32BE seq (`>= 1`)
 * - `[8..15]` float64BE timestampMs (`>= 0`)
 * - `[16..17]` uint16BE viewportWidth (`1..65535`)
 * - `[18..19]` uint16BE viewportHeight (`1..65535`)
 * - `[20..21]` uint16BE sessionIdLen (`1..128`)
 * - `[22..22+N-1]` UTF-8 `sessionId`
 * - `[22+N..]` raw JPEG bytes (starts with `0xFF 0xD8`, max `4 MiB`)
 */
export function encodeBinaryFrame(input: EncodeBinaryFrameInput): Uint8Array {
  if (!SESSION_ID_REGEX.test(input.sessionId)) {
    throw new BinaryFrameError(
      'invalid_session_id',
      `Invalid sessionId for binary frame: ${JSON.stringify(input.sessionId)}`,
    );
  }

  const sessionBytes = input.preEncodedSessionId ?? UTF8_ENCODER.encode(input.sessionId);
  if (
    sessionBytes.byteLength < BINARY_FRAME_MIN_SESSION_ID_BYTES ||
    sessionBytes.byteLength > BINARY_FRAME_MAX_SESSION_ID_BYTES ||
    sessionBytes.byteLength !== input.sessionId.length
  ) {
    throw new BinaryFrameError(
      'invalid_session_id_length',
      `Invalid sessionId byte length: ${sessionBytes.byteLength}`,
    );
  }

  if (input.preEncodedSessionId) {
    const decodedPre = UTF8_DECODER.decode(input.preEncodedSessionId);
    if (decodedPre !== input.sessionId) {
      throw new BinaryFrameError(
        'invalid_session_id',
        'preEncodedSessionId does not match sessionId',
      );
    }
  }

  const flags = input.flags ?? 0;
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
    throw new BinaryFrameError('invalid_flags', `Flags must be uint8 (0..255), got ${flags}`);
  }

  if (!Number.isInteger(input.seq) || input.seq < 1 || input.seq > 0xffffffff) {
    throw new BinaryFrameError(
      'invalid_seq',
      `seq must be a positive uint32 (1..4294967295), got ${input.seq}`,
    );
  }

  if (!Number.isFinite(input.timestampMs) || input.timestampMs < 0) {
    throw new BinaryFrameError(
      'invalid_timestamp',
      `timestampMs must be a finite non-negative number, got ${input.timestampMs}`,
    );
  }

  if (
    !Number.isInteger(input.viewportWidth) ||
    input.viewportWidth < 1 ||
    input.viewportWidth > 0xffff ||
    !Number.isInteger(input.viewportHeight) ||
    input.viewportHeight < 1 ||
    input.viewportHeight > 0xffff
  ) {
    throw new BinaryFrameError(
      'invalid_dimensions',
      `viewport dimensions must be uint16 (1..65535), got ${input.viewportWidth}x${input.viewportHeight}`,
    );
  }

  const payloadLen = input.payload.byteLength;
  if (payloadLen < 2) {
    throw new BinaryFrameError(
      'payload_too_small',
      `JPEG payload must be at least 2 bytes, got ${payloadLen}`,
    );
  }
  if (payloadLen > BINARY_FRAME_MAX_PAYLOAD_BYTES) {
    throw new BinaryFrameError(
      'payload_too_large',
      `JPEG payload exceeds ${BINARY_FRAME_MAX_PAYLOAD_BYTES} bytes (got ${payloadLen})`,
    );
  }
  if (input.payload[0] !== JPEG_SOI_BYTE_0 || input.payload[1] !== JPEG_SOI_BYTE_1) {
    throw new BinaryFrameError(
      'invalid_jpeg_magic',
      'Binary frame payload must begin with JPEG SOI magic bytes (0xFF 0xD8)',
    );
  }

  const totalBytes = BINARY_FRAME_HEADER_FIXED_BYTES + sessionBytes.byteLength + payloadLen;
  const out = new Uint8Array(new ArrayBuffer(totalBytes));
  const view = new DataView(out.buffer);

  view.setUint16(0, BINARY_FRAME_MAGIC, false);
  view.setUint8(2, BINARY_FRAME_VERSION);
  view.setUint8(3, flags);
  view.setUint32(4, input.seq, false);
  view.setFloat64(8, input.timestampMs, false);
  view.setUint16(16, input.viewportWidth, false);
  view.setUint16(18, input.viewportHeight, false);
  view.setUint16(20, sessionBytes.byteLength, false);

  out.set(sessionBytes, BINARY_FRAME_HEADER_FIXED_BYTES);
  out.set(input.payload, BINARY_FRAME_HEADER_FIXED_BYTES + sessionBytes.byteLength);

  return out;
}

/**
 * Strictly validates and decodes a v1 Owner Plane binary screencast frame.
 *
 * Zero-copy guarantee: when passed an `ArrayBuffer` (e.g. from `ws.binaryType = 'arraybuffer'`),
 * `jpegBytes` is returned as a direct view `new Uint8Array(input, 22 + sessionIdLen)` sharing
 * the caller's unpooled `ArrayBuffer` with zero payload allocation or copy.
 */
export function decodeBinaryFrame(input: ArrayBuffer | Uint8Array): DecodedBinaryFrame {
  const isArrayBuffer = input instanceof ArrayBuffer;
  const buffer = isArrayBuffer ? input : input.buffer;
  const byteOffset = isArrayBuffer ? 0 : input.byteOffset;
  const byteLength = input.byteLength;

  if (byteLength < BINARY_FRAME_MIN_BYTES) {
    throw new BinaryFrameError(
      'frame_too_short',
      `Binary frame too short: expected >= ${BINARY_FRAME_MIN_BYTES} bytes, got ${byteLength}`,
    );
  }

  const view = new DataView(buffer, byteOffset, byteLength);

  const magic = view.getUint16(0, false);
  if (magic !== BINARY_FRAME_MAGIC) {
    throw new BinaryFrameError(
      'invalid_magic',
      `Invalid binary frame magic: expected 0x4654, got 0x${magic.toString(16).padStart(4, '0')}`,
    );
  }

  const version = view.getUint8(2);
  if (version !== BINARY_FRAME_VERSION) {
    throw new BinaryFrameError(
      'unsupported_version',
      `Unsupported binary frame version: expected ${BINARY_FRAME_VERSION}, got ${version}`,
    );
  }

  const flags = view.getUint8(3);
  const seq = view.getUint32(4, false);
  if (seq < 1) {
    throw new BinaryFrameError('invalid_seq', `Binary frame seq must be >= 1, got ${seq}`);
  }

  const timestampMs = view.getFloat64(8, false);
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new BinaryFrameError(
      'invalid_timestamp',
      `Binary frame timestampMs must be finite and >= 0, got ${timestampMs}`,
    );
  }

  const viewportWidth = view.getUint16(16, false);
  const viewportHeight = view.getUint16(18, false);
  if (viewportWidth < 1 || viewportHeight < 1) {
    throw new BinaryFrameError(
      'invalid_dimensions',
      `Binary frame viewport dimensions must be >= 1, got ${viewportWidth}x${viewportHeight}`,
    );
  }

  const sessionIdLen = view.getUint16(20, false);
  if (
    sessionIdLen < BINARY_FRAME_MIN_SESSION_ID_BYTES ||
    sessionIdLen > BINARY_FRAME_MAX_SESSION_ID_BYTES
  ) {
    throw new BinaryFrameError(
      'invalid_session_id_length',
      `Binary frame sessionIdLen must be in 1..128, got ${sessionIdLen}`,
    );
  }

  const payloadOffset = BINARY_FRAME_HEADER_FIXED_BYTES + sessionIdLen;
  if (payloadOffset > byteLength) {
    throw new BinaryFrameError(
      'truncated_header',
      `Binary frame header extends past buffer (${payloadOffset} > ${byteLength})`,
    );
  }

  const payloadLen = byteLength - payloadOffset;
  if (payloadLen < 2) {
    throw new BinaryFrameError(
      'payload_too_small',
      `Binary frame payload too small: expected >= 2 bytes, got ${payloadLen}`,
    );
  }
  if (payloadLen > BINARY_FRAME_MAX_PAYLOAD_BYTES) {
    throw new BinaryFrameError(
      'payload_too_large',
      `Binary frame payload exceeds ${BINARY_FRAME_MAX_PAYLOAD_BYTES} bytes (got ${payloadLen})`,
    );
  }

  let sessionId: string;
  try {
    sessionId = UTF8_DECODER.decode(
      new Uint8Array(buffer, byteOffset + BINARY_FRAME_HEADER_FIXED_BYTES, sessionIdLen),
    );
  } catch {
    throw new BinaryFrameError('invalid_session_id', 'Binary frame sessionId is not valid UTF-8');
  }

  if (!SESSION_ID_REGEX.test(sessionId)) {
    throw new BinaryFrameError(
      'invalid_session_id',
      `Binary frame sessionId failed validation: ${JSON.stringify(sessionId)}`,
    );
  }

  const jpegBytes = isArrayBuffer
    ? new Uint8Array(input, payloadOffset)
    : new Uint8Array(buffer, byteOffset + payloadOffset, payloadLen);

  if (jpegBytes[0] !== JPEG_SOI_BYTE_0 || jpegBytes[1] !== JPEG_SOI_BYTE_1) {
    throw new BinaryFrameError(
      'invalid_jpeg_magic',
      'Binary frame payload missing JPEG SOI magic bytes (0xFF 0xD8)',
    );
  }

  return {
    version,
    flags,
    seq,
    timestampMs,
    viewportWidth,
    viewportHeight,
    sessionId,
    immediateCapture: (flags & BINARY_FRAME_FLAG_IMMEDIATE) !== 0,
    takeoverTier: (flags & BINARY_FRAME_FLAG_TAKEOVER) !== 0,
    jpegBytes,
  };
}
