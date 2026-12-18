import { describe, expect, it } from 'vitest';
import {
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  AgentTokenSchema,
  BINARY_FRAME_FLAG_IMMEDIATE,
  BINARY_FRAME_FLAG_TAKEOVER,
  BINARY_FRAME_FLAG_WEBP,
  BINARY_FRAME_HEADER_FIXED_BYTES,
  BINARY_FRAME_MAGIC,
  BINARY_FRAME_MAX_PAYLOAD_BYTES,
  BINARY_FRAME_VERSION,
  BinaryFrameError,
  KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES,
  OWNER_PROTOCOL_HEADER,
  OWNER_PROTOCOL_MAJOR,
  OWNER_PROTOCOL_MINOR,
  OWNER_TOKEN_PREFIX,
  OWNER_TOKEN_REGEX,
  OWNER_WS_SUBPROTOCOL,
  OwnerErrorCodeSchema,
  OwnerErrorSchema,
  OwnerNodeInfoSchema,
  OwnerSessionCreateRequestSchema,
  OwnerTokenCreateRequestSchema,
  OwnerTokenCreateResponseSchema,
  OwnerTokenInfoSchema,
  OwnerTokenKindSchema,
  OwnerTokenSchema,
  OwnerWsClientMessageSchema,
  OwnerWsServerMessageSchema,
  RemoteInputEventSchema,
  StreamTierSchema,
  decodeBinaryFrame,
  encodeBinaryFrame,
  parseOwnerWsServerMessage,
  safeParseOwnerWsServerMessage,
} from '../index.js';

const VALID_OWNER_TOKEN = `fown_${'0123456789abcdef'.repeat(4)}`;
const VALID_AGENT_TOKEN = `ftk_${'fedcba9876543210'.repeat(4)}`;
const JPEG_SAMPLE = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xff, 0xd9,
]);

describe('@fish/protocol — Owner Plane constants, tokens & DTOs', () => {
  it('exports exact protocol version, header, subprotocol, and token formats', () => {
    expect(OWNER_PROTOCOL_MAJOR).toBe(1);
    expect(OWNER_PROTOCOL_MINOR).toBe(0);
    expect(OWNER_PROTOCOL_HEADER).toBe('x-fish-protocol');
    expect(OWNER_WS_SUBPROTOCOL).toBe('fish-owner.v1');
    expect(OWNER_TOKEN_PREFIX).toBe('fown_');
    expect(AGENT_TOKEN_PREFIX).toBe('ftk_');
    expect(OWNER_TOKEN_REGEX.test(VALID_OWNER_TOKEN)).toBe(true);
    expect(AGENT_TOKEN_REGEX.test(VALID_AGENT_TOKEN)).toBe(true);
    expect(OwnerTokenSchema.safeParse(VALID_OWNER_TOKEN).success).toBe(true);
    expect(OwnerTokenSchema.safeParse(VALID_AGENT_TOKEN).success).toBe(false);
    expect(AgentTokenSchema.safeParse(VALID_AGENT_TOKEN).success).toBe(true);
    expect(AgentTokenSchema.safeParse(VALID_OWNER_TOKEN).success).toBe(false);
  });

  it('validates OwnerError, StreamTier, OwnerSessionCreateRequest, and OwnerToken schemas', () => {
    expect(OwnerErrorCodeSchema.options).toEqual([
      'invalid_input',
      'unauthorized',
      'forbidden',
      'not_found',
      'session_not_found',
      'session_closed',
      'keeper_fill_active',
      'human_control_active',
      'takeover_already_held',
      'already_resolved',
      'protocol_version_mismatch',
      'rate_limited',
      'internal_error',
    ]);

    expect(
      OwnerErrorSchema.parse({
        code: 'protocol_version_mismatch',
        message: 'Expected major 1',
      }).retryable,
    ).toBe(false);

    expect(StreamTierSchema.options).toEqual(['none', 'thumb', 'watch', 'takeover']);

    const defaultCreate = OwnerSessionCreateRequestSchema.parse({});
    expect(defaultCreate.ownerOnly).toBe(true);
    expect(defaultCreate.shareWithAgents).toBe(false);

    expect(OwnerTokenKindSchema.options).toEqual(['agent', 'owner']);

    const createReq = OwnerTokenCreateRequestSchema.parse({
      kind: 'agent',
      label: 'ci-runner',
      scope: { allowLanTargets: true },
      ttlSec: 3600,
    });
    expect(createReq.scope).toEqual({
      allowKeeperFill: false,
      allowLanTargets: true,
      allowFileUpload: false,
    });

    const info = OwnerTokenInfoSchema.parse({
      tokenId: 'tok_01',
      kind: 'owner',
      createdAt: '2026-12-18T00:00:00.000Z',
    });
    expect(info.revoked).toBe(false);
    expect(info.expiresAt).toBeNull();

    const createRes = OwnerTokenCreateResponseSchema.parse({
      token: VALID_OWNER_TOKEN,
      info,
    });
    expect(createRes.token).toBe(VALID_OWNER_TOKEN);

    expect(
      OwnerTokenCreateResponseSchema.safeParse({
        token: 'invalid_token',
        info,
      }).success,
    ).toBe(false);
  });

  it('parses OwnerNodeInfo non-strictly (stripping future minor fields)', () => {
    const parsed = OwnerNodeInfoSchema.parse({
      nodeId: 'node-01',
      nodeName: 'Example Node',
      fishVersion: '0.2.0',
      protocolMajor: 1,
      protocolMinor: 0,
      capabilities: ['binary_frames_v1'],
      hostname: 'node-01.example.local',
      platform: 'linux',
      arch: 'x64',
      keeperStatus: {
        state: 'unpaired',
        consumerId: null,
        pipePath: null,
      },
      trustedLanCidrs: ['10.10.0.0/24'],
      adblock: {
        enabled: true,
        totalBlocked: 0,
        malwareBlocked: 0,
        adsBlocked: 0,
        malwareRuleCount: 1000,
        adsRuleCount: 2000,
      },
      uptimeSec: 120,
      activeSessions: 0,
      maxSessions: 16,
      futureMinorField: 'ignored',
    });
    expect(parsed.nodeId).toBe('node-01');
    expect('futureMinorField' in parsed).toBe(false);
  });
});

describe('@fish/protocol — Owner WebSocket messages & forward-compatible parsing', () => {
  it('validates RemoteInputEvent and OwnerWsClientMessage discriminated unions', () => {
    const mouseEv = RemoteInputEventSchema.parse({
      kind: 'mouse',
      action: 'mousePressed',
      x: 10,
      y: 20,
      button: 'left',
    });
    expect(mouseEv.kind).toBe('mouse');
    if (mouseEv.kind === 'mouse') {
      expect(mouseEv.modifiers).toBe(0);
    }

    expect(
      RemoteInputEventSchema.safeParse({
        kind: 'navigate',
        action: 'goto',
      }).success,
    ).toBe(false);

    expect(
      OwnerWsClientMessageSchema.safeParse({
        type: 'input.navigate',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 1,
        action: 'goto',
      }).success,
    ).toBe(false);

    expect(
      OwnerWsClientMessageSchema.parse({
        type: 'input.navigate',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 1,
        action: 'goto',
        url: 'https://example.com',
      }).type,
    ).toBe('input.navigate');
  });

  it('handles known, unknown-future-type, extra-field, and malformed server messages safely', () => {
    expect(KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES.size).toBe(22);

    const known = parseOwnerWsServerMessage({
      type: 'takeover.cursor',
      sessionId: 'sess_1',
      cursor: 'pointer',
      futureField: 123,
    });
    expect(known.known).toBe(true);
    if (known.known) {
      expect(known.message.type).toBe('takeover.cursor');
      expect('futureField' in known.message).toBe(false);
    }

    // Unknown future push type does NOT throw
    const unknown = parseOwnerWsServerMessage({
      type: 'future.event.v1_5',
      sessionId: 'sess_1',
      newData: [1, 2, 3],
    });
    expect(unknown.known).toBe(false);
    if (!unknown.known) {
      expect(unknown.type).toBe('future.event.v1_5');
      expect(unknown.raw.newData).toEqual([1, 2, 3]);
    }

    // Malformed envelope throws on parseOwnerWsServerMessage and returns ok:false on safeParse
    expect(() => parseOwnerWsServerMessage({ missingType: true })).toThrow();
    expect(safeParseOwnerWsServerMessage({ missingType: true }).ok).toBe(false);
    expect(
      safeParseOwnerWsServerMessage({ type: 'takeover.cursor', sessionId: 'bad/id', cursor: 'x' })
        .ok,
    ).toBe(false);

    // OwnerWsServerMessageSchema rejects unknown types directly
    expect(
      OwnerWsServerMessageSchema.safeParse({ type: 'future.event.v1_5' }).success,
    ).toBe(false);
  });
});

describe('@fish/protocol — Binary Frame Codec (v1)', () => {
  it('encodes and decodes binary frames bit-for-bit with zero-copy ArrayBuffer slicing', () => {
    expect(BINARY_FRAME_MAGIC).toBe(0x4654);
    expect(BINARY_FRAME_VERSION).toBe(1);
    expect(BINARY_FRAME_HEADER_FIXED_BYTES).toBe(22);
    expect(BINARY_FRAME_MAX_PAYLOAD_BYTES).toBe(4 * 1024 * 1024);
    expect(BINARY_FRAME_FLAG_IMMEDIATE).toBe(1);
    expect(BINARY_FRAME_FLAG_WEBP).toBe(2);
    expect(BINARY_FRAME_FLAG_TAKEOVER).toBe(4);

    const sessionId = 'sess_stream_01';
    const preEncoded = new TextEncoder().encode(sessionId);
    const encoded = encodeBinaryFrame({
      sessionId,
      preEncodedSessionId: preEncoded,
      seq: 17,
      timestampMs: 1734480000123.5,
      viewportWidth: 1280,
      viewportHeight: 720,
      flags: BINARY_FRAME_FLAG_IMMEDIATE | BINARY_FRAME_FLAG_TAKEOVER,
      payload: JPEG_SAMPLE,
    });

    // Exact unpooled ArrayBuffer allocation
    expect(encoded.byteOffset).toBe(0);
    expect(encoded.buffer.byteLength).toBe(22 + sessionId.length + JPEG_SAMPLE.byteLength);

    // Zero-copy decode from ArrayBuffer (simulates ws.binaryType = 'arraybuffer')
    const decodedFromAb = decodeBinaryFrame(encoded.buffer as ArrayBuffer);
    expect(decodedFromAb.version).toBe(1);
    expect(decodedFromAb.flags).toBe(5);
    expect(decodedFromAb.seq).toBe(17);
    expect(decodedFromAb.timestampMs).toBe(1734480000123.5);
    expect(decodedFromAb.viewportWidth).toBe(1280);
    expect(decodedFromAb.viewportHeight).toBe(720);
    expect(decodedFromAb.sessionId).toBe(sessionId);
    expect(decodedFromAb.immediateCapture).toBe(true);
    expect(decodedFromAb.takeoverTier).toBe(true);
    expect(decodedFromAb.jpegBytes.buffer).toBe(encoded.buffer);
    expect(decodedFromAb.jpegBytes.byteOffset).toBe(22 + sessionId.length);
    expect(Array.from(decodedFromAb.jpegBytes)).toEqual(Array.from(JPEG_SAMPLE));

    // Also decodes cleanly from a sliced Uint8Array view with non-zero byteOffset
    const padded = new Uint8Array(encoded.byteLength + 10);
    padded.set(encoded, 6);
    const slice = padded.subarray(6, 6 + encoded.byteLength);
    const decodedFromSlice = decodeBinaryFrame(slice);
    expect(decodedFromSlice.sessionId).toBe(sessionId);
    expect(decodedFromSlice.jpegBytes.buffer).toBe(padded.buffer);
    expect(decodedFromSlice.jpegBytes.byteOffset).toBe(6 + 22 + sessionId.length);
  });

  it('rejects oversized payloads, non-JPEG payloads, bad headers, and invalid inputs', () => {
    const oversizedPayload = new Uint8Array(BINARY_FRAME_MAX_PAYLOAD_BYTES + 1);
    oversizedPayload[0] = 0xff;
    oversizedPayload[1] = 0xd8;

    expect(() =>
      encodeBinaryFrame({
        sessionId: 'sess_1',
        seq: 1,
        timestampMs: 1000,
        viewportWidth: 640,
        viewportHeight: 480,
        payload: oversizedPayload,
      }),
    ).toThrow(BinaryFrameError);

    // Manually construct oversized raw frame to verify decoder rejects > 4 MiB
    const rawOversized = new Uint8Array(22 + 1 + BINARY_FRAME_MAX_PAYLOAD_BYTES + 1);
    const view = new DataView(rawOversized.buffer);
    view.setUint16(0, BINARY_FRAME_MAGIC, false);
    view.setUint8(2, BINARY_FRAME_VERSION);
    view.setUint32(4, 1, false);
    view.setFloat64(8, 1000, false);
    view.setUint16(16, 640, false);
    view.setUint16(18, 480, false);
    view.setUint16(20, 1, false);
    rawOversized[22] = 0x61; // 'a'
    rawOversized[23] = 0xff;
    rawOversized[24] = 0xd8;

    try {
      decodeBinaryFrame(rawOversized.buffer);
      expect.unreachable('expected decodeBinaryFrame to throw on oversized payload');
    } catch (err) {
      expect(err).toBeInstanceOf(BinaryFrameError);
      expect((err as BinaryFrameError).code).toBe('payload_too_large');
    }

    // Non-JPEG magic rejected on encode
    expect(() =>
      encodeBinaryFrame({
        sessionId: 'sess_1',
        seq: 1,
        timestampMs: 1000,
        viewportWidth: 640,
        viewportHeight: 480,
        payload: Uint8Array.from([0x89, 0x50, 0x4e, 0x47]),
      }),
    ).toThrow(BinaryFrameError);

    // Mismatched preEncodedSessionId rejected on encode
    expect(() =>
      encodeBinaryFrame({
        sessionId: 'sess_1',
        preEncodedSessionId: new TextEncoder().encode('sess_2'),
        seq: 1,
        timestampMs: 1000,
        viewportWidth: 640,
        viewportHeight: 480,
        payload: JPEG_SAMPLE,
      }),
    ).toThrow(BinaryFrameError);
  });
});
