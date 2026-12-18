import { describe, expect, it } from 'vitest';
import {
  AGENT_POINTER_CAPABILITY,
  AGENT_TOKEN_PREFIX,
  AGENT_TOKEN_REGEX,
  AgentPointerActionSchema,
  AgentPointerBoxSchema,
  AgentPointerPayloadSchema,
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
  OwnerNavigateRequestSchema,
  OwnerNavigateResponseSchema,
  OwnerNodeInfoSchema,
  OwnerSessionCreateRequestSchema,
  OwnerTabActivateResponseSchema,
  OwnerTabCloseResponseSchema,
  OwnerTabCreateRequestSchema,
  OwnerTabCreateResponseSchema,
  OwnerTabListResponseSchema,
  OwnerTokenCreateRequestSchema,
  OwnerTokenCreateResponseSchema,
  OwnerTokenInfoSchema,
  OwnerTokenKindSchema,
  OwnerTokenSchema,
  OwnerWsClientMessageSchema,
  OwnerWsServerMessageSchema,
  RemoteInputEventSchema,
  StreamTierSchema,
  WsClientTabCloseSchema,
  WsClientTabNewSchema,
  WsClientTabSwitchSchema,
  WsServerAgentPointerSchema,
  decodeBinaryFrame,
  encodeBinaryFrame,
  normalizeAgentPointer,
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
    expect(OWNER_PROTOCOL_MINOR).toBe(2);
    expect(AGENT_POINTER_CAPABILITY).toBe('pointer.v1');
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

  it('validates v1.1 Owner HTTP tab & navigate schemas and WS tab client messages', () => {
    const NOW = '2026-12-18T00:00:00.000Z';
    const tab0 = {
      tabId: 'tab_main_01',
      index: 0,
      title: 'Example',
      url: 'https://example.com/',
      origin: 'https://example.com',
      active: true,
      loading: false,
      canGoBack: true,
      canGoForward: false,
      createdAt: NOW,
      updatedAt: NOW,
    };
    const tab1 = {
      tabId: 'tab_blank_02',
      index: 1,
      title: 'New Tab',
      url: 'about:blank',
      origin: null,
      active: false,
      loading: false,
      createdAt: NOW,
      updatedAt: NOW,
    };
    const session = {
      sessionId: 'sess_1',
      title: 'Example',
      url: 'https://example.com/',
      origin: 'https://example.com',
      state: 'idle' as const,
      secretTainted: false,
      controlEpoch: 3,
      ariaEpoch: 5,
      createdAt: NOW,
      updatedAt: NOW,
      activeTabId: 'tab_main_01',
      tabs: [tab0, tab1],
    };

    const defaultCreate = OwnerTabCreateRequestSchema.parse({});
    expect(defaultCreate).toEqual({ url: 'about:blank', activate: true });
    expect(OwnerTabCreateRequestSchema.parse({ url: 'https://example.com/', activate: false })).toEqual({
      url: 'https://example.com/',
      activate: false,
    });
    expect(OwnerTabCreateRequestSchema.safeParse({ url: 'javascript:alert(1)' }).success).toBe(false);

    expect(
      OwnerTabListResponseSchema.parse({
        tabs: [tab0, tab1],
        activeTabId: 'tab_main_01',
        controlEpoch: 3,
      }).tabs,
    ).toHaveLength(2);
    expect(
      OwnerTabCreateResponseSchema.parse({
        tab: tab1,
        tabs: [tab0, tab1],
        activeTabId: 'tab_main_01',
        session,
      }).tab.origin,
    ).toBeNull();
    expect(
      OwnerTabActivateResponseSchema.parse({
        tab: tab0,
        tabs: [tab0, tab1],
        activeTabId: 'tab_main_01',
        session,
      }).activeTabId,
    ).toBe('tab_main_01');
    expect(
      OwnerTabCloseResponseSchema.parse({
        closedTabId: 'tab_blank_02',
        activeTabId: 'tab_main_01',
        tabs: [tab0],
        session,
      }).closedTabId,
    ).toBe('tab_blank_02');

    expect(OwnerNavigateRequestSchema.parse({ action: 'back' }).action).toBe('back');
    expect(OwnerNavigateRequestSchema.parse({ action: 'forward' }).action).toBe('forward');
    expect(OwnerNavigateRequestSchema.parse({ action: 'reload' }).action).toBe('reload');
    expect(
      OwnerNavigateRequestSchema.parse({ action: 'goto', url: 'https://example.com/' }).url,
    ).toBe('https://example.com/');
    expect(OwnerNavigateRequestSchema.safeParse({ action: 'goto' }).success).toBe(false);
    expect(
      OwnerNavigateRequestSchema.safeParse({ action: 'goto', url: 'data:text/html,hi' }).success,
    ).toBe(false);
    expect(OwnerNavigateResponseSchema.parse({ session }).session.activeTabId).toBe('tab_main_01');

    // WS client tab messages
    const wsNew = WsClientTabNewSchema.parse({
      type: 'tab.new',
      sessionId: 'sess_1',
      leaseId: 'lease_1',
      controlEpoch: 3,
      url: 'https://example.com/',
      activate: true,
    });
    expect(OwnerWsClientMessageSchema.parse(wsNew).type).toBe('tab.new');
    expect(
      OwnerWsClientMessageSchema.parse({
        type: 'tab.new',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 3,
      }).type,
    ).toBe('tab.new');
    expect(
      WsClientTabSwitchSchema.parse({
        type: 'tab.switch',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 3,
        tabId: 'tab_main_01',
      }).tabId,
    ).toBe('tab_main_01');
    expect(
      OwnerWsClientMessageSchema.parse({
        type: 'tab.close',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 3,
        tabId: 'tab_blank_02',
      }).type,
    ).toBe('tab.close');
    expect(
      WsClientTabCloseSchema.safeParse({
        type: 'tab.close',
        sessionId: 'sess_1',
        leaseId: 'lease_1',
        controlEpoch: 3,
        tabId: 'bad_id',
      }).success,
    ).toBe(false);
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
    expect(KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES.size).toBe(23);
    expect(KNOWN_OWNER_WS_SERVER_MESSAGE_TYPES.has('agent.pointer')).toBe(true);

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

  it('validates agent.pointer (pointer.v1) schemas, strips sensitive extra fields, and normalizes/clamps coordinates', () => {
    expect(AgentPointerActionSchema.options).toEqual([
      'move',
      'click',
      'dblclick',
      'hover',
      'fill',
      'fill_secret',
      'type',
      'select',
      'scroll',
    ]);

    expect(AgentPointerBoxSchema.safeParse({ x: 0, y: 0, width: 10, height: 10 }).success).toBe(true);
    expect(AgentPointerBoxSchema.safeParse({ x: -1, y: 0, width: 10, height: 10 }).success).toBe(false);
    expect(AgentPointerBoxSchema.safeParse({ x: 0, y: 0, width: 0, height: 10 }).success).toBe(false);

    // Extra sensitive fields (text, value, secretRef, label) MUST be stripped cleanly
    const parsedMsg = parseOwnerWsServerMessage({
      type: 'agent.pointer',
      sessionId: 'sess_1',
      tabId: 'tab_01',
      x: 320,
      y: 200,
      viewportWidth: 1280,
      viewportHeight: 720,
      action: 'fill_secret',
      box: { x: 220, y: 184, width: 200, height: 32 },
      ts: 1734480000000,
      text: 'should-be-stripped',
      value: 'super-secret-value',
      secretRef: 'kpref_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      label: 'Password Field',
    });
    expect(parsedMsg.known).toBe(true);
    if (parsedMsg.known) {
      expect(parsedMsg.message.type).toBe('agent.pointer');
      expect(Object.keys(parsedMsg.message).sort()).toEqual([
        'action',
        'box',
        'sessionId',
        'tabId',
        'ts',
        'type',
        'viewportHeight',
        'viewportWidth',
        'x',
        'y',
      ]);
    }

    // Rejects out-of-bounds coordinates, non-finite values, and overflowing boxes
    expect(
      WsServerAgentPointerSchema.safeParse({
        type: 'agent.pointer',
        sessionId: 'sess_1',
        tabId: 'tab_01',
        x: 1300,
        y: 100,
        viewportWidth: 1280,
        viewportHeight: 720,
        action: 'click',
        ts: 1000,
      }).success,
    ).toBe(false);
    expect(
      AgentPointerPayloadSchema.safeParse({
        sessionId: 'sess_1',
        tabId: 'tab_01',
        x: Number.NaN,
        y: 100,
        viewportWidth: 1280,
        viewportHeight: 720,
        action: 'click',
        ts: 1000,
      }).success,
    ).toBe(false);
    expect(
      OwnerWsServerMessageSchema.safeParse({
        type: 'agent.pointer',
        sessionId: 'sess_1',
        tabId: 'tab_01',
        x: 100,
        y: 100,
        viewportWidth: 1280,
        viewportHeight: 720,
        action: 'click',
        box: { x: 1200, y: 100, width: 100, height: 20 },
        ts: 1000,
      }).success,
    ).toBe(false);

    // normalizeAgentPointer clamps coordinates, clips boxes, handles .xx5 edge rounding without overshoot
    const edgeClipped = normalizeAgentPointer({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'click',
      x: 1400,
      y: -25,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 0.005, y: -10, width: 1279.995, height: 50 },
      ts: 1734480000123,
    });
    expect(edgeClipped).toEqual({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'click',
      x: 1280,
      y: 0,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 0.01, y: 0, width: 1279.99, height: 40 },
      ts: 1734480000123,
    });

    // Completely offscreen box is omitted while coordinates clamp cleanly
    const offscreen = normalizeAgentPointer({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'scroll',
      x: 2000,
      y: 900,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 1400, y: 800, width: 100, height: 40 },
      ts: 1734480000124,
    });
    expect(offscreen).toEqual({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'scroll',
      x: 1280,
      y: 720,
      viewportWidth: 1280,
      viewportHeight: 720,
      ts: 1734480000124,
    });

    // Sub-0.005px box rounds to 0 width and is omitted cleanly
    const tinyBox = normalizeAgentPointer({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'move',
      x: 10,
      y: 20,
      viewportWidth: 1280,
      viewportHeight: 720,
      box: { x: 10, y: 20, width: 0.001, height: 10 },
      ts: 1734480000125,
    });
    expect(tinyBox?.box).toBeUndefined();

    // Fractional >2-decimal viewport never overshoots box bounds after rounding
    const fractionalVp = normalizeAgentPointer({
      sessionId: 'sess_1',
      tabId: 'tab_01',
      action: 'click',
      x: 640,
      y: 360,
      viewportWidth: 1280.006,
      viewportHeight: 720.006,
      box: { x: 0.01, y: 0.01, width: 1280, height: 720 },
      ts: 1734480000126,
    });
    expect(fractionalVp).not.toBeNull();
    expect(fractionalVp?.box).toEqual({ x: 0.01, y: 0.01, width: 1279.99, height: 719.99 });

    // Non-finite or non-positive viewport returns null
    expect(
      normalizeAgentPointer({
        sessionId: 'sess_1',
        tabId: 'tab_01',
        action: 'click',
        x: 10,
        y: 10,
        viewportWidth: 0,
        viewportHeight: 720,
        ts: 1000,
      }),
    ).toBeNull();
    expect(
      normalizeAgentPointer({
        sessionId: 'sess_1',
        tabId: 'tab_01',
        action: 'click',
        x: Number.POSITIVE_INFINITY,
        y: 10,
        viewportWidth: 1280,
        viewportHeight: 720,
        ts: 1000,
      }),
    ).toBeNull();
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
