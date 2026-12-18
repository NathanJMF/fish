import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AdblockStatsSchema,
  AgentPointerPayloadSchema,
  BinaryFrameError,
  FishNodeConfigSchema,
  OWNER_PROTOCOL_MAJOR,
  OWNER_PROTOCOL_MINOR,
  OwnerNavigateRequestSchema,
  OwnerNavigateResponseSchema,
  OwnerTabActivateResponseSchema,
  OwnerTabCloseResponseSchema,
  OwnerTabCreateRequestSchema,
  OwnerTabCreateResponseSchema,
  OwnerTabListResponseSchema,
  OwnerWsClientMessageSchema,
  OwnerWsServerMessageSchema,
  PROTOCOL_VERSION,
  RemoteInputEventSchema,
  SessionSummarySchema,
  WsServerAgentPointerSchema,
  decodeBinaryFrame,
  encodeBinaryFrame,
  isValidCidr,
  parseOwnerWsServerMessage,
} from '../index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, '../../contract-vectors/v1.json');
const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

function fromHex(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

describe('@fish/protocol — canonical contract-vectors/v1.json', () => {
  it('matches protocol version metadata', () => {
    expect(vectors.protocolVersion).toBe(PROTOCOL_VERSION);
    expect(vectors.ownerProtocolMajor).toBe(OWNER_PROTOCOL_MAJOR);
    expect(vectors.ownerProtocolMinor).toBe(OWNER_PROTOCOL_MINOR);
  });

  it('validates all valid and invalid binary frame vectors bit-for-bit', () => {
    for (const vec of vectors.binaryFrames.valid) {
      const raw = fromHex(vec.hex);
      const ab = new ArrayBuffer(raw.byteLength);
      new Uint8Array(ab).set(raw);
      const decoded = decodeBinaryFrame(ab);

      expect(decoded.version, vec.name).toBe(vec.expected.version);
      expect(decoded.flags, vec.name).toBe(vec.expected.flags);
      expect(decoded.seq, vec.name).toBe(vec.expected.seq);
      expect(decoded.timestampMs, vec.name).toBe(vec.expected.timestampMs);
      expect(decoded.viewportWidth, vec.name).toBe(vec.expected.viewportWidth);
      expect(decoded.viewportHeight, vec.name).toBe(vec.expected.viewportHeight);
      expect(decoded.sessionId, vec.name).toBe(vec.expected.sessionId);
      expect(decoded.immediateCapture, vec.name).toBe(vec.expected.immediateCapture);
      expect(decoded.takeoverTier, vec.name).toBe(vec.expected.takeoverTier);
      expect(Buffer.from(decoded.jpegBytes).toString('hex'), vec.name).toBe(vec.expected.payloadHex);
      expect(decoded.jpegBytes.buffer, `${vec.name} zero-copy`).toBe(ab);

      const reencoded = encodeBinaryFrame({
        sessionId: vec.expected.sessionId,
        seq: vec.expected.seq,
        timestampMs: vec.expected.timestampMs,
        viewportWidth: vec.expected.viewportWidth,
        viewportHeight: vec.expected.viewportHeight,
        flags: vec.expected.flags,
        payload: fromHex(vec.expected.payloadHex),
      });
      expect(Buffer.from(reencoded).toString('hex'), `${vec.name} roundtrip`).toBe(vec.hex);
    }

    for (const vec of vectors.binaryFrames.invalid) {
      const raw = fromHex(vec.hex);
      try {
        decodeBinaryFrame(raw);
        expect.unreachable(`expected invalid binary frame "${vec.name}" to throw`);
      } catch (err) {
        expect(err, vec.name).toBeInstanceOf(BinaryFrameError);
        expect((err as BinaryFrameError).code, vec.name).toBe(vec.expectedErrorCode);
      }
    }
  });

  it('validates SessionSummary, RemoteInputEvent, AdblockStats, FishNodeConfig, and CIDR vectors', () => {
    for (const s of vectors.sessionSummaries.valid) {
      expect(SessionSummarySchema.safeParse(s).success).toBe(true);
    }
    const compatSummary = SessionSummarySchema.parse(vectors.sessionSummaries.forwardCompatExtraFields);
    expect('futureMinorFieldV1_2' in compatSummary).toBe(false);
    for (const s of vectors.sessionSummaries.invalid) {
      expect(SessionSummarySchema.safeParse(s).success).toBe(false);
    }

    for (const ev of vectors.remoteInputEvents.valid) {
      expect(RemoteInputEventSchema.safeParse(ev).success).toBe(true);
    }
    for (const ev of vectors.remoteInputEvents.invalid) {
      expect(RemoteInputEventSchema.safeParse(ev).success).toBe(false);
    }

    for (const st of vectors.adblockStats.valid) {
      expect(AdblockStatsSchema.safeParse(st).success).toBe(true);
    }
    for (const st of vectors.adblockStats.invalid) {
      expect(AdblockStatsSchema.safeParse(st).success).toBe(false);
    }

    for (const cfg of vectors.fishNodeConfigs.valid) {
      expect(FishNodeConfigSchema.safeParse(cfg).success).toBe(true);
    }
    for (const cfg of vectors.fishNodeConfigs.invalid) {
      expect(FishNodeConfigSchema.safeParse(cfg).success).toBe(false);
    }

    for (const cidr of vectors.cidrParsing.valid) {
      expect(isValidCidr(cidr), `expected valid CIDR: ${cidr}`).toBe(true);
    }
    for (const cidr of vectors.cidrParsing.invalid) {
      expect(isValidCidr(cidr), `expected invalid CIDR: ${cidr}`).toBe(false);
    }
  });

  it('validates all WS client and server message vectors (including forward-compat unknown types)', () => {
    for (const msg of vectors.wsClientMessages.valid) {
      expect(OwnerWsClientMessageSchema.safeParse(msg).success, msg.type).toBe(true);
    }
    for (const msg of vectors.wsClientMessages.invalid) {
      expect(OwnerWsClientMessageSchema.safeParse(msg).success, msg.type).toBe(false);
    }

    for (const msg of vectors.wsServerMessages.valid) {
      const parsed = parseOwnerWsServerMessage(msg);
      expect(parsed.known, msg.type).toBe(true);
    }

    const unknown = parseOwnerWsServerMessage(vectors.wsServerMessages.forwardCompatUnknownType);
    expect(unknown.known).toBe(false);
    if (!unknown.known) {
      expect(unknown.type).toBe('future.telemetry.v1_2');
    }

    const extraFields = parseOwnerWsServerMessage(vectors.wsServerMessages.forwardCompatExtraFields);
    expect(extraFields.known).toBe(true);
    if (extraFields.known) {
      expect('futureHotspotX' in extraFields.message).toBe(false);
    }
  });

  it('validates v1.1 Owner HTTP tab & navigate payload vectors', () => {
    const p = vectors.ownerTabPayloads;

    for (const v of p.tabListResponses.valid) {
      expect(OwnerTabListResponseSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.tabListResponses.invalid) {
      expect(OwnerTabListResponseSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.tabCreateRequests.valid) {
      expect(OwnerTabCreateRequestSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.tabCreateRequests.invalid) {
      expect(OwnerTabCreateRequestSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.tabCreateResponses.valid) {
      expect(OwnerTabCreateResponseSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.tabCreateResponses.invalid) {
      expect(OwnerTabCreateResponseSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.tabActivateResponses.valid) {
      expect(OwnerTabActivateResponseSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.tabActivateResponses.invalid) {
      expect(OwnerTabActivateResponseSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.tabCloseResponses.valid) {
      expect(OwnerTabCloseResponseSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.tabCloseResponses.invalid) {
      expect(OwnerTabCloseResponseSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.navigateRequests.valid) {
      expect(OwnerNavigateRequestSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.navigateRequests.invalid) {
      expect(OwnerNavigateRequestSchema.safeParse(v).success).toBe(false);
    }

    for (const v of p.navigateResponses.valid) {
      expect(OwnerNavigateResponseSchema.safeParse(v).success).toBe(true);
    }
    for (const v of p.navigateResponses.invalid) {
      expect(OwnerNavigateResponseSchema.safeParse(v).success).toBe(false);
    }
  });

  it('validates v1.2 agent.pointer telemetry vectors (pointer.v1)', () => {
    for (const v of vectors.agentPointerEvents.valid) {
      expect(WsServerAgentPointerSchema.safeParse(v).success, v.action).toBe(true);
      expect(OwnerWsServerMessageSchema.safeParse(v).success, v.action).toBe(true);
      expect(AgentPointerPayloadSchema.safeParse(v).success, v.action).toBe(true);
      const parsed = parseOwnerWsServerMessage(v);
      expect(parsed.known, v.action).toBe(true);
    }
    for (const v of vectors.agentPointerEvents.invalid) {
      expect(WsServerAgentPointerSchema.safeParse(v).success).toBe(false);
      expect(OwnerWsServerMessageSchema.safeParse(v).success).toBe(false);
    }
  });
});
