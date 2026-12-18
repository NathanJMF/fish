export {
  DEFAULT_MASK_MARGIN_CSS_PX,
  FISH_MASKED_ATTRIBUTE,
  FISH_MASKED_ATTRIBUTE_VALUE,
  MIN_SCRUB_SECRET_BYTES,
  REDACTED_PLACEHOLDER,
  SecretRedactor,
  SessionRedactorGuard,
  TaintedSessionError,
  maskPngRedactionRects,
  type ExtendedGuardedAction,
  type OopifRedactionSession,
  type PngRedactionOptions,
  type TaintedNodeRecord,
  type TaintedSessionErrorCode,
} from './redactor.js';

export {
  KeeperConsumerClient,
  KeeperConsumerError,
  createSecretRedeemerFromTransport,
  resolveDefaultBrokerPipePath,
  resolveDefaultConsumerPipePath,
  scrubKeeperStatusMessage,
  type KeeperConsumerClientOptions,
  type KeeperConsumerErrorCode,
  type PipePathResolveOptions,
  type RedeemedSecret,
  type SecretRedeemer,
} from './consumer-client.js';

export {
  DEFAULT_AUTO_PAIR_CONSUMER_ID,
  DEFAULT_AUTO_PAIR_TIMEOUT_MS,
  KEEPER_CONSUMER_ID_ENV_VAR,
  resolveDefaultKeeperConsumerId,
  tryAutoPairWithKeeper,
  type KeeperAutoPairFailure,
  type KeeperAutoPairOptions,
  type KeeperAutoPairResult,
  type KeeperAutoPairSuccess,
} from './auto-pair.js';

export {
  SecretInjectionError,
  ZeroLeakSecretInjector,
  buildMaskCss,
  resolveAuthoritativeFrameFromCdp,
  type AuthoritativeFrameInfo,
  type FillSecretParams,
  type FillSecretResult,
  type FillSecretTarget,
  type ScreencastPauseController,
  type SecretInjectionErrorCode,
  type SessionOriginProvider,
  type SubmitTarget,
} from './injector.js';
