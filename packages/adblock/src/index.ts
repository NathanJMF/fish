export {
  ELECTRON_TO_ADBLOCK_RESOURCE_TYPE,
  isMainFrameResourceType,
  mapElectronResourceType,
  type AdblockRequestType,
  type ElectronResourceType,
} from './resource-types.js';

export {
  extractHostname,
  extractScheme,
  matchesAnyDomainRule,
  matchesDomainRule,
  normalizeHostname,
} from './domains.js';

export {
  ADBLOCK_ENGINE_PARSE_CONFIG,
  AD_CANARY_URLS,
  FALLBACK_AD_RULES,
  FALLBACK_MALWARE_RULES,
  MALWARE_CANARY_DOMAIN,
  MALWARE_CANARY_RULE,
  MALWARE_CANARY_URL,
  MAX_LIST_DOWNLOAD_BYTES,
  MAX_MALWARE_RULES,
  PINNED_ADBLOCK_SOURCES,
  SAFE_CANARY_URLS,
  getEngineNetworkRuleCount,
  isPinnedSourceUrl,
  normalizeListToAbp,
  verifyEngineCanaries,
  type AdblockListFormat,
  type CanaryVerificationResult,
  type PinnedAdblockSource,
} from './sources.js';

export {
  ensureSecureDirectory,
  readFileSecureIfValid,
  writeFileAtomicSecure,
  type SecureReadResult,
} from './file-security.js';

export {
  ADS_SNAPSHOT_FILENAME,
  FishAdblockEngine,
  MALWARE_SNAPSHOT_FILENAME,
  getDefaultAdblockCacheDir,
  resolveBundledAssetsDir,
  type AdblockDecision,
  type AdblockDecisionReason,
  type AdblockEvaluateRequestInput,
  type EngineSwapPayload,
  type FishAdblockEngineOptions,
} from './engine.js';

export {
  AdblockRefresher,
  resolveRefreshWorkerUrl,
  type AdblockRefreshResult,
  type AdblockRefresherOptions,
  type InlineRefreshInput,
  type ResolveRefreshWorkerUrlOptions,
} from './refresher.js';

export type {
  InlineListInput,
  RefreshWorkerInput,
  RefreshWorkerOutput,
} from './refresh-worker.js';
