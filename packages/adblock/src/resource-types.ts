import type { RequestType } from '@ghostery/adblocker';

/**
 * All 13 Electron `session.webRequest` `details.resourceType` values.
 */
export type ElectronResourceType =
  | 'mainFrame'
  | 'subFrame'
  | 'xhr'
  | 'webSocket'
  | 'stylesheet'
  | 'script'
  | 'image'
  | 'font'
  | 'object'
  | 'ping'
  | 'cspReport'
  | 'media'
  | 'other';

/**
 * Normalized `@ghostery/adblocker` request types corresponding to Electron's 13 resource types.
 */
export type AdblockRequestType = Extract<
  RequestType,
  | 'main_frame'
  | 'sub_frame'
  | 'xmlhttprequest'
  | 'websocket'
  | 'stylesheet'
  | 'script'
  | 'image'
  | 'font'
  | 'object'
  | 'ping'
  | 'csp_report'
  | 'media'
  | 'other'
>;

/**
 * Explicit mapping of ALL 13 Electron `webRequest` resource types to `@ghostery/adblocker`
 * `RequestType` values.
 */
export const ELECTRON_TO_ADBLOCK_RESOURCE_TYPE: Readonly<
  Record<ElectronResourceType, AdblockRequestType>
> = Object.freeze({
  mainFrame: 'main_frame',
  subFrame: 'sub_frame',
  xhr: 'xmlhttprequest',
  webSocket: 'websocket',
  stylesheet: 'stylesheet',
  script: 'script',
  image: 'image',
  font: 'font',
  object: 'object',
  ping: 'ping',
  cspReport: 'csp_report',
  media: 'media',
  other: 'other',
});

/**
 * Maps an Electron `webRequest` resource type string to the corresponding `@ghostery/adblocker`
 * `RequestType`. Unknown or unrecognized resource types default safely to `'other'`.
 */
export function mapElectronResourceType(resourceType: string): AdblockRequestType {
  if (Object.prototype.hasOwnProperty.call(ELECTRON_TO_ADBLOCK_RESOURCE_TYPE, resourceType)) {
    return ELECTRON_TO_ADBLOCK_RESOURCE_TYPE[resourceType as ElectronResourceType];
  }
  return 'other';
}

/**
 * Evaluates independently whether an Electron `webRequest` `resourceType` is a top-level
 * document navigation (`mainFrame`).
 */
export function isMainFrameResourceType(resourceType: string): boolean {
  return resourceType === 'mainFrame';
}
