// Public surface of the browser collector.
//
//   import { createCollector } from '@signalgate/oss-browser'
//   const sg = createCollector({ config: 'sgc1_…' })  // throws only on a malformed option
//   const envelope = await sg.collect()                 // "sgo1.…"
//
// The IIFE build exposes the same names on the global SignalGateOSS
// (window.SignalGateOSS.createCollector). The detectors, the mapping from
// detector output to field-table names and the nonce generator are exported
// too, for tests and for reading what the collector sends.
export { createCollector, CACHE_KEY, DETECTOR_DEADLINE_MS, WEBRTC_DEADLINE_MS } from './collector';
export type { Collector, CollectorOptions } from './collector';
export { SignalGateOSSError } from './errors';
export type { SignalGateOSSErrorCode } from './errors';
export { CollectorConfigError, parseCollectorConfig } from './collector-config';
export type { CollectorConfig } from './collector-config';
export { FIELD_TYPES, FIELD_RANGES } from './fields';
export type { FieldType, FieldRange } from './fields';
export {
  getAllDetectors,
  DETECTOR_NAMES,
  GPUDetector,
  CanvasDetector,
  TimezoneDetector,
  FontsDetector,
  UserAgentDetector,
  HighEntropyUADetector,
  AudioDetector,
  WebRTCDetector,
  NavigatorDetector,
  ScreenDetector,
  ConnectionDetector,
  BatteryDetector,
  StorageDetector,
} from './detectors';
export type { DetectorOptions } from './detectors';
export { toEventPayload } from './event-mapper';
export type { FlatEventPayload } from './event-mapper';
export { generateNonce } from './crypto/nonce';
export type {
  FingerprintData,
  Detector,
  GPUData,
  CanvasData,
  TimezoneData,
  FontsData,
  UserAgentData,
  HighEntropyUAData,
  AudioData,
  WebRTCData,
  ConnectionData,
  BatteryData,
  StorageData,
  NavigatorData,
  ScreenData,
} from './types';
