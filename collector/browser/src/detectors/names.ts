// Surface names of the detectors. MUST stay in the same order as
// getAllDetectors() in src/detectors/index.ts: DETECTOR_NAMES[i] is the key
// under which the output of the detector at position i is collected (the
// FingerprintData field names), and tests/detector-names-order.test.ts guards
// that coupling.
//
// The detectors carry no `name` field of their own; the names live here.
// Keeping them in a separate file allows tests that mock '../src/detectors'
// (which exports getAllDetectors) to remain unaffected — they mock the detectors
// module but this file is imported independently.
export const DETECTOR_NAMES: string[] = [
  'canvas',
  'gpu',
  'timezone',
  'fonts',
  'user_agent',
  'user_agent_high_entropy',
  'audio',
  'webrtc',
  'navigator',
  'screen',
  'connection',
  'battery',
  'storage',
];
