// The package's public names: createCollector and its error are the entry
// points; the detectors, the mapper and the field types are readable too.
// The list is exact, and no export is a default key, host or config.

import { describe, it, expect } from 'vitest';
import * as pkg from '../src/index';

const EXPORTS = [
  'AudioDetector',
  'BatteryDetector',
  'CACHE_KEY',
  'CanvasDetector',
  'CollectorConfigError',
  'ConnectionDetector',
  'DETECTOR_DEADLINE_MS',
  'DETECTOR_NAMES',
  'FIELD_RANGES',
  'FIELD_TYPES',
  'FontsDetector',
  'GPUDetector',
  'HighEntropyUADetector',
  'NavigatorDetector',
  'ScreenDetector',
  'SignalGateOSSError',
  'StorageDetector',
  'TimezoneDetector',
  'UserAgentDetector',
  'WEBRTC_DEADLINE_MS',
  'WebRTCDetector',
  'createCollector',
  'generateNonce',
  'getAllDetectors',
  'parseCollectorConfig',
  'toEventPayload',
];

describe('the public API', () => {
  const ns = pkg as Record<string, unknown>;

  it('exports exactly these names', () => {
    expect(Object.keys(ns).sort()).toEqual(EXPORTS);
  });

  it('exports createCollector and the error types', () => {
    expect(typeof ns.createCollector).toBe('function');
    expect(typeof ns.SignalGateOSSError).toBe('function');
    expect(typeof ns.CollectorConfigError).toBe('function');
    expect(typeof ns.parseCollectorConfig).toBe('function');
    expect(new (ns.CollectorConfigError as new (r: string) => Error)('x')).toBeInstanceOf(TypeError);
  });

  it('exports the cache key, the deadlines and the readable parts', () => {
    expect(ns.CACHE_KEY).toBe('sgoss:v1:fp');
    expect(ns.DETECTOR_DEADLINE_MS).toBe(1000);
    expect(ns.WEBRTC_DEADLINE_MS).toBeGreaterThan(5000);
    expect(Object.keys(ns.FIELD_TYPES as object).length).toBe(55);
    expect(Object.keys(ns.FIELD_RANGES as object).length).toBe(28);
    expect((ns.DETECTOR_NAMES as string[]).length).toBe(13);
    expect(typeof ns.toEventPayload).toBe('function');
    expect(typeof ns.getAllDetectors).toBe('function');
  });

  it('has no default config, key or server address', () => {
    for (const value of Object.values(ns)) {
      if (typeof value === 'string') expect(value).not.toMatch(/^(sgc1_|https?:)/);
    }
  });
});
