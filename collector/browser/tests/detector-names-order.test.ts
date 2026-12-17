import { describe, it, expect } from 'vitest';
import { getAllDetectors } from '../src/detectors';
import { DETECTOR_NAMES } from '../src/detectors/names';

// Positional contract drift guard.
//
// DETECTOR_NAMES[i] is the surface name for the detector at position i in
// getAllDetectors(). The detectors carry no per-detector `name` field, so these
// names are what key the collected detector output. A silent drift — reordering
// getAllDetectors() without updating names.ts (or vice versa) — would route a
// detector's output under the wrong key, toEventPayload would drop it, and the
// backend would silently lose that signal. This guard makes that drift loud.
//
// Source of truth: the detector CLASS at each position. Class names are intact
// in the source and test builds, so the expected surface for each class is a
// stable anchor the positional table must agree with.
const SURFACE_BY_CLASS: Record<string, string> = {
  CanvasDetector: 'canvas',
  GPUDetector: 'gpu',
  TimezoneDetector: 'timezone',
  FontsDetector: 'fonts',
  UserAgentDetector: 'user_agent',
  HighEntropyUADetector: 'user_agent_high_entropy',
  AudioDetector: 'audio',
  WebRTCDetector: 'webrtc',
  NavigatorDetector: 'navigator',
  ScreenDetector: 'screen',
  ConnectionDetector: 'connection',
  BatteryDetector: 'battery',
  StorageDetector: 'storage',
};

describe('DETECTOR_NAMES positional contract (drift guard)', () => {
  it('has exactly one surface name per detector', () => {
    expect(DETECTOR_NAMES.length).toBe(getAllDetectors().length);
  });

  it('each DETECTOR_NAMES[i] matches the detector class at position i', () => {
    const detectors = getAllDetectors();
    detectors.forEach((d, i) => {
      const className = (d as { constructor: { name: string } }).constructor.name;
      const expected = SURFACE_BY_CLASS[className];
      expect(
        expected,
        `no expected surface mapping for detector class "${className}" — update SURFACE_BY_CLASS in this test`,
      ).toBeDefined();
      expect(DETECTOR_NAMES[i]).toBe(expected);
    });
  });
});
