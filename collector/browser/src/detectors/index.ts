export { GPUDetector } from './gpu';
export { CanvasDetector } from './canvas';
export { TimezoneDetector } from './timezone';
export { FontsDetector } from './fonts';
export { UserAgentDetector, HighEntropyUADetector } from './user-agent';
export { AudioDetector } from './audio';
export { WebRTCDetector } from './webrtc';
export { NavigatorDetector, ScreenDetector, ConnectionDetector, BatteryDetector, StorageDetector } from './navigator';

// Re-export DETECTOR_NAMES from the dedicated names module.
// Keeping it in a separate file lets tests that mock './detectors' (for
// getAllDetectors) remain unaffected — names.ts is imported independently.
export { DETECTOR_NAMES } from './names';

import type { Detector } from '../types';
import { GPUDetector } from './gpu';
import { CanvasDetector } from './canvas';
import { TimezoneDetector } from './timezone';
import { FontsDetector } from './fonts';
import { UserAgentDetector, HighEntropyUADetector } from './user-agent';
import { AudioDetector } from './audio';
import { WebRTCDetector } from './webrtc';
import { NavigatorDetector, ScreenDetector, ConnectionDetector, BatteryDetector, StorageDetector } from './navigator';

/** Options of the built-in detectors. */
export interface DetectorOptions {
  /** STUN server URLs for the WebRTC detector; none by default. */
  stunServers?: readonly string[];
}

export function getAllDetectors(options: DetectorOptions = {}): Detector[] {
  return [
    new CanvasDetector(),
    new GPUDetector(),
    new TimezoneDetector(),
    new FontsDetector(),
    new UserAgentDetector(),
    new HighEntropyUADetector(),
    new AudioDetector(),
    new WebRTCDetector(options.stunServers ?? []),
    new NavigatorDetector(),
    new ScreenDetector(),
    new ConnectionDetector(),
    new BatteryDetector(),
    new StorageDetector(),
  ];
}
