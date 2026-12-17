import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  NavigatorDetector,
  ScreenDetector,
  ConnectionDetector,
  BatteryDetector,
  StorageDetector,
} from '../../src/detectors/navigator';

describe('NavigatorDetector', () => {
  const detector = new NavigatorDetector();

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns navigator properties with correct types', () => {
    const result = detector.collect();

    expect(typeof result.cookie_enabled).toBe('boolean');
    expect(typeof result.max_touch_points).toBe('number');
    expect(result.languages).not.toBeNull();
  });
});

describe('ScreenDetector', () => {
  const detector = new ScreenDetector();

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns screen dimensions', () => {
    const result = detector.collect();

    // jsdom sets default screen dimensions
    expect(result).toHaveProperty('screen_width');
    expect(result).toHaveProperty('screen_height');
    expect(result).toHaveProperty('color_depth');
    expect(result).toHaveProperty('pixel_depth');
  });
});

describe('ConnectionDetector', () => {
  const detector = new ConnectionDetector();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns null when connection API is unavailable', () => {
    const result = detector.collect();
    // jsdom does not have navigator.connection
    expect(result).toBeNull();
  });

  it('returns data when connection API is available', () => {
    Object.defineProperty(navigator, 'connection', {
      value: { effectiveType: '4g', downlink: 10, rtt: 50 },
      configurable: true,
    });

    const result = detector.collect();
    expect(result).not.toBeNull();
    expect(result!.effectiveType).toBe('4g');
    expect(result!.downlink).toBe(10);
    expect(result!.rtt).toBe(50);

    Object.defineProperty(navigator, 'connection', { value: undefined, configurable: true });
  });
});

describe('BatteryDetector', () => {
  const detector = new BatteryDetector();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns null when battery API is unavailable', async () => {
    const result = await detector.collect();
    expect(result).toBeNull();
  });

  it('returns data when battery API is available', async () => {
    Object.defineProperty(navigator, 'getBattery', {
      value: () => Promise.resolve({
        charging: true,
        chargingTime: Infinity,
        dischargingTime: Infinity,
        level: 0.87,
      }),
      configurable: true,
    });

    const result = await detector.collect();
    expect(result).not.toBeNull();
    expect(result!.charging).toBe(true);
    expect(result!.level).toBe(0.87);

    Object.defineProperty(navigator, 'getBattery', { value: undefined, configurable: true });
  });
});

describe('StorageDetector', () => {
  const detector = new StorageDetector();

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns storage support flags', () => {
    const result = detector.collect();

    expect(typeof result.localStorageSupported).toBe('boolean');
    expect(typeof result.sessionStorageSupported).toBe('boolean');
    expect(typeof result.indexedDBSupported).toBe('boolean');
  });

  it('detects available storage APIs in jsdom', () => {
    const result = detector.collect();
    // jsdom provides localStorage and sessionStorage
    expect(result.localStorageSupported).toBe(true);
    expect(result.sessionStorageSupported).toBe(true);
  });
});
