import { describe, it, expect, vi, afterEach } from 'vitest';
import { TimezoneDetector } from '../../src/detectors/timezone';

describe('TimezoneDetector', () => {
  const detector = new TimezoneDetector();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns timezone data with correct types', () => {
    const result = detector.collect();

    expect(typeof result.timezone).toBe('string');
    expect(typeof result.timezone_offset).toBe('number');
    expect(typeof result.timezone_offset_jan).toBe('number');
    expect(typeof result.timezone_offset_jun).toBe('number');
    expect(typeof result.dst_supported).toBe('boolean');
    expect(typeof result.locale_date_string).toBe('string');
    expect(typeof result.timezone_hash).toBe('string');
    expect(result.timezone_hash).toMatch(/^[0-9a-f]{32}$/);
  });

  it('detects DST support based on Jan vs Jun offsets', () => {
    const result = detector.collect();

    if (result.timezone_offset_jan !== result.timezone_offset_jun) {
      expect(result.dst_supported).toBe(true);
    } else {
      expect(result.dst_supported).toBe(false);
    }
  });

  it('formats locale date string consistently', () => {
    const result = detector.collect();
    // The locale_date_string is based on a fixed date: Jan 15 2000 13:30:00
    expect(result.locale_date_string).not.toBeNull();
    expect(result.locale_date_string!.length).toBeGreaterThan(0);
  });
});
