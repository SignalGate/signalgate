import { describe, it, expect, vi, afterEach } from 'vitest';
import { UserAgentDetector, HighEntropyUADetector } from '../../src/detectors/user-agent';

describe('UserAgentDetector', () => {
  const detector = new UserAgentDetector();

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns user agent string and hash', () => {
    const result = detector.collect();

    expect(result.user_agent_string).not.toBeNull();
    expect(typeof result.user_agent_string).toBe('string');
    expect(result.user_agent_hash).not.toBeNull();
    expect(result.user_agent_hash).toMatch(/^[0-9a-f]{32}$/);
  });

  it('returns navigator properties', () => {
    const result = detector.collect();

    expect(result.app_name).not.toBeNull();
    expect(result.product).not.toBeNull();
  });

  it('returns null for ua_data when userAgentData is unavailable', () => {
    const result = detector.collect();
    // jsdom does not have userAgentData
    expect(result.ua_data_brands).toBeNull();
    expect(result.ua_data_mobile).toBeNull();
    expect(result.ua_data_platform).toBeNull();
  });
});

describe('HighEntropyUADetector', () => {
  const detector = new HighEntropyUADetector();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns null when getHighEntropyValues is unavailable', async () => {
    const result = await detector.collect();
    expect(result).toBeNull();
  });

  it('returns data when getHighEntropyValues is available', async () => {
    const mockData = {
      architecture: 'arm',
      bitness: '64',
      model: '',
      platformVersion: '14.5.0',
      fullVersionList: [
        { brand: 'Chromium', version: '124.0' },
        { brand: 'Google Chrome', version: '124.0' },
      ],
      wow64: false,
    };

    Object.defineProperty(navigator, 'userAgentData', {
      value: {
        getHighEntropyValues: vi.fn(() => Promise.resolve(mockData)),
      },
      configurable: true,
    });

    const result = await detector.collect();
    expect(result).not.toBeNull();
    expect(result!.architecture).toBe('arm');
    expect(result!.bitness).toBe('64');
    expect(result!.platform_version).toBe('14.5.0');
    expect(result!.full_version_list).toEqual(['Chromium/124.0', 'Google Chrome/124.0']);
    expect(result!.wow64).toBe(false);

    // Cleanup
    Object.defineProperty(navigator, 'userAgentData', { value: undefined, configurable: true });
  });
});
