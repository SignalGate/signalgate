import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AudioDetector } from '../../src/detectors/audio';
import { createMockAudioContext } from '../helpers/mocks';

describe('AudioDetector', () => {
  const detector = new AudioDetector();
  let mocks: ReturnType<typeof createMockAudioContext>;

  beforeEach(() => {
    mocks = createMockAudioContext();

    (window as any).OfflineAudioContext = vi.fn(() => mocks.offlineCtx);
    (window as any).AudioContext = vi.fn(() => mocks.onlineCtx);
  });

  afterEach(() => {
    delete (window as any).OfflineAudioContext;
    delete (window as any).webkitOfflineAudioContext;
    delete (window as any).AudioContext;
    delete (window as any).webkitAudioContext;
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns audio data when supported', async () => {
    const result = await detector.collect();

    expect(result.audio_supported).toBe(true);
    expect(typeof result.oscillator_sum).toBe('number');
    expect(result.oscillator_sum).toBeGreaterThan(0);
    expect(typeof result.compressor_sum).toBe('number');
    expect(result.gain_value).toBe(0.8);
    expect(typeof result.frequency_data_hash).toBe('string');
    expect(typeof result.time_domain_hash).toBe('string');
    expect(result.frequency_bin_count).toBe(1024);
    expect(typeof result.audio_fingerprint_hash).toBe('string');
  });

  it('computes frequency and time domain stats', async () => {
    const result = await detector.collect();

    expect(result.frequency_data_sum).toBeGreaterThan(0);
    expect(result.frequency_data_max).toBeGreaterThanOrEqual(0);
    expect(result.frequency_data_min).toBeGreaterThanOrEqual(0);
    expect(typeof result.frequency_data_avg).toBe('number');
    expect(typeof result.frequency_data_std_dev).toBe('number');

    expect(result.time_domain_sum).toBeGreaterThan(0);
    expect(typeof result.time_domain_avg).toBe('number');
  });

  it('computes distribution quartiles', async () => {
    const result = await detector.collect();

    expect(result.frequency_value_distribution).not.toBeNull();
    const dist = result.frequency_value_distribution!;
    expect(dist.q1_0_63 + dist.q2_64_127 + dist.q3_128_191 + dist.q4_192_255).toBe(1024);

    expect(result.time_domain_value_distribution).not.toBeNull();
  });

  it('detects non-trapped audio (varied data)', async () => {
    const result = await detector.collect();

    expect(result.all_zeros).toBe(false);
    expect(result.is_trapped).toBe(false);
    expect(result.unique_frequency_values).toBeGreaterThan(2);
  });

  it('collects audio context properties', async () => {
    const result = await detector.collect();

    expect(result.audio_context_properties).not.toBeNull();
    expect(result.audio_context_properties!.sample_rate).toBe(44100);
    expect(result.audio_context_properties!.channel_count).toBe(2);
    expect(result.audio_context_properties!.max_channel_count).toBe(8);
  });

  it('returns unsupported when OfflineAudioContext is missing', async () => {
    delete (window as any).OfflineAudioContext;
    delete (window as any).webkitOfflineAudioContext;

    const result = await detector.collect();
    expect(result.audio_supported).toBe(false);
    expect(result.oscillator_sum).toBeNull();
    expect(result.audio_fingerprint_hash).toBeNull();
  });

  it('detects trap when all frequency data is zeros', async () => {
    // Override getByteFrequencyData to fill with zeros
    mocks.analyser.getByteFrequencyData = vi.fn((arr: Uint8Array) => {
      arr.fill(0);
    });
    mocks.analyser.getByteTimeDomainData = vi.fn((arr: Uint8Array) => {
      arr.fill(128);
    });

    const result = await detector.collect();
    expect(result.all_zeros).toBe(true);
    expect(result.is_trapped).toBe(true);
  });
});
