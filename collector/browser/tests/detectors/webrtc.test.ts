import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { WebRTCDetector } from '../../src/detectors/webrtc';
import { createMockRTCPeerConnection } from '../helpers/mocks';

describe('WebRTCDetector', () => {
  const detector = new WebRTCDetector();

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    delete (window as any).RTCPeerConnection;
    delete (window as any).webkitRTCPeerConnection;
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns defaults when RTCPeerConnection is unavailable', async () => {
    const result = await detector.collect();

    expect(result.webrtc_supported).toBe(false);
    expect(result.webrtc_sdp_fingerprint).toBeNull();
    expect(result.webrtc_ice_candidates_raw).toEqual([]);
  });

  it('parses SDP fingerprint and ICE fields', async () => {
    const candidates = [
      'candidate:1 1 udp 2113937151 192.0.2.10 54321 typ host generation 0',
    ];
    const pc = createMockRTCPeerConnection(candidates);
    (window as any).RTCPeerConnection = vi.fn(() => pc);

    const promise = detector.collect();
    await vi.advanceTimersByTimeAsync(100);
    const result = await promise;

    expect(result.webrtc_supported).toBe(true);
    expect(result.webrtc_sdp_fingerprint).toBe('AB:CD:EF:12:34:56:78:90');
    expect(result.webrtc_sdp_fingerprint_algorithm).toBe('sha-256');
    expect(result.webrtc_ice_ufrag).toBe('testufrag');
    expect(result.webrtc_ice_pwd_length).toBe('testpassword1234567890'.length);
    expect(result.webrtc_dtls_role).toBe('actpass');
    expect(result.webrtc_rtcp_mux).toBe(true);
    expect(result.webrtc_bundle_policy).toBe('0');
  });

  it('parses host ICE candidates', async () => {
    const candidates = [
      'candidate:1 1 udp 2113937151 192.0.2.10 54321 typ host generation 0',
    ];
    const pc = createMockRTCPeerConnection(candidates);
    (window as any).RTCPeerConnection = vi.fn(() => pc);

    const promise = detector.collect();
    await vi.advanceTimersByTimeAsync(100);
    const result = await promise;

    expect(result.webrtc_local_ips).toContain('192.0.2.10');
    expect(result.webrtc_candidate_types).toContain('host');
    expect(result.webrtc_protocols).toContain('udp');
  });

  it('parses srflx candidates and extracts STUN IP', async () => {
    const candidates = [
      'candidate:2 1 udp 1677729535 203.0.113.55 12345 typ srflx raddr 192.0.2.10 rport 54321',
    ];
    const pc = createMockRTCPeerConnection(candidates);
    (window as any).RTCPeerConnection = vi.fn(() => pc);

    const promise = detector.collect();
    await vi.advanceTimersByTimeAsync(100);
    const result = await promise;

    expect(result.webrtc_stun_reflexive_ip).toBe('203.0.113.55');
    expect(result.webrtc_stun_reflexive_port).toBe(12345);
    expect(result.webrtc_candidate_types).toContain('srflx');
  });

  it('resolves on 5-second timeout', async () => {
    const pc = createMockRTCPeerConnection([]);
    // Override setLocalDescription to never emit candidates
    pc.setLocalDescription = vi.fn(() => Promise.resolve());
    (window as any).RTCPeerConnection = vi.fn(() => pc);

    const promise = detector.collect();
    await vi.advanceTimersByTimeAsync(5000);
    const result = await promise;

    expect(result.webrtc_supported).toBe(true);
    expect(result.webrtc_ice_candidates_raw).toEqual([]);
    expect(pc.close).toHaveBeenCalled();
  });

  it('generates fingerprint hash', async () => {
    const candidates = [
      'candidate:1 1 udp 2113937151 192.0.2.10 54321 typ host generation 0',
    ];
    const pc = createMockRTCPeerConnection(candidates);
    (window as any).RTCPeerConnection = vi.fn(() => pc);

    const promise = detector.collect();
    await vi.advanceTimersByTimeAsync(100);
    const result = await promise;

    expect(result.webrtc_fingerprint_hash).not.toBeNull();
    expect(result.webrtc_fingerprint_hash).toMatch(/^[0-9a-f]{32}$/);
  });

  it('contacts no STUN server by default', async () => {
    const pc = createMockRTCPeerConnection([]);
    const RTC = vi.fn(() => pc);
    (window as any).RTCPeerConnection = RTC;

    const promise = new WebRTCDetector().collect();
    await vi.advanceTimersByTimeAsync(100);
    await promise;

    expect(RTC).toHaveBeenCalledTimes(1);
    expect(RTC).toHaveBeenCalledWith({ iceServers: [] });
  });

  it('uses the STUN servers it is given, one ICE server each', async () => {
    const pc = createMockRTCPeerConnection([]);
    const RTC = vi.fn(() => pc);
    (window as any).RTCPeerConnection = RTC;

    const promise = new WebRTCDetector(['stun:stun.example.org:3478', 'stuns:stun.example.net:5349']).collect();
    await vi.advanceTimersByTimeAsync(100);
    await promise;

    expect(RTC).toHaveBeenCalledWith({
      iceServers: [{ urls: 'stun:stun.example.org:3478' }, { urls: 'stuns:stun.example.net:5349' }],
    });
  });
});
