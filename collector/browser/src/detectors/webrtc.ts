import { md5 } from '../utils/md5';
import type { WebRTCData, Detector } from '../types';

export class WebRTCDetector implements Detector {
  /**
   * @param stunServers - STUN server URLs (`stun:host:port`) for the
   *   server-reflexive candidate. None by default: the detector then
   *   contacts no third party and reports host candidates only.
   */
  constructor(private readonly stunServers: readonly string[] = []) {}

  collect(): Promise<WebRTCData> {
    return new Promise((resolve) => {
      const result: WebRTCData = {
        webrtc_supported: false,
        webrtc_sdp_fingerprint: null, webrtc_sdp_fingerprint_algorithm: null,
        webrtc_stun_reflexive_ip: null, webrtc_stun_reflexive_port: null,
        webrtc_ice_foundations: [], webrtc_local_ips: [],
        webrtc_candidate_types: [], webrtc_protocols: [],
        webrtc_ice_candidates_raw: [], webrtc_sdp_media_lines: null,
        webrtc_sdp_codecs: null, webrtc_dtls_role: null,
        webrtc_ice_ufrag: null, webrtc_ice_pwd_length: null,
        webrtc_bundle_policy: null, webrtc_rtcp_mux: false,
        webrtc_fingerprint_hash: null,
      };

      try {
        const RTC = (window as any).RTCPeerConnection ||
                    (window as any).webkitRTCPeerConnection ||
                    (window as any).mozRTCPeerConnection;

        if (!RTC) { resolve(result); return; }

        result.webrtc_supported = true;

        const pc = new RTC({
          iceServers: this.stunServers.map((urls) => ({ urls })),
        });

        const foundations = new Set<string>();
        const localIps = new Set<string>();
        const candidateTypes = new Set<string>();
        const protocols = new Set<string>();
        const rawCandidates: string[] = [];

        const timeout = setTimeout(() => {
          try { pc.close(); } catch (_) { /* noop */ }
          finalize();
        }, 5000);

        let finalized = false;
        function finalize() {
          if (finalized) return;
          finalized = true;
          clearTimeout(timeout);
          result.webrtc_ice_foundations = Array.from(foundations);
          result.webrtc_local_ips = Array.from(localIps);
          result.webrtc_candidate_types = Array.from(candidateTypes);
          result.webrtc_protocols = Array.from(protocols);
          result.webrtc_ice_candidates_raw = rawCandidates;

          const rtcStr = [
            result.webrtc_sdp_fingerprint,
            result.webrtc_stun_reflexive_ip,
            result.webrtc_ice_foundations.join(','),
            result.webrtc_local_ips.join(','),
            result.webrtc_sdp_codecs,
          ].join('|');
          result.webrtc_fingerprint_hash = md5(rtcStr);

          resolve(result);
        }

        pc.onicecandidate = (event: any) => {
          if (!event.candidate) {
            try { pc.close(); } catch (_) { /* noop */ }
            finalize();
            return;
          }

          const candidate: string = event.candidate.candidate;
          rawCandidates.push(candidate);

          const parts = candidate.split(' ');
          if (parts.length < 8) return;

          const foundation = parts[0].split(':')[1];
          const protocol = parts[2];
          const ip = parts[4];
          const port = parts[5];
          const type = parts[7];

          if (foundation) foundations.add(foundation);
          if (protocol) protocols.add(protocol.toLowerCase());
          if (type) candidateTypes.add(type);

          if (type === 'srflx' && ip) {
            result.webrtc_stun_reflexive_ip = ip;
            result.webrtc_stun_reflexive_port = parseInt(port, 10);
          }

          if (type === 'host' && ip && !ip.endsWith('.local')) {
            localIps.add(ip);
          }
        };

        pc.createDataChannel('fingerprint');

        pc.createOffer().then((offer: any) => {
          const sdp: string = offer.sdp;

          const fpMatch = sdp.match(/a=fingerprint:(\S+)\s+(\S+)/);
          if (fpMatch) {
            result.webrtc_sdp_fingerprint_algorithm = fpMatch[1];
            result.webrtc_sdp_fingerprint = fpMatch[2];
          }

          const ufragMatch = sdp.match(/a=ice-ufrag:(\S+)/);
          if (ufragMatch) result.webrtc_ice_ufrag = ufragMatch[1];

          const pwdMatch = sdp.match(/a=ice-pwd:(\S+)/);
          if (pwdMatch) result.webrtc_ice_pwd_length = pwdMatch[1].length;

          const setupMatch = sdp.match(/a=setup:(\S+)/);
          if (setupMatch) result.webrtc_dtls_role = setupMatch[1];

          const codecMatches = sdp.match(/a=rtpmap:\d+\s+(\S+)/g);
          if (codecMatches) {
            result.webrtc_sdp_codecs = codecMatches.map(m => m.replace(/a=rtpmap:\d+\s+/, ''));
          }

          const mediaLines = sdp.match(/^m=/gm);
          result.webrtc_sdp_media_lines = mediaLines ? mediaLines.length : 0;
          result.webrtc_rtcp_mux = sdp.includes('a=rtcp-mux');

          const bundleMatch = sdp.match(/a=group:BUNDLE\s+(.*)/);
          if (bundleMatch) result.webrtc_bundle_policy = bundleMatch[1].trim();

          return pc.setLocalDescription(offer);
        }).catch((err: any) => {
          console.warn('[SignalGate] WebRTC offer error:', err);
          resolve(result);
        });
      } catch (err) {
        console.warn('[SignalGate] WebRTC detection error:', err);
        resolve(result);
      }
    });
  }
}
