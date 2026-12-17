import { vi } from 'vitest';

// ── Canvas 2D Mock ──────────────────────────────────────────────────────

export function createMockCanvas2D() {
  const ctx = {
    textBaseline: 'alphabetic',
    font: '',
    fillStyle: '',
    strokeStyle: '',
    fillRect: vi.fn(),
    fillText: vi.fn(),
    arc: vi.fn(),
    stroke: vi.fn(),
    beginPath: vi.fn(),
    measureText: vi.fn(() => ({
      width: 100,
      actualBoundingBoxAscent: 10,
      actualBoundingBoxDescent: 2,
    })),
  };
  const canvas = {
    width: 0,
    height: 0,
    getContext: vi.fn((type: string) => {
      if (type === '2d') return ctx;
      return null;
    }),
    toDataURL: vi.fn(() => 'data:image/png;base64,fakeCanvasData'),
  };
  return { canvas, ctx };
}

// ── WebGL Mock ──────────────────────────────────────────────────────────

export function createMockWebGLContext() {
  const debugExt = {
    UNMASKED_VENDOR_WEBGL: 0x9245,
    UNMASKED_RENDERER_WEBGL: 0x9246,
  };
  const anisoExt = { MAX_TEXTURE_MAX_ANISOTROPY_EXT: 0x84FF };

  const params: Record<number, unknown> = {
    [0x9245]: 'Google Inc. (Apple)',
    [0x9246]: 'ANGLE (Apple, M1 Pro, OpenGL 4.1)',
    [0x1F02]: 'WebGL 1.0',        // VERSION
    [0x8B8C]: 'GLSL ES 1.0',      // SHADING_LANGUAGE_VERSION
    [0x0D33]: 16384,               // MAX_TEXTURE_SIZE
    [0x84E8]: 16384,               // MAX_RENDERBUFFER_SIZE
    [0x0D3D]: new Int32Array([16384, 16384]), // MAX_VIEWPORT_DIMS
    [0x8869]: 16,                  // MAX_VERTEX_ATTRIBS
    [0x8DFC]: 15,                  // MAX_VARYING_VECTORS
    [0x8DFB]: 256,                 // MAX_VERTEX_UNIFORM_VECTORS
    [0x8DFD]: 224,                 // MAX_FRAGMENT_UNIFORM_VECTORS
    [0x8B4C]: 16,                  // MAX_VERTEX_TEXTURE_IMAGE_UNITS
    [0x8872]: 16,                  // MAX_TEXTURE_IMAGE_UNITS
    [0x8B4D]: 32,                  // MAX_COMBINED_TEXTURE_IMAGE_UNITS
    [0x846E]: new Float32Array([1, 1]),  // ALIASED_LINE_WIDTH_RANGE
    [0x846D]: new Float32Array([1, 255]),  // ALIASED_POINT_SIZE_RANGE
    [0x84FF]: 16,
  };

  const gl = {
    VERSION: 0x1F02,
    SHADING_LANGUAGE_VERSION: 0x8B8C,
    MAX_TEXTURE_SIZE: 0x0D33,
    MAX_RENDERBUFFER_SIZE: 0x84E8,
    MAX_VIEWPORT_DIMS: 0x0D3D,
    MAX_VERTEX_ATTRIBS: 0x8869,
    MAX_VARYING_VECTORS: 0x8DFC,
    MAX_VERTEX_UNIFORM_VECTORS: 0x8DFB,
    MAX_FRAGMENT_UNIFORM_VECTORS: 0x8DFD,
    MAX_VERTEX_TEXTURE_IMAGE_UNITS: 0x8B4C,
    MAX_TEXTURE_IMAGE_UNITS: 0x8872,
    MAX_COMBINED_TEXTURE_IMAGE_UNITS: 0x8B4D,
    ALIASED_LINE_WIDTH_RANGE: 0x846E,
    ALIASED_POINT_SIZE_RANGE: 0x846D,
    getParameter: vi.fn((p: number) => params[p] ?? null),
    getExtension: vi.fn((name: string) => {
      if (name === 'WEBGL_debug_renderer_info') return debugExt;
      if (name.includes('texture_filter_anisotropic')) return anisoExt;
      return null;
    }),
    getSupportedExtensions: vi.fn(() => ['OES_texture_float', 'WEBGL_lose_context']),
  };
  return gl;
}

// ── Audio Context Mock ──────────────────────────────────────────────────

export function createMockAudioContext() {
  const channelData = new Float32Array(44100);
  for (let i = 0; i < channelData.length; i++) {
    channelData[i] = Math.sin(i * 0.1) * 0.5;
  }

  const freqData = new Uint8Array(1024);
  for (let i = 0; i < freqData.length; i++) freqData[i] = i % 256;
  const timeData = new Uint8Array(1024);
  for (let i = 0; i < timeData.length; i++) timeData[i] = 128 + Math.floor(Math.sin(i) * 50);

  const buffer = {
    getChannelData: vi.fn(() => channelData),
    numberOfChannels: 1,
    length: 44100,
    sampleRate: 44100,
    duration: 1,
  };

  let getFreqCallCount = 0;
  let getTimeCallCount = 0;

  const analyser = {
    fftSize: 2048,
    frequencyBinCount: 1024,
    getByteFrequencyData: vi.fn((arr: Uint8Array) => {
      const src = getFreqCallCount === 0 ? freqData : freqData;
      arr.set(src);
      getFreqCallCount++;
    }),
    getByteTimeDomainData: vi.fn((arr: Uint8Array) => {
      const src = getTimeCallCount === 0 ? timeData : timeData;
      arr.set(src);
      getTimeCallCount++;
    }),
    connect: vi.fn(),
  };

  const gainParam = {
    value: 0.8,
    defaultValue: 1,
    minValue: -3.4028234663852886e+38,
    maxValue: 3.4028234663852886e+38,
    setValueAtTime: vi.fn(),
  };

  const gainNode = { gain: gainParam, connect: vi.fn() };

  const oscillator = {
    type: 'triangle' as string,
    frequency: { setValueAtTime: vi.fn() },
    connect: vi.fn(),
    start: vi.fn(),
  };

  const compressor = {
    threshold: { setValueAtTime: vi.fn() },
    knee: { setValueAtTime: vi.fn() },
    ratio: { setValueAtTime: vi.fn() },
    attack: { setValueAtTime: vi.fn() },
    release: { setValueAtTime: vi.fn() },
    connect: vi.fn(),
  };

  const offlineCtx = {
    currentTime: 0,
    destination: {},
    createOscillator: vi.fn(() => oscillator),
    createDynamicsCompressor: vi.fn(() => compressor),
    createAnalyser: vi.fn(() => analyser),
    createGain: vi.fn(() => gainNode),
    startRendering: vi.fn(() => Promise.resolve(buffer)),
  };

  const onlineCtx = {
    sampleRate: 44100,
    baseLatency: 0.005,
    outputLatency: 0.01,
    destination: {
      channelCount: 2,
      maxChannelCount: 8,
      channelCountMode: 'explicit',
      channelInterpretation: 'speakers',
    },
    close: vi.fn(),
  };

  return { offlineCtx, onlineCtx, analyser, oscillator, compressor, gainNode, buffer };
}

// ── RTCPeerConnection Mock ──────────────────────────────────────────────

export function createMockRTCPeerConnection(candidates: string[] = []) {
  const sdp = [
    'v=0',
    'o=- 0 0 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    'a=group:BUNDLE 0',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'a=fingerprint:sha-256 AB:CD:EF:12:34:56:78:90',
    'a=ice-ufrag:testufrag',
    'a=ice-pwd:testpassword1234567890',
    'a=setup:actpass',
    'a=rtcp-mux',
  ].join('\r\n');

  let onicecandidateHandler: ((e: any) => void) | null = null;

  const pc = {
    onicecandidate: null as ((e: any) => void) | null,
    createDataChannel: vi.fn(),
    createOffer: vi.fn(() => Promise.resolve({ sdp, type: 'offer' })),
    setLocalDescription: vi.fn(() => {
      // Emit candidates asynchronously
      setTimeout(() => {
        const handler = pc.onicecandidate;
        if (!handler) return;
        for (const c of candidates) {
          handler({ candidate: { candidate: c } });
        }
        handler({ candidate: null }); // gathering done
      }, 0);
      return Promise.resolve();
    }),
    close: vi.fn(),
  };

  return pc;
}

// ── Navigator Mock ──────────────────────────────────────────────────────

export function createMockNavigator(overrides: Record<string, unknown> = {}) {
  return {
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
    appName: 'Netscape',
    appVersion: '5.0 (Macintosh)',
    appCodeName: 'Mozilla',
    product: 'Gecko',
    productSub: '20030107',
    vendorSub: '',
    oscpu: undefined,
    buildID: undefined,
    platform: 'MacIntel',
    languages: ['en-US', 'en'],
    webdriver: false,
    vendor: 'Google Inc.',
    deviceMemory: 16,
    hardwareConcurrency: 10,
    maxTouchPoints: 0,
    cookieEnabled: true,
    javaEnabled: () => false,
    userAgentData: undefined,
    connection: undefined,
    getBattery: undefined,
    ...overrides,
  };
}
