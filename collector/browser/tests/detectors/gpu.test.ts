import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { GPUDetector } from '../../src/detectors/gpu';
import { createMockWebGLContext } from '../helpers/mocks';
import { md5 } from '../../src/utils/md5';

// jsdom doesn't define WebGLRenderingContext — we need to stub it
class MockWebGLRenderingContext {}
(globalThis as any).WebGLRenderingContext = MockWebGLRenderingContext;

describe('GPUDetector', () => {
  const detector = new GPUDetector();
  let originalCreateElement: typeof document.createElement;

  beforeEach(() => {
    originalCreateElement = document.createElement.bind(document);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns full GPU data when WebGL is available', () => {
    const gl = Object.assign(Object.create(MockWebGLRenderingContext.prototype), createMockWebGLContext());

    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          getContext: (type: string) => {
            if (type === 'webgl' || type === 'experimental-webgl') return gl;
            if (type === 'webgl2') return {};
            return null;
          },
        } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.vendor).toBe('Google Inc. (Apple)');
    expect(result.renderer).toBe('ANGLE (Apple, M1 Pro, OpenGL 4.1)');
    expect(result.webgl_version).toBe('WebGL 1.0');
    expect(result.max_texture_size).toBe(16384);
    expect(result.supported_extensions).toEqual(['OES_texture_float', 'WEBGL_lose_context']);
    expect(result.webgl2_supported).toBe(true);
    expect(result.renderer_hash).toBe(md5([
      'Google Inc. (Apple)', 'ANGLE (Apple, M1 Pro, OpenGL 4.1)',
      'WebGL 1.0', 'GLSL ES 1.0', 16384,
    ].join('|')));
  });

  it('returns nulls when WebGL is unavailable', () => {
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return { getContext: () => null } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.vendor).toBeNull();
    expect(result.renderer).toBeNull();
    expect(result.max_texture_size).toBeNull();
    expect(result.renderer_hash).toBeNull();
    expect(result.webgl2_supported).toBe(false);
  });

  it('returns null vendor/renderer when debug extension is missing', () => {
    const gl = Object.assign(Object.create(MockWebGLRenderingContext.prototype), createMockWebGLContext());
    gl.getExtension = vi.fn((name: string) => {
      return null;
    });

    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          getContext: (type: string) => {
            if (type === 'webgl') return gl;
            return null;
          },
        } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.vendor).toBeNull();
    expect(result.renderer).toBeNull();
    expect(result.max_texture_size).toBe(16384);
  });
});
