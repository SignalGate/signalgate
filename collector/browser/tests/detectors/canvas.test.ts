import { describe, it, expect, vi, afterEach } from 'vitest';
import { CanvasDetector } from '../../src/detectors/canvas';
import { md5 } from '../../src/utils/md5';

describe('CanvasDetector', () => {
  const detector = new CanvasDetector();
  const originalCreateElement = document.createElement.bind(document);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('returns hash and data_url when canvas is available', () => {
    const fakeDataUrl = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==';
    const ctx = {
      textBaseline: '',
      font: '',
      fillStyle: '',
      strokeStyle: '',
      fillRect: vi.fn(),
      fillText: vi.fn(),
      arc: vi.fn(),
      stroke: vi.fn(),
    };

    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          getContext: (type: string) => type === '2d' ? ctx : null,
          toDataURL: () => fakeDataUrl,
        } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.canvas_fingerprint_hash).toBe(md5(fakeDataUrl));
    expect(result.canvas_data_url).toBe(fakeDataUrl);
  });

  it('calls drawing methods', () => {
    const ctx = {
      textBaseline: '',
      font: '',
      fillStyle: '',
      strokeStyle: '',
      fillRect: vi.fn(),
      fillText: vi.fn(),
      arc: vi.fn(),
      stroke: vi.fn(),
    };

    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          getContext: () => ctx,
          toDataURL: () => 'data:image/png;base64,test',
        } as any;
      }
      return originalCreateElement(tag);
    });

    detector.collect();
    expect(ctx.fillRect).toHaveBeenCalledWith(125, 1, 62, 20);
    expect(ctx.fillText).toHaveBeenCalledWith('Hello, world!', 2, 15);
    expect(ctx.arc).toHaveBeenCalled();
    expect(ctx.stroke).toHaveBeenCalled();
  });

  it('returns nulls when 2D context is unavailable', () => {
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return { getContext: () => null } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.canvas_fingerprint_hash).toBeNull();
    expect(result.canvas_data_url).toBeNull();
  });
});
