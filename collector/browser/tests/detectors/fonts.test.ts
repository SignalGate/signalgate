import { describe, it, expect, vi, afterEach } from 'vitest';
import { FontsDetector } from '../../src/detectors/fonts';
import { md5 } from '../../src/utils/md5';

describe('FontsDetector', () => {
  const detector = new FontsDetector();
  const originalCreateElement = document.createElement.bind(document);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('has no name field', () => {
    expect(detector).not.toHaveProperty('name');
  });

  it('detects fonts that differ from baseline widths', () => {
    // Baseline width for generic fonts: 100
    // When "Arial" is tested with fallback, return different width to indicate it's installed
    const detectedFonts = new Set(['Arial', 'Courier New', 'Georgia']);

    const measureText = vi.fn((text: string) => {
      // ctx.font is set before measureText is called, so we check the mock call context
      return {
        width: 100, // default, overridden below
        actualBoundingBoxAscent: 10,
        actualBoundingBoxDescent: 2,
      };
    });

    let currentFont = '';
    const ctx = {
      get font() { return currentFont; },
      set font(val: string) {
        currentFont = val;
        // If the font string contains a detected font name, change the width
        const isDetected = [...detectedFonts].some(f => val.includes(`"${f}"`));
        if (isDetected) {
          measureText.mockReturnValueOnce({
            width: 150, // different from baseline 100
            actualBoundingBoxAscent: 12,
            actualBoundingBoxDescent: 3,
          });
        }
      },
      measureText,
    };

    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          width: 0,
          height: 0,
          getContext: (type: string) => type === '2d' ? ctx : null,
        } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.detected_fonts).toEqual(expect.arrayContaining(['Arial', 'Courier New', 'Georgia']));
    expect(result.fonts_count).toBe(result.detected_fonts.length);
    expect(result.fonts_hash).toBe(md5(result.detected_fonts.join(',')));
  });

  it('returns empty when canvas context is unavailable', () => {
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag === 'canvas') {
        return {
          width: 0,
          height: 0,
          getContext: () => null,
        } as any;
      }
      return originalCreateElement(tag);
    });

    const result = detector.collect();
    expect(result.detected_fonts).toEqual([]);
    expect(result.fonts_count).toBe(0);
    expect(result.fonts_hash).toBeNull();
  });
});
