import { md5 } from '../utils/md5';
import type { FontsData, Detector } from '../types';

const FONT_LIST = [
  'Arial', 'Arial Black', 'Arial Narrow', 'Book Antiqua', 'Bookman Old Style',
  'Calibri', 'Cambria', 'Cambria Math', 'Century', 'Century Gothic',
  'Comic Sans MS', 'Consolas', 'Courier', 'Courier New', 'Georgia',
  'Garamond', 'Helvetica', 'Impact', 'Lucida Bright', 'Lucida Calligraphy',
  'Lucida Console', 'Lucida Fax', 'Lucida Handwriting', 'Lucida Sans',
  'Lucida Sans Typewriter', 'Lucida Sans Unicode', 'Microsoft Sans Serif',
  'Monotype Corsiva', 'MS Gothic', 'MS PGothic', 'MS Reference Sans Serif',
  'MS Sans Serif', 'MS Serif', 'Palatino Linotype', 'Segoe Print',
  'Segoe Script', 'Segoe UI', 'Segoe UI Light', 'Segoe UI Semibold',
  'Segoe UI Symbol', 'Tahoma', 'Times', 'Times New Roman', 'Trebuchet MS',
  'Verdana', 'Wingdings', 'Wingdings 2', 'Wingdings 3',
  'American Typewriter', 'Andale Mono', 'Apple Chancery', 'Apple Color Emoji',
  'Apple SD Gothic Neo', 'Avenir', 'Avenir Next', 'Baskerville',
  'Big Caslon', 'Brush Script MT', 'Chalkboard', 'Chalkboard SE',
  'Chalkduster', 'Cochin', 'Copperplate', 'Didot', 'Futura',
  'Geneva', 'Gill Sans', 'Helvetica Neue', 'Herculanum',
  'Hoefler Text', 'Luminari', 'Marker Felt', 'Menlo', 'Monaco',
  'Noteworthy', 'Optima', 'Papyrus', 'Phosphate', 'Rockwell',
  'San Francisco', 'Savoye LET', 'SignPainter', 'Skia', 'Snell Roundhand',
  'STIXGeneral', 'Sukhumvit Set', 'Superclarendon', 'Zapfino',
  'Ubuntu', 'Ubuntu Mono', 'Liberation Sans', 'Liberation Serif',
  'Liberation Mono', 'DejaVu Sans', 'DejaVu Serif', 'DejaVu Sans Mono',
  'Droid Sans', 'Droid Serif', 'Droid Sans Mono', 'Noto Sans',
  'Noto Serif', 'Noto Mono', 'FreeSans', 'FreeSerif', 'FreeMono',
  'Cantarell', 'Fira Sans', 'Fira Mono', 'Source Sans Pro', 'Source Code Pro',
  'SimHei', 'SimSun', 'NSimSun', 'FangSong', 'KaiTi',
  'Microsoft YaHei', 'Microsoft JhengHei', 'MingLiU', 'PMingLiU',
  'Meiryo', 'Yu Gothic', 'Yu Mincho', 'Malgun Gothic', 'Gulim',
  'Dotum', 'Batang',
];

const BASE_FONTS = ['monospace', 'sans-serif', 'serif'] as const;
const TEST_STRING = 'mmmmmmmmmmlli';
const TEST_SIZE = '72px';

export class FontsDetector implements Detector {
  collect(): FontsData {
    const result: FontsData = { detected_fonts: [], fonts_count: 0, fonts_hash: null };

    try {
      const canvas = document.createElement('canvas');
      canvas.width = 600;
      canvas.height = 100;
      const ctx = canvas.getContext('2d');
      if (!ctx) return result;

      const baseWidths: Record<string, number> = {};
      const baseHeights: Record<string, number> = {};
      for (const baseFont of BASE_FONTS) {
        ctx.font = `${TEST_SIZE} ${baseFont}`;
        const metrics = ctx.measureText(TEST_STRING);
        baseWidths[baseFont] = metrics.width;
        baseHeights[baseFont] = metrics.actualBoundingBoxAscent
          ? metrics.actualBoundingBoxAscent + metrics.actualBoundingBoxDescent
          : 0;
      }

      for (const font of FONT_LIST) {
        let detected = false;
        for (const baseFont of BASE_FONTS) {
          ctx.font = `${TEST_SIZE} "${font}", ${baseFont}`;
          const metrics = ctx.measureText(TEST_STRING);
          const width = metrics.width;
          const height = metrics.actualBoundingBoxAscent
            ? metrics.actualBoundingBoxAscent + metrics.actualBoundingBoxDescent
            : 0;
          if (width !== baseWidths[baseFont] || height !== baseHeights[baseFont]) {
            detected = true;
            break;
          }
        }
        if (detected) result.detected_fonts.push(font);
      }

      result.fonts_count = result.detected_fonts.length;
      result.fonts_hash = md5(result.detected_fonts.join(','));
    } catch (err) {
      console.warn('[SignalGate] Fonts detection error:', err);
    }

    return result;
  }
}
