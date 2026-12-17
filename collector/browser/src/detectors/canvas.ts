import { md5 } from '../utils/md5';
import type { CanvasData, Detector } from '../types';

export class CanvasDetector implements Detector {
  collect(): CanvasData {
    try {
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d');
      if (!ctx) return { canvas_fingerprint_hash: null, canvas_data_url: null };

      ctx.textBaseline = 'top';
      ctx.font = '14px "Arial"';
      ctx.textBaseline = 'alphabetic';
      ctx.fillStyle = '#f60';
      ctx.fillRect(125, 1, 62, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('Hello, world!', 2, 15);
      ctx.strokeStyle = 'rgba(120, 184, 210, 0.7)';
      ctx.arc(50, 50, 20, 0, Math.PI * 2);
      ctx.stroke();

      const dataUrl = canvas.toDataURL();
      return {
        canvas_fingerprint_hash: md5(dataUrl),
        canvas_data_url: dataUrl,
      };
    } catch (err) {
      console.warn('[SignalGate] Canvas detection error:', err);
      return { canvas_fingerprint_hash: null, canvas_data_url: null };
    }
  }
}
