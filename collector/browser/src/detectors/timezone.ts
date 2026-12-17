import { md5 } from '../utils/md5';
import type { TimezoneData, Detector } from '../types';

export class TimezoneDetector implements Detector {
  collect(): TimezoneData {
    const result: TimezoneData = {
      timezone: null, timezone_offset: null, timezone_offset_jan: null,
      timezone_offset_jun: null, dst_supported: false,
      locale_date_string: null, date_format_locale: null, timezone_hash: null,
    };

    try {
      result.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
      result.timezone_offset = new Date().getTimezoneOffset();

      const jan = new Date(new Date().getFullYear(), 0, 1);
      const jun = new Date(new Date().getFullYear(), 5, 1);
      result.timezone_offset_jan = jan.getTimezoneOffset();
      result.timezone_offset_jun = jun.getTimezoneOffset();
      result.dst_supported = result.timezone_offset_jan !== result.timezone_offset_jun;

      result.locale_date_string = new Date(2000, 0, 15, 13, 30, 0).toLocaleString();

      try {
        const dtf = new Intl.DateTimeFormat(undefined, {
          year: 'numeric', month: '2-digit', day: '2-digit',
          hour: '2-digit', minute: '2-digit', second: '2-digit',
        });
        result.date_format_locale = dtf.resolvedOptions().locale;
      } catch (_) { /* noop */ }

      const tzString = [result.timezone, result.timezone_offset,
        result.timezone_offset_jan, result.timezone_offset_jun,
        result.locale_date_string].join('|');
      result.timezone_hash = md5(tzString);
    } catch (err) {
      console.warn('[SignalGate] Timezone detection error:', err);
    }

    return result;
  }
}
