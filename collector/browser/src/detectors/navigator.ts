import type { NavigatorData, ScreenData, ConnectionData, BatteryData, StorageData, Detector } from '../types';

export class NavigatorDetector implements Detector {
  collect(): NavigatorData {
    const nav = navigator as any;
    return {
      platform: nav.platform || null,
      languages: nav.languages || null,
      web_driver: nav.webdriver || false,
      vendor: nav.vendor || null,
      device_memory: nav.deviceMemory || null,
      hardware_concurrency: nav.hardwareConcurrency || null,
      max_touch_points: nav.maxTouchPoints || 0,
      cookie_enabled: nav.cookieEnabled || false,
      java_enabled: typeof nav.javaEnabled === 'function' ? nav.javaEnabled() : null,
    };
  }
}

export class ScreenDetector implements Detector {
  collect(): ScreenData {
    const s = window.screen;
    return {
      screen_width: s.width || null,
      screen_height: s.height || null,
      screen_avail_width: s.availWidth || null,
      screen_avail_height: s.availHeight || null,
      color_depth: s.colorDepth || null,
      pixel_depth: s.pixelDepth || null,
    };
  }
}

export class ConnectionDetector implements Detector {
  collect(): ConnectionData | null {
    const conn = (navigator as any).connection ||
                 (navigator as any).mozConnection ||
                 (navigator as any).webkitConnection;
    if (!conn) return null;
    return {
      effectiveType: conn.effectiveType || null,
      downlink: conn.downlink || null,
      rtt: conn.rtt || null,
    };
  }
}

export class BatteryDetector implements Detector {
  async collect(): Promise<BatteryData | null> {
    if (!(navigator as any).getBattery) return null;
    try {
      const battery = await (navigator as any).getBattery();
      return {
        charging: battery.charging,
        chargingTime: battery.chargingTime,
        dischargingTime: battery.dischargingTime,
        level: battery.level,
      };
    } catch (err) {
      console.warn('[SignalGate] Battery detection error:', err);
      return null;
    }
  }
}

export class StorageDetector implements Detector {
  collect(): StorageData {
    let ls = false, ss = false, idb = false;
    try { ls = !!window.localStorage; } catch (_) { /* noop */ }
    try { ss = !!window.sessionStorage; } catch (_) { /* noop */ }
    try { idb = !!window.indexedDB; } catch (_) { /* noop */ }
    return { localStorageSupported: ls, sessionStorageSupported: ss, indexedDBSupported: idb };
  }
}
