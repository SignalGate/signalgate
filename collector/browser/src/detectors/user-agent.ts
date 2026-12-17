import { md5 } from '../utils/md5';
import type { UserAgentData, HighEntropyUAData, Detector } from '../types';

export class UserAgentDetector implements Detector {
  collect(): UserAgentData {
    const nav = navigator as any;
    const result: UserAgentData = {
      user_agent_string: nav.userAgent || null,
      user_agent_hash: null,
      app_name: nav.appName || null,
      app_version: nav.appVersion || null,
      app_code_name: nav.appCodeName || null,
      product: nav.product || null,
      product_sub: nav.productSub || null,
      vendor_sub: nav.vendorSub || null,
      oscpu: nav.oscpu || null,
      build_id: nav.buildID || null,
      ua_data: null,
      ua_data_brands: null,
      ua_data_mobile: null,
      ua_data_platform: null,
    };

    try {
      result.user_agent_hash = md5(result.user_agent_string || '');

      if (nav.userAgentData) {
        result.ua_data_brands = nav.userAgentData.brands
          ? nav.userAgentData.brands.map((b: any) => `${b.brand}/${b.version}`)
          : null;
        result.ua_data_mobile = nav.userAgentData.mobile;
        result.ua_data_platform = nav.userAgentData.platform;
      }
    } catch (err) {
      console.warn('[SignalGate] UserAgent detection error:', err);
    }

    return result;
  }
}

export class HighEntropyUADetector implements Detector {
  async collect(): Promise<HighEntropyUAData | null> {
    const nav = navigator as any;
    if (!nav.userAgentData?.getHighEntropyValues) return null;

    try {
      const data = await nav.userAgentData.getHighEntropyValues([
        'architecture', 'bitness', 'model', 'platformVersion',
        'fullVersionList', 'wow64',
      ]);
      return {
        architecture: data.architecture || null,
        bitness: data.bitness || null,
        model: data.model || null,
        platform_version: data.platformVersion || null,
        full_version_list: data.fullVersionList
          ? data.fullVersionList.map((b: any) => `${b.brand}/${b.version}`)
          : null,
        wow64: data.wow64 || false,
      };
    } catch (err) {
      console.warn('[SignalGate] High entropy UA detection error:', err);
      return null;
    }
  }
}
