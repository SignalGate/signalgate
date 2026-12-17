import { md5 } from '../utils/md5';
import type { AudioData, Detector } from '../types';

export class AudioDetector implements Detector {
  async collect(): Promise<AudioData> {
    const result: AudioData = {
      audio_supported: false,
      oscillator_sum: null, compressor_sum: null, gain_value: null,
      frequency_data_hash: null, frequency_data_sum: null,
      frequency_data_max: null, frequency_data_min: null,
      frequency_data_avg: null, frequency_data_std_dev: null,
      frequency_bin_count: null,
      time_domain_hash: null, time_domain_sum: null,
      time_domain_max: null, time_domain_min: null,
      time_domain_avg: null, time_domain_std_dev: null,
      gain_node_default: null, gain_node_min: null, gain_node_max: null,
      frequency_copy_matches: null, time_domain_copy_matches: null,
      frequency_copy_hash: null, time_domain_copy_hash: null,
      all_zeros: false, all_same_value: false,
      suspiciously_uniform: false, is_trapped: false,
      unique_frequency_values: null, unique_time_domain_values: null,
      frequency_uniqueness_ratio: null, time_domain_uniqueness_ratio: null,
      frequency_value_distribution: null, time_domain_value_distribution: null,
      audio_fingerprint_hash: null, audio_context_properties: null,
    };

    try {
      const OfflineCtx = (window as any).OfflineAudioContext || (window as any).webkitOfflineAudioContext;
      if (!OfflineCtx) return result;

      result.audio_supported = true;

      // Part 1: Oscillator + DynamicsCompressor
      const ctx1 = new OfflineCtx(1, 44100, 44100);
      const osc = ctx1.createOscillator();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(10000, ctx1.currentTime);

      const comp = ctx1.createDynamicsCompressor();
      comp.threshold.setValueAtTime(-50, ctx1.currentTime);
      comp.knee.setValueAtTime(40, ctx1.currentTime);
      comp.ratio.setValueAtTime(12, ctx1.currentTime);
      comp.attack.setValueAtTime(0, ctx1.currentTime);
      comp.release.setValueAtTime(0.25, ctx1.currentTime);

      osc.connect(comp);
      comp.connect(ctx1.destination);
      osc.start(0);

      const buf1 = await ctx1.startRendering();
      const ch = buf1.getChannelData(0);

      let oscSum = 0;
      for (let i = 0; i < ch.length; i++) oscSum += Math.abs(ch[i]);
      result.oscillator_sum = oscSum;

      let compSum = 0;
      const slice = ch.slice(4500, 5000);
      for (let i = 0; i < slice.length; i++) compSum += slice[i];
      result.compressor_sum = compSum;

      // Part 2: Analyser node
      const ctx2 = new OfflineCtx(1, 44100, 44100);
      const osc2 = ctx2.createOscillator();
      osc2.type = 'triangle';
      osc2.frequency.setValueAtTime(10000, ctx2.currentTime);

      const analyser = ctx2.createAnalyser();
      analyser.fftSize = 2048;
      result.frequency_bin_count = analyser.frequencyBinCount;

      const gainNode = ctx2.createGain();
      gainNode.gain.setValueAtTime(0.8, ctx2.currentTime);

      result.gain_value = gainNode.gain.value;
      result.gain_node_default = gainNode.gain.defaultValue;
      result.gain_node_min = gainNode.gain.minValue;
      result.gain_node_max = gainNode.gain.maxValue;

      osc2.connect(gainNode);
      gainNode.connect(analyser);
      analyser.connect(ctx2.destination);
      osc2.start(0);

      await ctx2.startRendering();

      const freqData = new Uint8Array(analyser.frequencyBinCount);
      analyser.getByteFrequencyData(freqData);

      const freqStats = this.computeStats(freqData);
      result.frequency_data_sum = freqStats.sum;
      result.frequency_data_max = freqStats.max;
      result.frequency_data_min = freqStats.min;
      result.frequency_data_avg = freqStats.avg;
      result.frequency_data_std_dev = freqStats.stdDev;
      result.frequency_data_hash = md5(freqData.toString());

      const timeData = new Uint8Array(analyser.frequencyBinCount);
      analyser.getByteTimeDomainData(timeData);

      const timeStats = this.computeStats(timeData);
      result.time_domain_sum = timeStats.sum;
      result.time_domain_max = timeStats.max;
      result.time_domain_min = timeStats.min;
      result.time_domain_avg = timeStats.avg;
      result.time_domain_std_dev = timeStats.stdDev;
      result.time_domain_hash = md5(timeData.toString());

      // Part 3: Copy behavior
      const freqCopy = new Uint8Array(analyser.frequencyBinCount);
      analyser.getByteFrequencyData(freqCopy);
      result.frequency_copy_matches = freqData.every((v, i) => v === freqCopy[i]);
      result.frequency_copy_hash = md5(freqCopy.toString());

      const timeCopy = new Uint8Array(analyser.frequencyBinCount);
      analyser.getByteTimeDomainData(timeCopy);
      result.time_domain_copy_matches = timeData.every((v, i) => v === timeCopy[i]);
      result.time_domain_copy_hash = md5(timeCopy.toString());

      // Part 4: Trap detection
      result.all_zeros = freqData.every(v => v === 0);
      const allSameFreq = freqData.every(v => v === freqData[0]);
      const allSameTime = timeData.every(v => v === timeData[0]);
      result.all_same_value = allSameFreq && allSameTime;

      const uniqueFreq = new Set(freqData);
      const uniqueTime = new Set(timeData);
      result.suspiciously_uniform = uniqueFreq.size <= 2 && uniqueTime.size <= 2;
      result.is_trapped = result.all_zeros || result.all_same_value || result.suspiciously_uniform;

      // Part 5: Uniqueness
      result.unique_frequency_values = uniqueFreq.size;
      result.unique_time_domain_values = uniqueTime.size;
      result.frequency_uniqueness_ratio = parseFloat((uniqueFreq.size / freqData.length).toFixed(6));
      result.time_domain_uniqueness_ratio = parseFloat((uniqueTime.size / timeData.length).toFixed(6));

      // Part 6: Distribution
      result.frequency_value_distribution = this.computeDistribution(freqData);
      result.time_domain_value_distribution = this.computeDistribution(timeData);

      // AudioContext properties
      try {
        const onlineCtx = new ((window as any).AudioContext || (window as any).webkitAudioContext)();
        result.audio_context_properties = {
          sample_rate: onlineCtx.sampleRate,
          base_latency: onlineCtx.baseLatency || null,
          output_latency: onlineCtx.outputLatency || null,
          channel_count: onlineCtx.destination.channelCount,
          max_channel_count: onlineCtx.destination.maxChannelCount,
          channel_count_mode: onlineCtx.destination.channelCountMode,
          channel_interpretation: onlineCtx.destination.channelInterpretation,
        };
        onlineCtx.close();
      } catch (_) { /* noop */ }

      const audioStr = [
        result.oscillator_sum, result.compressor_sum,
        result.frequency_data_hash, result.time_domain_hash,
        result.gain_value, result.frequency_data_sum, result.time_domain_sum,
      ].join('|');
      result.audio_fingerprint_hash = md5(audioStr);
    } catch (err) {
      console.warn('[SignalGate] Audio detection error:', err);
    }

    return result;
  }

  private computeStats(data: Uint8Array) {
    let sum = 0, max = -Infinity, min = Infinity;
    for (let i = 0; i < data.length; i++) {
      sum += data[i];
      if (data[i] > max) max = data[i];
      if (data[i] < min) min = data[i];
    }
    const avg = sum / data.length;
    let variance = 0;
    for (let i = 0; i < data.length; i++) variance += (data[i] - avg) ** 2;
    return {
      sum, max, min,
      avg: parseFloat(avg.toFixed(6)),
      stdDev: parseFloat(Math.sqrt(variance / data.length).toFixed(6)),
    };
  }

  private computeDistribution(data: Uint8Array) {
    const dist = [0, 0, 0, 0];
    for (let i = 0; i < data.length; i++) {
      dist[Math.min(3, Math.floor(data[i] / 64))]++;
    }
    return { q1_0_63: dist[0], q2_64_127: dist[1], q3_128_191: dist[2], q4_192_255: dist[3] };
  }
}
