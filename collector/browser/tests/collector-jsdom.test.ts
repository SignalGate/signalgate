// createCollector with the real detectors in jsdom, a page without canvas,
// WebGL, audio, WebRTC or battery: the detectors that cannot run drop their
// fields, and collect() still settles with an envelope that opens.

import { describe, it, expect, vi, afterEach } from 'vitest';
import { createCollector } from '../src/collector';
import { FIELD_TYPES } from '../src/fields';
import { goVectors, openEnvelope } from './helpers/envelope';

afterEach(() => {
  vi.restoreAllMocks();
  sessionStorage.clear();
});

describe('createCollector in a page that lacks most device APIs', () => {
  it('settles quickly with the fields the page has', async () => {
    // jsdom lacks the canvas, WebGL and audio APIs; their detectors say so
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const go = goVectors();
    const started = Date.now();
    const envelope = await createCollector({ config: go.config }).collect();
    expect(Date.now() - started).toBeLessThan(3000);
    const opened = await openEnvelope(envelope);
    expect(opened.kid).toBe(go.key.kid);
    const inner = JSON.parse(opened.inner);
    expect(inner.cid).toBe(go.collector_id);
    const names = Object.keys(inner.fp);
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) expect(FIELD_TYPES, name).toHaveProperty(name);
    // what jsdom does provide
    expect(inner.fp).toHaveProperty('timezone');
    expect(inner.fp).toHaveProperty('color_depth');
    expect(inner.fp).toHaveProperty('cookie_enabled');
    expect(inner.fp.webrtc_supported).toBe(false);
  });
});
