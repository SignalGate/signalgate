// @vitest-environment node
//
// createCollector in a context without `window` (a Web Worker, a headless
// test harness): the WebCrypto that collect() checks is the one it seals
// with, the nonce included, so such a context gets an envelope that opens,
// not ENCRYPT_FAILED.

import { describe, it, expect, vi, afterEach } from 'vitest';
import { createCollector } from '../src/collector';
import { SignalGateOSSError } from '../src/errors';
import { goVectors, openEnvelope } from './helpers/envelope';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('createCollector without window', () => {
  it('seals an envelope that opens', async () => {
    expect(typeof (globalThis as { window?: unknown }).window).toBe('undefined');
    expect(typeof globalThis.crypto?.subtle?.encrypt).toBe('function');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const go = goVectors();
    const envelope = await createCollector({ config: go.config, detectors: ['timezone'], cache: false }).collect();
    const opened = await openEnvelope(envelope);
    expect(opened.kid).toBe(go.key.kid);
    const inner = JSON.parse(opened.inner);
    expect(inner.cid).toBe(go.collector_id);
    expect(inner.nonce).toMatch(/^[A-Za-z0-9]{16}$/);
    expect(typeof inner.fp.timezone).toBe('string');
    expect(warn).not.toHaveBeenCalled();
  });

  it('draws the nonce from the WebCrypto it checked', async () => {
    const draw = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const go = goVectors();
    await createCollector({ config: go.config, detectors: [] }).collect();
    // the AES key, the IV and the nonce
    expect(draw.mock.calls.map((c) => (c[0] as Uint8Array).length).sort((a, b) => a - b)).toEqual([12, 16, 32]);
  });

  it('still reports a missing WebCrypto as CRYPTO_UNAVAILABLE', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubGlobal('crypto', undefined);
    try {
      const err = await createCollector({ config: goVectors().config, detectors: [] }).collect().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(SignalGateOSSError);
      expect((err as SignalGateOSSError).code).toBe('CRYPTO_UNAVAILABLE');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
