import { describe, it, expect } from 'vitest';
import { generateNonce } from '../../src/crypto/nonce';

describe('generateNonce', () => {
  it('returns string of default length 16', () => {
    const nonce = generateNonce();
    expect(nonce).toHaveLength(16);
  });

  it('respects custom length', () => {
    expect(generateNonce(8)).toHaveLength(8);
    expect(generateNonce(32)).toHaveLength(32);
  });

  it('contains only alphanumeric characters', () => {
    const nonce = generateNonce(100);
    expect(nonce).toMatch(/^[A-Za-z0-9]+$/);
  });

  it('produces different values on successive calls', () => {
    const a = generateNonce();
    const b = generateNonce();
    expect(a).not.toBe(b);
  });
});
