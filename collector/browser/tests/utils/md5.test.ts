import { describe, it, expect } from 'vitest';
import { md5 } from '../../src/utils/md5';

describe('md5', () => {
  it('hashes empty string correctly', () => {
    expect(md5('')).toBe('d41d8cd98f00b204e9800998ecf8427e');
  });

  it('hashes "hello" correctly', () => {
    expect(md5('hello')).toBe('5d41402abc4b2a76b9719d911017c592');
  });

  it('hashes "Hello, world!" correctly', () => {
    expect(md5('Hello, world!')).toBe('6cd3556deb0da54bca060b4c39479839');
  });

  it('hashes longer strings', () => {
    const result = md5('The quick brown fox jumps over the lazy dog');
    expect(result).toBe('9e107d9d372bb6826bd81d3542a419d6');
  });

  it('returns 32-character hex string', () => {
    const result = md5('test');
    expect(result).toHaveLength(32);
    expect(result).toMatch(/^[0-9a-f]{32}$/);
  });

  it('handles Unicode characters', () => {
    const result = md5('Привет мир');
    expect(result).toHaveLength(32);
    expect(result).toMatch(/^[0-9a-f]{32}$/);
  });

  it('produces different hashes for different inputs', () => {
    expect(md5('a')).not.toBe(md5('b'));
  });

  it('produces same hash for same input (deterministic)', () => {
    expect(md5('deterministic')).toBe(md5('deterministic'));
  });
});
