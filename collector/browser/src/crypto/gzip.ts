/**
 * Gzip-compress a UTF-8 string via CompressionStream: the body of an sgo1
 * envelope.
 *
 * Feature-detects CompressionStream at call time (not at module load) so that
 * tests can remove it from the global scope and get the uncompressed fallback.
 * Uses a try/catch probe rather than a typeof check to handle the case where
 * the class is defined on the Node.js global but not on the browser/test
 * window object — the constructor call itself will throw if unavailable.
 *
 * If CompressionStream is unavailable or fails, returns the raw UTF-8 bytes
 * of the original string: the server tells the two bodies apart by the gzip
 * magic (1f 8b), and an inner JSON text starts with `{`. Never throws.
 */
export async function gzipString(input: string): Promise<Uint8Array> {
  const encoded = new TextEncoder().encode(input);

  // Probe CompressionStream — prefer `window.CompressionStream` when `window`
  // is available (browser + vitest/jsdom), so that tests which delete
  // `window.CompressionStream` get the expected uncompressed fallback even
  // in Node.js environments where CompressionStream is a Node-global (and
  // therefore still present on the module-level `globalThis`).
  let cs: CompressionStream | undefined;
  try {
    // In browsers, window === globalThis. In vitest/jsdom, window is the jsdom
    // window and the test patches *that* object. Prefer window over globalThis
    // so the feature-detect matches what the test environment removes.
    const win = typeof window !== 'undefined' ? window : globalThis;
    const CS = (win as unknown as Record<string, unknown>).CompressionStream as
      | (new (format: string) => CompressionStream)
      | undefined;
    if (CS) cs = new CS('gzip');
  } catch {
    // CompressionStream not available — fall through to uncompressed path.
  }

  if (!cs) {
    // Fallback: the raw UTF-8 body.
    return encoded;
  }

  try {
    const writer = cs.writable.getWriter();
    const reader = cs.readable.getReader();

    // Write and close while reading, so backpressure cannot stall either
    // side; their promises are awaited (and their errors caught) below.
    const written = writer.write(encoded).then(() => writer.close());
    written.catch(() => { /* awaited below */ });

    const chunks: Uint8Array[] = [];
    let totalLength = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      totalLength += value.length;
    }
    await written;

    const out = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    if (out.length < 2 || out[0] !== 0x1f || out[1] !== 0x8b) return encoded;
    return out;
  } catch {
    // CompressionStream present but failed — fall back to the raw UTF-8
    // body (not a hard failure).
    return encoded;
  }
}
