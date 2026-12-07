/**
 * SHA-256 with access to the midstate, which node:crypto doesn't give: the
 * raw upload sends a transaction over 1 MiB in pieces, each with the state
 * of the hash before it (see RawBlocks.Entry in the canister).
 *
 * A midstate is the 8 state words after a whole number of 64-byte blocks,
 * big-endian: 32 bytes, as RawBlocks.midstateOf encodes it.
 */
const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
// One compression of the 64-byte block at `data[off ..]` into `h`.
function compress(h, data, off, w) {
    for (let i = 0; i < 16; i += 1) {
        const j = off + 4 * i;
        w[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3];
    }
    for (let i = 16; i < 64; i += 1) {
        const a = w[i - 15], b = w[i - 2];
        const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
        const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i += 1) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        hh = g;
        g = f;
        f = e;
        e = (d + t1) | 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0;
    h[1] = (h[1] + b) | 0;
    h[2] = (h[2] + c) | 0;
    h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0;
    h[5] = (h[5] + f) | 0;
    h[6] = (h[6] + g) | 0;
    h[7] = (h[7] + hh) | 0;
}
function encode(h) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i += 1) {
        out[4 * i] = h[i] >>> 24;
        out[4 * i + 1] = (h[i] >>> 16) & 0xff;
        out[4 * i + 2] = (h[i] >>> 8) & 0xff;
        out[4 * i + 3] = h[i] & 0xff;
    }
    return out;
}
function decode(midstate) {
    if (midstate.length !== 32)
        throw new Error(`midstate of ${midstate.length} bytes`);
    const h = new Uint32Array(8);
    for (let i = 0; i < 8; i += 1) {
        h[i] = (midstate[4 * i] << 24) | (midstate[4 * i + 1] << 16) | (midstate[4 * i + 2] << 8) | midstate[4 * i + 3];
    }
    return h;
}
/** The midstate after the first `n` bytes of `data`; `n` a multiple of 64. */
export function midstateAfter(data, n) {
    if (n % 64 !== 0 || n > data.length)
        throw new Error(`midstateAfter: ${n} of ${data.length} bytes`);
    const h = new Uint32Array(IV);
    const w = new Uint32Array(64);
    for (let off = 0; off < n; off += 64)
        compress(h, data, off, w);
    return encode(h);
}
/** The midstate after `bytes` (a multiple of 64), on from `midstate`. */
export function midstateContinue(midstate, bytes) {
    if (bytes.length % 64 !== 0)
        throw new Error(`midstateContinue: ${bytes.length} bytes`);
    const h = decode(midstate);
    const w = new Uint32Array(64);
    for (let off = 0; off < bytes.length; off += 64)
        compress(h, bytes, off, w);
    return encode(h);
}
/**
 * SHA-256 of a message whose first `done` bytes (a multiple of 64) led to
 * `midstate`, and whose remaining bytes are `rest`.
 */
export function sha256From(midstate, done, rest) {
    if (done % 64 !== 0)
        throw new Error(`sha256From: ${done} bytes done`);
    const h = decode(midstate);
    const w = new Uint32Array(64);
    const whole = rest.length - (rest.length % 64);
    for (let off = 0; off < whole; off += 64)
        compress(h, rest, off, w);
    // Padding: 0x80, zeros, the length in bits as 64 bits big-endian.
    const tail = rest.length - whole;
    const padLen = tail < 56 ? 64 : 128;
    const pad = new Uint8Array(padLen);
    pad.set(rest.subarray(whole), 0);
    pad[tail] = 0x80;
    const bits = (done + rest.length) * 8;
    const hi = Math.floor(bits / 0x1_0000_0000);
    const lo = bits >>> 0;
    pad[padLen - 8] = hi >>> 24;
    pad[padLen - 7] = (hi >>> 16) & 0xff;
    pad[padLen - 6] = (hi >>> 8) & 0xff;
    pad[padLen - 5] = hi & 0xff;
    pad[padLen - 4] = lo >>> 24;
    pad[padLen - 3] = (lo >>> 16) & 0xff;
    pad[padLen - 2] = (lo >>> 8) & 0xff;
    pad[padLen - 1] = lo & 0xff;
    for (let off = 0; off < padLen; off += 64)
        compress(h, pad, off, w);
    return encode(h);
}
