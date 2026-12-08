// Bitcoin encodings for the explorer, self-contained (no dependencies, no
// build step): SHA-256, Base58Check, Bech32 and Bech32m (BIP 173, BIP 350),
// and a script's type and mainnet address. The canister answers with raw
// scripts; the browser names and encodes them here.
//
// Tested by test/frontend/bitcoin.test.mjs (`node test/frontend/bitcoin.test.mjs`).

// ---------------------------------------------------------------------------
// Bytes.
// ---------------------------------------------------------------------------

export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// A hash as displayed: the bytes reversed (txids and block hashes are
// shown big-endian, the canister sends them in internal byte order).
export function hashToHex(bytes) {
  return toHex(Uint8Array.from(bytes).reverse());
}

export function hexToHash(hex) {
  const b = fromHex(hex);
  return b && b.length === 32 ? b.reverse() : null;
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4).
// ---------------------------------------------------------------------------

const K = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(data) {
  const len = data.length;
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
  view.setUint32(padded.length - 4, (len * 8) >>> 0);
  const h = Uint32Array.from([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + 4 * i);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      hh = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + S0 + maj) | 0;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(4 * i, h[i]);
  return out;
}

export function sha256d(data) {
  return sha256(sha256(data));
}

// ---------------------------------------------------------------------------
// Base58 and Base58Check.
// ---------------------------------------------------------------------------

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function base58Encode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = []; // little-endian base-58 digits
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let s = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) s += B58[digits[i]];
  return s;
}

export function base58Decode(text) {
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros++;
  const bytes = []; // little-endian
  for (let i = zeros; i < text.length; i++) {
    let carry = B58.indexOf(text[i]);
    if (carry < 0) return null;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i];
  return out;
}

export function base58CheckEncode(payload) {
  const all = new Uint8Array(payload.length + 4);
  all.set(payload);
  all.set(sha256d(payload).subarray(0, 4), payload.length);
  return base58Encode(all);
}

// The payload, or null if the text isn't Base58 or its checksum is wrong.
export function base58CheckDecode(text) {
  const all = base58Decode(text);
  if (!all || all.length < 4) return null;
  const payload = all.subarray(0, all.length - 4);
  return equalBytes(sha256d(payload).subarray(0, 4), all.subarray(all.length - 4)) ? payload : null;
}

// ---------------------------------------------------------------------------
// Bech32 (BIP 173) and Bech32m (BIP 350): segwit addresses.
// ---------------------------------------------------------------------------

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

function polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  const maxAcc = (1 << (from + to - 1)) - 1;
  for (const v of data) {
    if (v < 0 || v >> from !== 0) return null;
    acc = ((acc << from) | v) & maxAcc;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    return null;
  }
  return out;
}

// The address of witness program `program` (bytes) of `version` (0 to 16):
// Bech32 for version 0, Bech32m from version 1 on.
export function segwitEncode(hrp, version, program) {
  const data = [version].concat(convertBits(program, 8, 5, true));
  const mod = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ (version === 0 ? BECH32_CONST : BECH32M_CONST);
  let s = hrp + "1";
  for (const d of data) s += CHARSET[d];
  for (let i = 0; i < 6; i++) s += CHARSET[(mod >>> (5 * (5 - i))) & 31];
  return s;
}

// { version, program } of a segwit address of `hrp`, or null: the checks of
// BIP 173 and BIP 350 (printable ASCII, one case, the checksum the version
// calls for, a program of 2 to 40 bytes, and of 20 or 32 for version 0).
// The ASCII check comes before the case is changed: toLowerCase() maps
// some other characters to ASCII ones (U+212A KELVIN SIGN to "k").
export function segwitDecode(hrp, address) {
  if (address.length > 90) return null;
  if (/[^\x21-\x7e]/.test(address)) return null;
  if (address !== address.toLowerCase() && address !== address.toUpperCase()) return null;
  const s = address.toLowerCase();
  const sep = s.lastIndexOf("1");
  if (sep < 1 || sep + 8 > s.length || s.slice(0, sep) !== hrp) return null;
  const data = [];
  for (const c of s.slice(sep + 1)) {
    const d = CHARSET.indexOf(c);
    if (d < 0) return null;
    data.push(d);
  }
  const version = data[0];
  if (version > 16) return null;
  if (polymod(hrpExpand(hrp).concat(data)) !== (version === 0 ? BECH32_CONST : BECH32M_CONST)) return null;
  const program = convertBits(data.slice(1, data.length - 6), 5, 8, false);
  if (!program || program.length < 2 || program.length > 40) return null;
  if (version === 0 && program.length !== 20 && program.length !== 32) return null;
  return { version, program: Uint8Array.from(program) };
}

// ---------------------------------------------------------------------------
// Scripts: their type and mainnet address.
// ---------------------------------------------------------------------------

const OP_0 = 0x00;
const OP_1 = 0x51;
const OP_16 = 0x60;
const OP_RETURN = 0x6a;
const OP_DUP = 0x76;
const OP_EQUAL = 0x87;
const OP_EQUALVERIFY = 0x88;
const OP_HASH160 = 0xa9;
const OP_CHECKSIG = 0xac;
const OP_CHECKMULTISIG = 0xae;

// The pushes of a script, or a text saying why it isn't pushes only (a
// push runs past its end, or an opcode isn't a push). Each push is the
// pushed bytes, or a small number for OP_0 and OP_1 to OP_16 (and -1 for
// OP_1NEGATE).
const PAST_END = "a push past the script's end";
function pushes(script, from) {
  const out = [];
  let i = from;
  while (i < script.length) {
    const op = script[i++];
    let n;
    if (op === 0) {
      out.push(0);
      continue;
    } else if (op <= 0x4b) n = op;
    else if (op === 0x4c) {
      if (i + 1 > script.length) return PAST_END;
      n = script[i];
      i += 1;
    } else if (op === 0x4d) {
      if (i + 2 > script.length) return PAST_END;
      n = script[i] | (script[i + 1] << 8);
      i += 2;
    } else if (op === 0x4e) {
      if (i + 4 > script.length) return PAST_END;
      n = (script[i] | (script[i + 1] << 8) | (script[i + 2] << 16) | (script[i + 3] << 24)) >>> 0;
      i += 4;
    } else if (op === 0x4f) {
      out.push(-1);
      continue;
    } else if (op >= OP_1 && op <= OP_16) {
      out.push(op - 0x50);
      continue;
    } else return `an opcode that isn't a push (0x${op.toString(16).padStart(2, "0")})`;
    if (i + n > script.length) return PAST_END;
    out.push(script.subarray(i, i + n));
    i += n;
  }
  return out;
}

const NAMES = {
  p2pk: "P2PK",
  p2pkh: "P2PKH",
  p2sh: "P2SH",
  v0_p2wpkh: "P2WPKH",
  v0_p2wsh: "P2WSH",
  v1_p2tr: "P2TR",
  anchor: "P2A (anchor)",
  op_return: "OP_RETURN",
  empty: "empty",
};

// A script's type and mainnet address:
//   { type, name, address (or null), detail (or null) }
// `type` as Esplora names it where it has a name (p2pk, p2pkh, p2sh,
// v0_p2wpkh, v0_p2wsh, v1_p2tr, op_return, empty), else anchor, multisig,
// witness_vN (a later witness version), or nonstandard.
export function classifyScript(bytes) {
  const s = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  const n = s.length;
  const make = (type, address = null, detail = null, name = NAMES[type]) => ({ type, name, address, detail });
  if (n === 0) return make("empty");
  if (n === 25 && s[0] === OP_DUP && s[1] === OP_HASH160 && s[2] === 20 && s[23] === OP_EQUALVERIFY && s[24] === OP_CHECKSIG) {
    return make("p2pkh", base58CheckEncode(Uint8Array.of(0x00, ...s.subarray(3, 23))));
  }
  if (n === 23 && s[0] === OP_HASH160 && s[1] === 20 && s[22] === OP_EQUAL) {
    return make("p2sh", base58CheckEncode(Uint8Array.of(0x05, ...s.subarray(2, 22))));
  }
  // A witness program: a version opcode, then one push of 2 to 40 bytes.
  if (n >= 4 && n <= 42 && (s[0] === OP_0 || (s[0] >= OP_1 && s[0] <= OP_16)) && s[1] === n - 2) {
    const version = s[0] === OP_0 ? 0 : s[0] - 0x50;
    const program = s.subarray(2);
    if (version === 0) {
      if (program.length === 20) return make("v0_p2wpkh", segwitEncode("bc", 0, program));
      if (program.length === 32) return make("v0_p2wsh", segwitEncode("bc", 0, program));
      return make("nonstandard", null, "witness v0 program of " + program.length + " bytes", "non-standard");
    }
    const address = segwitEncode("bc", version, program);
    if (version === 1 && program.length === 32) return make("v1_p2tr", address);
    if (version === 1 && program.length === 2 && program[0] === 0x4e && program[1] === 0x73) return make("anchor", address);
    return make("witness_v" + version, address, null, "witness v" + version);
  }
  if ((n === 35 && s[0] === 33 && s[34] === OP_CHECKSIG) || (n === 67 && s[0] === 65 && s[66] === OP_CHECKSIG)) {
    return make("p2pk", null, "public key " + toHex(s.subarray(1, n - 1)));
  }
  if (s[0] === OP_RETURN) {
    const data = pushes(s, 1);
    return make("op_return", null, Array.isArray(data) ? opReturnText(data) : `data not decoded: ${data}`);
  }
  // Bare multisig: OP_m <keys> OP_n OP_CHECKMULTISIG.
  if (n >= 37 && s[n - 1] === OP_CHECKMULTISIG) {
    const p = pushes(s.subarray(0, n - 1), 0);
    if (Array.isArray(p) && p.length >= 3) {
      const m = p[0];
      const k = p[p.length - 1];
      const keys = p.slice(1, -1);
      if (typeof m === "number" && typeof k === "number" && m >= 1 && m <= k && k === keys.length && keys.every((x) => typeof x !== "number" && (x.length === 33 || x.length === 65))) {
        return make("multisig", null, null, "bare multisig " + m + "-of-" + k);
      }
    }
  }
  return make("nonstandard", null, null, "non-standard");
}

function opReturnText(data) {
  const parts = data.map((d) => (typeof d === "number" ? "OP_" + d : printable(d) ?? toHex(d)));
  return parts.length ? parts.join(" ") : "no data";
}

// The bytes as text if they're printable ASCII, else null.
export function printable(bytes) {
  if (bytes.length === 0) return null;
  let s = "";
  for (const b of bytes) {
    if (b < 0x20 || b >= 0x7f) return null;
    s += String.fromCharCode(b);
  }
  return s;
}

// The script a mainnet address pays, as { script, ...classifyScript }, or
// { error } saying why it isn't one.
export function addressToScript(text) {
  const a = text.trim();
  const lower = a.toLowerCase();
  if (lower.startsWith("bc1")) {
    const r = segwitDecode("bc", a);
    if (!r) return { error: "not a valid Bech32/Bech32m address (a wrong checksum, length or witness version)" };
    const script = Uint8Array.of(r.version === 0 ? OP_0 : 0x50 + r.version, r.program.length, ...r.program);
    return { script, ...classifyScript(script) };
  }
  if (lower.startsWith("tb1") || lower.startsWith("bcrt1")) {
    return { error: "a testnet or regtest address: this explorer follows Bitcoin mainnet" };
  }
  // Base58 decodes in time quadratic in the length: past the longest
  // Base58Check address (25 bytes, 35 characters) it isn't decoded.
  if (a.length > 35) return { error: "not a mainnet address: neither Bech32 nor Base58Check (at most 35 characters)" };
  const payload = base58CheckDecode(a);
  if (!payload) return { error: "not a mainnet address: neither Bech32 nor Base58Check with a valid checksum" };
  if (payload.length !== 21) return { error: "a Base58Check string of " + payload.length + " bytes, not an address" };
  const hash = payload.subarray(1);
  let script;
  if (payload[0] === 0x00) script = Uint8Array.of(OP_DUP, OP_HASH160, 20, ...hash, OP_EQUALVERIFY, OP_CHECKSIG);
  else if (payload[0] === 0x05) script = Uint8Array.of(OP_HASH160, 20, ...hash, OP_EQUAL);
  else if (payload[0] === 0x6f || payload[0] === 0xc4) return { error: "a testnet address: this explorer follows Bitcoin mainnet" };
  else return { error: "a Base58Check string with version byte " + payload[0] + ", not a mainnet address" };
  return { script, ...classifyScript(script) };
}
