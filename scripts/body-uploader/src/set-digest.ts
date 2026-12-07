/**
 * The UTXO set's digest, as `scripts/utxo-snapshot.py digest` makes it from
 * a node's dumptxoutset: each coin hashed (SHA-256 of txid in internal
 * order, vout as 4 bytes LE, amount as 8 bytes LE, and the script), and per
 * bucket of coins by the hash's first 2 bytes, the count and the sum of the
 * hashes read as little-endian numbers, mod 2^256. Two sets with the same
 * digests are the same set, but for a collision; the buckets that differ
 * say where to look.
 */

import { createHash } from "node:crypto";

export const BUCKETS = 1 << 16;
const MOD = 1n << 256n;

export function coinHash(txid: Uint8Array, vout: number, amount: bigint, script: Uint8Array): Uint8Array {
  const n = Buffer.alloc(12);
  n.writeUInt32LE(vout, 0);
  n.writeBigUInt64LE(amount, 4);
  return new Uint8Array(createHash("sha256").update(txid).update(n).update(script).digest());
}

export const bucketOf = (h: Uint8Array) => (h[0] << 8) | h[1];

export class Digest {
  counts = new Array<number>(BUCKETS).fill(0);
  sums = new Array<bigint>(BUCKETS).fill(0n);

  add(h: Uint8Array): void {
    const b = bucketOf(h);
    const v = Buffer.from(h.buffer, h.byteOffset, 32);
    const x = v.readBigUInt64LE(0) | (v.readBigUInt64LE(8) << 64n) | (v.readBigUInt64LE(16) << 128n) | (v.readBigUInt64LE(24) << 192n);
    this.counts[b] += 1;
    this.sums[b] += x;
  }

  // As digest.json lists them: "count:sum", the sum as 64 hex digits.
  buckets(): string[] {
    return this.counts.map((c, b) => `${c}:${(this.sums[b] % MOD).toString(16).padStart(64, "0")}`);
  }
}
