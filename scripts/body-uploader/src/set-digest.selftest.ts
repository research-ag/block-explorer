/**
 * Self-test of set-digest.ts against scripts/utxo-snapshot.py's coin_hash:
 * the hash of one coin, and a bucket's sum wrapping mod 2^256.
 *
 *   node dist/set-digest.selftest.js
 */

import { Digest, bucketOf, coinHash } from "./set-digest.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
function check(ok: boolean, what: string) {
  if (!ok) throw new Error(`FAIL ${what}`);
}

// python3 -c "import utxo-snapshot as u; u.coin_hash(bytes(range(32)), 1, 5000, b'\x00\x14' + bytes(20))"
const txid = Uint8Array.from({ length: 32 }, (_, i) => i);
const script = Uint8Array.from([0x00, 0x14, ...new Array(20).fill(0)]);
const h = coinHash(txid, 1, 5000n, script);
check(hex(h) === "b7a189fdc60af03170546a448b3c41ae22cca4743ded7f3c339a962ef40b0acf", `coin hash ${hex(h)}`);

const d = new Digest();
const ff = new Uint8Array(32).fill(0xff);
d.add(ff);
d.add(ff);
d.add(h);
check(d.buckets()[bucketOf(ff)] === `2:${"f".repeat(63)}e`, `a wrapped sum: ${d.buckets()[bucketOf(ff)]}`);
check(d.counts[bucketOf(h)] === 1, "the coin's bucket");
check(d.buckets()[bucketOf(h)] === `1:${hex(Uint8Array.from(h).reverse())}`, "a sum of one: the hash read little-endian");
console.log("set-digest selftest: passed");
