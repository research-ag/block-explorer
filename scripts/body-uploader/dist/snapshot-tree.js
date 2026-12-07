/**
 * The UTXO snapshot's tree (RFC 6962, 2.1): MTH over the chunks' leaf
 * hashes, and audit paths (RFC 9162, 2.1.3.1), as Snapshot.mo and
 * scripts/utxo-snapshot.py make them. Subtree roots are memoized, so a path
 * costs O(log n) once the first has been made.
 */
import { createHash } from "node:crypto";
const sha256 = (...parts) => {
    const h = createHash("sha256");
    for (const p of parts)
        h.update(p);
    return new Uint8Array(h.digest());
};
export const leafHash = (c) => sha256(Uint8Array.of(0), c);
export const nodeHash = (l, r) => sha256(Uint8Array.of(1), l, r);
// The largest power of two below n (n >= 2).
function split(n) {
    let k = 1;
    while (k * 2 < n)
        k *= 2;
    return k;
}
export class Tree {
    leaves;
    memo = new Map();
    constructor(leaves) {
        this.leaves = leaves;
        if (leaves.length === 0)
            throw new Error("no leaves");
    }
    // MTH of leaves [start, start + n).
    sub(start, n) {
        if (n === 1)
            return this.leaves[start];
        const key = `${start}:${n}`;
        const hit = this.memo.get(key);
        if (hit)
            return hit;
        const k = split(n);
        const h = nodeHash(this.sub(start, k), this.sub(start + k, n - k));
        this.memo.set(key, h);
        return h;
    }
    root() {
        return this.sub(0, this.leaves.length);
    }
    // The audit path of leaf m, leaf to root.
    path(m) {
        const out = [];
        let start = 0;
        let n = this.leaves.length;
        const up = [];
        while (n > 1) {
            const k = split(n);
            if (m - start < k) {
                up.push(this.sub(start + k, n - k));
                n = k;
            }
            else {
                up.push(this.sub(start, k));
                start += k;
                n -= k;
            }
        }
        for (let i = up.length - 1; i >= 0; i--)
            out.push(up[i]);
        return out;
    }
}
