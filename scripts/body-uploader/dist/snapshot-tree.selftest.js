/**
 * Self-test of snapshot-tree.ts: for every tree size up to 70, the root and
 * every audit path against the recursive definitions of RFC 6962 (as
 * set-e2e.ts and Snapshot.test.mo make them), and each path verified by
 * RFC 9162's algorithm (2.1.3.2) back to the root.
 *
 *   node dist/snapshot-tree.selftest.js
 */
import { Tree, leafHash, nodeHash } from "./snapshot-tree.js";
function split(n) {
    let k = 1;
    while (k * 2 < n)
        k *= 2;
    return k;
}
function mth(leaves) {
    if (leaves.length === 1)
        return leaves[0];
    const k = split(leaves.length);
    return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
function pathOf(leaves, m) {
    const n = leaves.length;
    if (n <= 1)
        return [];
    const k = split(n);
    return m < k
        ? [...pathOf(leaves.slice(0, k), m), mth(leaves.slice(k))]
        : [...pathOf(leaves.slice(k), m - k), mth(leaves.slice(0, k))];
}
// RFC 9162, 2.1.3.2: the root that leaf `m` of `n` and its path give.
function rootFrom(leaf, m, n, path) {
    if (m >= n)
        return null;
    let fn = m;
    let sn = n - 1;
    let r = leaf;
    for (const p of path) {
        if (sn === 0)
            return null;
        if (fn % 2 === 1 || fn === sn) {
            r = nodeHash(p, r);
            if (fn % 2 === 0)
                while (fn % 2 === 0 && fn !== 0) {
                    fn >>= 1;
                    sn >>= 1;
                }
        }
        else
            r = nodeHash(r, p);
        fn >>= 1;
        sn >>= 1;
    }
    return sn === 0 ? r : null;
}
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
let checks = 0;
function check(ok, what) {
    checks += 1;
    if (!ok)
        throw new Error(`FAIL ${what}`);
}
for (let n = 1; n <= 70; n++) {
    const leaves = Array.from({ length: n }, (_, i) => leafHash(Uint8Array.of(i, i >> 8, 7)));
    const t = new Tree(leaves);
    const root = mth(leaves);
    check(eq(t.root(), root), `root of ${n}`);
    for (let m = 0; m < n; m++) {
        const p = t.path(m);
        const want = pathOf(leaves, m);
        check(p.length === want.length && p.every((x, i) => eq(x, want[i])), `path ${m} of ${n}`);
        const r = rootFrom(leaves[m], m, n, p);
        check(r !== null && eq(r, root), `path ${m} of ${n} verifies`);
        if (n > 1)
            check(rootFrom(leaves[m], (m + 1) % n, n, p) === null || !eq(rootFrom(leaves[m], (m + 1) % n, n, p), root), `path ${m} of ${n} at another index`);
    }
}
console.log(`snapshot-tree selftest: ${checks} checks passed`);
