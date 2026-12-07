// @testmode wasi
// Tests for the chunk verifier of push_body_chunk as the explorer sets it up:
// merkle's Bitcoin.verifier, created idle, one verifier kept across blocks and
// reset for each, no backup. Valid chunkings verify and complete; a wrong
// proof, a wrong leaf, a premature last chunk and mutated blocks
// (CVE-2012-2459) are rejected, each with its reason; any rejected chunk fails
// the verifier, which is why the canister traps on it (with the reason in the
// message); a reset makes a failed or complete verifier usable again. Proofs
// come from merkle's MerkleTree.rightPeaks.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Nat "mo:core/Nat";

import Sha256 "mo:sha2/Sha256";

import Bitcoin "mo:merkle/Bitcoin";
import Chunks "mo:merkle/Chunks";
import MerkleTree "mo:merkle/MerkleTree";

let MAX_DEPTH = 20;

// Distinct leaves: SHA-256 of the index as 4 little-endian bytes.
func txid(i : Nat) : Blob {
  let d = Sha256.new(#sha256);
  d.writeBlob(Array.toBlob([Nat.toNat8(i % 256), Nat.toNat8((i / 256) % 256), 0, 0]));
  d.sum();
};

func txids(n : Nat) : [Blob] = Array.tabulate<Blob>(n, txid);

func slice(a : [Blob], lo : Nat, hi : Nat) : [Blob] = Array.tabulate<Blob>(hi - lo : Nat, func(i) = a[lo + i]);

// The proof for a chunk of `t` that ends at leaf m.
func proofFor(t : [Blob], m : Nat) : [Blob] = MerkleTree.rightPeaks(Bitcoin.merkleTree(t), m);

// The explorer's verifier, aimed at the block with root `root`.
func fresh(root : Blob) : Chunks.Verifier {
  let v = Bitcoin.verifier(MAX_DEPTH);
  v.reset(root);
  v;
};

// Whether `v` rejects the chunk, for the reason `r`.
func rejects(v : Chunks.Verifier, leaves : [Blob], proof : [Blob], r : Chunks.Reject) : Bool {
  not v.advance(leaves, proof) and v.rejection() == ?r;
};

// A verifier for the real list `t`, with the chunks [0, b1), [b1, b2), ...
// accepted. True if they all verified.
func verifierAfter(t : [Blob], bounds : [Nat]) : (Chunks.Verifier, Bool) {
  let v = fresh(Bitcoin.merkleRoot(t));
  var lo = 0;
  for (hi in bounds.values()) {
    if (not v.advance(slice(t, lo, hi), proofFor(t, hi))) return (v, false);
    lo := hi;
  };
  (v, true);
};

suite(
  "Chunks (Bitcoin.verifier, reset per block, no backup)",
  func() {

    test(
      "a verifier is on maxDepth + 2 hashers and starts idle, accepting nothing until reset",
      func() {
        let v = Bitcoin.verifier(MAX_DEPTH);
        assert v.tree.hasher.size() == MAX_DEPTH + 2;
        assert v.state == #idle and v.count() == 0;
        let t = txids(3);
        assert not v.advance(t, []);
        assert v.state == #idle and v.rejection() == null and not v.broken();
        v.reset(Bitcoin.merkleRoot(t));
        assert v.state == #running;
        assert v.advance(t, []) and v.complete();
      },
    );

    test(
      "one verifier serves block after block, reset for each",
      func() {
        let v = Bitcoin.verifier(MAX_DEPTH);
        // Block A (13 txids) in chunks of 4.
        let a = txids(13);
        v.reset(Bitcoin.merkleRoot(a));
        var lo = 0;
        for (hi in [4, 8, 12, 13].values()) {
          assert v.advance(slice(a, lo, hi), proofFor(a, hi));
          lo := hi;
        };
        assert v.complete();
        // Block B: a rejected chunk leaves the tree half-updated ...
        let b = Array.tabulate<Blob>(9, func(i) = txid(100 + i));
        v.reset(Bitcoin.merkleRoot(b));
        assert v.advance(slice(b, 0, 3), proofFor(b, 3));
        assert rejects(v, slice(b, 3, 6), proofFor(b, 3), #rootMismatch);
        assert v.broken();
        // ... and after a reset the same verifier still verifies B.
        v.reset(Bitcoin.merkleRoot(b));
        assert v.count() == 0 and not v.broken() and v.rejection() == null;
        assert v.advance(slice(b, 0, 5), proofFor(b, 5));
        assert v.advance(slice(b, 5, 9), []);
        assert v.complete();
        // Block C (a single txid) in one chunk, and A again.
        let c = [txid(200)];
        v.reset(Bitcoin.merkleRoot(c));
        assert v.advance(c, []);
        v.reset(Bitcoin.merkleRoot(a));
        assert v.advance(a, []);
      },
    );

    test(
      "every chunking of every list verifies and completes",
      func() {
        for (n in [1, 2, 3, 5, 6, 7, 8, 9, 13, 16, 17, 33].values()) {
          let t = txids(n);
          for (size in [1, 2, 3, 4, 7, n].values()) {
            var bounds : [Nat] = [];
            var hi = size;
            while (hi < n) { bounds := bounds.concat([hi]); hi += size };
            bounds := bounds.concat([n]);
            let (v, ok) = verifierAfter(t, bounds);
            assert ok;
            assert v.complete() and v.count() == n.toNat64();
          };
        };
      },
    );

    test(
      "a wrong proof is rejected",
      func() {
        let t = txids(7);
        let first = slice(t, 0, 3);
        let start = func() : Chunks.Verifier = fresh(Bitcoin.merkleRoot(t));
        // The proof for another boundary.
        assert rejects(start(), first, proofFor(t, 4), #rootMismatch);
        // An empty proof: a premature last chunk.
        assert rejects(start(), first, [], #rootMismatch);
        // A proof with its last peak missing, and one with an extra peak.
        let p3 = proofFor(t, 3);
        assert rejects(start(), first, slice(p3, 0, p3.size() - 1 : Nat), #rootMismatch);
        assert rejects(start(), first, p3.concat([txid(99)]), #rootMismatch);
        // A later chunk, after a valid prefix.
        let (v, ok) = verifierAfter(t, [3]);
        assert ok;
        assert rejects(v, slice(t, 3, 5), p3, #rootMismatch);
      },
    );

    test(
      "a wrong leaf is rejected",
      func() {
        let t = txids(7);
        let p3 = proofFor(t, 3);
        let v = fresh(Bitcoin.merkleRoot(t));
        assert rejects(v, [t[0], txid(40), t[2]], p3, #rootMismatch);
        let (w, ok) = verifierAfter(t, [3]);
        assert ok;
        assert rejects(w, [txid(40), txid(41)], proofFor(t, 5), #rootMismatch);
      },
    );

    test(
      "a last chunk must end at the last leaf",
      func() {
        let t = txids(7);
        let (v, ok) = verifierAfter(t, [5]);
        assert ok;
        assert rejects(v, slice(t, 5, 6), [], #rootMismatch);
      },
    );

    test(
      "mutated blocks (CVE-2012-2459) are rejected on equal siblings",
      func() {
        // [a, b, c] and [a, b, c, c] share their root.
        let t3 = txids(3);
        let m3 : [Blob] = [t3[0], t3[1], t3[2], t3[2]];
        assert rejects(fresh(Bitcoin.merkleRoot(t3)), m3, [], #equalSiblings);
        // The duplicate tail in a last chunk, after a genuine prefix.
        let (v, ok) = verifierAfter(t3, [2]);
        assert ok;
        assert rejects(v, [t3[2], t3[2]], [], #equalSiblings);
        // A duplicated pair one level up: [a..f] and [a..f, e, f].
        let t6 = txids(6);
        let m6 = t6.concat([t6[4], t6[5]]);
        assert rejects(fresh(Bitcoin.merkleRoot(t6)), m6, [], #equalSiblings);
        // A repeated txid elsewhere: [a, a] has no valid root to match, and
        // its equal siblings are caught first.
        let ta : [Blob] = [txid(1), txid(1)];
        assert rejects(fresh(txid(0)), ta, [], #equalSiblings);
        // At an odd offset the chunk's first txid is added alone and the
        // rest in pairs. A repeat of the txid before the chunk meets it as
        // the lone txid; the mutated tail [c, c] of [a, b, c] meets itself
        // inside a pair.
        let (w, okw) = verifierAfter(t3, [1]);
        assert okw;
        assert rejects(w, [t3[0], t3[1], t3[2]], [], #equalSiblings);
        let (x, okx) = verifierAfter(t3, [1]);
        assert okx;
        assert rejects(x, [t3[1], t3[2], t3[2]], [], #equalSiblings);
      },
    );

    test(
      "a chunk rejected after its leaves went in fails the verifier: the caller must trap",
      func() {
        let t = txids(7);
        let (v, ok) = verifierAfter(t, [3]);
        assert ok and not v.broken();
        // The wrong proof is rejected after the chunk's leaves went in ...
        assert rejects(v, slice(t, 3, 5), proofFor(t, 3), #rootMismatch);
        assert v.broken() and v.count() == 5;
        // ... so the verifier accepts nothing more, the right chunk included,
        // and keeps the first reason.
        assert not v.advance(slice(t, 3, 5), proofFor(t, 5));
        assert v.rejection() == ?#rootMismatch;
      },
    );

    test(
      "a chunk refused before any leaf is added fails the verifier too",
      func() {
        let t = txids(7);
        // An empty chunk, a malformed txid, a malformed proof, and a proof
        // longer than the tree has levels: each is refused without touching
        // the tree, and still fails the verifier.
        let bad : [([Blob], [Blob], Chunks.Reject)] = [
          ([], proofFor(t, 3), #emptyChunk),
          ([t[3], "\00"], proofFor(t, 5), #malformedLeaf),
          (slice(t, 3, 5), ["\00"], #malformedProof),
          (slice(t, 3, 5), Array.tabulate<Blob>(MAX_DEPTH + 1, txid), #tooLongProof),
        ];
        for ((leaves, proof, reason) in bad.values()) {
          let (v, ok) = verifierAfter(t, [3]);
          assert ok;
          assert rejects(v, leaves, proof, reason);
          assert v.broken() and v.count() == 3;
          assert not v.advance(slice(t, 3, 7), []);
        };
        // More leaves than the tree has room for: a verifier for at most 2^2.
        let small = Bitcoin.verifier(2);
        let t5 = txids(5);
        small.reset(Bitcoin.merkleRoot(t5));
        assert rejects(small, t5, [], #tooManyLeaves);
        assert small.count() == 0;
      },
    );

    test(
      "a complete verifier accepts nothing more",
      func() {
        let t = txids(5);
        let (v, ok) = verifierAfter(t, [5]);
        assert ok and v.complete();
        assert not v.advance([txid(9)], []);
        assert v.complete() and v.rejection() == null;
      },
    );
  },
);
