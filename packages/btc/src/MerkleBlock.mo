// bitcoind's merkleblock (CMerkleBlock, BIP37) for one transaction: what
// `gettxoutproof` returns, and Esplora's `/tx/:txid/merkleblock-proof`.
// Pure: no state, safe to import from tests.
//
// Layout:
//   header      80   the block header
//   tx count     4   uint32 LE
//   hashes           CompactSize count, then 32 bytes each, internal order
//   flags            CompactSize byte count, then the flag bits, LSB first
//
// The hashes and flags are BIP37's partial Merkle tree, from a depth-first
// walk from the root. A node not above the matched leaf, or the leaf
// itself, gives flag 0 or 1 and its hash; a node above it gives flag 1 and
// descends into both children (only the left one if there is no right
// one, as Bitcoin pairs it with itself).

import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import VarArray "mo:core/VarArray";

import Bytes "Bytes";
import Tx "Tx";

module {

  // The merkleblock that matches the leaf at `pos` of Bitcoin's Merkle tree
  // `levels` under the 80-byte `header`. `levels` holds the tree's nodes,
  // the txids (internal order) first and the root alone last; a node
  // without a partner is paired with itself, and the levels hold only the
  // nodes over real leaves (the `levels` of the `merkle` package's
  // `Bitcoin.merkleTree`). Traps unless `pos` is a leaf.
  public func encode(header : Blob, levels : [[Blob]], pos : Nat) : Blob {
    assert pos < levels[0].size();
    let hashes = List.empty<Blob>();
    let flags = List.empty<Bool>();
    func walk(h : Nat, p : Nat) {
      let above = pos / (2 ** h) == p; // the subtree holds the leaf at `pos`
      flags.add(above);
      if (h == 0 or not above) {
        hashes.add(levels[h][p]);
        return;
      };
      walk(h - 1 : Nat, 2 * p);
      if (2 * p + 1 < levels[h - 1 : Nat].size()) walk(h - 1 : Nat, 2 * p + 1);
    };
    walk(levels.size() - 1 : Nat, 0);

    let hashCount = Tx.compactSizeBytes(hashes.size());
    let flagBytes = (flags.size() + 7) / 8;
    let flagCount = Tx.compactSizeBytes(flagBytes);
    let out = VarArray.repeat<Nat8>(0, header.size() + 4 + hashCount.size() + 32 * hashes.size() + flagCount.size() + flagBytes);
    var j = 0;
    func put(b : Blob) {
      for (byte in b.values()) { out[j] := byte; j += 1 };
    };
    put(header);
    Bytes.writeLE32(out, j, levels[0].size().toNat32());
    j += 4;
    put(hashCount);
    for (h in hashes.values()) put(h);
    put(flagCount);
    var k = 0;
    for (f in flags.values()) {
      if (f) out[j + k / 8] := out[j + k / 8] | ((1 : Nat8) << (k % 8).toNat8());
      k += 1;
    };
    out.toBlob();
  };

};
