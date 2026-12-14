// Gate A: what Mempool.mo reads of the chain, with the same names and
// signatures as block_explorer's Chain.mo, so that Mempool.mo compiles as
// it is. Here the chain is the prototype's: its headers (`hashAt`,
// `mtpAt`), its UTXO table (`hasTx`) and the block it is applying.
//
// The prototype applies a block whole, in one message: no transaction is
// ever in a block whose txids are known but whose spends aren't applied
// yet, so `indexedTxLocation` (block_explorer's "held") is always null.
import Array "mo:core/Array";
import Nat "mo:core/Nat";

import Prim "mo:⛔";

module {
  public type StoredBlock = {
    hash : Blob;
    height : Nat;
    cumWork : Nat;
    value : Blob; // HeaderValue blob: zeros but the first-seen time (s)
    prevHash : Blob;
    isCanonical : Bool;
  };

  public type BodyInfo = {
    height : Nat;
    tx_count : Nat;
    first_tx_index : Nat;
    canonical_indexed : Bool;
  };

  public type TxCanonLoc = { height : Nat; position : Nat; index : Nat };

  // The block being applied: its F's start at `first` (a running count of
  // transactions applied, as block_explorer's F).
  public type Applying = { hash : Blob; height : Nat; first : Nat; txids : [Blob]; seen : Nat32 };

  public type State = {
    var bodiesNextHeight : Nat; // the tip's height + 1
    hashAt : Nat -> ?Blob;
    mtpAt : Nat -> ?Nat32;
    // When the canister first saw the block at a height (s; 0 unknown).
    seenAt : Nat -> ?Nat32;
    // The height of an unspent output of `txid` in the table: Core's
    // "txn-already-known" test.
    hasTx : Blob -> ?Nat;
    var applying : ?Applying;
  };

  // HeaderValue's 80 bytes: the first-seen time at 28 (LE), zeros else.
  func valueOf(seen : Nat32) : Blob = Prim.arrayToBlob(
    Prim.Array_tabulate<Nat8>(80, func i = if (i >= 28 and i < 32) Prim.natToNat8(Prim.nat32ToNat((seen >> Prim.natToNat32(8 * (i - 28 : Nat))) & 0xff)) else 0)
  );

  func stored(hash : Blob, height : Nat, seen : Nat32) : StoredBlock = {
    hash;
    height;
    cumWork = 0;
    value = valueOf(seen);
    prevHash = "";
    isCanonical = true;
  };

  // The block being applied counts as canonical at its height.
  public func canonicalAt(self : State, height : Nat) : ?StoredBlock {
    switch (self.applying) {
      case (?a) if (a.height == height) return ?stored(a.hash, height, a.seen);
      case null {};
    };
    switch (self.hashAt(height)) {
      case (?h) ?stored(h, height, switch (self.seenAt(height)) { case (?s) s; case null 0 });
      case null null;
    };
  };

  public func byHashInternal(self : State, hash : Blob) : ?StoredBlock = switch (self.applying) {
    case (?a) if (a.hash == hash) ?stored(hash, a.height, a.seen) else null;
    case null null;
  };

  public func mediantimeOf(self : State, b : StoredBlock) : Nat32 = switch (self.mtpAt(b.height)) {
    case (?m) m;
    case null 0;
  };

  public func bodyAt(self : State, height : Nat) : ?BodyInfo = switch (self.applying) {
    case (?a) if (a.height == height) ?{ height; tx_count = a.txids.size(); first_tx_index = a.first; canonical_indexed = true } else null;
    case null null;
  };

  public func txIndexOf(self : State, txid : Blob) : ?(Nat, Nat) = switch (self.hasTx(txid)) {
    case (?h) ?(0, h);
    case null null;
  };

  public func txidAtIndex(self : State, f : Nat) : ?(Blob, Nat) = switch (self.applying) {
    case (?a) if (f >= a.first and f < a.first + a.txids.size()) ?(a.txids[f - a.first : Nat], a.height) else null;
    case null null;
  };

  public func indexedTxLocation(self : State, txid : Blob) : ?TxCanonLoc { ignore (self, txid); null };

  public func firstTxOfHash(self : State, hash : Blob) : ?Nat = switch (self.applying) {
    case (?a) if (a.hash == hash) ?a.first else null;
    case null null;
  };

  public func txCountOf(self : State, b : StoredBlock) : ?Nat = switch (self.applying) {
    case (?a) if (a.height == b.height) ?a.txids.size() else null;
    case null null;
  };

  func slice(txids : [Blob], offset : Nat, limit : Nat) : [Blob] {
    if (offset >= txids.size()) return [];
    let n = Nat.min(limit, txids.size() - offset : Nat);
    Array.tabulate<Blob>(n, func i = txids[offset + i]);
  };

  public func blockTxidsOf(self : State, b : StoredBlock, offset : Nat, limit : Nat) : [Blob] = switch (self.applying) {
    case (?a) if (a.height == b.height) slice(a.txids, offset, limit) else [];
    case null [];
  };

  public func blockTxids(self : State, hash : Blob, offset : Nat, limit : Nat) : [Blob] = switch (self.applying) {
    case (?a) if (a.hash == hash) slice(a.txids, offset, limit) else [];
    case null [];
  };

  public func new(hashAt : Nat -> ?Blob, mtpAt : Nat -> ?Nat32, seenAt : Nat -> ?Nat32, hasTx : Blob -> ?Nat) : State = {
    var bodiesNextHeight = 0;
    hashAt;
    mtpAt;
    seenAt;
    hasTx;
    var applying = null;
  };

};
