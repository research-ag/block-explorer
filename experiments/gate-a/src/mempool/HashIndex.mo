/// An unordered map from `Blob` keys to values on the heap, laid out for
/// the IC's page charges. Every message pays 80K instructions for each
/// 64 KiB page it touches and 160K for each it writes, heap included.
///
/// A mo:core `Map` keeps boxed `(key, value)` tuples in a B-tree, and every
/// key is a `Blob` of its own, so a lookup's comparisons land on scattered
/// pages. On Linux PocketIC (4 KiB pages, charged as on mainnet) that cost
/// 1.1–2.2M instructions alone in a message and 0.7–1.7M at ten to a
/// message, for 3,000–200,000 entries. This index cost 83–163K for a miss and
/// 0.25–0.4M for a hit alone in a message, at any size.
///
/// **How it's laid out:** open addressing with linear probing, over two
/// parallel arrays:
/// - `tags`: for each slot, 0 when it's empty, or else the low 30 bits of the
///   key's hash with bit 30 set. They are small scalars, stored unboxed, 16,384
///   to a page on wasm32 (8,192 on wasm64), so a run of probes stays on one
///   page. Gate A: wasm32 keeps a Nat32 unboxed only below 2^31, so the
///   wasm64 original's bit-31 tags were each a box of their own (and so was
///   every hash and tag passed or returned).
/// - `items`: for each slot, its key and value. Read only when a tag matches.
///
/// **What an operation touches:** a miss reads one page of `tags`. A hit adds
/// the item, its key and its value. An insert writes a slot of each array.
///
/// **The hash** reads a key's length, its first 8 bytes and its last 4.
/// Reading a key's byte costs Motoko about 30 instructions, and hashing all
/// of a txid's cost more than a B-tree's comparisons. Those 12 bytes tell
/// apart the keys it's made for: hashes (txids, script hashes: 96 of their
/// bits), and a txid with an output's index (outpoints: 64 bits of the
/// txid, and the index). Keys that agree in those bytes share a tag and a
/// run: still found, by comparing keys, but slower; for these keys that
/// takes a 64-bit collision of hashes. It is keyed with a seed that should
/// be secret (`reseed` from `raw_rand`), so keys can't be chosen to pile
/// into one run. Even a long run stays mostly on the same few pages: it
/// costs instructions, not pages.
///
/// **Deletion** shifts the rest of the run back, so there are no tombstones.
/// An entry's home slot is its tag's low bits, so the shift reads no key.
///
/// **Size:** the table doubles past half full and halves below an eighth, so
/// a drained index gives its memory back.
///
/// **Iteration** is in table order, which a resize or a new seed changes.
/// Nothing may change the index while one of its iterators runs.
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Types "mo:core/Types";
import VarArray "mo:core/VarArray";

import Prim "mo:⛔";

import Prof "../Prof";

module {
  public type HashIndex<V> = {
    // Gate A's profiler (Prof.mo) and this index's bucket.
    prof : Prof.Prof;
    bucket : Nat;
    var tags : [var Nat32];
    var items : [var ?(Blob, V)];
    var size : Nat;
    var seed : Nat64;
  };

  let MIN_SLOTS = 8;
  // Gate A: bit 30, not 31, so that a tag stays below 2^31, unboxed on
  // wasm32.
  let FULL : Nat32 = 0x4000_0000;

  // A seed's low 60 bits: a Nat64 below 2^60 is kept unboxed.
  func seed60(seed : Nat64) : Nat64 = seed & 0x0FFF_FFFF_FFFF_FFFF;

  /// An empty index, hashing with `seed` (its low 60 bits).
  public func empty<V>(seed : Nat64) : HashIndex<V> = emptyIn(seed, Prof.off(), Prof.OTHER);

  public func emptyIn<V>(seed : Nat64, prof : Prof.Prof, bucket : Nat) : HashIndex<V> = {
    prof;
    bucket;
    var tags = VarArray.repeat<Nat32>(0, MIN_SLOTS);
    var items = VarArray.repeat<?(Blob, V)>(null, MIN_SLOTS);
    var size = 0;
    var seed = seed60(seed);
  };

  public func size<V>(self : HashIndex<V>) : Nat = self.size;

  public func isEmpty<V>(self : HashIndex<V>) : Bool = self.size == 0;

  /// The keyed hash of `key`, 30 bits: its length, its first 8 bytes and its
  /// last 4 (overlapping under 12; under 8, all of them). Each byte read is
  /// written out, with the primitive conversions inline: a loop, a helper
  /// function or mo:core's `toNat64` each cost about as much again.
  public func hash(seed : Nat64, key : Blob) : Nat32 {
    let n = key.size();
    // splitmix64's finalizer of `x`, then of that and `y`, folded to 32
    // bits. All in this one function, with a Nat32 result: a Nat64 at or
    // past 2^60 passed to a function or returned from one is boxed (24
    // bytes on the heap at every lookup).
    var x : Nat64 = 0;
    var y : Nat64 = 0;
    if (n >= 8) {
      let m = n - 4 : Nat;
      let a = Prim.nat16ToNat32(Prim.nat8ToNat16(key[0])) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[1])) << 8) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[2])) << 16) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[3])) << 24);
      let b = Prim.nat16ToNat32(Prim.nat8ToNat16(key[4])) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[5])) << 8) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[6])) << 16) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[7])) << 24);
      let c = Prim.nat16ToNat32(Prim.nat8ToNat16(key[m])) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[m + 1])) << 8) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[m + 2])) << 16) | (Prim.nat16ToNat32(Prim.nat8ToNat16(key[m + 3])) << 24);
      x := seed ^ (Prim.nat32ToNat64(a) | (Prim.nat32ToNat64(b) << 32));
      y := Prim.nat32ToNat64(c) | (Prim.natToNat64(n) << 32);
    } else {
      var i = 0;
      while (i < n) {
        x |= Prim.nat32ToNat64(Prim.nat16ToNat32(Prim.nat8ToNat16(key[i]))) << Prim.natToNat64(8 * i);
        i += 1;
      };
      x ^= seed;
      y := Prim.natToNat64(n);
    };
    var z = x;
    z := (z ^ (z >> 30)) *% 0xBF58_476D_1CE4_E5B9;
    z := (z ^ (z >> 27)) *% 0x94D0_49BB_1331_11EB;
    z := (z ^ (z >> 31)) ^ y;
    z := (z ^ (z >> 30)) *% 0xBF58_476D_1CE4_E5B9;
    z := (z ^ (z >> 27)) *% 0x94D0_49BB_1331_11EB;
    z ^= z >> 31;
    // Gate A: 30 bits, below 2^31, so the result isn't boxed on wasm32.
    Prim.nat64ToNat32((z ^ (z >> 32)) & 0x3FFF_FFFF);
  };


  func tagOf(seed : Nat64, key : Blob) : Nat32 = hash(seed, key) | FULL;

  // The slot of `key`, or null.
  func find<V>(self : HashIndex<V>, key : Blob) : ?Nat {
    Prof.enter(self.prof, self.bucket);
    let r = find0(self, key);
    Prof.leave(self.prof);
    r;
  };

  func find0<V>(self : HashIndex<V>, key : Blob) : ?Nat {
    let tags = self.tags;
    let n = tags.size();
    let tag = tagOf(self.seed, key);
    var i = Nat32.toNat(tag & (n - 1 : Nat).toNat32());
    loop {
      let t = tags[i];
      if (t == 0) return null;
      if (t == tag) switch (self.items[i]) {
        case (?(k, _)) if (k == key) return ?i;
        case null {};
      };
      i := if (i + 1 == n) 0 else i + 1;
    };
  };

  public func get<V>(self : HashIndex<V>, key : Blob) : ?V = switch (find(self, key)) {
    case (?i) switch (self.items[i]) { case (?(_, v)) ?v; case null null };
    case null null;
  };

  public func containsKey<V>(self : HashIndex<V>, key : Blob) : Bool = find(self, key) != null;

  /// Puts `value` under `key`: true if the key is new.
  public func insert<V>(self : HashIndex<V>, key : Blob, value : V) : Bool {
    Prof.enter(self.prof, self.bucket);
    let r = insert0(self, key, value);
    Prof.leave(self.prof);
    r;
  };

  func insert0<V>(self : HashIndex<V>, key : Blob, value : V) : Bool {
    if (2 * (self.size + 1) > self.tags.size()) resize(self, 2 * self.tags.size());
    let tags = self.tags;
    let n = tags.size();
    let tag = tagOf(self.seed, key);
    var i = Nat32.toNat(tag & (n - 1 : Nat).toNat32());
    loop {
      let t = tags[i];
      if (t == 0) {
        tags[i] := tag;
        self.items[i] := ?(key, value);
        self.size += 1;
        return true;
      };
      if (t == tag) switch (self.items[i]) {
        case (?(k, _)) if (k == key) {
          self.items[i] := ?(k, value);
          return false;
        };
        case null {};
      };
      i := if (i + 1 == n) 0 else i + 1;
    };
  };

  public func add<V>(self : HashIndex<V>, key : Blob, value : V) = ignore insert(self, key, value);

  /// Removes `key`; its value, if it was there.
  public func take<V>(self : HashIndex<V>, key : Blob) : ?V {
    Prof.enter(self.prof, self.bucket);
    let r = take0(self, key);
    Prof.leave(self.prof);
    r;
  };

  func take0<V>(self : HashIndex<V>, key : Blob) : ?V {
    let ?i = find(self, key) else return null;
    let ?(_, v) = self.items[i] else return null;
    removeAt(self, i);
    self.size -= 1;
    if (8 * self.size < self.tags.size() and self.tags.size() > MIN_SLOTS) resize(self, self.tags.size() / 2);
    ?v;
  };

  /// Removes `key`: true if it was there.
  public func delete<V>(self : HashIndex<V>, key : Blob) : Bool = switch (take(self, key)) {
    case (?_) true;
    case null false;
  };

  public func remove<V>(self : HashIndex<V>, key : Blob) = ignore take(self, key);

  // Empties slot `i` and shifts the rest of its run back: an entry moves
  // into the hole unless its home lies cyclically in (hole, j], where it
  // would no longer be found.
  func removeAt<V>(self : HashIndex<V>, i : Nat) {
    let tags = self.tags;
    let items = self.items;
    let n = tags.size();
    let mask = (n - 1 : Nat).toNat32();
    var hole = i;
    var j = if (i + 1 == n) 0 else i + 1;
    label shift loop {
      let t = tags[j];
      if (t == 0) break shift;
      let home = Nat32.toNat(t & mask);
      let stays = if (hole <= j) (hole < home and home <= j) else (hole < home or home <= j);
      if (not stays) {
        tags[hole] := t;
        items[hole] := items[j];
        hole := j;
      };
      j := if (j + 1 == n) 0 else j + 1;
    };
    tags[hole] := 0;
    items[hole] := null;
  };

  // Moves every entry to a table of `slots` slots (a power of two), by its
  // tag: no key is read.
  func resize<V>(self : HashIndex<V>, slots : Nat) {
    let oldTags = self.tags;
    let oldItems = self.items;
    let tags = VarArray.repeat<Nat32>(0, slots);
    let items = VarArray.repeat<?(Blob, V)>(null, slots);
    let mask = (slots - 1 : Nat).toNat32();
    var i = 0;
    while (i < oldTags.size()) {
      let t = oldTags[i];
      if (t != 0) {
        var j = Nat32.toNat(t & mask);
        while (tags[j] != 0) j := if (j + 1 == slots) 0 else j + 1;
        tags[j] := t;
        items[j] := oldItems[i];
      };
      i += 1;
    };
    self.tags := tags;
    self.items := items;
  };

  /// Hashes every key again with `seed`, its low 60 bits (each key is read
  /// once).
  public func reseed<V>(self : HashIndex<V>, seed0 : Nat64) {
    let seed = seed60(seed0);
    let oldItems = self.items;
    let slots = oldItems.size();
    let tags = VarArray.repeat<Nat32>(0, slots);
    let items = VarArray.repeat<?(Blob, V)>(null, slots);
    let mask = (slots - 1 : Nat).toNat32();
    for (it in oldItems.values()) switch it {
      case (?(k, _)) {
        let t = tagOf(seed, k);
        var j = Nat32.toNat(t & mask);
        while (tags[j] != 0) j := if (j + 1 == slots) 0 else j + 1;
        tags[j] := t;
        items[j] := it;
      };
      case null {};
    };
    self.seed := seed;
    self.tags := tags;
    self.items := items;
  };

  public func clear<V>(self : HashIndex<V>) {
    self.tags := VarArray.repeat<Nat32>(0, MIN_SLOTS);
    self.items := VarArray.repeat<?(Blob, V)>(null, MIN_SLOTS);
    self.size := 0;
  };

  /// The entries in table order.
  public func entries<V>(self : HashIndex<V>) : Types.Iter<(Blob, V)> {
    let items = self.items;
    var i = 0;
    {
      next = func() : ?(Blob, V) {
        while (i < items.size()) {
          let it = items[i];
          i += 1;
          switch it { case (?kv) return ?kv; case null {} };
        };
        null;
      };
    };
  };

  public func keys<V>(self : HashIndex<V>) : Types.Iter<Blob> {
    let it = entries(self);
    { next = func() : ?Blob = switch (it.next()) { case (?(k, _)) ?k; case null null } };
  };

  public func values<V>(self : HashIndex<V>) : Types.Iter<V> {
    let it = entries(self);
    { next = func() : ?V = switch (it.next()) { case (?(_, v)) ?v; case null null } };
  };
};
