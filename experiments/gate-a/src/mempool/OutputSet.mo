/// A set of one transaction's output indexes, read in outpoint key order:
/// `Policy.outpoint`'s bytes, the txid and then the index little-endian, as
/// `Blob.compare` orders them. The mempool keeps one per transaction whose
/// outputs it spends (`Mempool.spentOuts`), so that it can find a
/// transaction's children without a range of its spent-by index.
///
/// A confirmed transaction can have thousands of outputs that the mempool
/// spends one by one, added and released in any order. Every operation
/// costs O(log n + TAIL), amortized, not a shift of the whole array.
///
/// **Layout:** one array of slots, the first `n` used. A slot holds the
/// index's key order shifted left by one, with the low bit set while the
/// index is in the set. That is below 2^33, so the array holds it unboxed.
/// - `[0, sorted)` is sorted, and searched by halves.
/// - `[sorted, n)` is the latest additions, in the order added, at most
///   TAIL of them, searched one by one.
///
/// **Additions** go to the tail. A full tail, or a read, sorts it in: the
/// tail sorted, then merged with the sorted part from the back. An index
/// added in order merges at no cost.
///
/// **Removal** clears the bit. Nothing shifts, and once more than half the
/// used slots are clear the array is compacted in one pass, and shrunk if
/// it's mostly empty.
///
/// **Reads** (`values`) are lazy, so a walk that stops early reads no
/// more. Nothing may change the set while one runs.
import Nat "mo:core/Nat";
import Types "mo:core/Types";
import VarArray "mo:core/VarArray";

import Prim "mo:⛔";

module {
  public type OutputSet = {
    var slots : [var Nat64];
    var n : Nat;
    var sorted : Nat;
    var dead : Nat;
  };

  let TAIL = 64;

  // An index's place among one transaction's outpoint keys: its 4 bytes,
  // little-endian, compared as a number. The swap is its own inverse.
  func swap(v : Nat32) : Nat32 = (v << 24) | ((v << 8) & 0xFF_0000) | ((v >> 8) & 0xFF00) | (v >> 24);

  func order(v : Nat32) : Nat64 = Prim.nat32ToNat64(swap(v));

  func indexOf(slot : Nat64) : Nat32 = swap(Prim.nat64ToNat32(slot >> 1));

  public func singleton(v : Nat32) : OutputSet = {
    var slots = [var (order(v) << 1) | 1];
    var n = 1;
    var sorted = 1;
    var dead = 0;
  };

  public func size(self : OutputSet) : Nat = self.n - self.dead;

  public func isEmpty(self : OutputSet) : Bool = self.n == self.dead;

  // The slot of order `k`, set or cleared. There is at most one.
  func slotOf(self : OutputSet, k : Nat64) : ?Nat {
    var lo = 0;
    var hi = self.sorted;
    while (lo < hi) {
      let mid = (lo + hi) / 2;
      if (self.slots[mid] >> 1 < k) lo := mid + 1 else hi := mid;
    };
    if (lo < self.sorted and self.slots[lo] >> 1 == k) return ?lo;
    var i = self.sorted;
    while (i < self.n) {
      if (self.slots[i] >> 1 == k) return ?i;
      i += 1;
    };
    null;
  };

  public func contains(self : OutputSet, v : Nat32) : Bool = switch (slotOf(self, order(v))) {
    case (?i) self.slots[i] & 1 == 1;
    case null false;
  };

  public func add(self : OutputSet, v : Nat32) {
    let k = order(v);
    switch (slotOf(self, k)) {
      case (?i) {
        if (self.slots[i] & 1 == 0) {
          self.slots[i] := (k << 1) | 1;
          self.dead -= 1;
        };
        return;
      };
      case null {};
    };
    if (self.n - self.sorted >= TAIL) sortIn(self);
    if (self.n == self.slots.size()) {
      let old = self.slots;
      self.slots := VarArray.tabulate<Nat64>(2 * old.size(), func x = if (x < old.size()) old[x] else 0);
    };
    self.slots[self.n] := (k << 1) | 1;
    self.n += 1;
  };

  public func delete(self : OutputSet, v : Nat32) {
    let k = order(v);
    let ?i = slotOf(self, k) else return;
    if (self.slots[i] & 1 == 0) return;
    self.slots[i] := k << 1;
    self.dead += 1;
    // An empty set stays as it is: its owner drops it.
    if (2 * self.dead > self.n and self.dead < self.n) compact(self);
  };

  // The set slots, in place, in the same order; the sorted part stays
  // the sorted part.
  func compact(self : OutputSet) {
    var j = 0;
    var i = 0;
    var sorted = 0;
    while (i < self.n) {
      if (self.slots[i] & 1 == 1) {
        self.slots[j] := self.slots[i];
        j += 1;
      };
      i += 1;
      if (i == self.sorted) sorted := j;
    };
    self.n := j;
    self.sorted := sorted;
    self.dead := 0;
    if (4 * j < self.slots.size()) {
      let old = self.slots;
      self.slots := VarArray.tabulate<Nat64>(Nat.max(2 * j, 1), func x = if (x < j) old[x] else 0);
    };
  };

  // The tail into the sorted part. The orders are distinct, so slots
  // compare as their orders do.
  func sortIn(self : OutputSet) {
    let m = self.sorted;
    let n = self.n;
    if (m == n) return;
    var i = m + 1;
    while (i < n) {
      let x = self.slots[i];
      var j = i;
      while (j > m and self.slots[j - 1] > x) {
        self.slots[j] := self.slots[j - 1];
        j -= 1;
      };
      self.slots[j] := x;
      i += 1;
    };
    if (m > 0 and self.slots[m - 1] > self.slots[m]) {
      let tail = VarArray.tabulate<Nat64>(n - m, func x = self.slots[m + x]);
      var a = m;
      var b = n - m;
      var w = n;
      while (b > 0) {
        w -= 1;
        if (a > 0 and self.slots[a - 1] > tail[b - 1]) {
          self.slots[w] := self.slots[a - 1];
          a -= 1;
        } else {
          self.slots[w] := tail[b - 1];
          b -= 1;
        };
      };
    };
    self.sorted := n;
  };

  /// The indexes in the set, in outpoint key order, read as they're asked
  /// for.
  public func values(self : OutputSet) : Types.Iter<Nat32> {
    sortIn(self);
    var i = 0;
    {
      next = func() : ?Nat32 {
        while (i < self.n) {
          let slot = self.slots[i];
          i += 1;
          if (slot & 1 == 1) return ?indexOf(slot);
        };
        null;
      };
    };
  };
};
