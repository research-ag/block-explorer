// @testmode wasi
// Tests for OutputSet.mo: random operations against a mo:core Map of the
// indexes' outpoint keys (`Policy.outpoint` under `Blob.compare`, the
// order the mempool's walks read children in), and many children of one
// transaction added and released in the worst order for a sorted array.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import OutputSet "../src/block_explorer/OutputSet";
import Policy "../src/block_explorer/Policy";

// A deterministic generator (splitmix64).
class Rng(seed : Nat64) {
  var s = seed;
  public func next() : Nat64 {
    s +%= 0x9E37_79B9_7F4A_7C15;
    var z = s;
    z := (z ^ (z >> 30)) *% 0xBF58_476D_1CE4_E5B9;
    z := (z ^ (z >> 27)) *% 0x94D0_49BB_1331_11EB;
    z ^ (z >> 31);
  };
  public func below(n : Nat) : Nat = (next() % Nat64.fromNat(n)).toNat();
};

let TXID = Blob.fromArray(Array.tabulate<Nat8>(32, func i = (i * 7 + 3).toNat8()));

func key(v : Nat32) : Blob = Policy.outpoint(TXID, v);

// The set holds exactly what the oracle holds, and reads it in the
// oracle's order.
func same(s : OutputSet.OutputSet, m : Map.Map<Blob, Nat32>, universe : [Nat32]) {
  if (s.size() != m.size()) Runtime.trap("size " # s.size().toText() # " against " # m.size().toText());
  if (s.isEmpty() != (m.size() == 0)) Runtime.trap("isEmpty differs");
  for (v in universe.values()) if (s.contains(v) != m.containsKey(Blob.compare, key(v))) Runtime.trap("contains differs at " # v.toText());
  let want = m.values();
  for (v in s.values()) switch (want.next()) {
    case (?w) if (w != v) Runtime.trap("order: " # v.toText() # " where " # w.toText() # " belongs");
    case null Runtime.trap("more values than the oracle");
  };
  if (want.next() != null) Runtime.trap("fewer values than the oracle");
};

// Phases of mostly adding and mostly deleting, through near-empty and
// near-full, so cleared slots get reused, compacted and shrunk. A read
// (`values`) sorts the tail in, so one about every `every` operations.
func random(seed : Nat64, every : Nat) {
  let rng = Rng(seed);
  // Small indexes, indexes whose low byte repeats (the key order isn't
  // the numbers' order), and any 32 bits.
  let universe = Array.tabulate<Nat32>(
    600,
    func i = if (i < 200) i.toNat32() else if (i < 400) ((i - 200) * 256 + 5).toNat32() else if (i == 400) 0xFFFF_FFFF else Nat64.toNat32(rng.next() >> 32),
  );
  let s = OutputSet.singleton(universe[0]);
  let m = Map.empty<Blob, Nat32>();
  m.add(Blob.compare, key(universe[0]), universe[0]);
  for (addPct in [80, 20, 90, 5, 70, 30].values()) {
    for (_ in Nat.range(0, 2_000)) {
      let v = universe[rng.below(universe.size())];
      if (rng.below(100) < addPct) {
        s.add(v);
        m.add(Blob.compare, key(v), v);
      } else {
        s.delete(v);
        m.remove(Blob.compare, key(v));
      };
      if (s.contains(v) != m.containsKey(Blob.compare, key(v))) Runtime.trap("contains differs at " # v.toText());
      if (rng.below(every) == 0) same(s, m, universe);
    };
    same(s, m, universe);
  };
};

suite(
  "OutputSet",
  func() {
    test(
      "random operations match the outpoint keys' order, read often",
      func() = random(11, 20),
    );
    test(
      "random operations match the outpoint keys' order, read seldom (full tails)",
      func() = random(12, 700),
    );
    test(
      "3,000 children added in reverse key order, released in key order",
      func() {
        let n = 3_000;
        let universe = Array.tabulate<Nat32>(n, func i = i.toNat32());
        let m = Map.empty<Blob, Nat32>();
        for (v in universe.values()) m.add(Blob.compare, key(v), v);
        let order = m.values().toArray();
        let s = OutputSet.singleton(order[n - 1]);
        var i = n - 1;
        while (i > 0) {
          i -= 1;
          s.add(order[i]);
        };
        same(s, m, universe);
        for (j in Nat.range(0, n - 10)) {
          s.delete(order[j]);
          m.remove(Blob.compare, key(order[j]));
          if (j % 500 == 0) same(s, m, universe);
        };
        same(s, m, universe);
        // Compacted and shrunk: 10 left don't keep 3,000 slots.
        if (s.slots.size() > 64) Runtime.trap("slots " # s.slots.size().toText());
        for (j in Nat.range(n - 10, n)) {
          s.delete(order[j]);
          m.remove(Blob.compare, key(order[j]));
        };
        same(s, m, universe);
        // Empty, and still usable.
        s.add(7);
        m.add(Blob.compare, key(7), 7 : Nat32);
        same(s, m, universe);
      },
    );
    test(
      "adding twice and deleting what isn't there change nothing",
      func() {
        let s = OutputSet.singleton(3);
        s.add(3);
        s.delete(4);
        s.add(256);
        s.add(1);
        s.delete(9);
        assert s.size() == 3;
        // 256 is 00 01 00 00 little-endian: first in key order.
        assert s.values().toArray() == [256, 1, 3];
        s.delete(1);
        s.delete(1);
        assert s.size() == 2 and not s.contains(1);
        assert s.values().toArray() == [256, 3];
      },
    );
  },
);
