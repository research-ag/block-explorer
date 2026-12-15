// @testmode wasi
// Tests for HashIndex.mo: random operations against mo:core's Map as the
// oracle (through growth to thousands of entries and back to empty, so
// runs wrap around small tables and deletions shift them back), new seeds,
// clearing and iteration.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import HashIndex "../src/block_explorer/HashIndex";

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

// `count` keys: 32 random bytes, or with `mixed` every fifth 0–40 bytes,
// so the hash's tail is covered (short ones may repeat).
func keys(rng : Rng, count : Nat, mixed : Bool) : [Blob] = Array.tabulate<Blob>(
  count,
  func i {
    let len = if (mixed and i % 5 == 0) rng.below(41) else 32;
    Blob.fromArray(Array.tabulate<Nat8>(len, func _ = Nat8.fromNat(rng.below(256))));
  },
);

// The index holds exactly what the oracle holds.
func same(h : HashIndex.HashIndex<Nat>, m : Map.Map<Blob, Nat>, universe : [Blob]) {
  if (h.size() != m.size()) Runtime.trap("size " # h.size().toText() # " against " # m.size().toText());
  for (k in universe.values()) if (h.get(k) != m.get(Blob.compare, k)) Runtime.trap("get differs");
  var n = 0;
  for ((k, v) in h.entries()) {
    if (m.get(Blob.compare, k) != ?v) Runtime.trap("an entry the oracle doesn't have");
    n += 1;
  };
  if (n != m.size()) Runtime.trap("entries " # n.toText() # " against " # m.size().toText());
};

suite(
  "HashIndex",
  func() {
    test(
      "random operations match mo:core's Map through growth and shrinking",
      func() {
        let rng = Rng(7);
        let universe = keys(rng, 3_000, true);
        let h = HashIndex.empty<Nat>(0x1234_5678_9ABC_DEF0);
        let m = Map.empty<Blob, Nat>();
        // Phases: mostly inserts (to about 2,000), then mostly deletes (to
        // empty), twice.
        for (phase in [80, 20, 80, 10].values()) {
          var step = 0;
          while (step < 6_000) {
            let k = universe[rng.below(universe.size())];
            let r = rng.below(100);
            if (r < phase) {
              let v = rng.below(1_000_000);
              let isNew = h.insert(k, v);
              if (isNew != not m.containsKey(Blob.compare, k)) Runtime.trap("insert's answer differs");
              m.add(Blob.compare, k, v);
            } else if (r < phase + (100 - phase) / 2) {
              if (h.take(k) != m.take(Blob.compare, k)) Runtime.trap("take differs");
            } else {
              if (h.delete(k) != m.delete(Blob.compare, k)) Runtime.trap("delete differs");
            };
            if (h.containsKey(k) != m.containsKey(Blob.compare, k)) Runtime.trap("containsKey differs");
            if (step % 500 == 0) same(h, m, universe);
            step += 1;
          };
          same(h, m, universe);
        };
      },
    );

    test(
      "a small table: every operation on 1–7 entries, in every order",
      func() {
        let rng = Rng(11);
        let universe = keys(rng, 7, true);
        var round = 0;
        while (round < 300) {
          let h = HashIndex.empty<Nat>(Nat64.fromNat(round));
          let m = Map.empty<Blob, Nat>();
          var i = 0;
          while (i < 40) {
            let k = universe[rng.below(7)];
            if (rng.below(2) == 0) { h.add(k, i); m.add(Blob.compare, k, i) } else {
              h.remove(k);
              m.remove(Blob.compare, k);
            };
            same(h, m, universe);
            i += 1;
          };
          round += 1;
        };
      },
    );

    test(
      "a new seed keeps every entry",
      func() {
        let rng = Rng(13);
        let universe = keys(rng, 1_000, true);
        let h = HashIndex.empty<Nat>(1);
        let m = Map.empty<Blob, Nat>();
        for (i in universe.keys()) if (i % 3 != 0) { h.add(universe[i], i); m.add(Blob.compare, universe[i], i) };
        h.reseed(0xDEAD_BEEF_0BAD_F00D : Nat64);
        same(h, m, universe);
        for (i in universe.keys()) if (i % 2 == 0) { h.remove(universe[i]); m.remove(Blob.compare, universe[i]) };
        same(h, m, universe);
      },
    );

    test(
      "clear, keys and values",
      func() {
        let rng = Rng(17);
        let universe = keys(rng, 100, false);
        let h = HashIndex.empty<Nat>(5);
        for (i in universe.keys()) h.add(universe[i], i);
        var sum = 0;
        for (v in h.values()) sum += v;
        assert sum == 99 * 100 / 2;
        var n = 0;
        for (k in h.keys()) { assert h.containsKey(k); n += 1 };
        assert n == 100;
        h.clear();
        assert h.size() == 0 and h.isEmpty() and h.get(universe[0]) == null;
        h.add(universe[0], 1);
        assert h.get(universe[0]) == ?1;
      },
    );
  },
);
