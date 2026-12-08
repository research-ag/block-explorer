// @testmode wasi
// Tests for the deletion index (DeletionIndex.mo, step 1g): its entries'
// layout, the first deletion after a position (in its block, in later
// ones, per map, in the block in progress), and which blocks it covers
// (those whose logs opened after it; an undone block's entries go with
// its log; the window moves on). The routes that read it, with the log
// and the set, are tested in Esplora.test.mo.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import DeletionIndex "../src/block_explorer/DeletionIndex";
import UndoLog "../src/block_explorer/UndoLog";

// A 12-byte address key, distinct per `n`.
func key(n : Nat) : Blob = Array.tabulate<Nat8>(12, func(i) = if (i == 10) (n / 256 % 256).toNat8() else if (i == 11) (n % 256).toNat8() else 0x5a).toBlob();

// A block hash, distinct per height and `branch`.
func hash(height : Nat, branch : Nat) : Blob = Array.tabulate<Nat8>(32, func(i) = if (i == 0) (height % 256).toNat8() else if (i == 1) (height / 256 % 256).toNat8() else if (i == 2) branch.toNat8() else 0).toBlob();

// A log of `window` blocks, its floor at 0. The index reads only a log's
// hash and height, so the logs here have no records.
func newLog(window : Nat) : UndoLog.State = UndoLog.new(window, 1_000_000, 0, hash(0, 0));

// The next block's log, opened with the index (`indexed`) or without, as
// BlockEngine.beginBlock opens both.
func begin(log : UndoLog.State, idx : DeletionIndex.State, branch : Nat, indexed : Bool) : (Blob, Nat) {
  let height = log.floor + log.count + 1;
  let h = hash(height, branch);
  ignore log.open(h, height, 1);
  if (indexed) idx.open(h, height);
  (h, height);
};

// The block completes, as BlockEngine.finishBlock does.
func finish(log : UndoLog.State, idx : DeletionIndex.State, b : (Blob, Nat)) {
  idx.seal(b.0, b.1);
  log.trim();
};

func found(r : ?(Nat, Nat), want : ?(Nat, Nat), what : Text) {
  if (r != want) Runtime.trap(what # ": got " # debug_show r # ", expected " # debug_show want);
};

suite(
  "DeletionIndex",
  func() {
    test(
      "an entry is the key, then the offset big-endian with the map in the top bit",
      func() {
        let k = key(0x0102);
        let e = DeletionIndex.entry(k, false, 0x0a0b0c);
        assert e.size() == DeletionIndex.ENTRY_BYTES;
        assert Array.tabulate<Nat8>(12, func(i) = e[i]) == Array.tabulate<Nat8>(12, func(i) = k[i]);
        assert [e[12], e[13], e[14], e[15]] == ([0x00, 0x0a, 0x0b, 0x0c] : [Nat8]);
        let o = DeletionIndex.entry(k, true, 5);
        assert [o[12], o[13], o[14], o[15]] == ([0x80, 0x00, 0x00, 0x05] : [Nat8]);
        // The largest offset: 31 bits.
        let m = DeletionIndex.entry(k, true, 0x7fff_ffff);
        assert [m[12], m[13], m[14], m[15]] == ([0xff, 0xff, 0xff, 0xff] : [Nat8]);
      },
    );

    test(
      "the first deletion of a key after a position: in its block, then in later ones; per map; in the block in progress",
      func() {
        let log = newLog(10);
        let idx = DeletionIndex.forLog(log);
        let (k1, k2, k3) = (key(1), key(2), key(3));
        // Block 1, its entries added out of order.
        let b1 = begin(log, idx, 0, true);
        idx.add(b1.0, b1.1, k1, false, 50);
        idx.add(b1.0, b1.1, k2, false, 20);
        idx.add(b1.0, b1.1, k1, true, 30);
        idx.add(b1.0, b1.1, k1, false, 10);
        finish(log, idx, b1);
        let b2 = begin(log, idx, 0, true);
        idx.add(b2.0, b2.1, k1, false, 5);
        finish(log, idx, b2);
        // Block 3 in progress: its entries unsorted until it completes.
        let b3 = begin(log, idx, 0, true);
        idx.add(b3.0, b3.1, k2, false, 70);
        idx.add(b3.0, b3.1, k2, false, 7);
        let r = idx.reader(log);
        found(r.firstAfter(1, 0, k1, false), ?(1, 10), "k1 after 0");
        found(r.firstAfter(1, 9, k1, false), ?(1, 10), "k1 after 9");
        found(r.firstAfter(1, 10, k1, false), ?(1, 50), "k1 after 10: strictly after");
        found(r.firstAfter(1, 50, k1, false), ?(2, 5), "k1 after 50: the next block");
        found(r.firstAfter(2, 5, k1, false), null, "k1 after block 2's");
        // The other map's entries are another key's.
        found(r.firstAfter(1, 0, k1, true), ?(1, 30), "k1 other");
        found(r.firstAfter(1, 30, k1, true), null, "k1 other after 30");
        found(r.firstAfter(2, 0, k1, true), null, "k1 other from block 2");
        // Into the block in progress, sorted for the reader.
        found(r.firstAfter(1, 20, k2, false), ?(3, 7), "k2 after block 1's");
        found(r.firstAfter(3, 7, k2, false), ?(3, 70), "k2 within the block in progress");
        found(r.firstAfter(3, 70, k2, false), null, "k2 after the last");
        found(r.firstAfter(1, 0, k3, false), null, "a key never deleted");
        // A new reader sees what the block added since.
        idx.add(b3.0, b3.1, k3, false, 99);
        found(idx.reader(log).firstAfter(1, 0, k3, false), ?(3, 99), "k3 added later");
        finish(log, idx, b3);
        let r2 = idx.reader(log);
        found(r2.firstAfter(1, 20, k2, false), ?(3, 7), "k2 once block 3 is complete");
        found(r2.firstAfter(2, 0, k3, false), ?(3, 99), "k3 once block 3 is complete");
        assert idx.size(log) == { blocks = 3; entries = 8 };
        assert idx.coveredFrom(log) == ?1;
      },
    );

    test(
      "coverage: the blocks whose logs opened after the index; an undone block's entries go; the window moves on",
      func() {
        let log = newLog(3);
        // Blocks 1 and 2 before the index (step 1g's upgrade).
        let pre = DeletionIndex.forLog(log);
        finish(log, pre, begin(log, pre, 0, false));
        finish(log, pre, begin(log, pre, 0, false));
        let idx = DeletionIndex.forLog(log);
        assert idx.coveredFrom(log) == null;
        assert idx.size(log) == { blocks = 0; entries = 0 };
        // Block 3 in progress: indexed from its start.
        let b3 = begin(log, idx, 0, true);
        assert idx.coveredFrom(log) == ?3;
        idx.add(b3.0, b3.1, key(1), false, 1);
        finish(log, idx, b3);
        // A search from an unindexed block finds nothing (the routes check
        // the coverage first).
        found(idx.reader(log).firstAfter(2, 0, key(1), false), null, "from block 2");
        found(idx.reader(log).firstAfter(3, 0, key(1), false), ?(3, 1), "from block 3");
        // Blocks 4 and 5: the window is 3 to 5, then 4 to 6.
        let b4 = begin(log, idx, 0, true);
        idx.add(b4.0, b4.1, key(1), false, 2);
        finish(log, idx, b4);
        finish(log, idx, begin(log, idx, 0, true));
        assert log.floor == 2 and idx.coveredFrom(log) == ?3;
        let b6 = begin(log, idx, 0, true);
        idx.add(b6.0, b6.1, key(1), false, 3);
        finish(log, idx, b6);
        assert log.floor == 3 and idx.coveredFrom(log) == ?4;
        assert idx.size(log) == { blocks = 3; entries = 2 };
        found(idx.reader(log).firstAfter(4, 2, key(1), false), ?(6, 3), "past block 5");
        // Block 6 undone (its log has no records to undo): its entries go.
        let popped = log.pop();
        idx.drop(popped.hash, popped.height);
        assert idx.coveredFrom(log) == ?4;
        found(idx.reader(log).firstAfter(4, 2, key(1), false), null, "block 6 undone");
        // Another block 6, on another branch: its own entries.
        let o6 = begin(log, idx, 1, true);
        idx.add(o6.0, o6.1, key(1), false, 4);
        finish(log, idx, o6);
        found(idx.reader(log).firstAfter(4, 2, key(1), false), ?(6, 4), "the other block 6");
        // Blocks up to 10: block 3's slot (of 5) taken by block 8; heights
        // below the window are never read.
        for (_ in Nat.range(7, 11)) finish(log, idx, begin(log, idx, 0, true));
        assert log.floor == 7 and idx.coveredFrom(log) == ?8;
        found(idx.reader(log).firstAfter(3, 0, key(1), false), null, "below the window");
        // A newest log that isn't indexed: nothing is covered.
        ignore begin(log, idx, 0, false);
        assert idx.coveredFrom(log) == null;
      },
    );

    test(
      "against a model: random keys, both maps, repeated keys, sealed and in progress",
      func() {
        // Keys from a small pool (repeats, and keys that share their first
        // bytes), offsets in random order: every lookup is the model's
        // smallest offset after the position, in the block or a later one.
        // A 64-bit LCG's top 31 bits: its low bits have short periods.
        var x = 12345;
        func rand(n : Nat) : Nat {
          x := (x * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 18_446_744_073_709_551_616;
          (x / 8_589_934_592) % n;
        };
        let pool = Array.tabulate<Blob>(300, func(i) = Array.tabulate<Nat8>(12, func(j) = if (j < 2) (i % 7).toNat8() else if (j == 11) (i / 7).toNat8() else if (j == 5) (i % 3).toNat8() else 0).toBlob());
        let log = newLog(10);
        let idx = DeletionIndex.forLog(log);
        // The model: (height, key index, other, offset).
        let model = VarArray.repeat<(Nat, Nat, Bool, Nat)>((0, 0, false, 0), 4 * 2_000);
        var m = 0;
        for (block in Nat.range(0, 4)) {
          let bk = begin(log, idx, 0, true);
          // Distinct offsets in a random order.
          let offsets = VarArray.tabulate<Nat>(2_000, func(i) = i * 37 + 1 + (if (i % 5 == 0) 0x1_0000 * (i % 4) else 0));
          var i = offsets.size();
          while (i > 1) { let j = rand(i); i -= 1; let t = offsets[i]; offsets[i] := offsets[j]; offsets[j] := t };
          for (o in offsets.values()) {
            let k = rand(pool.size());
            let other = rand(2) == 1;
            idx.add(bk.0, bk.1, pool[k], other, o);
            model[m] := (bk.1, k, other, o);
            m += 1;
          };
          // The last block stays in progress.
          if (block < 3) finish(log, idx, bk);
        };
        let r = idx.reader(log);
        // What the queries' answers covered.
        var sealed = 0;
        var inProgress = 0;
        var sameHeight = 0;
        var high = 0;
        let others = [var 0, 0];
        var none = 0;
        for (q in Nat.range(0, 600)) {
          let height = 1 + rand(4);
          let after = rand(280_000);
          let k = rand(pool.size());
          let other = rand(2) == 1;
          var want : ?(Nat, Nat) = null;
          for (e in model.values()) {
            let (h, ek, eo, off) = e;
            if (ek == k and eo == other and (h > height or (h == height and off > after))) {
              switch want {
                case (?(wh, wo)) if (h < wh or (h == wh and off < wo)) want := ?(h, off);
                case null want := ?(h, off);
              };
            };
          };
          found(r.firstAfter(height, after, pool[k], other), want, "query " # q.toText());
          switch want {
            case (?(h, off)) {
              if (h < 4) sealed += 1 else inProgress += 1;
              if (h == height) sameHeight += 1;
              if (off >= 0x1_0000) high += 1;
              others[if other 1 else 0] += 1;
            };
            case null none += 1;
          };
        };
        assert sealed > 50 and inProgress > 50 and sameHeight > 50 and high > 50 and others[0] > 50 and others[1] > 50 and none > 10;
        assert idx.size(log) == { blocks = 4; entries = 8_000 };
      },
    );

    test(
      "a block that began before the index has no entries",
      func() {
        let log = newLog(5);
        let idx = DeletionIndex.forLog(log);
        let b1 = begin(log, idx, 0, false);
        idx.add(b1.0, b1.1, key(1), false, 1); // ignored
        finish(log, idx, b1);
        assert idx.size(log) == { blocks = 0; entries = 0 };
        assert not idx.has(switch (log.at(1)) { case (?l) l; case null Runtime.trap("no log") });
        let b2 = begin(log, idx, 0, true);
        finish(log, idx, b2);
        assert idx.has(switch (log.at(2)) { case (?l) l; case null Runtime.trap("no log") });
        assert idx.size(log) == { blocks = 1; entries = 0 };
      },
    );
  },
);
