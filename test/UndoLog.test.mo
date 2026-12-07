// @testmode wasi
// Tests for the undo log (step 1e of docs/utxo-set-spec.md, "Undo log"):
// the records' format, the ring, the window with its floor and late frees,
// and the set's four undo operations, each the inverse of one logged
// change, driven directly on a UtxoSet. Blocks, reorgs and the raw upload
// are in Reorg.test.mo.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";
import BuddyAlloc "mo:buddy-alloc";
import Script "mo:bitcoin-primitives/Script";

import UndoLog "../src/block_explorer/UndoLog";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import M "support/SetModel";

let D = Sha256.new(#sha256);

func key6(seed : Nat) : Blob = B.fill(6, seed);
func key7(seed : Nat) : Blob = B.fill(7, seed);
func addr(seed : Nat) : Blob = B.fill(12, seed);

// A record through encode and decode: the same, of the size its flags say.
func roundTrip(r : UndoLog.Record) {
  let b = UndoLog.encode(r);
  assert b.size() == UndoLog.sizeOf(b[0]);
  if (UndoLog.decode(b) != r) Runtime.trap("decoded " # debug_show UndoLog.decode(b) # ", expected " # debug_show r);
};

// Every record of a log, oldest first.
func recordsOf(log : UndoLog.State, l : UndoLog.BlockLog) : [UndoLog.Record] {
  let out = List.empty<UndoLog.Record>();
  var at = l.start;
  while (at < l.end) {
    let (r, n) = UndoLog.read(log, at);
    out.add(r);
    at += n.toNat64();
  };
  out.toArray();
};

func liveAllocs(set : UtxoSet.State) : Nat {
  var n = 0;
  for (k in BuddyAlloc.stats(set.alloc).liveBlocks.values()) n += k;
  n;
};

// The records of the set whose script is long: those that hold an
// allocation.
func longRecords(set : UtxoSet.State) : Nat {
  var n = 0;
  for (r in set.records()) if (UtxoSet.longScript(r.typ, r.payload) != null) n += 1;
  n;
};

// Undo `records` (logged in order) in reverse, as BlockEngine does.
func undoAll(set : UtxoSet.State, records : [UndoLog.Record]) {
  var i = records.size();
  while (i > 0) {
    i -= 1;
    switch (records[i]) {
      case (#added { key }) set.unadd(key);
      case (#removed r) set.unspend(r.key, r.amount, r.address, r.other, r.prev, r.next, r.oldest);
      case (#deleted r) set.recreate(r.other, r.key, r.typ, r.payload);
      case (#probed r) set.unprobe(r.other, r.key);
    };
  };
};

// A random run of adds and late spends on a set, each change logged as the
// block engine logs it, into one log of a ring of `ringBytes` that starts
// at ring offset `startAt`; then undone in reverse from the ring. The dump at every tenth change is compared on
// the way back, down to the set the run started from, and the allocator
// holds exactly the long scripts of records plus the late frees. The
// number of Probed records logged.
func setRun(keyBytes : Nat, seed : Nat64, changes : Nat, ringBytes : Nat64, startAt : Nat64) : Nat {
  let rng = M.Rng(seed);
  // Many scripts, so that inserts keep colliding after the base's.
  let pool = M.scriptPool(30);
  let set = UtxoSet.new(UtxoSet.testConfig(keyBytes));
  let log = UndoLog.new(1, ringBytes, 0, B.zero32());
  let live = List.empty<(Nat, Nat)>();
  var f = 0;
  // A base the run starts from.
  while (f < 40) {
    let s = pool[rng.below(pool.size())];
    ignore set.add(D, f, 0, 1_000 + f, s);
    if (not Script.isUnspendable(s)) live.add((f, 0));
    f += 1;
  };
  let base = M.fullDump(set);
  log.head := startAt;
  let l = UndoLog.open(log, B.fill(32, 1), 1, 1);
  let dumps = List.empty<(Nat64, [Text])>(); // (log end, dump)
  let frees = List.empty<Nat>();
  var k = 0;
  while (k < changes) {
    if (live.size() > 0 and rng.chance(45)) {
      // A late spend.
      let i = rng.below(live.size());
      let (pf, pv) = live.at(i);
      live.put(i, live.at(live.size() - 1 : Nat));
      ignore live.removeLast();
      let ?sp = set.spendLate(pf, pv) else Runtime.trap("not in the set");
      UndoLog.append(log, l, #removed { key = sp.key; amount = sp.amount; address = sp.addressKey; other = sp.other; prev = sp.prev; next = sp.next; oldest = sp.oldest });
      if (sp.deleted) {
        UndoLog.append(log, l, #deleted { key = sp.addressKey; other = sp.other; typ = sp.typ; payload = sp.payload });
        switch (UtxoSet.longScript(sp.typ, sp.payload)) { case (?(p, n)) frees.add(UndoLog.packFree(p, n)); case null {} };
      };
    } else {
      // An output: now and then a large amount or a high vout.
      let s = pool[rng.below(pool.size())];
      let v = if (rng.chance(10)) 65_536 + rng.below(1_000) else rng.below(3);
      let amount = if (rng.chance(10)) 140_737_488_355_328 + rng.below(1_000) else rng.below(5_000_000_000);
      switch (set.add(D, f, v, amount, s)) {
        case (#added found) {
          if (found.created) for (q in found.passed.values()) if (not q.probed) UndoLog.append(log, l, #probed { key = q.key; other = q.other });
          UndoLog.append(log, l, #added { key = UtxoSet.keyOf(f, v) });
          live.add((f, v));
        };
        case (#unspendable) {};
      };
      f += 1;
    };
    k += 1;
    if (k % 10 == 0) {
      M.expectClean(set.check(D));
      dumps.add((l.end, M.fullDump(set)));
    };
  };
  assert liveAllocs(set) == longRecords(set) + frees.size();
  // Back, from the ring, checkpoint by checkpoint.
  let records = recordsOf(log, l);
  var undone = records.size();
  var at = l.end;
  var d = dumps.size();
  // Positions of the records.
  let starts = List.empty<Nat64>();
  var p = l.start;
  for (r in records.values()) { starts.add(p); p += UndoLog.encode(r).size().toNat64() };
  while (d > 0) {
    d -= 1;
    let (end, dump) = dumps.at(d);
    while (at > end) {
      undone -= 1;
      undoAll(set, [records[undone]]);
      at := starts.at(undone);
    };
    M.expectSameDump(M.fullDump(set), dump);
  };
  undoAll(set, Array.tabulate<UndoLog.Record>(undone, func(i) = records[i]));
  M.expectSameDump(M.fullDump(set), base);
  M.expectClean(set.check(D));
  // The late frees' scripts are the re-created records' again.
  assert liveAllocs(set) == longRecords(set);
  var probed = 0;
  for (r in records.values()) switch r { case (#probed _) probed += 1; case _ {} };
  probed;
};

suite(
  "undo log",
  func() {
    test(
      "records round-trip, with every flag",
      func() {
        roundTrip(#added { key = key6(1) });
        roundTrip(#added { key = key7(2) });
        for (k in [key6(3), key7(4)].values()) for (p in [key6(5), key7(6)].values()) for (n in [key6(7), key7(8)].values()) {
          for (amount in [0, 1, 140_737_488_355_327, 140_737_488_355_328, 2_100_000_000_000_000].values()) {
            for (other in [false, true].values()) for (oldest in [false, true].values()) {
              roundTrip(#removed { key = k; amount; address = addr(9); other; prev = p; next = n; oldest });
            };
          };
        };
        // Alone: its own key as both neighbors.
        roundTrip(#removed { key = key7(10); amount = 5; address = addr(11); other = false; prev = key7(10); next = key7(10); oldest = true });
        roundTrip(#deleted { key = addr(12); other = false; typ = 3; payload = B.fill(20, 13) });
        roundTrip(#deleted { key = addr(14); other = true; typ = 40; payload = B.fill(32, 15) });
        roundTrip(#probed { key = addr(16); other = false });
        roundTrip(#probed { key = addr(17); other = true });
        // The sizes of the spec's table.
        assert UndoLog.encode(#added { key = key6(1) }).size() == 1 + 6;
        assert UndoLog.encode(#removed { key = key6(1); amount = 7; address = addr(2); other = false; prev = key6(3); next = key6(4); oldest = false }).size() == 1 + 36;
        assert UndoLog.encode(#deleted { key = addr(14); other = true; typ = 40; payload = B.fill(32, 15) }).size() == 1 + 45;
        assert UndoLog.encode(#deleted { key = addr(14); other = false; typ = 1; payload = B.fill(20, 15) }).size() == 1 + 33;
        assert UndoLog.encode(#probed { key = addr(16); other = false }).size() == 1 + 12;
        // Groups: a Removed with its Address deleted; Probed records with
        // the Added of their output.
        assert UndoLog.startsGroup(UndoLog.REMOVED, ?UndoLog.ADDED);
        assert not UndoLog.startsGroup(UndoLog.DELETED, ?UndoLog.REMOVED);
        assert UndoLog.startsGroup(UndoLog.PROBED, ?UndoLog.DELETED);
        assert not UndoLog.startsGroup(UndoLog.PROBED, ?UndoLog.PROBED);
        assert not UndoLog.startsGroup(UndoLog.ADDED, ?UndoLog.PROBED);
        assert UndoLog.startsGroup(UndoLog.ADDED, ?UndoLog.ADDED);
        assert UndoLog.startsGroup(UndoLog.ADDED, null);
      },
    );

    test(
      "the ring wraps: records read back across its end",
      func() {
        // A ring of 200 bytes, one log per block, a window of 2: the logs
        // run around the ring many times (and a log of 3 long records
        // drops the one before it early).
        let log = UndoLog.new(2, 200, 0, B.zero32());
        let rng = M.Rng(3);
        var h = 1;
        while (h <= 60) {
          let l = UndoLog.open(log, B.fill(32, h), h, 1);
          let rs = List.empty<UndoLog.Record>();
          for (i in Nat.range(0, 1 + rng.below(3))) {
            let r : UndoLog.Record = switch (rng.below(4)) {
              case 0 #added { key = if (rng.chance(50)) key6(h + i) else key7(h + i) };
              case 1 #removed { key = key6(h); amount = h * 1_000; address = addr(h + i); other = rng.chance(50); prev = key7(h + 1); next = key6(h + 2); oldest = rng.chance(50) };
              case 2 #deleted { key = addr(h); other = true; typ = 40; payload = B.fill(32, h + i) };
              case _ #probed { key = addr(h + i); other = false };
            };
            UndoLog.append(log, l, r);
            rs.add(r);
          };
          assert recordsOf(log, l) == rs.toArray();
          UndoLog.trim(log);
          assert log.count <= 2 and log.floor + log.count == h;
          h += 1;
        };
        assert log.head > 200 * 5;
      },
    );

    test(
      "the window: the floor moves up, and a dropped log's frees are queued",
      func() {
        let log = UndoLog.new(3, UndoLog.RING_BYTES, 10, B.fill(32, 10));
        assert UndoLog.hashAt(log, 10) == ?B.fill(32, 10);
        switch (UndoLog.newest(log)) { case (?_) Runtime.trap("a log in an empty window"); case null {} };
        for (h in Nat.range(11, 17)) {
          let l = UndoLog.open(log, B.fill(32, h), h, 2);
          UndoLog.append(log, l, #added { key = key6(h) });
          UndoLog.beginTx(log, l, 1);
          UndoLog.append(log, l, #removed { key = key6(h + 100); amount = 1; address = addr(h); other = false; prev = key6(h + 100); next = key6(h + 100); oldest = true });
          l.frees.add(UndoLog.packFree(h.toNat32(), 37));
          l.frees.add(UndoLog.packFree((h + 1_000).toNat32(), 10_000));
          UndoLog.trim(log);
        };
        // Heights 14 to 16 in the window; 11 to 13 dropped, floor 13.
        assert log.floor == 13 and log.count == 3 and log.dropped == 3;
        assert UndoLog.hashAt(log, 13) == ?B.fill(32, 13);
        assert UndoLog.hashAt(log, 12) == null;
        switch (UndoLog.at(log, 13)) { case (?_) Runtime.trap("a log at the floor"); case null {} };
        switch (UndoLog.at(log, 14)) {
          case (?l) {
            assert l.hash == B.fill(32, 14) and l.begun == 2 and l.txStarts[1] == 7;
          };
          case null Runtime.trap("no log at 14");
        };
        assert UndoLog.pendingFrees(log) == 6;
        assert UndoLog.nextFree(log) == ?(11, 37);
        assert UndoLog.nextFree(log) == ?(1_011, 10_000);
        assert UndoLog.pendingFrees(log) == 4;
        for (_ in Nat.range(0, 4)) ignore UndoLog.nextFree(log);
        assert UndoLog.pendingFrees(log) == 0 and UndoLog.nextFree(log) == null;
        assert UndoLog.unpackFree(UndoLog.packFree(0xffff_fffe, 10_000)) == (0xffff_fffe, 10_000);
        // Undone from the top: a log is popped once its end is its start.
        switch (UndoLog.newest(log)) {
          case (?l) {
            l.end := l.start;
            log.head := l.start;
            let p = UndoLog.pop(log);
            assert p.height == 16 and log.count == 2 and log.floor == 13;
          };
          case null Runtime.trap("no newest log");
        };
        assert UndoLog.hashAt(log, 15) == ?B.fill(32, 15);
        // The next log opens at 16 again.
        ignore UndoLog.open(log, B.fill(32, 99), 16, 1);
        assert UndoLog.status(log).window == 3;
      },
    );

    test(
      "the ring fills: the oldest logs leave the window early",
      func() {
        // 37-byte Removed records in a ring of 400 bytes, 3 to a block: the
        // eleventh record of the window must drop the oldest log.
        let log = UndoLog.new(100, 400, 0, B.zero32());
        for (h in Nat.range(1, 9)) {
          let l = UndoLog.open(log, B.fill(32, h), h, 1);
          for (i in Nat.range(0, 3)) UndoLog.append(log, l, #removed { key = key6(h * 10 + i); amount = 1; address = addr(h); other = false; prev = key6(1); next = key6(2); oldest = false });
          UndoLog.trim(log);
          assert UndoLog.bytes(log) <= 400;
          assert log.floor + log.count == h;
        };
        // 3 logs of 111 bytes fit, a fourth doesn't.
        assert log.count == 3 and log.floor == 5 and log.dropped == 5;
        for (h in Nat.range(6, 9)) switch (UndoLog.at(log, h)) {
          case (?l) assert recordsOf(log, l).size() == 3;
          case null Runtime.trap("no log at " # h.toText());
        };
      },
    );

    test(
      "the set's undo operations: every logged change undone in reverse gives the set back",
      func() {
        ignore setRun(12, 1, 600, UndoLog.RING_BYTES, 0);
        // Every address key collides: Probed records.
        assert setRun(1, 2, 600, UndoLog.RING_BYTES, 0) > 0;
        ignore setRun(2, 3, 600, UndoLog.RING_BYTES, 0);
        assert setRun(1, 4, 300, 20_000, 19_990) > 0; // the log wraps its ring
      },
    );

    test(
      "a probe sequence that comes round to a key again passes its record once",
      func() {
        // 1-byte keys: a P2PKH script whose probes 0 and 1 have the same
        // key, and another script at that key.
        let set = UtxoSet.new(UtxoSet.testConfig(1));
        func p2pkh(seed : Nat) : Blob = Script.p2pkh(Array.tabulate<Nat8>(20, func(i) = if (i < 4) ((seed / 256 ** i) % 256).toNat8() else 7).toBlob());
        func keyAt(s : Blob, i : Nat) : Blob {
          D.reset();
          D.writeBlob(s);
          set.addressKey(D, D.sum(), i);
        };
        var seed = 0;
        while (keyAt(p2pkh(seed), 0) != keyAt(p2pkh(seed), 1) or keyAt(p2pkh(seed), 2) == keyAt(p2pkh(seed), 0)) seed += 1;
        let s = p2pkh(seed);
        var other = seed + 1;
        while (keyAt(p2pkh(other), 0) != keyAt(s, 0)) other += 1;
        ignore set.add(D, 0, 0, 1_000, p2pkh(other));
        let base = M.fullDump(set);
        let log = UndoLog.new(1, UndoLog.RING_BYTES, 0, B.zero32());
        let l = UndoLog.open(log, B.fill(32, 1), 1, 1);
        switch (set.add(D, 1, 0, 2_000, s)) {
          case (#added found) {
            assert found.created and found.passed.size() == 1;
            for (q in found.passed.values()) if (not q.probed) UndoLog.append(log, l, #probed { key = q.key; other = q.other });
            UndoLog.append(log, l, #added { key = UtxoSet.keyOf(1, 0) });
          };
          case (#unspendable) Runtime.trap("unspendable");
        };
        M.expectClean(set.check(D));
        undoAll(set, recordsOf(log, l));
        M.expectSameDump(M.fullDump(set), base);
        M.expectClean(set.check(D));
      },
    );
  },
);
