// @testmode wasi
// Tests for the per-transaction record (step 2f, TxRecords.mo, and the
// mempool's side of it in Mempool.mo):
//   - the encoding: the seconds pending, the reserved values, the flags;
//   - the Region: F₀ set by a coinbase, writes, truncation;
//   - the record the raw upload writes from a mempool entry: the time
//     pending, what it replaced, a double-spend, another witness, its
//     replaceability; one never seen; the coinbase;
//   - a reorg above F₀: the records copied back, the Region truncated,
//     the displaced transactions re-entering with their first-seen times
//     and history (first in first-seen order), and their records written
//     again; one mined again before it re-enters, with another witness;
//     a block in progress that took one, undone; LOST_KEPT;
//   - the mempool's children of one that doesn't come back: evicted,
//     whatever kept it out, and not of one the new branch holds;
//   - a reorg below F₀: the reorg's time and no history, the Region
//     emptied, F₀ set again by the next block;
//   - the block in progress undone: its records dropped;
//   - the typed query's `record`.
//
// Worlds: one or two a test (see support/MempoolHarness for why few).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import HeaderValue "../src/block_explorer/HeaderValue";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import RawBlocks "../src/block_explorer/RawBlocks";
import TxRecords "../src/block_explorer/TxRecords";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  OTHER;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  uploadAt;
  expectOutcomes;
  has;
  reads;
} = H.Harness();

let SEC : Int = 1_000_000_000;

// A version spending `ins` to OTHER: a double-spend of one that pays
// SCRIPT.
func payOther(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkh(SHA, KEY, ins, [(sum - fee : Nat, OTHER)]);
};

// As `pay`, signaling replaceability.
func payRbf(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkhRbf(SHA, KEY, ins, [(sum - fee : Nat, SCRIPT)]);
};

// `t` as a block's transaction: it pays `script` all of `ins` but `fee`.
func paid(t : B.Tx, ins : [(Blob, Nat, Nat)], fee : Nat, script : Blob) : W.Paid {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  (t, [(sum - fee : Nat, script)], fee);
};

// Our first-seen time of block `hash` (s), from its header record.
func blockSeen(s : H.Setup, hash : Blob) : Nat = switch (s.w.chain.byHashInternal(hash)) {
  case (?b) HeaderValue.firstSeenOf(b.value).toNat();
  case null Runtime.trap("no such block");
};

func fOf(s : H.Setup, txid : Blob) : Nat = switch (s.w.chain.txIndexOf(txid)) {
  case (?(f, _)) f;
  case null Runtime.trap("not in the txid index");
};

// The record of confirmed transaction `txid`.
func recordOf(s : H.Setup, txid : Blob) : ?TxRecords.Record = TxRecords.get(s.pool.records, fOf(s, txid));

func entryOf(s : H.Setup, txid : Blob) : Mempool.Entry = switch (s.pool.get(txid)) {
  case (?e) e;
  case null Runtime.trap("not in the mempool");
};

func record(pending : TxRecords.Pending, replaced : Nat, double_spend : Bool, other_witness : Bool, rbf : Bool) : TxRecords.Record = {
  pending;
  replaced;
  double_spend;
  other_witness;
  rbf;
};

// The re-entry, as main.mo runs it, the verifier played by Check.verify:
// a batch, admitted at `now`, marked tried.
func reenter(s : H.Setup, now : Int) : [Mempool.Verdict] {
  let batch = s.pool.reentryBatch(s.w.chain, s.w.raw, 100, 1_900_000, s.clock.ns);
  if (batch.size() == 0) return [];
  let verdicts = uploadAt(s, batch.map<(Blob, Blob), Blob>(func((_, t)) = t), now);
  s.pool.reentryTried(s.w.chain, batch.map<(Blob, Blob), Blob>(func((t, _)) = t));
  verdicts;
};

// --- The encoding and the Region (no world) ------------------------------

suite(
  "the encoding",
  func() {
    test(
      "seconds in bytes 0-2, the reserved values, the flags in byte 3",
      func() {
        assert TxRecords.encode(record(#seconds 0, 0, false, false, false)) == 0;
        assert TxRecords.encode(record(#seconds 600, 0, false, false, false)) == 600;
        assert TxRecords.encode(record(#seconds(TxRecords.MAX_SECONDS), 0, false, false, false)) == 0xFF_FFFD;
        // Over 3 bytes less the reserved values: "longer".
        assert TxRecords.encode(record(#seconds(TxRecords.MAX_SECONDS + 1), 0, false, false, false)) == 0xFF_FFFE;
        assert TxRecords.encode(record(#longer, 0, false, false, false)) == 0xFF_FFFE;
        assert TxRecords.encode(TxRecords.notSeen(false)) == 0xFF_FFFF;
        // Bits 0-3 the count, capped at 15; 4 double-spend, 5 witness, 6 RBF.
        assert TxRecords.encode(record(#seconds 1, 3, false, false, false)) == 0x0300_0001;
        assert TxRecords.encode(record(#seconds 1, 40, false, false, false)) == 0x0F00_0001;
        assert TxRecords.encode(record(#seconds 1, 0, true, false, false)) == 0x1000_0001;
        assert TxRecords.encode(record(#seconds 1, 0, false, true, false)) == 0x2000_0001;
        assert TxRecords.encode(TxRecords.notSeen(true)) == 0x40FF_FFFF;
        assert TxRecords.encode(record(#not_seen, 15, true, true, true)) == 0x7FFF_FFFF;
        for (r in [record(#seconds 0, 0, false, false, false), record(#seconds 12_345, 2, true, false, true), record(#longer, 15, false, true, false), record(#not_seen, 1, true, true, true)].values()) {
          assert TxRecords.decode(TxRecords.encode(r)) == r;
        };
        // Bit 7 is reserved: decoding ignores it.
        assert TxRecords.decode(0x8000_0005) == record(#seconds 5, 0, false, false, false);
      },
    );
    test(
      "the time pending and back",
      func() {
        assert TxRecords.pendingOf(1_000, 400 * SEC) == #seconds 600;
        assert TxRecords.pendingOf(1_000, 400 * SEC + 1) == #seconds 599;
        // Seen after the block's header: 0.
        assert TxRecords.pendingOf(1_000, 1_000 * SEC) == #seconds 0;
        assert TxRecords.pendingOf(1_000, 2_000 * SEC) == #seconds 0;
        assert TxRecords.pendingOf(20_000_000, 0) == #longer;
        assert TxRecords.timeOf(1_000, #seconds 600) == ?(400 * SEC);
        assert TxRecords.timeOf(20_000_000, #longer) == ?((20_000_000 - TxRecords.MAX_SECONDS - 1 : Int) * SEC);
        assert TxRecords.timeOf(1_000, #not_seen) == null;
      },
    );
    test(
      "the Region: F₀ set by a coinbase, writes, truncation",
      func() {
        let t = TxRecords.new();
        let r1 = record(#seconds 7, 1, false, false, true);
        // A block in progress at the upgrade: no record before a coinbase.
        TxRecords.write(t, 50, 3, 9, r1);
        assert t.first == null and t.count == 0 and TxRecords.get(t, 50) == null;
        TxRecords.write(t, 100, 0, 10, TxRecords.notSeen(false));
        TxRecords.write(t, 101, 1, 10, r1);
        TxRecords.write(t, 102, 2, 10, r1);
        assert t.first == ?{ f = 100; height = 10 } and t.count == 3 and TxRecords.end(t) == ?103;
        assert TxRecords.get(t, 99) == null and TxRecords.get(t, 100) == ?TxRecords.notSeen(false) and TxRecords.get(t, 102) == ?r1 and TxRecords.get(t, 103) == null;
        // A gap is filled with records of transactions not seen.
        TxRecords.write(t, 105, 2, 11, r1);
        assert t.count == 6 and TxRecords.get(t, 103) == ?TxRecords.notSeen(false) and TxRecords.get(t, 105) == ?r1;
        // A write below the end drops what's above it.
        TxRecords.write(t, 102, 2, 10, TxRecords.notSeen(true));
        assert t.count == 3 and TxRecords.get(t, 102) == ?TxRecords.notSeen(true) and TxRecords.get(t, 103) == null;
        // Truncation above F₀ keeps what's below; at F₀ it empties the
        // Region and clears F₀.
        TxRecords.truncate(t, 101);
        assert t.count == 1 and TxRecords.get(t, 100) != null and TxRecords.get(t, 101) == null;
        TxRecords.truncate(t, 500);
        assert t.count == 1;
        TxRecords.truncate(t, 100);
        assert t.first == null and t.count == 0 and TxRecords.get(t, 100) == null;
        // The next coinbase sets F₀ again, wherever it is.
        TxRecords.write(t, 90, 0, 9, TxRecords.notSeen(false));
        assert t.first == ?{ f = 90; height = 9 } and t.count == 1;
        // Many records, past a page of the Region.
        var f = 91;
        while (f < 91 + 20_000) {
          TxRecords.write(t, f, f - 90 : Nat, 9, record(#seconds(f % 1_000), f % 16, false, false, false));
          f += 1;
        };
        assert t.count == 20_001 and TxRecords.get(t, 20_000) == ?record(#seconds 0, 0, false, false, false);
        assert TxRecords.get(t, 91 + 19_999) == ?record(#seconds((91 + 19_999) % 1_000), (91 + 19_999) % 16, false, false, false);
      },
    );
  },
);

// --- The record the raw upload writes ------------------------------------

suite(
  "the record write",
  func() {
    test(
      "from the mempool entry: the time pending, replacements, a double-spend, another witness, BIP125; one never seen; the coinbase",
      func() {
        let s = setup(5);
        let blkSeen = do {
          // Every header of the world has the same first-seen time; read
          // it from the tip's.
          blockSeen(s, s.w.tip);
        };
        let at = func(secs : Int) : Int = (blkSeen - secs : Int) * SEC;
        // A: pending 600 s, signals BIP125.
        let a = payRbf([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadAt(s, [a.full], at(600)), ["admitted"]);
        // B: seen only after the block's header.
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [b.full], at(-5)), ["admitted"]);
        // C: never seen.
        let c = pay([inOf(s.coins[2])], 1_000);
        // D1 -> D2 (a fee bump) -> D3 (a double-spend: it pays OTHER).
        let d1 = pay([inOf(s.coins[3])], 1_000);
        let d2 = pay([inOf(s.coins[3])], 2_000);
        let d3 = payOther([inOf(s.coins[3])], 3_000);
        expectOutcomes(uploadAt(s, [d1.full], at(900)), ["admitted"]);
        expectOutcomes(uploadAt(s, [d2.full], at(300)), ["admitted"]);
        expectOutcomes(uploadAt(s, [d3.full], at(100)), ["admitted"]);
        assert entryOf(s, d2.txid).replaces == [d1.txid] and entryOf(s, d3.txid).replaces == [d2.txid];
        // E: mined with another witness than we first saw.
        let e = pay([inOf(s.coins[4])], 1_000);
        let e2 = Sign.spendP2wpkhNonce(SHA, KEY, [inOf(s.coins[4])], [(AMOUNT - 1_000 : Nat, SCRIPT)], 1);
        assert e2.txid == e.txid and e2.wtxid != e.wtxid;
        expectOutcomes(uploadAt(s, [e.full], at(30)), ["admitted"]);
        let blk = s.w.blockOf(
          [
            paid(a, [inOf(s.coins[0])], 1_000, SCRIPT),
            paid(b, [inOf(s.coins[1])], 1_000, SCRIPT),
            paid(c, [inOf(s.coins[2])], 1_000, SCRIPT),
            paid(d3, [inOf(s.coins[3])], 3_000, OTHER),
            paid(e2, [inOf(s.coins[4])], 1_000, SCRIPT),
          ],
          W.p2wpkh(40),
          true,
        );
        assert blockSeen(s, blk.hash) == blkSeen;
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and not has(s, d1.txid) and not has(s, e.txid);
        // The Region starts at this block's coinbase.
        assert s.pool.records.first == ?{ f = fOf(s, blk.txs[0].txid); height = blk.height };
        assert s.pool.records.count == 6;
        assert recordOf(s, blk.txs[0].txid) == ?TxRecords.notSeen(false);
        assert recordOf(s, a.txid) == ?record(#seconds 600, 0, false, false, true);
        assert recordOf(s, b.txid) == ?record(#seconds 0, 0, false, false, false);
        assert recordOf(s, c.txid) == ?TxRecords.notSeen(false);
        // D3: D2 and, through it, D1; D2 pays SCRIPT, D3 OTHER.
        assert recordOf(s, d3.txid) == ?record(#seconds 100, 2, true, false, false);
        assert recordOf(s, e.txid) == ?record(#seconds 30, 0, false, true, false);
      },
    );
    test(
      "a version never seen that beat ours; a fee bump of ours, never seen",
      func() {
        let s = setup(2);
        let at = func(secs : Int) : Int = (blockSeen(s, s.w.tip) - secs : Int) * SEC;
        // Ours pay SCRIPT; the block's: one pays OTHER (a double-spend of
        // ours), one SCRIPT, more fee (a fee bump).
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], at(60)), ["admitted", "admitted"]);
        let a2 = payOther([inOf(s.coins[0])], 2_000);
        let b2 = pay([inOf(s.coins[1])], 5_000);
        let blk = s.w.blockOf([paid(a2, [inOf(s.coins[0])], 2_000, OTHER), paid(b2, [inOf(s.coins[1])], 5_000, SCRIPT)], W.p2wpkh(41), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, a2.txid) == ?record(#not_seen, 1, true, false, false);
        assert recordOf(s, b2.txid) == ?record(#not_seen, 1, false, false, false);
      },
    );
    test(
      "a spender of a later input that an earlier input took out as a descendant: beaten too",
      func() {
        let s = setup(2);
        let at = func(secs : Int) : Int = (blockSeen(s, s.w.tip) - secs : Int) * SEC;
        // D spends X to SCRIPT; its child C spends D's output and Y, to
        // OTHER. T spends X, then Y, to SCRIPT: a fee bump of D, a
        // double-spend of C. X takes out D, and C with it.
        let d = pay([inOf(s.coins[0])], 1_000);
        let c = payOther([out0(d, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [d.full, c.full], at(60)), ["admitted", "admitted"]);
        let t = pay([inOf(s.coins[0]), inOf(s.coins[1])], 3_000);
        let blk = s.w.blockOf([paid(t, [inOf(s.coins[0]), inOf(s.coins[1])], 3_000, SCRIPT)], W.p2wpkh(42), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, d.txid) and not has(s, c.txid);
        assert recordOf(s, t.txid) == ?record(#not_seen, 2, true, false, false);
      },
    );
  },
);

// --- Reorgs ----------------------------------------------------------------

suite(
  "after a reorg",
  func() {
    test(
      "above F₀: the records copied back, the Region truncated, re-entry with the first-seen times and history",
      func() {
        let s = setup(3);
        let bs = blockSeen(s, s.w.tip);
        let at = func(secs : Int) : Int = (bs - secs : Int) * SEC;
        // A2 replaced A1 (a fee bump) and signals BIP125; B, C plain.
        let a1 = payRbf([inOf(s.coins[0])], 1_000);
        let a2 = payRbf([inOf(s.coins[0])], 2_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        let c = pay([inOf(s.coins[2])], 1_000);
        expectOutcomes(uploadAt(s, [a1.full], at(900)), ["admitted"]);
        expectOutcomes(uploadAt(s, [a2.full, b.full, c.full], at(600)), ["admitted", "admitted", "admitted"]);
        // X1 starts the Region; X2 holds A2 and B.
        let x1 = s.w.blockOf([], W.p2wpkh(50), false);
        ignore s.w.upload(x1, 10, 10_000_000);
        let m = s.w.mark();
        let x2 = s.w.blockOf([paid(a2, [inOf(s.coins[0])], 2_000, SCRIPT), paid(b, [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(51), true);
        ignore s.w.upload(x2, 10, 10_000_000);
        s.w.notHalted();
        let f0 = fOf(s, x1.txs[0].txid);
        assert s.pool.records.first == ?{ f = f0; height = x1.height } and s.pool.records.count == 4;
        assert recordOf(s, a2.txid) == ?record(#seconds 600, 1, false, false, true);
        assert recordOf(s, b.txid) == ?record(#seconds 600, 0, false, false, false);
        // A longer branch: Y2 holds B, not A2; Y3 is empty. The undo runs
        // a day later than X2, so that A1 and A2, kept for their history,
        // are gone: what comes back, comes from the records.
        s.w.back(m);
        let y2 = s.w.blockOf([paid(b, [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(52), true);
        let y3 = s.w.blockOf([], W.p2wpkh(53), false);
        s.clock.ns := Mempool.LOST_KEPT + 1;
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        // X2's records copied back, the Region truncated to its coinbase.
        assert s.pool.records.count == 1 and s.pool.records.first == ?{ f = f0; height = x1.height };
        assert s.pool.status().returning == 2 and s.pool.reentryPending();
        switch (s.pool.returning.get(Blob.compare, a2.txid)) {
          case (?r) {
            assert r.time == at(600) and r.history == { replaced = 1; double_spend = false; other_witness = false };
            assert r.hash == x2.hash and r.pos == 1 and r.at == Mempool.LOST_KEPT + 1;
          };
          case null assert false;
        };
        // Y2 takes B before the re-entry tries it: its record from the one
        // copied back.
        ignore s.w.upload(y2, 10, 10_000_000);
        ignore s.w.upload(y3, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, b.txid) == ?record(#seconds 600, 0, false, false, false);
        assert s.pool.status().returning == 1;
        // The re-entry: A2 through the admission checks, with its time and
        // history. C stayed in the mempool all along.
        expectOutcomes(reenter(s, Mempool.LOST_KEPT + 2), ["admitted"]);
        assert not s.pool.reentryPending() and s.pool.status().returning == 0 and s.pool.status().reentered == 1;
        let e = entryOf(s, a2.txid);
        assert e.time == at(600) and e.admitted == Mempool.LOST_KEPT + 2 and e.replaces == [];
        assert e.carried == { replaced = 1; double_spend = false; other_witness = false };
        assert has(s, c.txid);
        // Mined again: the same record.
        let y4 = s.w.blockOf([paid(a2, [inOf(s.coins[0])], 2_000, SCRIPT)], W.p2wpkh(54), true);
        ignore s.w.upload(y4, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, a2.txid) == ?record(#seconds 600, 1, false, false, true);
        assert s.pool.records.count == 1 + 2 + 1 + 2;
      },
    );
    test(
      "the re-entry rejects what the new branch double-spent; one not seen comes back with its block's time",
      func() {
        let s = setup(2);
        let bs = blockSeen(s, s.w.tip);
        let a = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadAt(s, [a.full], (bs - 60 : Int) * SEC), ["admitted"]);
        // X1 holds A; Z, never seen, too.
        let z = pay([inOf(s.coins[1])], 1_000);
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT), paid(z, [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(60), true);
        ignore s.w.upload(x1, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, z.txid) == ?TxRecords.notSeen(false);
        // The new branch double-spends A in Y1, with Y2 above it.
        s.w.back(m);
        let a2 = payOther([inOf(s.coins[0])], 5_000);
        let y1 = s.w.blockOf([paid(a2, [inOf(s.coins[0])], 5_000, OTHER)], W.p2wpkh(61), true);
        let y2 = s.w.blockOf([], W.p2wpkh(62), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        // X1 was the Region's first block: emptied, after the copy back.
        assert s.pool.records.first == null and s.pool.records.count == 0;
        switch (s.pool.returning.get(Blob.compare, z.txid)) {
          case (?r) assert r.time == bs * SEC and r.history == TxRecords.NO_HISTORY;
          case null assert false;
        };
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        s.w.notHalted();
        // Y1 starts the Region again.
        assert s.pool.records.first == ?{ f = fOf(s, y1.txs[0].txid); height = y1.height };
        expectOutcomes(reenter(s, 0), ["bad-txns-inputs-missingorspent", "admitted"]);
        assert not has(s, a.txid) and entryOf(s, z.txid).time == bs * SEC;
        assert not s.pool.reentryPending() and s.pool.status().returning == 1;
      },
    );
    test(
      "a displaced parent re-enters before the new branch, whose double-spend then drops it with its child",
      func() {
        let s = setup(1);
        let bs = blockSeen(s, s.w.tip);
        let p = pay([inOf(s.coins[0])], 1_000);
        let c = pay([out0(p, AMOUNT - 1_000)], 1_000);
        expectOutcomes(uploadAt(s, [p.full, c.full], (bs - 60 : Int) * SEC), ["admitted", "admitted"]);
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(65), true);
        ignore s.w.upload(x1, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and has(s, c.txid);
        // The new branch double-spends P.
        s.w.back(m);
        let p2 = payOther([inOf(s.coins[0])], 5_000);
        let y1 = s.w.blockOf([paid(p2, [inOf(s.coins[0])], 5_000, OTHER)], W.p2wpkh(66), true);
        let y2 = s.w.blockOf([], W.p2wpkh(67), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        // P re-enters (main.mo: before the new branch is applied), C its
        // child again.
        expectOutcomes(reenter(s, 0), ["admitted"]);
        assert entryOf(s, p.txid).time == (bs - 60 : Int) * SEC;
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.children == [c.txid];
          case null assert false;
        };
        // Y1 double-spends P: P lost with C, P logged.
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and not has(s, c.txid);
        assert s.pool.log.txs.containsKey(Blob.compare, p.txid) and not s.pool.log.txs.containsKey(Blob.compare, c.txid);
        assert recordOf(s, p2.txid) == ?record(#not_seen, 1, true, false, false);
      },
    );
    test(
      "mined again on the new branch, not back in the mempool, with another witness; one re-entered first in first-seen order",
      func() {
        let s = setup(3);
        let bs = blockSeen(s, s.w.tip);
        let at = func(secs : Int) : Int = (bs - secs : Int) * SEC;
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], at(600)), ["admitted", "admitted"]);
        let x1 = s.w.blockOf([], W.p2wpkh(70), false);
        ignore s.w.upload(x1, 10, 10_000_000);
        let m = s.w.mark();
        let x2 = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT), paid(b, [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(71), true);
        ignore s.w.upload(x2, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, a.txid) == ?record(#seconds 600, 0, false, false, false);
        // Y2 holds A with another witness.
        s.w.back(m);
        let a2 = Sign.spendP2wpkhNonce(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT)], 1);
        assert a2.txid == a.txid and a2.wtxid != a.wtxid;
        let y2 = s.w.blockOf([paid(a2, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(72), true);
        let y3 = s.w.blockOf([], W.p2wpkh(73), false);
        s.clock.ns := at(-10);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        assert s.pool.status().returning == 2;
        // Y2 mines A before the re-entry tries it: its time from the record
        // copied back, another witness than X2's.
        ignore s.w.upload(y2, 10, 10_000_000);
        ignore s.w.upload(y3, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, a.txid) == ?record(#seconds 600, 0, false, true, false);
        // Z comes after the undo; then B re-enters, with its record's time:
        // first in first-seen order.
        let z = pay([inOf(s.coins[2])], 1_000);
        expectOutcomes(uploadAt(s, [z.full], at(-20)), ["admitted"]);
        expectOutcomes(reenter(s, at(-30)), ["admitted"]);
        let rows = s.pool.page(s.w.chain, #first_seen, false, 0, 10).rows;
        assert rows.size() == 2 and rows[0].txid == b.txid and rows[0].first_seen == at(600) and rows[1].txid == z.txid;
        assert s.pool.summary(s.clock.ns).oldest == ?at(600);
      },
    );
    test(
      "a block in progress that took a returning transaction, undone: it returns again; past LOST_KEPT, it doesn't",
      func() {
        let s = setup(2);
        let bs = blockSeen(s, s.w.tip);
        let at = func(secs : Int) : Int = (bs - secs : Int) * SEC;
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], at(600)), ["admitted", "admitted"]);
        let x1 = s.w.blockOf([], W.p2wpkh(74), false);
        ignore s.w.upload(x1, 10, 10_000_000);
        let m = s.w.mark();
        let x2 = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT), paid(b, [inOf(s.coins[1])], 1_000, SCRIPT)], W.p2wpkh(75), true);
        ignore s.w.upload(x2, 10, 10_000_000);
        s.w.notHalted();
        // A longer branch: Y2 holds A, its coinbase one satoshi too many.
        s.w.back(m);
        let y2 = s.w.block([(BlockEngine.subsidy(s.w.height + 1) + 1_000 + 1, W.p2wpkh(76))], [a], true);
        ignore s.w.blockOf([], W.p2wpkh(77), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        assert s.pool.status().returning == 2 and s.pool.status().returning_untried == 2;
        // Y2 applies A from its returning record, then fails its check and
        // is undone: A returns again, untried, with its time.
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), y2);
        ignore B.get(B.pushBoth(SHA, s.w.raw, s.w.chain, s.w.eng(), y2.hash, 0, [#whole(y2.txs[0].full), #whole(y2.txs[1].full)]));
        var failed : ?Text = null;
        // Until Y2's undo is done (its records dropped).
        label run while (s.w.raw.workPending(s.w.chain, s.w.eng())) {
          switch (s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(1_000))) {
            case (?why) failed := ?why;
            case null {};
          };
          if (failed != null and s.pool.records.count == 1) break run;
        };
        switch failed {
          case (?why) assert why.contains(#text "the coinbase pays");
          case null assert false;
        };
        switch (s.pool.returning.get(Blob.compare, a.txid)) {
          case (?r) assert r.time == at(600) and r.hash == x2.hash;
          case null assert false;
        };
        assert s.pool.status().returning == 2 and s.pool.status().returning_untried == 2;
        // A day later, before any block finishes: neither re-enters, and
        // an upload of B takes its own time.
        s.clock.ns += Mempool.LOST_KEPT;
        assert s.pool.reentryBatch(s.w.chain, s.w.raw, 100, 1_900_000, s.clock.ns) == [];
        expectOutcomes(uploadAt(s, [b.full], s.clock.ns), ["admitted"]);
        let e = entryOf(s, b.txid);
        assert e.time == s.clock.ns and e.carried == TxRecords.NO_HISTORY;
      },
    );
    test(
      "below F₀: the reorg's time and no history, the Region emptied, F₀ set again by the next block",
      func() {
        let s = setup(1);
        let bs = blockSeen(s, s.w.tip);
        let a = payRbf([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadAt(s, [a.full], (bs - 600 : Int) * SEC), ["admitted"]);
        // X1, applied before the records began (the mempool as before step
        // 2f: no #tx), holds A; X2, after, starts the Region.
        let hook = s.w.onApply;
        s.w.onApply := func(x : BlockEngine.Apply) = switch x {
          case (#tx _) {};
          case _ hook(x);
        };
        let m = s.w.mark();
        let x1 = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(70), true);
        ignore s.w.upload(x1, 10, 10_000_000);
        s.w.onApply := hook;
        let x2 = s.w.blockOf([], W.p2wpkh(71), false);
        ignore s.w.upload(x2, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.records.first == ?{ f = fOf(s, x2.txs[0].txid); height = x2.height } and s.pool.records.count == 1;
        // A longer branch from below X1.
        s.w.back(m);
        let y1 = s.w.blockOf([], W.p2wpkh(72), false);
        let y2 = s.w.blockOf([], W.p2wpkh(73), false);
        let y3 = s.w.blockOf([], W.p2wpkh(74), false);
        let reorg : Int = (bs - 50 : Int) * SEC;
        s.clock.ns := reorg;
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        assert s.pool.records.first == null and s.pool.records.count == 0;
        switch (s.pool.returning.get(Blob.compare, a.txid)) {
          case (?r) assert r.time == reorg and r.history == TxRecords.NO_HISTORY;
          case null assert false;
        };
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        ignore s.w.upload(y3, 10, 10_000_000);
        s.w.notHalted();
        // F₀: Y1's coinbase now.
        assert s.pool.records.first == ?{ f = fOf(s, y1.txs[0].txid); height = y1.height } and s.pool.records.count == 3;
        expectOutcomes(reenter(s, reorg + SEC), ["admitted"]);
        assert entryOf(s, a.txid).time == reorg;
        let y4 = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(75), true);
        ignore s.w.upload(y4, 10, 10_000_000);
        s.w.notHalted();
        assert recordOf(s, a.txid) == ?record(#seconds 50, 0, false, false, true);
      },
    );
    test(
      "the block in progress undone: its records dropped",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadAt(s, [a.full], 0), ["admitted"]);
        let x1 = s.w.blockOf([], W.p2wpkh(80), false);
        ignore s.w.upload(x1, 10, 10_000_000);
        assert s.pool.records.count == 1;
        // X2's coinbase pays one satoshi too many: its transactions are
        // applied and get records, then the check at its end fails and
        // the block is undone.
        let x2 = s.w.block([(BlockEngine.subsidy(s.w.height + 1) + 1_000 + 1, W.p2wpkh(81))], [a], true);
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), x2);
        ignore B.get(B.pushBoth(SHA, s.w.raw, s.w.chain, s.w.eng(), x2.hash, 0, [#whole(x2.txs[0].full), #whole(x2.txs[1].full)]));
        var failed : ?Text = null;
        while (s.w.raw.workPending(s.w.chain, s.w.eng())) switch (s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(1_000))) {
          case (?why) failed := ?why;
          case null {};
        };
        switch failed {
          case (?why) assert why.contains(#text "the coinbase pays");
          case null assert false;
        };
        // Its records are gone; A is back in the mempool.
        assert s.pool.records.count == 1 and TxRecords.get(s.pool.records, fOf(s, x1.txs[0].txid) + 1) == null;
        assert has(s, a.txid) and s.pool.status().returning == 0;
      },
    );
  },
);

// --- The children of one that doesn't come back -----------------------------

// A displaced transaction's children in the mempool, admitted while the set
// had its outputs, wait for the re-entry to bring it back.
suite(
  "the children of a displaced transaction",
  func() {
    test(
      "a parent over the descendant limit: rejected, its children evicted; then it comes back, 24 of them with it",
      func() {
        let s = setup(2);
        // P pays 25 outputs, each spent by a child: confirmed, it has no
        // limit. L is the first child's child; Z has nothing to do with it.
        // The evictions stop after 10 a message, and the re-entry goes on.
        s.pool.orphanWalk := 10;
        let outs = Array.repeat<B.Out>((39_000, SCRIPT), 25);
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], outs);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, outs, AMOUNT - 25 * 39_000 : Nat)], W.p2wpkh(90), true), 10, 10_000_000);
        s.w.notHalted();
        let kids = Array.tabulate<B.Tx>(25, func i = pay([(p.txid, i, 39_000)], 1_000));
        let l = pay([out0(kids[0], 38_000)], 1_000);
        let z = pay([inOf(s.coins[1])], 1_000);
        for (v in uploadAt(s, kids.concat([l, z]).map<B.Tx, Blob>(func t = t.full), 0).values()) assert v.outcome == #admitted;
        s.w.back(m);
        ignore s.w.blockOf([], W.p2wpkh(91), false);
        ignore s.w.blockOf([], W.p2wpkh(92), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        // They wait: P hasn't been tried.
        assert s.pool.status().count == 27;
        expectOutcomes(reenter(s, 0), ["too-long-mempool-chain: too many descendants"]);
        assert s.pool.status().returning_untried == 0 and s.pool.reentryPending();
        assert s.pool.status().evicted == 10;
        expectOutcomes(reenter(s, 0), []);
        assert s.pool.status().evicted == 20 and s.pool.reentryPending();
        expectOutcomes(reenter(s, 0), []);
        assert not s.pool.reentryPending();
        // None is left without its input.
        for (k in kids.values()) assert not has(s, k.txid);
        assert not has(s, l.txid) and has(s, z.txid);
        let st = s.pool.status();
        assert st.count == 1 and st.bytes == z.full.size() and st.evicted == 26;
        for (i in kids.keys()) assert s.pool.spender(s.w.chain, p.txid, i) == null;
        let sum = s.pool.summary(0);
        assert sum.count == 1 and sum.vsize == entryOf(s, z.txid).vsize;
        // The uploader sends what the node still has, parents first: P
        // fits the limit now, with 24 of them.
        let again = [p].concat(kids.sliceToArray(0, 24)).map<B.Tx, Blob>(func t = t.full);
        for (v in uploadAt(s, again, 0).values()) assert v.outcome == #admitted;
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "a parent the new branch double-spent before it was tried: its children and theirs evicted",
      func() {
        let s = setup(2);
        let p = pay([inOf(s.coins[0])], 1_000);
        let k = pay([out0(p, AMOUNT - 1_000)], 1_000);
        let l = pay([out0(k, AMOUNT - 2_000)], 1_000);
        let z = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [p.full, k.full, l.full, z.full], 0), ["admitted", "admitted", "admitted", "admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(93), true), 10, 10_000_000);
        s.w.notHalted();
        // The new branch is applied before the re-entry (held).
        s.w.back(m);
        let p2 = payOther([inOf(s.coins[0])], 5_000);
        let y1 = s.w.blockOf([paid(p2, [inOf(s.coins[0])], 5_000, OTHER)], W.p2wpkh(94), true);
        let y2 = s.w.blockOf([], W.p2wpkh(95), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().returning_untried == 1 and has(s, k.txid) and has(s, l.txid);
        expectOutcomes(reenter(s, 0), ["bad-txns-inputs-missingorspent"]);
        assert not has(s, k.txid) and not has(s, l.txid) and has(s, z.txid);
        assert s.pool.status().count == 1 and s.pool.status().evicted == 2;
      },
    );
    test(
      "a parent never tried, its bytes gone or past LOST_KEPT: its children evicted",
      func() {
        for (gone in [true, false].values()) {
          let s = setup(1);
          let p = pay([inOf(s.coins[0])], 1_000);
          let k = pay([out0(p, AMOUNT - 1_000)], 1_000);
          expectOutcomes(uploadAt(s, [p.full, k.full], 0), ["admitted", "admitted"]);
          let m = s.w.mark();
          let x1 = s.w.blockOf([paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(96), true);
          ignore s.w.upload(x1, 10, 10_000_000);
          s.w.notHalted();
          s.w.back(m);
          let y1 = s.w.blockOf([], W.p2wpkh(97), false);
          ignore s.w.blockOf([], W.p2wpkh(98), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          assert has(s, k.txid) and s.pool.reentryPending();
          if gone {
            // The ring has wrapped over X1.
            s.w.raw.entries.remove(Blob.compare, x1.hash);
            expectOutcomes(reenter(s, 0), []);
          } else {
            // Held for a day: the next block's end sweeps P out.
            s.clock.ns := Mempool.LOST_KEPT;
            ignore s.w.upload(y1, 10, 10_000_000);
            s.w.notHalted();
          };
          assert not s.pool.reentryPending() and not has(s, k.txid);
          assert s.pool.status().count == 0 and s.pool.status().evicted == 1;
        };
      },
    );
    test(
      "a parent a block of the new branch holds: its children stay; evicted once that block leaves the chain unapplied",
      func() {
        let s = setup(1);
        let p = pay([inOf(s.coins[0])], 1_000);
        let k = pay([out0(p, AMOUNT - 1_000)], 1_000);
        expectOutcomes(uploadAt(s, [p.full, k.full], 0), ["admitted", "admitted"]);
        let inBlock = [paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)];
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf(inBlock, W.p2wpkh(100), true), 10, 10_000_000);
        s.w.notHalted();
        // Y1 holds P too: the re-entry rejects it, its outputs come with Y1.
        s.w.back(m);
        let y1 = s.w.blockOf(inBlock, W.p2wpkh(101), true);
        let y2 = s.w.blockOf([], W.p2wpkh(102), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        expectOutcomes(reenter(s, 0), ["txn-already-known: in a block"]);
        assert has(s, k.txid);
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        s.w.notHalted();
        assert has(s, k.txid) and s.pool.status().returning == 0 and s.pool.status().evicted == 0;
        // Z1 holds P as well, but leaves the chain before it is applied,
        // for a branch without P: no undo, so V1's end finds K.
        s.w.back(m);
        ignore s.w.blockOf(inBlock, W.p2wpkh(103), true);
        ignore s.w.blockOf([], W.p2wpkh(104), false);
        ignore s.w.blockOf([], W.p2wpkh(105), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        expectOutcomes(reenter(s, 0), ["txn-already-known: in a block"]);
        assert has(s, k.txid);
        s.w.back(m);
        let v1 = s.w.blockOf([], W.p2wpkh(106), false);
        for (i in Nat.range(0, 3)) ignore s.w.blockOf([], W.p2wpkh(107 + i), false);
        ignore s.w.upload(v1, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, k.txid) and s.pool.status().evicted == 1;
      },
    );
    test(
      "a child the block in progress double-spends, its parent rejected meanwhile: lost with the block, or evicted if it's undone",
      func() {
        for (extra in [0, 1].values()) {
          let s = setup(3);
          // K spends P's output and another coin.
          let p = pay([inOf(s.coins[0])], 1_000);
          let k = pay([out0(p, AMOUNT - 1_000), inOf(s.coins[1])], 1_000);
          expectOutcomes(uploadAt(s, [p.full, k.full], 0), ["admitted", "admitted"]);
          let m = s.w.mark();
          ignore s.w.upload(s.w.blockOf([paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(110), true), 10, 10_000_000);
          s.w.notHalted();
          // Y1 double-spends K's other coin and P; with `extra`, its
          // coinbase pays a satoshi too many.
          s.w.back(m);
          let k2 = payOther([inOf(s.coins[1])], 1_000);
          let p2 = payOther([inOf(s.coins[0])], 1_000);
          let last = pay([inOf(s.coins[2])], 1_000);
          let y1 = s.w.block([(BlockEngine.subsidy(s.w.height + 1) + 3_000 + extra, W.p2wpkh(111))], [k2, p2, last], true);
          ignore s.w.blockOf([], W.p2wpkh(112), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          assert has(s, k.txid);
          // Paused in the last transaction: K is in the journal, and the
          // re-entry finds P's input spent.
          B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), y1);
          ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), y1.hash, 0, y1.txs.map<B.Tx, RawBlocks.Entry>(func t = #whole(t.full)), B.steps(0)));
          assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(7)) == null;
          assert not has(s, k.txid) and s.pool.status().dropped == 1;
          expectOutcomes(reenter(s, 0), ["bad-txns-inputs-missingorspent"]);
          assert s.pool.status().dropped == 1;
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          s.w.notHalted();
          assert not has(s, k.txid) and s.pool.status().count == 0;
          // Applied whole: K lost to K2, and logged. Undone: K came back
          // without P, and went.
          assert s.pool.log.txs.containsKey(Blob.compare, k.txid) == (extra == 0);
          assert s.pool.status().dropped == (if (extra == 0) 1 else 0) and s.pool.status().evicted == extra;
        };
      },
    );
    test(
      "a child's child the block in progress double-spends, the parent rejected meanwhile: lost with the block, or evicted if it's undone",
      func() {
        for (extra in [0, 1].values()) {
          let s = setup(3);
          // K spends P's output; L spends K's and another coin.
          let p = pay([inOf(s.coins[0])], 1_000);
          let k = pay([out0(p, AMOUNT - 1_000)], 1_000);
          let l = pay([out0(k, AMOUNT - 2_000), inOf(s.coins[1])], 1_000);
          expectOutcomes(uploadAt(s, [p.full, k.full, l.full], 0), ["admitted", "admitted", "admitted"]);
          let m = s.w.mark();
          ignore s.w.upload(s.w.blockOf([paid(p, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(113), true), 10, 10_000_000);
          s.w.notHalted();
          // Y1 double-spends L's other coin and P; with `extra`, its
          // coinbase pays a satoshi too many.
          s.w.back(m);
          let l2 = payOther([inOf(s.coins[1])], 1_000);
          let p2 = payOther([inOf(s.coins[0])], 1_000);
          let last = pay([inOf(s.coins[2])], 1_000);
          let y1 = s.w.block([(BlockEngine.subsidy(s.w.height + 1) + 3_000 + extra, W.p2wpkh(114))], [l2, p2, last], true);
          ignore s.w.blockOf([], W.p2wpkh(115), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          // Paused in the last transaction: L is in the journal, K in the
          // mempool, and the re-entry finds P's input spent.
          B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), y1);
          ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), y1.hash, 0, y1.txs.map<B.Tx, RawBlocks.Entry>(func t = #whole(t.full)), B.steps(0)));
          assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(7)) == null;
          assert has(s, k.txid) and not has(s, l.txid) and s.pool.status().dropped == 1;
          expectOutcomes(reenter(s, 0), ["bad-txns-inputs-missingorspent"]);
          // Nothing is evicted before the block's end: L stays lost to it.
          assert s.pool.status().dropped == 1 and s.pool.status().evicted == 0;
          assert has(s, k.txid) and not s.pool.reentryPending();
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          s.w.notHalted();
          assert not has(s, k.txid) and not has(s, l.txid) and s.pool.status().count == 0;
          // Applied whole: L lost to L2, and logged; K went. Undone: L came
          // back, and went with K.
          assert s.pool.log.txs.containsKey(Blob.compare, l.txid) == (extra == 0);
          assert s.pool.status().dropped == (if (extra == 0) 1 else 0) and s.pool.status().evicted == 1 + extra;
        };
      },
    );
    test(
      "a mature coinbase's spender, the coinbase's block undone: evicted",
      func() {
        let s = setup(1);
        let m = s.w.mark();
        let x1 = s.w.blockOf([], SCRIPT, false);
        ignore s.w.upload(x1, 10, 10_000_000);
        for (i in Nat.range(0, 99)) ignore s.w.upload(s.w.blockOf([], W.p2wpkh(120 + i), false), 10, 10_000_000);
        s.w.notHalted();
        let k = pay([out0(x1.txs[0], BlockEngine.subsidy(x1.height))], 1_000);
        let z = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadAt(s, [k.full, z.full], 0), ["admitted", "admitted"]);
        // The window's 100 blocks undone: a coinbase never comes back.
        s.w.back(m);
        for (i in Nat.range(0, 101)) ignore s.w.blockOf([], W.p2wpkh(320 + i), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        s.w.notHalted();
        assert s.w.raw.newest == ?(m.tip, m.height) and not s.pool.reentryPending();
        assert not has(s, k.txid) and has(s, z.txid) and s.pool.status().evicted == 1;
      },
    );
  },
);

// --- The typed query -------------------------------------------------------

suite(
  "the typed query",
  func() {
    test(
      "a confirmed transaction's record; before the records start; a mempool transaction's none",
      func() {
        let s = setup(2);
        let bs = blockSeen(s, s.w.tip);
        let a = payRbf([inOf(s.coins[0])], 1_000);
        let b = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(uploadAt(s, [a.full, b.full], (bs - 75 : Int) * SEC), ["admitted", "admitted"]);
        let blk = s.w.blockOf([paid(a, [inOf(s.coins[0])], 1_000, SCRIPT)], W.p2wpkh(90), true);
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert Query.tx(reads(s, Query.REPLY_BYTES), a.txid).record == ?#ok(record(#seconds 75, 0, false, false, true));
        assert Query.tx(reads(s, Query.REPLY_BYTES), blk.txs[0].txid).record == ?#ok(TxRecords.notSeen(false));
        // The coins' transaction, applied before the records began.
        switch (Query.tx(reads(s, Query.REPLY_BYTES), s.coins[0].txid).record) {
          case (?#err(#not_found t)) assert t == "No record: the records start at block " # blk.height.toText();
          case _ assert false;
        };
        // A mempool transaction has none.
        assert Query.tx(reads(s, Query.REPLY_BYTES), b.txid).record == null;
        // Without the mempool's reads (Checks, the old callers): none.
        assert Query.tx(Query.Reads(s.w.chain, s.w.raw, ?s.w.eng(), Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = 0), null), a.txid).record == null;
      },
    );
  },
);
