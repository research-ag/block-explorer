// @testmode wasi
// Core's cluster limits (Mempool.mo: `clusterCheck`): 64 transactions linked
// to one another and 101,000 virtual bytes, counted as Core's mempool would
// hold them: a transaction that joins clusters counts them all, unless it
// loses; the size; and a parent back after an undo, its descendants counted
// the same way. And the address index (Mempool.ScriptTxs): a scripthash's
// set past Mempool.FEW and back to Mempool.FEW_BACK. After each step, the
// whole store is checked the slow way (`check`), the address index too.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Sha256 "mo:sha2/Sha256";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import Sign "support/Sign";
import W "support/World";

let { SHA; KEY; SCRIPT; AMOUNT; OTHER; setup; inOf; pay; out0; base; upload; expectOutcomes; has; entryOf } = H.Harness();
let { chainFrom; big; raws; admitAll; counted; check } = C.Clusters();

suite(
  "the cluster limits",
  func() {
    test(
      "a transaction that joins two chains counts both, unless it loses",
      func() {
        let s = setup(2);
        let (a, aEnd) = chainFrom(inOf(s.coins[0]), 32, 1_000);
        let (b, bEnd) = chainFrom(inOf(s.coins[1]), 31, 1_000);
        admitAll(s, a.concat(b));
        // 32 + 31 and itself: 64. Another on it is one too many, and so is
        // one on the second chain's side.
        let join = pay([aEnd, bEnd], 1_000);
        admitAll(s, [join]);
        expectOutcomes(upload(s, [pay([out0(join, aEnd.2 + bEnd.2 - 1_000)], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        // A bump that leaves the second chain alone: the first has 33, and
        // room for 31 more, the second room for 33.
        let alone = pay([aEnd], 50_000);
        admitAll(s, [alone]);
        assert counted(s, alone) and not counted(s, join);
        let (more, end) = chainFrom(out0(alone, aEnd.2 - 50_000), 31, 1_000);
        admitAll(s, more);
        expectOutcomes(upload(s, [pay([end], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        let other = pay([bEnd], 60_000);
        let (tail, tailEnd) = chainFrom(out0(other, bEnd.2 - 60_000), 32, 1_000);
        admitAll(s, [other].concat(tail));
        expectOutcomes(upload(s, [pay([tailEnd], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        // Full both, they can't be joined.
        expectOutcomes(upload(s, [pay([end, tailEnd], 1_000).full]), [Mempool.CLUSTER_COUNT]);
      },
    );
    test(
      "the size: 101,000 virtual bytes, in weight",
      func() {
        let s = setup(1);
        let one = big(inOf(s.coins[0]), 50_000, 20_000);
        let from = out0(one, AMOUNT - 20_000);
        admitAll(s, [one]);
        let w1 = entryOf(s, one.txid).weight;
        // What is left of 404,000: a byte of data more is 4 over.
        let w0 = do {
          let probe = big(from, 40_000, 10_000);
          admitAll(s, [probe]);
          entryOf(s, probe.txid).weight;
        };
        let room = (404_000 - w1 - w0 : Nat) / 4 + 40_000;
        let over = big(from, room + 1, 30_000);
        expectOutcomes(upload(s, [over.full]), [Mempool.CLUSTER_SIZE]);
        // At the limit, in the place of the one it replaces.
        let fits = big(from, room, 30_000);
        admitAll(s, [fits]);
        assert w1 + entryOf(s, fits.txid).weight <= 404_000 and w1 + entryOf(s, fits.txid).weight > 403_992;
        expectOutcomes(upload(s, [pay([out0(fits, from.2 - 30_000)], 1_000).full]), [Mempool.CLUSTER_SIZE]);
      },
    );
    test(
      "a full chain's first back after an undo, its last replaced before and beside it",
      func() {
        for (parentFirst in [true, false].values()) {
          let s = setup(1);
          let (chain, last) = chainFrom(inOf(s.coins[0]), 64, 1_000);
          let before = out0(chain[62], last.2 + 1_000);
          admitAll(s, chain);
          admitAll(s, [pay([before], 2_000)]);
          let a = chain[0];
          let m = s.w.mark();
          ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(90), true), 10, 10_000_000);
          s.w.notHalted();
          s.w.back(m);
          let e1 = s.w.blockOf([], W.p2wpkh(91), false);
          let e2 = s.w.blockOf([], W.p2wpkh(92), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          ignore s.w.upload(e1, 10, 10_000_000);
          ignore s.w.upload(e2, 10, 10_000_000);
          s.w.notHalted();
          assert not has(s, a.txid) and s.pool.status().count == 64;
          // A's 64 descendants are 63 as Core's mempool would have them,
          // and 63 with another version of the last, not with one after it.
          let bump = pay([before], 3_000);
          let batch = if parentFirst [a, bump] else [bump, a];
          let items = s.pool.filter(base(s.w), SHA, raws(batch), true, func() = false);
          for (it in items.values()) assert (switch (it.outcome) { case (#ok _) true; case _ false });
          let after = pay([out0(bump, before.2 - 3_000)], 1_000);
          let two = s.pool.filter(base(s.w), SHA, raws([bump, after, a]), true, func() = false);
          assert (switch (two[1].outcome, two[2].outcome) { case (#ok _, #rejected r) r == Mempool.CLUSTER_COUNT; case _ false });
          admitAll(s, batch);
          assert has(s, a.txid) and counted(s, bump) and s.pool.status().count == 66;
          expectOutcomes(upload(s, [after.full]), [Mempool.CLUSTER_COUNT]);
        };
      },
    );
  },
);

// --- The address index -------------------------------------------------

// `script`'s set in the address index: a #many (`many`) or #few of `n`;
// none if `n` is 0.
func heldAs(s : H.Setup, script : Blob, many : Bool, n : Nat) = switch (s.pool.byScript.get(Sha256.fromBlob(#sha256, script))) {
  case (? #few ts) if (many or ts.size() != n) Runtime.trap("a #few of " # ts.size().toText());
  case (? #many m) if (not many or m.size() != n) Runtime.trap("a #many of " # m.size().toText());
  case null if (n > 0) Runtime.trap("no set");
};

// A block of `txs` (each with its outputs and fee), applied, and the store
// checked.
func mine(s : H.Setup, txs : [W.Paid], seed : Nat) {
  ignore s.w.upload(s.w.blockOf(txs, W.p2wpkh(seed), true), 10, 10_000_000);
  s.w.notHalted();
  check(s);
};

suite(
  "the address index",
  func() {
    test(
      "a scripthash's set past FEW and back to FEW_BACK, through blocks, an undo and a replacement; the lost version again under its old number",
      func() {
        let s = setup(12);
        // A: a script of another key, so that its outputs can be spent; B:
        // paid only.
        let KEY_A = 0x5eed_aaaa;
        let a = Sign.p2wpkh(KEY_A);
        let b = OTHER;
        let ps = Array.tabulate<W.Paid>(12, func i { let outs = [(AMOUNT - 1_000 - i : Nat, a)]; (Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[i])], outs), outs, 1_000 + i) });
        let ts = ps.map<W.Paid, B.Tx>(func p = p.0);
        for (i in Nat.range(0, 8)) admitAll(s, [ts[i]]);
        heldAs(s, a, false, 8);
        admitAll(s, [ts[8]]);
        heldAs(s, a, true, 9);
        // SCRIPT, which each spends from: past FEW too.
        heldAs(s, SCRIPT, true, 9);
        // A child that spends from A and pays A and B: once in A's set.
        let cOuts = [(10_000, a), (AMOUNT - 21_000 : Nat, b)];
        let c = Sign.spendP2wpkh(SHA, KEY_A, [out0(ts[0], AMOUNT - 1_000)], cOuts);
        admitAll(s, [c]);
        heldAs(s, a, true, 10);
        heldAs(s, b, false, 1);
        // A block takes 4 out: a #many of 6.
        mine(s, [ps[1], ps[2], ps[3], ps[4]], 80);
        heldAs(s, a, true, 6);
        // 8 replaced by one that pays B: kept, not counted, still in A's set.
        let rOuts = [(AMOUNT - 5_000 : Nat, b)];
        let r = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[8])], rOuts);
        admitAll(s, [r]);
        assert not counted(s, ts[8]);
        heldAs(s, a, true, 6);
        heldAs(s, b, false, 2);
        // A block with 5, 6 and the replacement: 8 loses for good. Down to
        // FEW_BACK the map turns into a #few, which then loses 8.
        let m = s.w.mark();
        mine(s, [ps[5], ps[6], (r, rOuts, 5_000)], 81);
        heldAs(s, a, false, 3);
        heldAs(s, b, false, 1);
        // Undone, by a branch without it: nothing comes back by itself.
        // Then 5 and 6 sent again, under new numbers, and 8, kept as lost,
        // under its own: older than C and 5, after them in the array.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(82), false);
        let e2 = s.w.blockOf([], W.p2wpkh(83), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        check(s);
        assert not has(s, ts[5].txid) and not has(s, r.txid);
        heldAs(s, a, false, 3);
        admitAll(s, [ts[5], ts[6], ts[8]]);
        assert entryOf(s, ts[8].txid).seq < entryOf(s, c.txid).seq and entryOf(s, c.txid).seq < entryOf(s, ts[5].txid).seq;
        heldAs(s, a, false, 6);
        // The replacement again, under its own number (kept, as it
        // replaced).
        admitAll(s, [r]);
        assert not counted(s, ts[8]);
        heldAs(s, b, false, 2);
        // Past FEW again, with 8 in the set: into a map by their numbers.
        admitAll(s, [ts[9], ts[10]]);
        heldAs(s, a, false, 8);
        admitAll(s, [ts[11]]);
        heldAs(s, a, true, 9);
        // A block with all that count: the sets go.
        mine(s, [ps[0], (c, cOuts, 10_000), ps[5], ps[6], ps[7], ps[9], ps[10], ps[11], (r, rOuts, 5_000)], 84);
        heldAs(s, a, false, 0);
        heldAs(s, b, false, 0);
        heldAs(s, SCRIPT, false, 0);
        assert s.pool.status().count == 0 and s.pool.byScript.size() == 0;
      },
    );
  },
);
