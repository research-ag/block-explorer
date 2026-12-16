// @testmode wasi
// Core's cluster limits (Mempool.mo: `clusterCheck`): 64 transactions linked
// to one another and 101,000 virtual bytes, counted as Core's mempool would
// hold them: a transaction that joins clusters counts them all, unless it
// loses; the size; and a parent back after an undo, its descendants counted
// the same way. After each step, the whole store is checked the slow way
// (`check`).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import W "support/World";

let { SHA; SCRIPT; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; has; entryOf } = H.Harness();
let { chainFrom; big; raws; admitAll; counted } = C.Clusters();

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
