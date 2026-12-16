// @testmode wasi
// What an ancestor may have below it, with the versions that lose
// (Mempool.mo: `surplusOf`): over 100 descendants, those that lose go, the
// lowest rates first. The same for an ancestor that a block in progress
// applied, which an undo puts back. The largest such test has its own file,
// MempoolClusterRebuilt.test.mo, for its memory.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Runtime "mo:core/Runtime";
import BlockEngine "../src/block_explorer/BlockEngine";
import Mempool "../src/block_explorer/Mempool";
import RawBlocks "../src/block_explorer/RawBlocks";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import Sign "support/Sign";
import W "support/World";

let { SHA; KEY; SCRIPT; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; inspect; has; entryOf } = H.Harness();
let { fan; raws; admitAll; counted; check } = C.Clusters();

suite(
  "the family of an ancestor",
  func() {
    test(
      "an ancestor with 100 descendants: the lowest of those that lose goes, or the newcomer",
      func() {
        let s = setup(1);
        // P, 63 children, and 37 versions of them that lose, at 100, 110,
        // 120, ... sats.
        let share = AMOUNT / 80;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], Array.tabulate<B.Out>(70, func(_) = (share, SCRIPT)));
        let kids = Array.tabulate<B.Tx>(63, func i = pay([(p.txid, i, share)], 2_000));
        let losers = Array.tabulate<B.Tx>(37, func i = pay([(p.txid, i, share)], 100 + 10 * i));
        admitAll(s, [p].concat(kids));
        admitAll(s, losers);
        assert s.pool.status().count == 101;
        // One that doesn't replace: over the cluster limit, as before.
        expectOutcomes(upload(s, [pay([(p.txid, 65, share)], 5_000).full]), [Mempool.CLUSTER_COUNT]);
        // A loser below all of them.
        expectOutcomes(upload(s, [pay([(p.txid, 50, share)], 90).full]), [Mempool.FAMILY_FULL]);
        check(s);
        // One above some: the lowest goes.
        let mid = pay([(p.txid, 50, share)], 300);
        admitAll(s, [mid]);
        assert has(s, mid.txid) and not has(s, losers[0].txid) and has(s, losers[1].txid);
        // A bump: it counts, and the lowest goes again, not what it
        // replaces, which ranks higher.
        let bump = pay([(p.txid, 51, share)], 3_000);
        admitAll(s, [bump]);
        assert counted(s, bump) and has(s, kids[51].txid) and not counted(s, kids[51]) and not has(s, losers[1].txid);
        assert entryOf(s, bump.txid).replaces == [kids[51].txid];
        // Two in a batch, the filter planning for each.
        let two = [pay([(p.txid, 52, share)], 3_000), pay([(p.txid, 53, share)], 3_000)];
        assert inspect(s, raws(two));
        admitAll(s, two);
        assert not has(s, losers[2].txid) and not has(s, losers[3].txid) and has(s, losers[4].txid);
        assert s.pool.status().count == 101 and s.pool.status().evicted == 4;
      },
    );
    test(
      "an ancestor's descendants reach 100 within a batch: the lowest of those that lose goes",
      func() {
        for (joined in [false, true].values()) {
          let s = setup(2);
          // P, 40 children, and 58 versions of them that lose.
          let (p, share) = fan(inOf(s.coins[0]), 45);
          let kids = Array.tabulate<B.Tx>(40, func i = pay([(p.txid, i, share)], 2_000));
          let losers = Array.tabulate<B.Tx>(58, func i = pay([(p.txid, i % 40, share)], 100 + 10 * i));
          let (q, half) = fan(inOf(s.coins[1]), 2);
          admitAll(s, [p, q].concat(kids));
          // Not two versions of one in a batch.
          admitAll(s, losers.sliceToArray(0, 40));
          admitAll(s, losers.sliceToArray(40, 58));
          // Two more are 100, the first of them joining Q's cluster, or not;
          // the third takes the lowest's place.
          let first = pay(if joined [(q.txid, 0, half), out0(kids[0], share - 2_000)] else [out0(kids[0], share - 2_000)], 2_000);
          let next = Array.tabulate<B.Tx>(2, func i = pay([out0(kids[i + 1], share - 2_000)], 2_000));
          let batch = [first].concat(next);
          let items = s.pool.filter(base(s.w), SHA, raws(batch), true, func() = false);
          let surplus = items.map<Mempool.Item, [Blob]>(func it = switch (it.outcome) { case (#ok ok) ok.surplus; case _ Runtime.trap("refused") });
          assert surplus == [[], [], [losers[0].txid]];
          admitAll(s, batch);
          assert not has(s, losers[0].txid) and has(s, losers[1].txid) and s.pool.status().evicted == 1;
        };
      },
    );
    test(
      "an ancestor with 100 descendants that a block in progress applied: the lowest goes too",
      func() {
        let s = setup(2);
        let share = AMOUNT / 80;
        let outs = Array.tabulate<B.Out>(70, func(_) = (share, SCRIPT));
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], outs);
        let kids = Array.tabulate<B.Tx>(63, func i = pay([(p.txid, i, share)], 2_000));
        let losers = Array.tabulate<B.Tx>(37, func i = pay([(p.txid, i, share)], 100 + 10 * i));
        admitAll(s, [p].concat(kids));
        admitAll(s, losers);
        // The block applies P, and one more transaction to pause in.
        let fan = pay([inOf(s.coins[1])], 1_000);
        let blk = s.w.blockOf([(p, outs, AMOUNT - 70 * share : Nat), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(70), true);
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
        ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
        while (has(s, p.txid)) assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(1)) == null;
        assert BlockEngine.status(s.w.eng()).in_progress != null;
        // A child of one of P's, alone with it in its cluster: P would have
        // 101 descendants if the block were undone.
        let child = pay([out0(kids[0], share - 2_000)], 2_000);
        expectOutcomes(upload(s, [child.full]), ["admitted"]);
        assert has(s, child.txid) and not has(s, losers[0].txid) and has(s, losers[1].txid);
        // A child of the next, and that one's, in a batch.
        let next = pay([out0(kids[1], share - 2_000)], 2_000);
        let last = pay([out0(next, share - 4_000)], 2_000);
        expectOutcomes(upload(s, raws([next, last])), ["admitted", "admitted"]);
        assert not has(s, losers[1].txid) and not has(s, losers[2].txid) and has(s, losers[3].txid);
      },
    );
  },
);
