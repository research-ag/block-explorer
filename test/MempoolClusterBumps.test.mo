// @testmode wasi
// Core's cluster limits and fee bumps, while our mempool keeps the versions
// that lose (Mempool.mo: `clusterCheck`):
//   - a fee bump takes the place of what it replaces: of the last of a full
//     chain, whatever its rank and however often, and of one further up,
//     the chain built again on it;
//   - a version that loses, and what descends from it, counts only for what
//     builds on it, and links no two clusters;
//   - in one batch (the filter), one at a time (the store), and for
//     `inspect`.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Mempool "../src/block_explorer/Mempool";
import C "support/Clusters";
import H "support/MempoolHarness";

let { SHA; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; inspect; entryOf } = H.Harness();
let { chainFrom; raws; admitAll; counted; check } = C.Clusters();

suite(
  "the cluster limits and fee bumps",
  func() {
    test(
      "a fee bump of the last of a full chain: admitted, however often and whatever its rank",
      func() {
        let s = setup(1);
        let (chain, last) = chainFrom(inOf(s.coins[0]), 64, 1_000);
        admitAll(s, chain);
        let tail = chain[63];
        let before = out0(chain[62], last.2 + 1_000);
        expectOutcomes(upload(s, [pay([last], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        // A bump, alone and for `inspect`.
        let bump = pay([before], 2_000);
        assert inspect(s, [bump.full]);
        admitAll(s, [bump]);
        assert counted(s, bump) and not counted(s, tail);
        assert entryOf(s, bump.txid).replaces == [tail.txid];
        // One that loses to it is kept too, and doesn't count.
        let low = pay([before], 1_500);
        admitAll(s, [low]);
        assert not counted(s, low) and counted(s, bump);
        // 21 more: 24 versions of the last, all kept.
        for (i in Nat.range(0, 21)) admitAll(s, [pay([before], 3_000 + 1_000 * i)]);
        assert s.pool.status().count == 63 + 24 and s.pool.status().evicted == 0;
        // Nothing fits after the one that counts, or after one that
        // doesn't: it would be the 65th on either.
        let top = pay([before], 23_000);
        assert counted(s, top);
        expectOutcomes(upload(s, [pay([out0(top, before.2 - 23_000)], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        expectOutcomes(upload(s, [pay([last], 90_000).full]), [Mempool.CLUSTER_COUNT]);
        // A bump and its child, in one batch: the child is the 65th.
        let next = pay([before], 40_000);
        expectOutcomes(upload(s, [next.full, pay([out0(next, before.2 - 40_000)], 1_000).full]), ["admitted", Mempool.CLUSTER_COUNT]);
        check(s);
      },
    );
    test(
      "a bump further up a full chain, and the chain built again on it, in a batch and one at a time",
      func() {
        for (batch in [true, false].values()) {
          let s = setup(1);
          let (chain, _) = chainFrom(inOf(s.coins[0]), 64, 1_000);
          admitAll(s, chain);
          // The 40th again, and 24 after it: the old 25 no longer count.
          let from = out0(chain[38], AMOUNT - 39_000);
          let first = pay([from], 5_000);
          let (rest, end) = chainFrom(out0(first, from.2 - 5_000), 24, 1_000);
          let again = [first].concat(rest);
          if (batch) {
            assert inspect(s, raws(again));
            admitAll(s, again);
          } else for (t in again.values()) admitAll(s, [t]);
          assert s.pool.status().count == 64 + 25 and s.pool.status().evicted == 0;
          for (t in again.values()) assert counted(s, t);
          for (i in Nat.range(39, 64)) assert not counted(s, chain[i]);
          expectOutcomes(upload(s, [pay([end], 1_000).full]), [Mempool.CLUSTER_COUNT]);
        };
      },
    );
    test(
      "a losing version and what builds on it count for themselves",
      func() {
        let s = setup(1);
        // 10, and 54 more on the last of them: full.
        let (trunk, fork) = chainFrom(inOf(s.coins[0]), 10, 1_000);
        let first = pay([fork], 5_000);
        let (rest, _) = chainFrom(out0(first, fork.2 - 5_000), 53, 1_000);
        admitAll(s, trunk.concat([first]).concat(rest));
        // A version of the 11th that loses, with a child: 12 as they'd be
        // in Core's mempool.
        let loses = pay([fork], 500);
        let child = pay([out0(loses, fork.2 - 500)], 200);
        assert inspect(s, [loses.full, child.full]);
        admitAll(s, [loses, child]);
        assert not counted(s, loses) and not counted(s, child) and counted(s, rest[52]);
        // And in the filter, the winner only in the batch.
        let s2 = setup(1);
        admitAll(s2, trunk.concat([loses, child]));
        let items = s2.pool.filter(base(s2.w), SHA, raws([first].concat(rest)), true, func() = false);
        for (it in items.values()) assert (switch (it.outcome) { case (#ok _) true; case _ false });
        admitAll(s2, [first].concat(rest));
        assert not counted(s2, child);
      },
    );
  },
);
