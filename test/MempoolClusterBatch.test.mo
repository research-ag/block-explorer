// @testmode wasi
// Core's cluster limits in a batch, which walks a cluster once, then keeps
// up what its transactions add to it and join (Mempool.mo: `joinCheck`,
// `accepted`): the count, the size and the packages, also with another
// upload admitted meanwhile, after a reorg and after a block.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import W "support/World";

let { SHA; SCRIPT; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; has; entryOf } = H.Harness();
let { chainFrom; big; fan; raws; admitAll; check } = C.Clusters();

suite(
  "the cluster limits in a batch",
  func() {
    test(
      "two clusters joined in a batch, and what then joins either side of it",
      func() {
        for (stored in [true, false].values()) {
          let s = setup(2);
          let (a, share) = fan(inOf(s.coins[0]), 40);
          let (b, _) = fan(inOf(s.coins[1]), 40);
          let join = pay([(a.txid, 0, share), (b.txid, 0, share)], 1_000);
          func kids(t : B.Tx, from : Nat, n : Nat) : [B.Tx] = Array.tabulate<B.Tx>(n, func i = pay([(t.txid, from + i, share)], 1_000));
          // The two, the one that joins them, and 61 children: 64.
          let batch = [join].concat(kids(a, 1, 30)).concat(kids(b, 1, 31));
          let more = [pay([(a.txid, 35, share)], 1_000), pay([(b.txid, 35, share)], 1_000), pay([out0(join, 2 * share - 1_000)], 1_000)];
          if stored admitAll(s, [a, b]);
          let sent = (if stored [] else [a, b]).concat(batch).concat(more);
          let expected = Array.tabulate<Text>(sent.size(), func i = if (i + 3 < sent.size()) "admitted" else Mempool.CLUSTER_COUNT);
          let items = s.pool.filter(base(s.w), SHA, raws(sent), true, func() = false);
          for (i in items.keys()) assert (switch (items[i].outcome) { case (#ok _) expected[i] == "admitted"; case (#rejected r) expected[i] == r; case _ false });
          expectOutcomes(upload(s, raws(sent)), expected);
          check(s);
        };
      },
    );
    test(
      "the size of clusters that grow and join in a batch",
      func() {
        let s = setup(3);
        // Three of 33,000 bytes in a row, and room for 1,000 and a bit.
        let one = big(inOf(s.coins[0]), 33_000, 10_000);
        let two = big(out0(one, AMOUNT - 10_000), 33_000, 10_000);
        let three = big(out0(two, AMOUNT - 20_000), 33_000, 10_000);
        let over = big(out0(three, AMOUNT - 30_000), 2_000, 10_000);
        expectOutcomes(upload(s, raws([one, two, three, over])), ["admitted", "admitted", "admitted", Mempool.CLUSTER_SIZE]);
        // A small one and one of 60,000 joined, and 45,000 after them.
        let small = pay([inOf(s.coins[1])], 1_000);
        let large = big(inOf(s.coins[2]), 60_000, 20_000);
        let join = pay([out0(small, AMOUNT - 1_000), out0(large, AMOUNT - 20_000)], 1_000);
        let after = big(out0(join, 2 * AMOUNT - 22_000), 45_000, 20_000);
        expectOutcomes(upload(s, raws([small, large, join, after])), ["admitted", "admitted", "admitted", Mempool.CLUSTER_SIZE]);
        check(s);
      },
    );
    test(
      "an upload admitted between another's filter and its admission: the limit holds, also where each evicts one",
      func() {
        // P, 40 children, and 60 versions of them that lose: 100, so that
        // each one more evicts one. Or none that lose.
        for (crowd in [60, 0].values()) {
          let s = setup(1);
          let (p, share) = fan(inOf(s.coins[0]), 40);
          let kids = Array.tabulate<B.Tx>(40, func i = pay([(p.txid, i, share)], 2_000));
          let losers = Array.tabulate<B.Tx>(crowd, func i = pay([(p.txid, i % 40, share)], 100 + 10 * i));
          admitAll(s, [p].concat(kids));
          if (crowd > 0) {
            admitAll(s, losers.sliceToArray(0, 40));
            admitAll(s, losers.sliceToArray(40, crowd));
          };
          let after = Array.tabulate<B.Tx>(24, func i = pay([out0(kids[i], share - 2_000)], 2_000));
          let b = base(s.w);
          // 41 are linked: 23 more fit, until the other upload's one is in.
          let items = s.pool.filter(b, SHA, raws(after.sliceToArray(0, 23)), true, func() = false);
          for (it in items.values()) assert (switch (it.outcome) { case (#ok _) true; case _ false });
          admitAll(s, [after[23]]);
          let col = Mempool.collect(items);
          let vs = s.pool.admit(b, b, SHA, items, col, Array.repeat(true, col.checks.size()), 0, func() = false);
          expectOutcomes(vs, Array.tabulate<Text>(23, func i = if (i < 22) "admitted" else Mempool.CLUSTER_COUNT));
          check(s);
          assert s.pool.status().evicted == (if (crowd > 0) 23 else 0);
        };
      },
    );
    test(
      "packages: after a returning parent in the batch, and after a block of other ancestors",
      func() {
        let s = setup(1);
        let (chain, last) = chainFrom(inOf(s.coins[0]), 5, 1_000);
        admitAll(s, chain);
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
        assert not has(s, a.txid) and s.pool.status().count == 4;
        // One after the last, behind the first back: the package has all 6.
        let batch = [a, pay([last], 5_000)];
        let items = s.pool.filter(base(s.w), SHA, raws(batch), true, func() = false);
        let package = switch (items[1].outcome) { case (#ok ok) ok.package; case _ Runtime.trap("refused") };
        admitAll(s, batch);
        let view = entryOf(s, batch[1].txid).view;
        assert package == (10_000, view.vsize) and view.fee == 10_000;

        // A block mines G and H: A spends G, B spends A and H. Both lose an
        // ancestor at once, whichever txid is lower.
        let s2 = setup(16);
        let mined = List.empty<W.Paid>();
        for (i in Nat.range(0, 8)) {
          let g = pay([inOf(s2.coins[2 * i])], 1_000);
          let h = pay([inOf(s2.coins[2 * i + 1])], 1_000);
          let a = pay([out0(g, AMOUNT - 1_000)], 1_000 + i);
          let b = pay([out0(a, AMOUNT - 2_000 - i), out0(h, AMOUNT - 1_000)], 3_000);
          admitAll(s2, [g, h, a, b]);
          for (t in [g, h].values()) mined.add((t, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000));
        };
        ignore s2.w.upload(s2.w.blockOf(mined.toArray(), W.p2wpkh(90), true), 100, 10_000_000);
        s2.w.notHalted();
        assert s2.pool.status().count == 16;
        check(s2);
      },
    );
  },
);
