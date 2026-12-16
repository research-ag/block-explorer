// @testmode wasi
// Core's cluster limits (Mempool.mo: `clusterCheck`, `surplusOf`): 64
// transactions linked to one another and 101,000 virtual bytes, counted as
// Core's mempool would hold them, while ours keeps the versions that lose:
//   - a fee bump takes the place of what it replaces: of the last of a full
//     chain, whatever its rank and however often, and of one further up,
//     the chain built again on it;
//   - a version that loses, and what descends from it, counts only for what
//     builds on it, and links no two clusters;
//   - a transaction that joins clusters counts them all; the size;
//   - the versions that lose go, the lowest rates first, when an ancestor's
//     descendants would be over 100;
//   - the same for an ancestor that a block in progress applied, which an
//     undo puts back;
//   - a parent back after an undo, its descendants counted the same way;
//   - all of it in one batch (the filter), one at a time (the store), and
//     for `inspect`; and in a batch, which walks a cluster once, what its
//     transactions add to it and join (`accepted`).
// After each step, the whole store is checked the slow way (`check`).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import RawBlocks "../src/block_explorer/RawBlocks";
import B "support/Blocks";
import Sign "support/Sign";
import H "support/MempoolHarness";
import W "support/World";

let { SHA; KEY; SCRIPT; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; inspect; has; entryOf } = H.Harness();

type Out = (Blob, Nat, Nat);

// `n` transactions, each spending the last one's output, from `from`, each
// paying `fee`; and the last one's output.
func chainFrom(from : Out, n : Nat, fee : Nat) : ([B.Tx], Out) {
  let out = List.empty<B.Tx>();
  var prev = from;
  for (_ in Nat.range(0, n)) {
    let t = pay([prev], fee);
    out.add(t);
    prev := out0(t, prev.2 - fee);
  };
  (out.toArray(), prev);
};

// A transaction with a data output of `n` bytes.
func big(from : Out, n : Nat, fee : Nat) : B.Tx {
  let data = B.join(["\6a\4e", [(n % 256).toNat8(), (n / 256 % 256).toNat8(), (n / 65_536).toNat8(), 0 : Nat8].toBlob(), B.fill(n, 1)]);
  Sign.spendP2wpkh(SHA, KEY, [from], [(from.2 - fee : Nat, SCRIPT), (0, data)]);
};

// One with `n` outputs alike, and each one's amount.
func fan(from : Out, n : Nat) : (B.Tx, Nat) {
  let share = (from.2 - 20_000 : Nat) / n;
  (Sign.spendP2wpkh(SHA, KEY, [from], Array.tabulate<B.Out>(n, func(_) = (share, SCRIPT))), share);
};

func raws(ts : [B.Tx]) : [Blob] = ts.map<B.Tx, Blob>(func t = t.full);

func admitAll(s : H.Setup, ts : [B.Tx]) {
  for (v in upload(s, raws(ts)).values()) if (v.outcome != #admitted) Runtime.trap(debug_show v.outcome);
  check(s);
};

func counted(s : H.Setup, t : B.Tx) : Bool = entryOf(s, t.txid).view.counted;

// The store, checked without its indexes: each transaction's parents are
// there or confirmed; those the ranking counts conflict with none other
// counted, and are linked 64 at most; and each has 100 descendants at most,
// and its own package.
func check(s : H.Setup) {
  if (not H.packaged(s.pool)) Runtime.trap("a package that isn't its ancestors'");
  let all = List.empty<Mempool.Entry>();
  for (e in s.pool.txs.values()) all.add(e);
  let kids = Map.empty<Blob, List.List<Blob>>();
  let spent = Map.empty<Blob, ()>();
  func link(a : Blob, b : Blob) = switch (kids.get(Blob.compare, a)) {
    case (?l) l.add(b);
    case null kids.add(Blob.compare, a, List.singleton<Blob>(b));
  };
  for (e in all.values()) {
    for (p in e.prevTxids.values()) {
      if (has(s, p)) link(p, e.txid) else if (s.w.chain.txIndexOf(p) == null) Runtime.trap("a transaction without its parent");
      if (e.view.counted and has(s, p) and not entryOf(s, p).view.counted) Runtime.trap("counted on one that isn't");
    };
    if (e.view.counted) for (k in e.prevouts.values()) {
      if (spent.containsKey(Blob.compare, k)) Runtime.trap("two counted spend one output");
      spent.add(Blob.compare, k, ());
    };
  };
  func reach(from : Blob, up : Bool, only : Bool) : Nat {
    let seen = Map.singleton<Blob, ()>(from, ());
    let queue = List.singleton<Blob>(from);
    var i = 0;
    func go(t : Blob) = if (has(s, t) and not seen.containsKey(Blob.compare, t) and (not only or entryOf(s, t).view.counted)) {
      seen.add(Blob.compare, t, ());
      queue.add(t);
    };
    while (i < queue.size()) {
      let t = queue.at(i);
      i += 1;
      switch (kids.get(Blob.compare, t)) { case (?l) for (c in l.values()) go(c); case null {} };
      if (up) for (p in entryOf(s, t).prevTxids.values()) go(p);
    };
    queue.size();
  };
  for (e in all.values()) {
    if (e.view.counted and reach(e.txid, true, true) > 64) Runtime.trap("a cluster over 64");
    if (reach(e.txid, false, false) > 101) Runtime.trap("over 100 descendants");
  };
};

suite(
  "the cluster limits",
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
      "a full chain built again twice from its second: the first has 100 descendants at most, the old ones go",
      func() {
        for (batch in [true, false].values()) {
          let s = setup(1);
          let (chain, _) = chainFrom(inOf(s.coins[0]), 64, 200);
          admitAll(s, chain);
          let from = out0(chain[0], AMOUNT - 200);
          var fee = 50_000;
          for (_ in Nat.range(0, 2)) {
            let first = pay([from], fee);
            let (rest, end) = chainFrom(out0(first, from.2 - fee), 62, 200);
            let again = [first].concat(rest);
            if (batch) {
              assert inspect(s, raws(again));
              admitAll(s, again);
            } else for (t in again.values()) admitAll(s, [t]);
            for (t in again.values()) assert counted(s, t);
            expectOutcomes(upload(s, [pay([end], 1_000).full]), [Mempool.CLUSTER_COUNT]);
            fee += 100_000;
          };
          assert s.pool.status().count <= 101 and s.pool.status().evicted > 0;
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
