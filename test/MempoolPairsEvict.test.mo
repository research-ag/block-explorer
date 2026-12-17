// @testmode wasi
// What a parent below the min relay fee and the child that pays for it
// (Mempool.mo: `Ok.waits`, MempoolPairs.test.mo) take the place of: it goes
// once both are in, and a pair that is refused leaves the store as it was.
//   - both in one conflict group, which the parent or the child fills;
//   - the kept versions, which go for the room both leave, not for the
//     parent's alone;
//   - random pairs among full conflict groups;
//   - a parent back after an undo, above transactions that waited for it:
//     what can't be mined with it goes first, the look at the child counts
//     it as gone, and a pair that is refused takes none of the family.
//   - such a parent's own check, also without a child: it counts that as
//     gone too.
//
// A file of its own for the memory it takes (see support/MempoolHarness).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import Sign "support/Sign";
import W "support/World";

let { SHA; KEY; SCRIPT; AMOUNT; setup; inOf; pay; base; upload; expectOutcomes; outcomes; has; entryOf } = H.Harness();
let { big; check; counted } = C.Clusters();

let NONE = func() : Bool = false;
let WITHOUT = Mempool.WITHOUT_CHILD;

func sats(amounts : [Nat]) : [B.Out] = amounts.map<Nat, B.Out>(func a = (a, SCRIPT));

// `from` to outputs of these amounts, the rest its fee.
func split(from : [C.Out], amounts : [Nat]) : B.Tx = Sign.spendP2wpkh(SHA, KEY, from, sats amounts);

// As `split`, with one signature for every input, of nothing: where the
// checks count as passed (`admitted`). Real ones take most of the time and
// heap of a test with many transactions.
let WITNESS = do {
  let (sig, pub) = (Sign.sign(KEY, B.fill(32, 7), 1), Sign.publicKey(KEY));
  B.join([B.cs(2), B.cs(sig.size()), sig, B.cs(pub.size()), pub]);
};
func unsigned(from : [C.Out], amounts : [Nat]) : B.Tx {
  let { stripped; txid } = B.txSeq(SHA, from.map<C.Out, B.In>(func((t, v, _)) = (t, v)), sats amounts, null, 0, 0xffff_ffff);
  let body = stripped.toArray().sliceToArray(4, stripped.size() - 4 : Nat).toBlob();
  let full = B.join([B.le(2, 4), "\00\01", body, B.join(Array.repeat<Blob>(WITNESS, from.size())), B.le(0, 4)]);
  { full; stripped; txid; wtxid = B.dsha(SHA, full) };
};

func filtered(s : H.Setup, ts : [B.Tx]) : [Mempool.Item] = s.pool.filter(base(s.w), SHA, ts.map<B.Tx, Blob>(func t = t.full), true, NONE);

// What `admit` says of `items`, every check passed, under `cap`: over the
// set as the filter had it (`same`), or over another.
func admitted(s : H.Setup, items : [Mempool.Item], same : Bool, cap : Nat) : [Mempool.Verdict] {
  let b = base(s.w);
  let col = Mempool.collect(items);
  s.pool.cap := cap;
  let vs = s.pool.admit(if same b else ({ b with next = b.next + 1 }), b, SHA, items, col, Array.repeat(true, col.checks.size()), 0, NONE);
  s.pool.cap := Mempool.CAP_BYTES;
  vs;
};

// `ts` pass the filter, with room for all.
func passing(s : H.Setup, ts : [B.Tx]) : [Mempool.Item] {
  let items = filtered(s, ts);
  for (it in items.values()) switch (it.outcome) { case (#ok _) {}; case o Runtime.trap(debug_show o) };
  items;
};

// `ts` come in, one at a time, their checks taken as passed.
func admits(s : H.Setup, ts : [B.Tx]) = for (t in ts.values()) expectOutcomes(admitted(s, passing(s, [t]), true, Mempool.CAP_BYTES), ["admitted"]);

func sum(outs : [C.Out]) : Nat {
  var n = 0;
  for ((_, _, a) in outs.values()) n += a;
  n;
};

// The store's transactions.
func stored(s : H.Setup) : [Blob] {
  let l = List.empty<Blob>();
  for (e in s.pool.txs.values()) l.add(e.txid);
  l.toArray().sort(Blob.compare);
};

// What a refused pair leaves as it was: the store, the kept versions, and
// what `status` and the metrics count.
func standing(s : H.Setup) : ([Blob], [Nat]) = (
  stored(s),
  [s.pool.bytes, s.pool.admitted, s.pool.evicted, s.pool.trimmed, s.pool.recent.size(), s.pool.goneBytes, s.pool.ranking.size(), s.pool.spentBy.size()],
);

// A block of `paid`, then `meanwhile`, then the block undone: two empty
// blocks take its place. What `meanwhile` admitted waits for its parents.
func undone(s : H.Setup, paid : [W.Paid], meanwhile : () -> ()) {
  let m = s.w.mark();
  ignore s.w.upload(s.w.blockOf(paid, W.p2wpkh(70), true), 10, 10_000_000);
  s.w.notHalted();
  meanwhile();
  s.w.back(m);
  let e1 = s.w.blockOf([], W.p2wpkh(71), false);
  let e2 = s.w.blockOf([], W.p2wpkh(72), false);
  ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
  ignore s.w.upload(e1, 10, 10_000_000);
  ignore s.w.upload(e2, 10, 10_000_000);
  s.w.notHalted();
};

suite(
  "what a parent and its child take the place of",
  func() {
    test(
      "the child in the conflict group of what its parent conflicts with",
      func() {
        let s = setup(9);
        for ((k, versions) in [(0, 24), (1, 23), (2, 2)].values()) {
          let coins = Array.tabulate<C.Out>(3, func i = inOf(s.coins[3 * k + i]));
          // X, which pays nothing (XC pays for it), and versions that spend
          // its coin, P's and C's: one group.
          let x = split([coins[0]], [AMOUNT - 10_000, 10_000]);
          let xc = pay([(x.txid, 0, AMOUNT - 10_000)], 5_000);
          expectOutcomes(upload(s, [x.full, xc.full]), ["admitted", "admitted"]);
          for (i in Nat.range(0, versions)) expectOutcomes(upload(s, [pay(coins, 2_000 + 10 * i).full]), ["admitted"]);
          // P ranks above X by its own rate.
          let p = split([coins[1]], [AMOUNT - 10_005, 5_000, 5_000]);
          let c = pay([(p.txid, 0, AMOUNT - 10_005), coins[2]], 5_000);
          let before = standing(s);
          if (versions == 24) {
            // P takes X's place, the last of 25, and C would take P's:
            // neither, and X stays.
            for (same in [true, false].values()) {
              expectOutcomes(admitted(s, passing(s, [p, c]), same, Mempool.CAP_BYTES), [WITHOUT, Mempool.EVICTS_ANCESTOR]);
              assert has(s, x.txid) and has(s, xc.txid) and standing(s) == before;
            };
          } else {
            // P is the 25th, and C takes X's place; or there's room for all.
            expectOutcomes(admitted(s, passing(s, [p, c]), true, Mempool.CAP_BYTES), ["admitted", "admitted"]);
            assert has(s, p.txid) and has(s, c.txid) and has(s, x.txid) == (versions == 2) and has(s, xc.txid) == (versions == 2);
          };
          check(s);
        };
      },
    );
    test(
      "the kept versions go for the room both leave, not for the parent's alone",
      func() {
        let s = setup(6);
        // Lost to a block: kept.
        let lost = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(upload(s, [lost.full]), ["admitted"]);
        ignore s.w.upload(s.w.blockOf([(pay([inOf(s.coins[0])], 2_000), [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(60), true), 10, 10_000_000);
        s.w.notHalted();
        let kept = s.pool.status().gone_bytes;
        assert s.pool.status().count == 0 and kept == lost.full.size();
        for ((i, same) in [(1, true), (3, false)].values()) {
          // The two have the room once OLD went for it, and then the kept
          // one has too.
          let old = big(inOf(s.coins[i]), 5_000, 1_000);
          expectOutcomes(upload(s, [old.full]), ["admitted"]);
          let p = split([inOf(s.coins[i + 1])], [AMOUNT - 10_000, 10_000]);
          let c = pay([(p.txid, 0, AMOUNT - 10_000)], 5_000);
          assert p.full.size() + c.full.size() > kept + 10;
          expectOutcomes(admitted(s, passing(s, [p, c]), same, s.pool.bytes + kept + 10), ["admitted", "admitted"]);
          assert has(s, p.txid) and has(s, c.txid) and not has(s, old.txid) and s.pool.status().gone_bytes == kept;
          check(s);
        };
      },
    );
    test(
      "nor before what the parent takes the place of went",
      func() {
        let s = setup(4);
        let lost = pay([inOf(s.coins[0])], 1_000);
        expectOutcomes(upload(s, [lost.full]), ["admitted"]);
        ignore s.w.upload(s.w.blockOf([(pay([inOf(s.coins[0])], 2_000), [(AMOUNT - 2_000 : Nat, SCRIPT)], 2_000)], W.p2wpkh(61), true), 10, 10_000_000);
        s.w.notHalted();
        let kept = s.pool.status().gone_bytes;
        assert kept == lost.full.size();
        // X, large, pays nothing (XC pays for it), the last of 25 versions:
        // P takes its place. Till it goes, there's room for the two, but not
        // for the kept one too.
        let (a, b) = (inOf(s.coins[1]), inOf(s.coins[2]));
        let x = big(a, 5_000, 0);
        expectOutcomes(upload(s, [x.full, pay([(x.txid, 0, AMOUNT)], 5_000).full]), ["admitted", "admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([a, b], 2_000 + 10 * i).full]), ["admitted"]);
        let p = split([b], [AMOUNT - 10_014, 10_000]);
        let c = pay([(p.txid, 0, AMOUNT - 10_014)], 5_000);
        expectOutcomes(admitted(s, passing(s, [p, c]), true, s.pool.bytes + p.full.size() + c.full.size() + 10), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, c.txid) and not has(s, x.txid) and s.pool.status().gone_bytes == kept;
        check(s);
      },
    );
    test(
      "random pairs among full conflict groups: one that is refused leaves the store as it was",
      func() {
        for (seed in [1, 17].values()) {
          let s = setup(5);
          var r = seed * 1_000_003 + 29;
          func rand(n : Nat) : Nat {
            r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
            (r / 0x1_0000_0000) % n;
          };
          func some() : [C.Out] = s.coins.filter(func _ = rand 5 < 2).map<W.Coin, C.Out>(func c = inOf c);
          var both = 0;
          var took = 0;
          var refused = 0;
          // The parents that came in: more children of theirs.
          let ps = List.empty<B.Tx>();
          for (_ in Nat.range(0, 100)) {
            let ins = some();
            if (ins.size() > 0) if (rand 3 == 0) ignore admitted(s, filtered(s, [unsigned(ins, [AMOUNT * ins.size() - 100 - rand 3_000])]), true, Mempool.CAP_BYTES) else {
              let p = unsigned(ins, [AMOUNT * ins.size() - 20_000 - rand 12 : Nat, 10_000, 10_000]);
              // The child: of the parent, of another, and of coins of its own.
              let other : [C.Out] = if (ps.size() > 0 and rand 3 == 0) [(ps.at(rand(ps.size())).txid, 1 + rand 2, 10_000)] else [];
              let own : [C.Out] = if (rand 2 == 0) some() else [];
              let from = [(p.txid, 1, 10_000) : C.Out].concat(other).concat(own);
              let c = unsigned(from, [sum from - 60 - rand 3_000]);
              let before = standing(s);
              let evicted = s.pool.evicted;
              let vs = admitted(s, filtered(s, [p, c]), true, Mempool.CAP_BYTES);
              switch (vs[0].outcome, vs[1].outcome) {
                case (#admitted, #admitted) {
                  assert has(s, p.txid) and has(s, c.txid);
                  both += 1;
                  if (s.pool.evicted > evicted) took += 1;
                  ps.add(p);
                };
                case (#rejected _, #rejected _) {
                  if (standing(s) != before) Runtime.trap("a refused pair changed the store, seed " # seed.toText() # ": " # outcomes(vs));
                  refused += 1;
                };
                // The same parent came in before.
                case (#known, _) {};
                case _ Runtime.trap("not both or neither: " # outcomes(vs));
              };
            };
            check(s);
          };
          assert both > 5 and took > 0 and refused > 20;
        };
      },
    );
  },
);

suite(
  "a parent back after an undo",
  func() {
    test(
      "the look at its child counts what can't be mined with it as gone",
      func() {
        let s = setup(2);
        let (a, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        // P pays nothing. B, which spends an output of it, and 61 children
        // of B will wait for it.
        let amounts = [1_500_000, 500_000];
        let p = split([a, y], amounts);
        let b = split([(p.txid, 1, 500_000)], Array.repeat<Nat>(7_500, 64));
        let kids = Array.tabulate<B.Tx>(61, func i = pay([(b.txid, i, 7_500)], 1_000));
        undone(
          s,
          [(p, sats amounts, 0)],
          func() = for (v in upload(s, [b.full].concat(kids.map<B.Tx, Blob>(func t = t.full))).values()) assert v.outcome == #admitted,
        );
        // 64 with P and its child C.
        let c = pay([(p.txid, 0, 1_500_000)], 5_000);
        let items = passing(s, [p, c]);
        // Then D comes, which spends B's output and Y, which P spends too:
        // one or the other. It ranks above P, and above E, which spends B's
        // output as well.
        let d = pay([(b.txid, 61, 7_500), y], 50_000);
        let e = pay([(b.txid, 61, 7_500)], 1_000);
        expectOutcomes(upload(s, [d.full]), ["admitted"]);
        expectOutcomes(upload(s, [e.full]), ["admitted"]);
        assert stored(s).size() == 64;
        // With P in, D goes, E counts, and C is the 65th: neither comes in,
        // the filter run before or after, and all that waits is there still.
        let before = standing(s);
        for (same in [true, false].values()) {
          expectOutcomes(admitted(s, items, same, Mempool.CAP_BYTES), [WITHOUT, Mempool.CLUSTER_COUNT]);
          assert standing(s) == before;
        };
        expectOutcomes(Mempool.verdicts(filtered(s, [p, c])), [WITHOUT, Mempool.CLUSTER_COUNT]);
        expectOutcomes(upload(s, [p.full, c.full]), [WITHOUT, Mempool.CLUSTER_COUNT]);
        assert standing(s) == before and has(s, d.txid) and counted(s, d) and not counted(s, e);
        // One that takes the place of the last of B's: 64. Only D goes.
        let c2 = pay([(p.txid, 0, 1_500_000), (b.txid, 60, 7_500)], 5_000);
        expectOutcomes(upload(s, [p.full, c2.full]), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, c2.txid) and not has(s, d.txid) and has(s, e.txid) and stored(s).size() == 65;
        for (t in [p, c2, e].values()) assert counted(s, t);
        assert not counted(s, kids[60]);
        check(s);
      },
    );
    test(
      "its child's conflict group is ranked by the packages with it in",
      func() {
        let s = setup(3);
        let (a, b, e) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        let amounts = [AMOUNT - 20_000, 20_000] : [Nat];
        let p = split([a], amounts);
        // D, of P's other output and of a coin that 24 versions spend, as
        // they spend E.
        let d = pay([(p.txid, 1, 20_000), b], 3_000);
        undone(s, [(p, sats amounts, 0)], func() = expectOutcomes(upload(s, [d.full]), ["admitted"]));
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([b, e], 2_500 + 10 * i).full]), ["admitted"]);
        // C, the 26th, takes the place of the last: with P in, that's D,
        // which C descends from.
        let c = pay([(p.txid, 0, AMOUNT - 20_000), (d.txid, 0, AMOUNT + 17_000), e], 50_000);
        let before = standing(s);
        expectOutcomes(upload(s, [p.full, c.full]), [WITHOUT, Mempool.EVICTS_ANCESTOR]);
        assert standing(s) == before;
      },
    );
    test(
      "its child's conflict group is without what goes, and by the packages with it in",
      func() {
        let s = setup(8);
        for ((k, same) in [(0, true), (3, false)].values()) {
          let (a, y, e) = (inOf(s.coins[k]), inOf(s.coins[k + 1]), inOf(s.coins[k + 2]));
          let amounts = [1_500_000, 500_000];
          let p = unsigned([a, y], amounts);
          let b = unsigned([(p.txid, 1, 500_000)], [250_000, 240_000]);
          undone(s, [(p, sats amounts, 0)], func() = admits(s, [b]));
          // D can't be mined with P, whose coin Y it spends, so DD, which
          // spends its output, can't either. DD spends E too, as 24 others
          // do: 25 versions, all above C.
          let d = unsigned([(b.txid, 0, 250_000), y], [AMOUNT + 190_000]);
          let dd = unsigned([(d.txid, 0, AMOUNT + 190_000), e], [2 * AMOUNT + 130_000]);
          admits(s, [d, dd]);
          admits(s, Array.tabulate<B.Tx>(24, func i = unsigned([e], [AMOUNT - 2_500 - 10 * i])));
          let c = unsigned([(p.txid, 0, 1_500_000), e], [AMOUNT + 1_497_000]);
          let n = stored(s).size();
          // C has DD's place.
          expectOutcomes(admitted(s, passing(s, [p, c]), same, Mempool.CAP_BYTES), ["admitted", "admitted"]);
          assert has(s, p.txid) and has(s, c.txid) and has(s, b.txid) and not has(s, d.txid) and not has(s, dd.txid) and stored(s).size() == n;
          check(s);
        };
        // V, which waits for P, ranks above C, as the 24 others do. With P,
        // which pays nothing, it ranks last.
        let (a, e) = (inOf(s.coins[6]), inOf(s.coins[7]));
        let amounts = [600_000, AMOUNT - 600_000] : [Nat];
        let p = unsigned([a], amounts);
        let v = unsigned([(p.txid, 1, AMOUNT - 600_000), e], [2 * AMOUNT - 602_500]);
        undone(s, [(p, sats amounts, 0)], func() = admits(s, [v]));
        admits(s, Array.tabulate<B.Tx>(24, func i = unsigned([e], [AMOUNT - 2_500 - 10 * i])));
        let c = unsigned([(p.txid, 0, 600_000), e], [AMOUNT + 596_500]);
        expectOutcomes(admitted(s, passing(s, [p, c]), true, Mempool.CAP_BYTES), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, c.txid) and not has(s, v.txid);
        check(s);
      },
    );
    test(
      "what goes for it leaves its room to the two",
      func() {
        let s = setup(7);
        for ((k, feeD) in [(0, 200), (3, 100_000)].values()) {
          let (a, y, w) = (inOf(s.coins[k]), inOf(s.coins[k + 1]), inOf(s.coins[k + 2]));
          let amounts = [1_500_000, 500_000];
          let p = unsigned([a, y], amounts);
          let b = unsigned([(p.txid, 1, 500_000)], [250_000, 240_000]);
          undone(s, [(p, sats amounts, 0)], func() = admits(s, [b]));
          // X, large, ranks below the two. D, which can't be mined with P,
          // spends an output of X.
          let x = unsigned([w], Array.repeat<Nat>((AMOUNT - 5_000) / 30, 30));
          let shareX = (AMOUNT - 5_000) / 30;
          let d = unsigned([(b.txid, 0, 250_000), y, (x.txid, 0, shareX)], Array.repeat<Nat>((250_000 + AMOUNT + shareX - feeD) / 20, 20));
          admits(s, [x, d]);
          let c = unsigned([(p.txid, 0, 1_500_000)], [1_495_000]);
          let items = passing(s, [p, c]);
          // The store with the two in and D out.
          let exact = s.pool.bytes + p.full.size() + c.full.size() - d.full.size() : Nat;
          if (k == 0) {
            // A byte less than X and D leave: neither, and both are there
            // still. Then X goes too.
            let before = standing(s);
            // Nor does D leave anything to Z when P goes out of the batch.
            s.pool.cap := s.pool.bytes;
            let z = unsigned([inOf(s.coins[6])], [AMOUNT - 200]);
            expectOutcomes(Mempool.verdicts(filtered(s, [p, unsigned([(p.txid, 0, 1_500_000)], [1_499_999]), z])), [WITHOUT, Mempool.PAIR_UNDERPAYS, Mempool.MEMPOOL_FULL]);
            s.pool.cap := Mempool.CAP_BYTES;
            for (same in [true, false].values()) {
              expectOutcomes(admitted(s, items, same, exact - x.full.size() - 1), [WITHOUT, Mempool.MEMPOOL_FULL]);
              assert standing(s) == before;
            };
            expectOutcomes(admitted(s, items, true, exact - x.full.size()), ["admitted", "admitted"]);
            assert not has(s, x.txid) and s.pool.bytes == (exact - x.full.size() : Nat);
          } else {
            // D, which ranks above the two, leaves enough: X stays.
            expectOutcomes(admitted(s, items, true, exact), ["admitted", "admitted"]);
            assert has(s, x.txid) and s.pool.bytes == exact;
          };
          assert has(s, p.txid) and has(s, c.txid) and has(s, b.txid) and not has(s, d.txid);
          check(s);
        };
      },
    );
    test(
      "what goes for it from its own batch takes no place in a conflict group either",
      func() {
        let s = setup(5);
        let (a, y, k1, k2, w) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]), inOf(s.coins[3]), inOf(s.coins[4]));
        let amounts = [1_500_000, 490_000];
        let p = unsigned([a, y], amounts);
        let b = unsigned([(p.txid, 1, 490_000)], [250_000, 230_000]);
        undone(s, [(p, sats amounts, 10_000)], func() = admits(s, [b]));
        // D can't be mined with P; DD, in P's batch, spends its output.
        let d = unsigned([(b.txid, 0, 250_000), y], [AMOUNT + 200_000]);
        let dd = unsigned([(d.txid, 0, AMOUNT + 200_000), k1], [2 * AMOUNT]);
        // X ranks below DD and above T.
        let x = unsigned([k1, k2], [2 * AMOUNT - 5_000]);
        // W with 62 children: 63. With T or N 64, with both 65.
        let share = (AMOUNT - 5_000) / 64;
        let top = unsigned([w], Array.repeat<Nat>(share, 64));
        admits(s, [d, x, top]);
        admits(s, Array.tabulate<B.Tx>(62, func i = unsigned([(top.txid, i, share)], [share - 1_000])));
        let t = unsigned([(top.txid, 62, share), k2], [share + AMOUNT - 1_000]);
        let n = unsigned([(top.txid, 63, share)], [share - 1_000]);
        // With DD in, X would lose, and T count. DD goes with D: X counts,
        // T doesn't, and N is the 64th.
        expectOutcomes(admitted(s, passing(s, [dd, p, t, n]), true, Mempool.CAP_BYTES), [Mempool.EVICTED_IN_BATCH, "admitted", "admitted", "admitted"]);
        assert not has(s, d.txid) and not has(s, dd.txid) and counted(s, x) and not counted(s, t) and counted(s, n);
        check(s);
      },
    );
    test(
      "a pair whose room something above it would have to make: what goes for the parent stays",
      func() {
        let s = setup(8);
        for ((k, feeE) in [(0, 200), (4, 3_000)].values()) {
          let (a, y, e) = (inOf(s.coins[k]), inOf(s.coins[k + 1]), inOf(s.coins[k + 2]));
          let amounts = [1_500_000, 500_000];
          let p = unsigned([a, y], amounts);
          let b = unsigned([(p.txid, 1, 500_000)], [250_000, 240_000]);
          undone(s, [(p, sats amounts, 0)], func() = admits(s, [b]));
          // D can't be mined with P. E loses to it, so it ranks last now, but
          // counts once D is gone.
          let d = unsigned([(b.txid, 0, 250_000), y, e], [2 * AMOUNT + 190_000]);
          let v = unsigned([e], [AMOUNT - feeE]);
          admits(s, [d, v]);
          assert counted(s, d) and not counted(s, v);
          let c = unsigned([(p.txid, 0, 1_500_000)], [1_497_000]);
          let items = passing(s, [p, c]);
          // Room for the two once D and E are gone.
          let cap = s.pool.bytes + p.full.size() + c.full.size() - d.full.size() - v.full.size() : Nat;
          let before = standing(s);
          if (feeE == 3_000) for (same in [true, false].values()) {
            // E would rank above the two.
            expectOutcomes(admitted(s, items, same, cap), [WITHOUT, Mempool.MEMPOOL_FULL]);
            assert standing(s) == before;
          } else {
            // E still ranks below them, and goes.
            expectOutcomes(admitted(s, items, true, cap), ["admitted", "admitted"]);
            assert not has(s, d.txid) and not has(s, v.txid) and s.pool.bytes == cap;
          };
        };
      },
    );
    test(
      "a pair whose room is as far down as the scan goes: what its parent moves lower isn't in the way",
      func() {
        let s = setup(3);
        let (a, y, x) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        let amounts = [1_500_000, 500_000];
        let p = unsigned([a, y], amounts);
        // B stays, and can't go for room: G below it pays more than the two.
        let b = unsigned([(p.txid, 1, 500_000)], [250_000, 248_900]);
        let g = unsigned([(b.txid, 1, 248_900)], [148_900]);
        undone(s, [(p, sats amounts, 0)], func() { admits(s, [b]); admits(s, [g]) });
        // D can't be mined with P.
        let d = unsigned([(b.txid, 0, 250_000), y], [AMOUNT + 190_000]);
        let v = unsigned([x], [AMOUNT - 400]);
        admits(s, [d, v]);
        func below(t : B.Tx, u : B.Tx) : Bool {
          let (?k, ?l) = (entryOf(s, t.txid).view.key, entryOf(s, u.txid).view.key) else Runtime.unreachable();
          Mempool.compareKey(k, l) == #less;
        };
        // V is the lowest now; with P in, B is.
        assert below(v, b);
        let c = unsigned([(p.txid, 0, 1_500_000)], [1_497_000]);
        let items = passing(s, [p, c]);
        let cap = s.pool.bytes + p.full.size() + c.full.size() - d.full.size() - v.full.size() : Nat;
        s.pool.roomWalk := 1;
        expectOutcomes(admitted(s, items, true, cap), ["admitted", "admitted"]);
        assert not has(s, d.txid) and not has(s, v.txid) and has(s, b.txid) and has(s, g.txid) and s.pool.bytes == cap;
        assert below(b, c);
      },
    );
    test(
      "a pair refused in a batch leaves nothing to what waits for its parent",
      func() {
        let s = setup(4);
        let (q1, q2, a1, a2) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]), inOf(s.coins[3]));
        // B waits for P1 and P2, the children of T1 and T2.
        let top = [AMOUNT - 2_000] : [Nat];
        let (t1, t2) = (unsigned([q1], top), unsigned([q2], top));
        let half = [AMOUNT, AMOUNT - 4_000] : [Nat];
        let free = [AMOUNT, AMOUNT - 2_000] : [Nat];
        let p1 = unsigned([(t1.txid, 0, AMOUNT - 2_000), a1], half);
        let p2 = unsigned([(t2.txid, 0, AMOUNT - 2_000), a2], free);
        let b = unsigned([(p1.txid, 1, AMOUNT - 4_000), (p2.txid, 1, AMOUNT - 2_000)], [AMOUNT, AMOUNT - 16_000]);
        undone(
          s,
          [(t1, sats top, 2_000), (t2, sats top, 2_000), (p1, sats half, 2_000), (p2, sats free, 0)],
          func() = admits(s, [b]),
        );
        admits(s, [t1, t2]);
        // P2's child pays too little: both are out of the batch. P1 is in it.
        let c = unsigned([(p2.txid, 0, AMOUNT)], [AMOUNT - 1]);
        func after(coin : C.Out, n : Nat) : B.Tx = unsigned([(b.txid, n, if (n == 0) AMOUNT else AMOUNT - 16_000), coin], [AMOUNT]);
        // A child of B that spends T1's coin can't be mined with P1, but one
        // that spends T2's has nothing to do with P2 now.
        func says(ts : [B.Tx]) : [Text] = Mempool.verdicts(filtered(s, ts)).map<Mempool.Verdict, Text>(func v = switch (v.outcome) { case (#ok _) "ok"; case (#rejected r) r; case _ "" });
        assert says([p1, p2, c, after(q1, 0), after(q2, 1)]) == ["ok", WITHOUT, Mempool.PAIR_UNDERPAYS, Mempool.SPENDS_CONFLICTING, "ok"];
      },
    );
    test(
      "what it takes the place of is what its check found, not what it ranks above once it's in",
      func() {
        let s = setup(3);
        let (q, a, b) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
        // A pays for P and for D, which spends P's other output and B.
        let paidA = [AMOUNT - 23_000, 20_000] : [Nat];
        let top = split([q], paidA);
        let paidP = [1_900_000, AMOUNT - 23_000 + AMOUNT - 1_900_000] : [Nat];
        let p = split([(top.txid, 0, AMOUNT - 23_000), a], paidP);
        let d = pay([(p.txid, 1, paidP[1]), (top.txid, 1, 20_000), b], 100);
        undone(
          s,
          [(top, sats paidA, 3_000), (p, sats paidP, 0)],
          func() = expectOutcomes(upload(s, [d.full]), ["admitted"]),
        );
        expectOutcomes(upload(s, [top.full]), ["admitted"]);
        // E, and 23 versions above it, spend P's coin and D's: with D, 25.
        // P and D rank above E, but D with P in wouldn't.
        let e = pay([a, b], 1_000);
        expectOutcomes(upload(s, [e.full]), ["admitted"]);
        func rate(t : B.Tx) : Nat { let v = entryOf(s, t.txid).view; Mempool.rateKey(v.fee, v.vsize) };
        let rateE = rate e;
        assert rate d > rateE;
        for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([a, b], 9_000 + 10 * i).full]), ["admitted"]);
        // C descends from both.
        let c = pay([(p.txid, 0, 1_900_000), (d.txid, 0, paidP[1] + 20_000 + AMOUNT - 100)], 50_000);
        expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, d.txid) and has(s, c.txid) and not has(s, e.txid);
        assert rate p > rateE and rateE > rate d;
        check(s);
      },
    );
    test(
      "random pairs above what waited for the parent: one that is refused leaves the store as it was",
      func() {
        var both = 0;
        var doomed = 0;
        var took = 0;
        var refused = 0;
        for (seed in [17, 18].values()) {
          var r = seed * 1_000_003 + 31;
          func rand(n : Nat) : Nat {
            r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
            (r / 0x1_0000_0000) % n;
          };
          let s = setup(30);
          for (round in Nat.range(0, 5)) {
            // A, whose outputs some of the parents spend, and four parents,
            // each of a coin of its own too, or of two.
            let coins = Array.tabulate<C.Out>(6, func i = inOf(s.coins[6 * round + i]));
            let outs = List.empty<C.Out>();
            let paid = List.empty<W.Paid>();
            let amountsA = [300_000, 300_000, 200_000, 100_000] : [Nat];
            let top = unsigned([coins[0]], amountsA);
            paid.add((top, sats amountsA, AMOUNT - 900_000));
            outs.add((top.txid, 2, 200_000));
            outs.add((top.txid, 3, 100_000));
            let ps = List.empty<B.Tx>();
            for (i in Nat.range(0, 4)) {
              let ins = (if (i < 2) [(top.txid, i, 300_000) : C.Out] else []).concat([coins[i + 1]]).concat(if (i == 3) [coins[5]] else []);
              let fee = rand 12;
              let amounts = [100_000, 100_000, 100_000, sum ins - 300_000 - fee : Nat];
              let p = unsigned(ins, amounts);
              paid.add((p, sats amounts, fee));
              for (v in Nat.range(1, 4)) outs.add((p.txid, v, amounts[v]));
              ps.add(p);
            };
            // Up to `most` of them.
            func some(from : List.List<C.Out>, most : Nat) : [C.Out] {
              let picked = List.empty<C.Out>();
              for (_ in Nat.range(0, 1 + rand most)) {
                let o = from.at(rand(from.size()));
                if (not picked.any(func(x : C.Out) : Bool = x.0 == o.0 and x.1 == o.1)) picked.add(o);
              };
              picked.toArray();
            };
            func one() {
              let ins = some(outs, 3);
              if (sum ins > 20_000) {
                let half = (sum ins - 100 - rand 3_000 : Nat) / 2;
                let t = unsigned(ins, [half, half]);
                switch (admitted(s, filtered(s, [t]), true, Mempool.CAP_BYTES)[0].outcome) {
                  case (#admitted) { outs.add((t.txid, 0, half)); outs.add((t.txid, 1, half)) };
                  case _ {};
                };
              };
            };
            undone(s, paid.toArray(), func() = for (_ in Nat.range(0, 25)) one());
            // Versions of the parents, and more of what waits for them, some
            // spending what they do.
            for (c in coins.values()) for (_ in Nat.range(0, 4)) outs.add(c);
            for (_ in Nat.range(0, 50)) one();
            if (rand 4 > 0) ignore admitted(s, filtered(s, [top]), true, Mempool.CAP_BYTES);
            for (_ in Nat.range(0, 30)) {
              let p = ps.at(rand(ps.size()));
              let ins = [(p.txid, 0, 100_000) : C.Out].concat(if (rand 6 == 0) [] else some(outs, 3));
              if (not has(s, p.txid)) {
                let c = unsigned(ins, [sum ins - 60 - rand 6_000]);
                let before = standing(s);
                let evicted = s.pool.evicted;
                // Whether something that can't be mined with P goes.
                let items = filtered(s, [p, c]);
                let goes = switch (items[0].outcome) { case (#ok ok) ok.doomed.size() > 0; case _ false };
                let vs = admitted(s, items, true, if (rand 3 == 0) s.pool.bytes + rand 1_000 else Mempool.CAP_BYTES);
                switch (vs[0].outcome, vs[1].outcome) {
                  case (#admitted, #admitted) {
                    assert has(s, p.txid) and has(s, c.txid);
                    both += 1;
                    if (s.pool.evicted > evicted) took += 1;
                    if goes doomed += 1;
                  };
                  case (#rejected _, #rejected _) {
                    if (standing(s) != before) Runtime.trap("a refused pair changed the store, seed " # seed.toText() # ": " # outcomes(vs));
                    refused += 1;
                  };
                  case _ Runtime.trap("not both or neither: " # outcomes(vs));
                };
                if (not H.packaged(s.pool)) Runtime.trap("a package that isn't its ancestors'");
              } else one();
            };
          };
        };
        assert both > 20 and took > 10 and doomed > 10 and refused > 40;
      },
    );
  },
);

// What can't be mined with it goes before it's in. Its own check, with a
// child to pay for it or alone, is as if that were gone.
suite(
  "a parent back after an undo, its own check",
  func() {
    // P, of `ins`, in a block with `above`, undone: B, which spends its second
    // output, waits for it; `above` is back.
    func back(s : H.Setup, above : [(B.Tx, [Nat], Nat)], ins : [C.Out], fee : Nat) : (B.Tx, B.Tx) {
      let amounts = [sum ins - 500_000 - fee, 500_000] : [Nat];
      let p = unsigned(ins, amounts);
      let b = unsigned([(p.txid, 1, 500_000)], Array.repeat<Nat>(22_000, 22));
      undone(s, above.map<(B.Tx, [Nat], Nat), W.Paid>(func((t, a, f)) = (t, sats a, f)).concat([(p, sats amounts, fee)]), func() = admits(s, [b]));
      admits(s, above.map<(B.Tx, [Nat], Nat), B.Tx>(func((t, _, _)) = t));
      (p, b);
    };
    test(
      "its conflict group is without what goes",
      func() {
        let s = setup(8);
        for ((k, fee, others) in [(0, 0, 24), (2, 0, 25), (4, 1_000, 24), (6, 1_000, 25)].values()) {
          let (a, y) = (inOf(s.coins[k]), inOf(s.coins[k + 1]));
          let (p, b) = back(s, [], [a, y], fee);
          let ts = if (fee > 0) [p] else [p, unsigned([(p.txid, 0, 1_500_000)], [1_497_000])];
          // D spends Y, as P does, and an output of B. The others spend Y too.
          // All of them rank above P.
          let d = unsigned([(b.txid, 0, 22_000), y], [AMOUNT - 30_000]);
          admits(s, [d]);
          admits(s, Array.tabulate<B.Tx>(24, func i = unsigned([y], [AMOUNT - 2_500 - 10 * i])));
          let items = passing(s, ts);
          // And one that spends P's other coin: with P in, they're one group.
          if (others == 25) admits(s, [unsigned([a], [AMOUNT - 2_500])]);
          let before = standing(s);
          if (others == 25) for (same in [true, false].values()) {
            // 25 without D: P has no place.
            expectOutcomes(admitted(s, items, same, Mempool.CAP_BYTES), if (fee > 0) [Mempool.GROUP_FULL] else [Mempool.GROUP_FULL, "bad-txns-inputs-missingorspent"]);
            assert standing(s) == before;
          } else {
            expectOutcomes(admitted(s, items, fee > 0, Mempool.CAP_BYTES), ts.map<B.Tx, Text>(func _ = "admitted"));
            assert has(s, b.txid) and not has(s, d.txid) and stored(s).size() == (before.0.size() + ts.size() - 1 : Nat);
          };
          if (not H.packaged(s.pool)) Runtime.trap("a package that isn't its ancestors'");
        };
      },
    );
    test(
      "what goes leaves it its room, and the place of an ancestor it outranked",
      func() {
        let s = setup(8);
        func low(from : C.Out) : B.Tx = unsigned([from], Array.repeat<Nat>((AMOUNT - 1_000) / 30, 30));
        do {
          // D spends the coin of A, which P descends from, and ranks above it.
          let (q, y, w) = (inOf(s.coins[0]), inOf(s.coins[1]), inOf(s.coins[2]));
          let amounts = [AMOUNT - 1_000] : [Nat];
          let a = unsigned([q], amounts);
          let (p, b) = back(s, [(a, amounts, 1_000)], [(a.txid, 0, AMOUNT - 1_000), y], 1_000);
          let d = unsigned([(b.txid, 0, 22_000), q], [AMOUNT - 30_000]);
          let x = low w;
          admits(s, [d, x]);
          assert not counted(s, a);
          // X has to go as well: A counts without D, so P ranks above X.
          let exact = s.pool.bytes + p.full.size() - d.full.size() - x.full.size() : Nat;
          let items = passing(s, [p]);
          let before = standing(s);
          expectOutcomes(admitted(s, items, true, exact - 1), [Mempool.MEMPOOL_FULL]);
          assert standing(s) == before;
          expectOutcomes(admitted(s, items, true, exact), ["admitted"]);
          assert has(s, p.txid) and not has(s, d.txid) and not has(s, x.txid) and counted(s, a) and counted(s, p) and s.pool.bytes == exact;
          check(s);
        };
        do {
          let (a, y, w) = (inOf(s.coins[3]), inOf(s.coins[4]), inOf(s.coins[5]));
          let (p, b) = back(s, [], [a, y], 1_000);
          let d = unsigned([(b.txid, 0, 22_000), y], Array.repeat<Nat>((AMOUNT - 30_000) / 20, 20));
          let x = low w;
          admits(s, [d, x]);
          // With room for Z too once D and X went, Z passes after P: what P
          // evicts counts for the batch.
          let z = unsigned([inOf(s.coins[6])], [AMOUNT - 1_500]);
          let exact = s.pool.bytes + p.full.size() - d.full.size() : Nat;
          s.pool.cap := exact + z.full.size() - x.full.size();
          ignore passing(s, [p, z]);
          s.pool.cap := Mempool.CAP_BYTES;
          // D leaves enough for P: X stays.
          expectOutcomes(admitted(s, passing(s, [p]), true, exact), ["admitted"]);
          assert has(s, p.txid) and not has(s, d.txid) and has(s, x.txid) and s.pool.bytes == exact;
          check(s);
        };
      },
    );
    test(
      "an ancestor's family is without what goes",
      func() {
        let s = setup(2);
        let (q, y) = (inOf(s.coins[0]), inOf(s.coins[1]));
        let amounts = [500_000].concat(Array.repeat<Nat>(10_000, 38)) : [Nat];
        let a = unsigned([q], amounts);
        let (p, b) = back(s, [(a, amounts, AMOUNT - 880_000)], [(a.txid, 0, 500_000), y], 1_000);
        // A with 38 children, P, and B with 20: 60 below A. D and its 40
        // children, which go, would make 101. D ranks above P.
        admits(s, Array.tabulate<B.Tx>(38, func i = unsigned([(a.txid, i + 1, 10_000)], [9_000])));
        admits(s, Array.tabulate<B.Tx>(20, func i = unsigned([(b.txid, i + 1, 22_000)], [21_000])));
        let d = unsigned([(b.txid, 0, 22_000), y], Array.repeat<Nat>(10_000, 40));
        admits(s, [d]);
        admits(s, Array.tabulate<B.Tx>(40, func i = unsigned([(d.txid, i, 10_000)], [9_000])));
        assert stored(s).size() == 101;
        expectOutcomes(admitted(s, passing(s, [p]), true, Mempool.CAP_BYTES), ["admitted"]);
        assert has(s, p.txid) and not has(s, d.txid) and stored(s).size() == 61;
        check(s);
      },
    );
  },
);
