// @testmode wasi
// A parent that pays less than the min relay fee, and the child right after
// it in the batch that pays for both (Mempool.mo: `Ok.waits`): both come in
// or neither does. Core's package of one parent and one child, with its
// rules for a dust output (ephemeral dust):
//   - the pair, ranked as a package; alone, apart, the wrong way round, or
//     paying too little together, refused;
//   - the child's signature or the parent's fails, or the child is refused
//     in the callback: neither is there, and nothing is left of them;
//   - the dust output, which whatever spends the parent must spend;
//   - the global cap: the room for both, by the rank of the two;
//   - the stops, and the re-entry's prefix, don't come between them;
//   - a block that holds both, and its undo;
//   - random batches: those that don't come in leave no trace in what the
//     filter makes of the others, and admission agrees with the filter.
//
// Worlds: one or two a test (see support/MempoolHarness for why few).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Check "mo:bitcoin-primitives/Check";
import BitcoinTx "mo:bitcoin-primitives/Tx";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import Policy "../src/block_explorer/Policy";
import B "support/Blocks";
import C "support/Clusters";
import H "support/MempoolHarness";
import Sign "support/Sign";
import W "support/World";

let { SHA; KEY; SCRIPT; OTHER; AMOUNT; setup; inOf; pay; out0; base; upload; expectOutcomes; outcomes; inspect; has; entryOf } = H.Harness();
let { check; counted } = C.Clusters();

let NONE = func() : Bool = false;

func vsizeOf(t : B.Tx) : Nat = switch (BitcoinTx.parse(t.full)) {
  case (#ok tx) Policy.sigopVsize(tx.weight, 0);
  case (#err e) Runtime.trap e;
};

// The outcomes the precheck query answers.
func precheck(s : H.Setup, raws : [Blob]) : [Mempool.Verdict] = Mempool.verdicts(s.pool.filter(base(s.w), SHA, raws, true, NONE));

// Refused by the update as `expected` says, by `inspect`, and by the
// precheck, and nothing of it is left.
func refused(s : H.Setup, raws : [Blob], expected : [Text]) {
  let (count, bytes) = (s.pool.status().count, s.pool.bytes);
  assert not inspect(s, raws);
  let vs = precheck(s, raws);
  for (i in vs.keys()) switch (vs[i].outcome) {
    case (#rejected r) if (not r.contains(#text(expected[i]))) Runtime.trap(outcomes(vs));
    case _ if (expected[i] != "admitted") Runtime.trap(outcomes(vs));
  };
  expectOutcomes(upload(s, raws), expected);
  if (expected.all(func(e) = e != "admitted")) assert s.pool.status().count == count and s.pool.bytes == bytes;
  check(s);
};

// The precheck's answer: each rejected with this in its reason, or null:
// not rejected.
func expectRejected(vs : [Mempool.Verdict], expected : [?Text]) = for (i in vs.keys()) switch (vs[i].outcome, expected[i]) {
  case (#rejected r, ?e) if (not r.contains(#text e)) Runtime.trap(outcomes(vs));
  case (#ok _, null) {};
  case _ Runtime.trap(outcomes(vs));
};

// A zero-fee parent of `c`, with a second output of `extra`, and the child
// that spends its outputs `spends`, paying `fee`.
func parentOf(c : W.Coin, extra : Nat) : B.Tx = Sign.spendP2wpkhV3(SHA, KEY, [inOf(c)], [(c.amount - extra : Nat, SCRIPT), (extra, SCRIPT)]);
func childOf(p : B.Tx, c : W.Coin, extra : Nat, both : Bool, fee : Nat) : B.Tx {
  let main = (p.txid, 0, c.amount - extra : Nat);
  let ins = if both [main, (p.txid, 1, extra)] else [main];
  Sign.spendP2wpkhV3(SHA, KEY, ins, [(c.amount - (if both 0 else extra) - fee : Nat, SCRIPT)]);
};

// Whether no two transactions of the store spend one outpoint.
func conflictFree(s : H.Setup) : Bool {
  let seen = Map.empty<Blob, ()>();
  for (e in s.pool.txs.values()) for (k in e.prevouts.values()) if (not seen.insert(Blob.compare, k, ())) return false;
  true;
};

// Output 0's amount.
func entryAmount(t : B.Tx) : Nat = switch (BitcoinTx.parse(t.full)) {
  case (#ok tx) tx.outputs[0].value.toNat();
  case (#err e) Runtime.trap e;
};

let NEEDS = Mempool.NEEDS_CHILD;
let WITHOUT = Mempool.WITHOUT_CHILD;

suite(
  "a parent below the min relay fee",
  func() {
    test(
      "comes in with the child right after it, ranked as a package",
      func() {
        let s = setup(3);
        let x = pay([inOf(s.coins[1])], 2_000);
        let p = parentOf(s.coins[0], 10_000);
        let c = childOf(p, s.coins[0], 10_000, false, 5_000);
        let raws = [x.full, p.full, c.full];
        assert inspect(s, raws);
        for (v in precheck(s, raws).values()) switch (v.outcome) { case (#ok _) {}; case _ assert false };
        expectOutcomes(upload(s, raws), ["admitted", "admitted", "admitted"]);
        check(s);
        assert counted(s, p) and counted(s, c);
        let (pe, ce) = (entryOf(s, p.txid), entryOf(s, c.txid));
        assert pe.fee == 0 and ce.view.fee == 5_000 and ce.view.vsize == pe.vsize + ce.vsize;
        // Projected together, before X by the rate of the two.
        s.pool.template := 4 * (pe.vsize + ce.vsize) + 100;
        let pool = s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), 0, NONE);
        for ((t, n) in [(p, 1), (c, 1), (x, 2)].values()) switch (pool.view(t.txid)) {
          case (?v) assert v.counted and v.projected == ?n;
          case null assert false;
        };
        // There, it has children like any other: a fee bump of its child
        // alone, and the pair again.
        let bump = childOf(p, s.coins[0], 10_000, false, 9_000);
        expectOutcomes(upload(s, [bump.full]), ["admitted"]);
        assert counted(s, bump) and not counted(s, c);
        expectOutcomes(upload(s, [p.full, c.full]), ["known", "known"]);
        check(s);
      },
    );
    test(
      "alone, apart from its child, after it, or before another's: refused",
      func() {
        let s = setup(2);
        let p = parentOf(s.coins[0], 10_000);
        let c = childOf(p, s.coins[0], 10_000, false, 5_000);
        let x = pay([inOf(s.coins[1])], 2_000);
        refused(s, [p.full], [NEEDS]);
        refused(s, [c.full, p.full], ["missingorspent", NEEDS]);
        refused(s, [p.full, "\00", c.full], [NEEDS, "TX decode failed", "missingorspent"]);
        refused(s, [p.full, x.full, c.full], [NEEDS, "admitted", "missingorspent"]);
        // A chain: the child is to pay itself, not the one after it.
        let low = childOf(p, s.coins[0], 10_000, false, 5);
        let next = pay([out0(low, AMOUNT - 10_005)], 5_000);
        refused(s, [p.full, low.full, next.full], [WITHOUT, Mempool.PAIR_UNDERPAYS, "missingorspent"]);
        assert s.pool.status().count == 1;
        // Twice: the one right before the child.
        refused(s, [p.full, p.full, c.full], [NEEDS, "admitted", "admitted"]);
      },
    );
    test(
      "the fee the two must pay together, to the sat",
      func() {
        let s = setup(2);
        for ((i, own) in [(0, 0), (1, 7)].values()) {
          let coin = s.coins[i];
          let p = pay([inOf(coin)], own);
          let make = func(fee : Nat) : B.Tx = pay([out0(p, AMOUNT - own)], fee);
          let size = vsizeOf(p) + vsizeOf(make 100);
          let least = Policy.feeAt(Mempool.MIN_RELAY_FEE, size) - own : Nat;
          assert vsizeOf(make least) + vsizeOf(p) == size and least > Policy.feeAt(Mempool.MIN_RELAY_FEE, vsizeOf(make least));
          refused(s, [p.full, make(least - 1).full], [WITHOUT, Mempool.PAIR_UNDERPAYS]);
          expectOutcomes(upload(s, [p.full, make(least).full]), ["admitted", "admitted"]);
        };
        check(s);
      },
    );
    test(
      "its child pushed out of a full conflict group later: the parent stays, in one call as in two",
      func() {
        for (together in [true, false].values()) {
          let s = setup(3);
          // 23 versions spend X; the bridge B spends X and Y: 24, and the
          // pair's child, spending X too, is the 25th, ranked last.
          for (i in Nat.range(0, 23)) expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 10_000 + 1_000 * i).full]), ["admitted"]);
          let b = pay([inOf(s.coins[0]), inOf(s.coins[1])], 60_000);
          expectOutcomes(upload(s, [b.full]), ["admitted"]);
          let p = pay([inOf(s.coins[2])], 0);
          let c = pay([out0(p, AMOUNT), inOf(s.coins[0])], 1_000);
          // D spends Y: in the group through B, and no conflict of C's.
          let d = pay([inOf(s.coins[1])], 50_000);
          if together {
            expectOutcomes(upload(s, [p.full, c.full, d.full]), ["admitted", Mempool.EVICTED_IN_BATCH, "admitted"]);
          } else {
            expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
            expectOutcomes(upload(s, [d.full]), ["admitted"]);
          };
          check(s);
          assert has(s, p.txid) and not has(s, c.txid) and has(s, d.txid);
          // Another child pays for it, alone in its call.
          let again = pay([out0(p, AMOUNT)], 3_000);
          expectOutcomes(upload(s, [again.full]), ["admitted"]);
          assert counted(s, p) and counted(s, again);
        };
      },
    );
    test(
      "a signature of the child or of the parent fails: neither comes in",
      func() {
        let s = setup(3);
        let p = parentOf(s.coins[0], 10_000);
        let bad = Sign.spendP2wpkhBadSig(SHA, KEY, [(p.txid, 0, AMOUNT - 10_000)], [(AMOUNT - 20_000 : Nat, SCRIPT)]);
        let other = pay([(p.txid, 1, 10_000)], 1_000);
        let x = pay([inOf(s.coins[1])], 2_000);
        expectOutcomes(
          upload(s, [p.full, bad.full, other.full, x.full]),
          [WITHOUT, "a signature check failed", "missingorspent", "admitted"],
        );
        assert s.pool.status().count == 1 and s.pool.status().evicted == 0 and not has(s, p.txid);
        let q = Sign.spendP2wpkhBadSig(SHA, KEY, [inOf(s.coins[2])], [(AMOUNT, SCRIPT)]);
        expectOutcomes(upload(s, [q.full, pay([out0(q, AMOUNT)], 1_000).full]), ["a signature check failed", "missingorspent"]);
        assert s.pool.status().count == 1;
        // The coin is free.
        expectOutcomes(upload(s, [pay([inOf(s.coins[0])], 1_000).full]), ["admitted"]);
        assert conflictFree(s);
        check(s);
      },
    );
    test(
      "the filter refuses the child: the parent leaves nothing in the batch",
      func() {
        let s = setup(3);
        let p = parentOf(s.coins[0], 10_000);
        // It spends a coin that isn't there too.
        let c = pay([(p.txid, 0, AMOUNT - 10_000), (s.coins[0].txid, 99, 1_000)], 3_000);
        // Another spending the parent's coin, which would be a conflict in
        // the batch.
        let y = pay([inOf(s.coins[0]), inOf(s.coins[1])], 1_000);
        refused(s, [p.full, c.full, y.full], [WITHOUT, "missingorspent", "admitted"]);
        assert has(s, y.txid) and not has(s, p.txid) and conflictFree(s);
        // Its own child of the store's: the parent of both isn't marked.
        let g = pay([out0(y, 2 * AMOUNT - 1_000)], 0);
        let h = pay([out0(g, 2 * AMOUNT - 1_000)], 2);
        let z = pay([out0(y, 2 * AMOUNT - 1_000)], 1_000);
        refused(s, [g.full, h.full, z.full], [WITHOUT, Mempool.PAIR_UNDERPAYS, "admitted"]);
      },
    );
    test(
      "nor in what the filter counts: the cap's bytes, the cluster, who wins a group",
      func() {
        let s = setup(5);
        // Room for one more: the two don't take it.
        let a = pay([inOf(s.coins[0])], 1_000);
        // Q, which a later version of it would outrank, with D, which pays
        // for it and spends a coin of its own.
        let q = pay([inOf(s.coins[1])], 0);
        let d = pay([out0(q, AMOUNT), inOf(s.coins[2])], 9_000);
        expectOutcomes(upload(s, [a.full, q.full, d.full]), ["admitted", "admitted", "admitted"]);
        let p = pay([inOf(s.coins[3])], 0);
        let under = pay([out0(p, AMOUNT)], 5);
        let x = pay([inOf(s.coins[4])], 500);
        s.pool.cap := s.pool.bytes + x.full.size();
        let v1 = precheck(s, [p.full, under.full, x.full]);
        expectRejected(v1, [?WITHOUT, ?Mempool.PAIR_UNDERPAYS, null]);
        // P outranks Q till its child, D's conflict, finds no room: then D
        // counts again, and its child has A's room.
        s.pool.cap := s.pool.bytes + 10;
        let p2 = pay([inOf(s.coins[1])], 4);
        let c2 = pay([out0(p2, AMOUNT - 4), inOf(s.coins[2])], 500);
        let e = pay([out0(d, 2 * AMOUNT - 9_000)], 20_000);
        assert counted(s, d);
        expectRejected(precheck(s, [p2.full, c2.full, e.full]), [?WITHOUT, ?"mempool full", null]);
        expectOutcomes(upload(s, [p2.full, c2.full, e.full]), [WITHOUT, "mempool full", "admitted"]);
        assert counted(s, e) and not has(s, a.txid);
        s.pool.cap := Mempool.CAP_BYTES;
        // A cluster of 63: the 64th comes in after a pair that doesn't.
        let share = AMOUNT / 80;
        let fan = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], Array.tabulate<B.Out>(70, func(_) = (share, SCRIPT)));
        expectOutcomes(upload(s, [fan.full]), ["admitted"]);
        let kids = Array.tabulate<Blob>(62, func i = pay([(fan.txid, i, share)], 1_000).full);
        for (v in upload(s, kids).values()) assert v.outcome == #admitted;
        let r = pay([(fan.txid, 62, share)], 0);
        let last = pay([(fan.txid, 63, share)], 1_000);
        let one = pay([(fan.txid, 64, share)], 1_000);
        let batch = [r.full, pay([out0(r, share)], 5).full, last.full, one.full];
        expectRejected(precheck(s, batch), [?WITHOUT, ?Mempool.PAIR_UNDERPAYS, null, ?Mempool.CLUSTER_COUNT]);
        // A pair whose child is one too many: neither.
        refused(s, [r.full, pay([out0(r, share)], 1_000).full], [WITHOUT, Mempool.CLUSTER_COUNT]);
        check(s);
      },
    );
  },
);

suite(
  "in the callback, and at the limits",
  func() {
    test(
      "refused since the filter ran: neither comes in",
      func() {
        let s = setup(3);
        let p = parentOf(s.coins[0], 10_000);
        let c = childOf(p, s.coins[0], 10_000, false, 5_000);
        let b = base(s.w);
        for (before in [b, { b with next = b.next + 1 }].values()) {
          let items = s.pool.filter(b, SHA, [p.full, c.full], true, NONE);
          let col = Mempool.collect(items);
          let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
          // The room for both is gone meanwhile: the parent doesn't ask.
          s.pool.cap := p.full.size() + c.full.size() - 1 : Nat;
          let vs = s.pool.admit(before, b, SHA, items, col, verdicts, 0, NONE);
          expectOutcomes(vs, [WITHOUT, "mempool full"]);
          assert s.pool.status().count == 0 and s.pool.bytes == 0 and s.pool.ranking.size() == 0 and s.pool.spentBy.size() == 0;
          s.pool.cap := Mempool.CAP_BYTES;
        };
        assert s.pool.admitted == 0 and s.pool.evicted == 0;
        // Room only in place of one of the same batch, which stays.
        do {
          let x = pay([inOf(s.coins[1])], 100);
          let y = pay([inOf(s.coins[2])], 100);
          let items = s.pool.filter(b, SHA, [x.full, p.full, c.full, y.full], true, NONE);
          let col = Mempool.collect(items);
          let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
          s.pool.cap := p.full.size() + c.full.size() + 10;
          expectOutcomes(s.pool.admit(b, b, SHA, items, col, verdicts, 0, NONE), ["admitted", WITHOUT, "mempool full", "admitted"]);
          assert s.pool.admitted == 2 and s.pool.evicted == 0 and s.pool.status().count == 2;
          s.pool.cap := Mempool.CAP_BYTES;
        };
        // The same with the room still there: both, by either way.
        let items = s.pool.filter(b, SHA, [p.full, c.full], true, NONE);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        expectOutcomes(s.pool.admit({ b with next = b.next + 1 }, b, SHA, items, col, verdicts, 0, NONE), ["admitted", "admitted"]);
        check(s);
      },
    );
    test(
      "refused since the filter ran: what the parent would have evicted stays",
      func() {
        // 25 versions of one group: 24 that spend both coins, and X, which
        // spends the first and pays nothing (XC pays for it). P spends the
        // second, and ranks above X by its own rate: in, it takes X's place.
        let s = setup(2);
        let (a, b) = (s.coins[0], s.coins[1]);
        let x = parentOf(a, 10_000);
        let xc = childOf(x, a, 10_000, false, 5_000);
        expectOutcomes(upload(s, [x.full, xc.full]), ["admitted", "admitted"]);
        for (i in Nat.range(0, 24)) expectOutcomes(upload(s, [pay([inOf a, inOf b], 2_000 + 10 * i).full]), ["admitted"]);
        let p = Sign.spendP2wpkhV3(SHA, KEY, [inOf b], [(b.amount - 10_005 : Nat, SCRIPT), (5_000, SCRIPT), (5_000, SCRIPT)]);
        let c = Sign.spendP2wpkhV3(SHA, KEY, [(p.txid, 0, b.amount - 10_005 : Nat)], [(b.amount - 10_065 : Nat, SCRIPT)]);
        // As it was: the store, and what `status` and the metrics count.
        let before = (s.pool.status().count, s.pool.bytes, s.pool.admitted, s.pool.evicted, s.pool.recent.size());
        let try_ = func(child : B.Tx, expected : [Text], cap : Nat) {
          let base_ = base(s.w);
          for (was in [base_, { base_ with next = base_.next + 1 }].values()) {
            let items = s.pool.filter(base_, SHA, [p.full, child.full], true, NONE);
            for (it in items.values()) switch (it.outcome) { case (#ok _) {}; case (#rejected r) Runtime.trap r; case (#known) assert false };
            let col = Mempool.collect(items);
            let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
            s.pool.cap := cap;
            expectOutcomes(s.pool.admit(was, base_, SHA, items, col, verdicts, 0, NONE), expected);
            s.pool.cap := Mempool.CAP_BYTES;
            assert has(s, x.txid) and has(s, xc.txid) and not has(s, p.txid) and not has(s, child.txid);
            assert (s.pool.status().count, s.pool.bytes, s.pool.admitted, s.pool.evicted, s.pool.recent.size()) == before;
            check(s);
          };
        };
        try_(c, [WITHOUT, "mempool full"], s.pool.bytes);
        // A child of X too, which P's coming in would take.
        let both = Sign.spendP2wpkhV3(SHA, KEY, [(p.txid, 0, b.amount - 10_005 : Nat), (x.txid, 1, 10_000)], [(b.amount - 5_005 : Nat, SCRIPT)]);
        try_(both, [WITHOUT, Mempool.CHILD_OF_EVICTED], Mempool.CAP_BYTES);
        // With room: in, and X goes.
        expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, c.txid) and not has(s, x.txid) and not has(s, xc.txid);
        check(s);
      },
    );
    test(
      "the global cap: the room for both, by the rank of the two",
      func() {
        let s = setup(5);
        let old = Array.tabulate<B.Tx>(3, func i = pay([inOf(s.coins[i])], 1_000 + 100 * i));
        expectOutcomes(upload(s, old.map<B.Tx, Blob>(func t = t.full)), ["admitted", "admitted", "admitted"]);
        // All about one size: room for three.
        s.pool.cap := s.pool.bytes + 10;
        let p = pay([inOf(s.coins[3])], 0);
        // Below all of them together, though the child alone isn't.
        let low = pay([out0(p, AMOUNT)], 1_500);
        assert Mempool.rateKey(1_500, vsizeOf low) > entryOf(s, old[2].txid).view.fee * Mempool.RATE_SCALE / vsizeOf(old[2]);
        refused(s, [p.full, low.full], [WITHOUT, "mempool full"]);
        // Above: the lowest two go for the two.
        let high = pay([out0(p, AMOUNT)], 9_000);
        assert inspect(s, [p.full, high.full]);
        expectOutcomes(upload(s, [p.full, high.full]), ["admitted", "admitted"]);
        assert has(s, p.txid) and has(s, high.txid) and not has(s, old[0].txid) and not has(s, old[1].txid);
        assert s.pool.bytes <= s.pool.cap;
        // The parent, the lowest by its own rate, stays as long as its child
        // ranks above what comes.
        let x = pay([inOf(s.coins[4])], 2_000);
        expectOutcomes(upload(s, [x.full]), ["admitted"]);
        assert has(s, p.txid) and has(s, high.txid) and not has(s, old[2].txid);
        check(s);
      },
    );
    test(
      "the stops, and the re-entry's prefix, don't come between the two",
      func() {
        let s = setup(2);
        let x = pay([inOf(s.coins[1])], 2_000);
        let p = parentOf(s.coins[0], 10_000);
        let c = childOf(p, s.coins[0], 10_000, false, 5_000);
        let raws = [x.full, p.full, c.full];
        // The filter's, at the child: the parent too is to come again.
        for (n in Nat.range(1, 8)) {
          var calls = 0;
          let items = s.pool.filter(base(s.w), SHA, raws, true, func() { calls += 1; calls > n });
          let over = items.map<Mempool.Item, Bool>(func it = it.outcome == #rejected(Mempool.OVER_UPDATE));
          assert over[1] == over[2] or (n < 3 and over[1]);
          if (not over[1]) assert n >= 6;
        };
        let items = s.pool.filter(base(s.w), SHA, raws, true, NONE);
        let costs = items.map<Mempool.Item, Nat>(func it = switch (it.outcome) { case (#ok ok) ok.cost; case _ 0 });
        let size = func(its : [Mempool.Item], left : Nat) : Nat = Mempool.affordable(its, Mempool.BATCH_LIMIT - left).size();
        let all = costs[0] + costs[1] + costs[2];
        assert size(items, all) == 3 and size(items, all - 1) == 1 and size(items, costs[0] + costs[1]) == 1 and size(items, costs[0]) == 1;
        // First, it goes whatever the two cost.
        assert size([items[1], items[2], items[0]], 0) == 2 and size([items[1], items[2], items[0]], all) == 3;
        // The callback's: asked before the parent, not before the child.
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        var calls = 0;
        let vs = s.pool.admit(base(s.w), base(s.w), SHA, items, col, verdicts, 0, func() { calls += 1; calls > 2 });
        expectOutcomes(vs, ["admitted", "admitted", "admitted"]);
        assert calls == 2;
      },
    );
  },
);

suite(
  "a dust output",
  func() {
    test(
      "comes in if its transaction pays no fee and the child right after it spends it",
      func() {
        let s = setup(2);
        let p = parentOf(s.coins[0], 1);
        let c = childOf(p, s.coins[0], 1, true, 5_000);
        refused(s, [p.full], [NEEDS]);
        // The child leaves it, or spends it alone and can't pay.
        refused(s, [p.full, childOf(p, s.coins[0], 1, false, 5_000).full], [WITHOUT, Mempool.LEAVES_DUST]);
        // With a fee, or two of them: dust, whatever comes after.
        let paying = Sign.spendP2wpkhV3(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT), (1, SCRIPT)]);
        refused(s, [paying.full, pay([(paying.txid, 0, AMOUNT - 1_000), (paying.txid, 1, 1)], 1_000).full], ["dust", "missingorspent"]);
        let two = Sign.spendP2wpkhV3(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 2 : Nat, SCRIPT), (1, SCRIPT), (1, SCRIPT)]);
        refused(s, [two.full, pay([(two.txid, 0, AMOUNT - 2), (two.txid, 1, 1), (two.txid, 2, 1)], 1_000).full], ["dust", "missingorspent"]);
        assert inspect(s, [p.full, c.full]);
        expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
        // Its later children too must spend it.
        refused(s, [childOf(p, s.coins[0], 1, false, 9_000).full], [Mempool.LEAVES_DUST]);
        let bump = childOf(p, s.coins[0], 1, true, 9_000);
        expectOutcomes(upload(s, [bump.full]), ["admitted"]);
        assert counted(s, p) and counted(s, bump) and not counted(s, c);
        check(s);
      },
    );
    test(
      "a pay-to-anchor output of 0 sats, the child's fee from a coin of its own",
      func() {
        let s = setup(2);
        let p = Sign.spendP2wpkhV3(SHA, KEY, [inOf(s.coins[0])], [(0, Sign.ANCHOR), (AMOUNT, OTHER)]);
        let c = Sign.spendAnchorV3(SHA, KEY, [(p.txid, 0, 0), inOf(s.coins[1])], [(AMOUNT - 5_000 : Nat, SCRIPT)]);
        refused(s, [p.full], [NEEDS]);
        assert inspect(s, [p.full, c.full]);
        expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
        assert entryOf(s, c.txid).view.fee == 5_000 and counted(s, p) and counted(s, c);
        check(s);
      },
    );
  },
);

suite(
  "blocks",
  func() {
    test(
      "a block takes both; its undo brings both back",
      func() {
        let s = setup(2);
        let p = parentOf(s.coins[0], 1);
        let c = childOf(p, s.coins[0], 1, true, 5_000);
        let paidP : W.Paid = (p, [(AMOUNT - 1 : Nat, SCRIPT), (1, SCRIPT)], 0);
        let paidC : W.Paid = (c, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000);
        expectOutcomes(upload(s, [p.full, c.full]), ["admitted", "admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([paidP, paidC], W.p2wpkh(50), true), 10, 10_000_000);
        s.w.notHalted();
        assert s.pool.status().count == 0 and s.pool.status().removed == 2;
        s.w.back(m);
        let y1 = s.w.blockOf([], W.p2wpkh(51), false);
        let y2 = s.w.blockOf([], W.p2wpkh(52), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(y1, 10, 10_000_000);
        ignore s.w.upload(y2, 10, 10_000_000);
        s.w.notHalted();
        let batch = s.pool.reentryBatch(s.w.chain, s.w.raw, 100, 1_900_000, 0);
        assert batch.map<(Blob, Blob), Blob>(func((t, _)) = t) == [p.txid, c.txid];
        expectOutcomes(upload(s, batch.map<(Blob, Blob), Blob>(func((_, r)) = r)), ["admitted", "admitted"]);
        s.pool.reentryTried(s.w.chain, [p.txid, c.txid]);
        assert counted(s, p) and counted(s, c);
        check(s);
      },
    );
  },
);

suite(
  "random batches",
  func() {
    test(
      "pairs that don't come in leave no trace, and admission agrees with the filter",
      func() {
        var seed : Nat = 1;
        func rnd(n : Nat) : Nat {
          seed := (seed * 6364136223846793005 + 1442695040888963407) % 0x1_0000_0000_0000_0000;
          (seed / 0x1_0000_0000) % n;
        };
        var pairs = 0;
        var failed = 0;
        for (_ in Nat.range(0, 4)) {
          let s = setup(40);
          // Outputs to spend: the coins', and those of transactions made.
          let outs = List.empty<(Blob, Nat, Nat)>();
          for (c in s.coins.values()) outs.add(inOf c);
          for (_ in Nat.range(0, 12)) {
            let raws = List.empty<Blob>();
            // Which of them belong to a pair that can't come in.
            let doomed = List.empty<Bool>();
            func push(t : B.Tx, bad : Bool) { raws.add(t.full); doomed.add(bad) };
            for (_ in Nat.range(0, 6)) {
              let from = outs.at(rnd(outs.size()));
              if (from.2 > 20_000) switch (rnd 4) {
                case 0 {
                  let t = pay([from], 500 + rnd 4_000);
                  push(t, false);
                  outs.add(out0(t, entryAmount t));
                };
                case 1 {
                  let p = pay([from], rnd 5);
                  let t = pay([out0(p, entryAmount p)], 500 + rnd 4_000);
                  push(p, false);
                  push(t, false);
                  outs.add(out0(p, entryAmount p));
                  outs.add(out0(t, entryAmount t));
                  pairs += 1;
                };
                // Paying too little, or with an input that isn't there.
                case 2 {
                  let p = pay([from], rnd 5);
                  push(p, true);
                  push(pay([out0(p, entryAmount p)], rnd 10), true);
                  failed += 1;
                };
                case _ {
                  let p = pay([from], rnd 5);
                  push(p, true);
                  push(pay([out0(p, entryAmount p), (p.txid, 7, 5_000)], 2_000), true);
                  failed += 1;
                };
              };
            };
            let all = precheck(s, raws.toArray());
            let kept = List.empty<Blob>();
            let seen = List.empty<Mempool.Verdict>();
            for (i in all.keys()) if (doomed.at(i)) {
              // Known: the same parent came in with another child before.
              switch (all[i].outcome) { case (#rejected _ or #known) {}; case o Runtime.trap(debug_show o) };
            } else { kept.add(raws.at(i)); seen.add(all[i]) };
            assert precheck(s, kept.toArray()) == seen.toArray();
            let vs = upload(s, raws.toArray());
            for (i in vs.keys()) switch (all[i].outcome, vs[i].outcome) {
              case (#ok _, #admitted) {};
              case (#known, #known) {};
              case (#rejected x, #rejected y) if (x != y) Runtime.trap(x # " / " # y);
              case (x, y) Runtime.trap(debug_show (x, y));
            };
            check(s);
          };
        };
        assert pairs > 40 and failed > 80;
      },
    );
  },
);
