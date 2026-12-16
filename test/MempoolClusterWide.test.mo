// @testmode wasi
// Many families at once (Mempool.mo: `surplusOf`, `insert`): a transaction
// with several ancestors counts each one's descendants apart, not all of
// them together; and one that replaces several sums the fees of what
// descends from each, for what Core would have said of it.
//
// The transactions are Taproot key-path spends with a 64-byte witness item
// that isn't a signature, since there are hundreds: every check is taken to
// pass.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Script "mo:bitcoin-primitives/Script";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import H "support/MempoolHarness";
import W "support/World";

let { SHA; base } = H.Harness();

type Out = (Blob, Nat, Nat);

let SCRIPT = Script.witness(1, B.fill(32, 7));
let AMOUNT = 10_000_000;

// A world with coins of AMOUNT paid to SCRIPT. No block comes after, so one
// does for every mempool.
let (w, coins) = do {
  let w = W.World(12, 0);
  ignore w.fund(W.p2wpkh(1));
  let fan = w.pay([w.take(0)], Array.tabulate<B.Out>(5, func(_) = (AMOUNT, SCRIPT)), null, 0);
  ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
  w.notHalted();
  (w, w.takeWhere(func(c) = c.txid == fan.0.txid, 5).map<W.Coin, Out>(func c = (c.txid, c.vout, c.amount)));
};

func tx(ins : [Out], outs : [Nat]) : B.Tx = B.tx(SHA, ins.map<Out, (Blob, Nat)>(func i = (i.0, i.1)), outs.map<Nat, B.Out>(func v = (v, SCRIPT)), ?64, 0);

// Each admitted, in one batch.
func admit(m : Mempool.State, ts : [B.Tx]) {
  let b = base(w);
  let items = m.filter(b, SHA, ts.map<B.Tx, Blob>(func t = t.full), true, func() = false);
  let col = Mempool.collect(items);
  for (v in m.admit(b, b, SHA, items, col, Array.repeat(true, col.checks.size()), 0, func() = false).values()) {
    if (v.outcome != #admitted) Runtime.trap(debug_show v.outcome);
  };
};

func entry(m : Mempool.State, t : B.Tx) : Mempool.Entry = switch (m.get(t.txid)) { case (?e) e; case null Runtime.trap("not there") };

suite(
  "many families at once",
  func() {
    test(
      "five ancestors with 84 descendants each: one more of them all is no more than 85 of each",
      func() {
        let m = Mempool.new();
        // Five roots of five outputs, and 21 versions of what spends each of
        // four: the first counts, the 20 after it lose.
        let share = 1_900_000;
        let roots = Array.tabulate<B.Tx>(5, func i = tx([coins[i]], Array.repeat(share, 5)));
        admit(m, roots);
        for (v in Nat.range(0, 21)) {
          let batch = List.empty<B.Tx>();
          for (r in roots.values()) for (k in Nat.range(0, 4)) batch.add(tx([(r.txid, k, share)], [share - 5_000 + 100 * v : Nat]));
          admit(m, batch.toArray());
        };
        assert m.status().count == 425 and m.status().evicted == 0;
        let all = tx(roots.map<B.Tx, Out>(func r = (r.txid, 4, share)), [5 * share - 10_000 : Nat]);
        admit(m, [all]);
        assert entry(m, all).view.counted and m.status().count == 426 and m.status().evicted == 0;
        assert H.packaged(m);
      },
    );
    test(
      "a replacement of two with 102 descendants: what Core would say counts the fee of each that Core holds",
      func() {
        // Two roots, 62 and 40 children of them at 1,000 sats, and a losing
        // version of one, which Core doesn't hold. What replaces both must
        // pay 104,000 sats, and 0.1 sat/vB more for itself.
        for ((more, refused) in [(0, true), (500, false)].values()) {
          let m = Mempool.new();
          let share = 100_000;
          let a = tx([coins[0]], Array.tabulate<Nat>(62, func i = if (i == 0) AMOUNT - 61 * share - 1_000 else share));
          let b = tx([coins[1]], Array.tabulate<Nat>(40, func i = if (i == 0) AMOUNT - 39 * share - 1_000 else share));
          func kids(t : B.Tx, n : Nat) : [B.Tx] = Array.tabulate<B.Tx>(n, func i {
            let v = if (i == 0) AMOUNT - (n - 1) * share - 1_000 : Nat else share;
            tx([(t.txid, i, v)], [v - 1_000 : Nat]);
          });
          admit(m, [a, b].concat(kids(a, 62)).concat(kids(b, 40)));
          admit(m, [tx([(a.txid, 5, share)], [share - 900 : Nat])]);
          assert m.status().count == 105;
          let both = tx([coins[0], coins[1]], [2 * AMOUNT - 104_000 - more : Nat]);
          admit(m, [both]);
          let e = entry(m, both);
          assert e.replaces.size() == 2 and e.view.counted;
          assert e.coreRefuses == refused;
        };
      },
    );
  },
);
