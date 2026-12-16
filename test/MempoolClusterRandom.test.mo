// @testmode wasi
// Core's cluster limits (Mempool.mo: `clusterCheck`) on random transactions:
// trees, joins and replacements grown from a few coins past the limits.
// Each transaction goes to two mempools, alone in one and in a batch in the
// other, and what each says is compared with the other and with the limits
// worked out the slow way, from the definition (`coreFits`).
//
// The transactions are Taproot key-path spends with a 64-byte witness item
// that isn't a signature: every check is taken to pass.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Script "mo:bitcoin-primitives/Script";
import Chain "../src/block_explorer/Chain";
import HashIndex "../src/block_explorer/HashIndex";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import H "support/MempoolHarness";
import W "support/World";

let { SHA; base; has } = H.Harness();

type Out = { txid : Blob; vout : Nat; amount : Nat };
type New = { t : B.Tx; spends : [Out]; outs : [Out]; fee : Nat };

let SCRIPT = Script.witness(1, B.fill(32, 7));

// A world with `n` coins paid to SCRIPT, every one alike.
func setup(n : Nat) : (W.World, Mempool.State, [Out]) {
  let w = W.World(12, 0);
  ignore w.fund(W.p2wpkh(1));
  let seed = w.take(0);
  let fan = w.pay([seed], Array.tabulate<B.Out>(n, func(_) = (50_000_000, SCRIPT)), null, 0);
  ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
  w.notHalted();
  (w, Mempool.new(), w.takeWhere(func(c) = c.txid == fan.0.txid, n).map<W.Coin, Out>(func c = { txid = c.txid; vout = c.vout; amount = c.amount }));
};

func upload(w : W.World, m : Mempool.State, raws : [Blob]) : [Mempool.Verdict] {
  let b = base(w);
  let items = m.filter(b, SHA, raws, true, func() = false);
  let col = Mempool.collect(items);
  m.admit(b, b, SHA, items, col, Array.repeat(true, col.checks.size()), 0, func() = false);
};

func key(o : Out) : Blob = B.join([o.txid, [o.vout.toNat8(), 0 : Nat8, 0 : Nat8, 0 : Nat8].toBlob()]);

// Whether Core's mempool would take `n` by its cluster limits, from what
// the ranking of `m` counts: `n` in, with its ancestors; out, what spends
// an outpoint one of those does, and what descends from it; then those
// linked to `n`. Null if its ancestors themselves conflict.
func coreFits(m : Mempool.State, n : New) : ?Bool {
  let all = Map.empty<Blob, Mempool.Entry>();
  for (e in m.txs.values()) all.add(Blob.compare, e.txid, e);
  let up = Map.empty<Blob, ()>();
  let spends = Map.empty<Blob, ()>();
  for (o in n.spends.values()) spends.add(Blob.compare, key(o), ());
  func climb(t : Blob) : Bool {
    let ?e = all.get(Blob.compare, t) else return true;
    if (up.containsKey(Blob.compare, t)) return true;
    up.add(Blob.compare, t, ());
    for (k in e.prevouts.values()) {
      if (spends.containsKey(Blob.compare, k)) return false;
      spends.add(Blob.compare, k, ());
    };
    for (p in e.prevTxids.values()) if (not climb(p)) return false;
    true;
  };
  for (o in n.spends.values()) if (not climb(o.txid)) return null;
  // In or out: settled once each of its parents is.
  let memo = Map.empty<Blob, Bool>();
  func inside(t : Blob) : Bool {
    if (up.containsKey(Blob.compare, t)) return true;
    let ?e = all.get(Blob.compare, t) else return true;
    switch (memo.get(Blob.compare, t)) { case (?k) return k; case null {} };
    let k = e.view.counted and not e.prevouts.any(func(p : Blob) : Bool = spends.containsKey(Blob.compare, p)) and e.prevTxids.all(inside);
    memo.add(Blob.compare, t, k);
    k;
  };
  let links = Map.empty<Blob, List.List<Blob>>();
  func link(a : Blob, b : Blob) = switch (links.get(Blob.compare, a)) {
    case (?l) l.add(b);
    case null links.add(Blob.compare, a, List.singleton<Blob>(b));
  };
  for (e in all.values()) if (inside(e.txid)) for (p in e.prevTxids.values()) if (all.containsKey(Blob.compare, p)) { link(p, e.txid); link(e.txid, p) };
  let seen = Map.empty<Blob, ()>();
  let queue = List.empty<Blob>();
  func reach(t : Blob) = if (all.containsKey(Blob.compare, t) and not seen.containsKey(Blob.compare, t)) { seen.add(Blob.compare, t, ()); queue.add(t) };
  for (o in n.spends.values()) reach(o.txid);
  var i = 0;
  while (i < queue.size()) {
    switch (links.get(Blob.compare, queue.at(i))) { case (?l) for (t in l.values()) reach(t); case null {} };
    i += 1;
  };
  ?(queue.size() + 1 <= 64);
};

suite(
  "the cluster limits on random transactions",
  func() {
    test(
      "alone, in a batch, and by the definition: the same",
      func() {
        var tally : [var Nat] = [var 0, 0, 0, 0, 0, 0, 0];
        label seeds for (seed in Nat.range(1, 21)) {
          var r = seed * 1_000_003 + 17;
          func rand(n : Nat) : Nat {
            r := (r * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407) % 0x1_0000_0000_0000_0000;
            (r / 0x1_0000_0000) % n;
          };
          let (w1, one, coins) = setup(3);
          let (w2, many, _) = setup(3);
          var outs = List.fromArray<Out>(coins);
          // How often an output spent already is spent again: 1 in this.
          let again = [4, 8, 20][seed % 3];
          let spentEver = Map.empty<Blob, ()>();
          for (round in Nat.range(0, 70)) {
            let inBatch = Map.empty<Blob, ()>();
            let batch = List.empty<New>();
            for (_ in Nat.range(0, 1 + rand(8))) {
              // One input, or two or three; mostly outputs not spent yet,
              // the latest the likeliest (long chains).
              let ins = List.empty<Out>();
              let want = if (rand(4) == 0) 2 + rand(2) else 1;
              var tries = 0;
              while (ins.size() < want and tries < 30) {
                tries += 1;
                let o = outs.at(if (rand(2) == 0) rand(outs.size()) else outs.size() - 1 - rand(Nat.min(outs.size(), 6)) : Nat);
                let k = key(o);
                if (not inBatch.containsKey(Blob.compare, k) and (not spentEver.containsKey(Blob.compare, k) or rand(again) == 0) and ins.all(func(x : Out) : Bool = key(x) != k)) ins.add(o);
              };
              if (ins.size() > 0) {
                let spends = ins.toArray();
                var sum = 0;
                for (o in spends.values()) { sum += o.amount; inBatch.add(Blob.compare, key(o), ()); spentEver.add(Blob.compare, key(o), ()) };
                let fee = 300 + rand(20_000);
                let parts = 1 + rand(3);
                if (sum > fee + 10_000) {
                  let each = (sum - fee : Nat) / parts;
                  let t = B.tx(SHA, spends.map<Out, (Blob, Nat)>(func o = (o.txid, o.vout)), Array.tabulate<B.Out>(parts, func(_) = (each, SCRIPT)), ?64, 0);
                  let made = Array.tabulate<Out>(parts, func v = { txid = t.txid; vout = v; amount = each });
                  batch.add({ t; spends; outs = made; fee });
                  for (o in made.values()) outs.add(o);
                };
              };
            };
            let news = batch.toArray();
            if (news.size() > 0) {
              let together = upload(w2, many, news.map<New, Blob>(func n = n.t.full));
              let evicted = List.empty<Blob>();
              for (i in news.keys()) {
                let fits = coreFits(one, news[i]);
                let v = upload(w1, one, [news[i].t.full])[0].outcome;
                func say(what : Text) { Runtime.trap(what # ": seed " # seed.toText() # ", round " # round.toText() # ", " # i.toText() # ": " # debug_show (v, together[i].outcome, fits)) };
                switch (v, fits) {
                  case (#rejected x, ?true) if (x == Mempool.CLUSTER_COUNT) say("refused, though it fits");
                  case (#admitted, ?false) say("admitted over the limit");
                  case _ {};
                };
                // The batch may stop where the filter can't plan for the
                // whole of it, and nowhere else.
                switch (v, together[i].outcome) {
                  case (#admitted, #admitted) tally[0] += 1;
                  // The filter may name another reason where an earlier one of the
                  // batch will have evicted its parent; not the limits'.
                  case (#rejected x, #rejected y) if (x == y or (x != Mempool.CLUSTER_COUNT and y != Mempool.CLUSTER_COUNT) or x == "bad-txns-inputs-missingorspent") {
                    let k = if (x == Mempool.CLUSTER_COUNT) 1 else if (x == Mempool.FAMILY_FULL) 2 else 3;
                    tally[k] += 1;
                  } else say("another reason");
                  // Evicted for a later one, which the batch's answer tells.
                  case (#admitted, #rejected y) if (y == Mempool.EVICTED_IN_BATCH) evicted.add(news[i].t.txid) else if (y == Mempool.FAMILY_FULL) {
                    // The filter doesn't know what the batch's earlier ones
                    // will evict: it may find a family full for one that
                    // loses, not for one that counts. This seed ends here,
                    // the two no longer alike.
                    let ?e = one.get(news[i].t.txid) else Runtime.trap("gone");
                    if (e.view.counted) say("a family full for one that counts");
                    tally[6] += 1;
                    continue seeds;
                  } else say("another verdict");
                  case _ say("another verdict");
                };
              };
              // What was refused has no outputs to spend.
              outs := outs.filter(func(o : Out) : Bool = one.txs.containsKey(o.txid) or w1.chain.txIndexOf(o.txid) != null);
              assert one.status().count == many.status().count;
              for (t in evicted.values()) assert not one.txs.containsKey(t);
              for (e in one.txs.values()) {
                let ?f = many.get(e.txid) else Runtime.trap("in one only");
                assert e.view.counted == f.view.counted and e.view.fee == f.view.fee and e.view.vsize == f.view.vsize;
                for (p in e.prevTxids.values()) assert one.txs.containsKey(p) or w1.chain.txIndexOf(p) != null;
              };
              assert H.packaged(one);
            };
          };
          tally[4] += one.status().count;
          tally[5] += one.status().evicted;
        };
        // Enough of each: admitted, over the cluster limit, a family full,
        // and evicted for being over it.
        if (tally[0] < 3_000 or tally[1] < 200 or tally[2] < 50 or tally[5] < 1_000) Runtime.trap(debug_show tally);
      },
    );
  },
);
