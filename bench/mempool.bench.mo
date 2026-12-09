// What the mempool's upload costs (Mempool.mo, main.mo's `push_mempool`),
// on a synthetic world (test/support/World): batches of transactions as
// the spec's "Cost" models them, 2.2 inputs each on average (4 in 5 with
// two P2WPKH inputs, 1 in 5 with three), two outputs, every input signed
// (test/support/Sign), all spending outputs in the UTXO set:
//   - the filter alone (parsing, txids, the inputs' lookups, the policy):
//     what `inspect` and the update both do;
//   - `inspect`: the filter and the sample, 3 signatures verified in
//     Motoko; it has 200M instructions;
//   - the update before its verifier call: the filter and the checks
//     collected (the interpreter on every input);
//   - admission in the callback, into an empty mempool: each transaction
//     checked again and stored.
// And a single transaction's `inspect`.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool                     # leave it out of the commit
//
// The work only, as bench/query.bench.mo: the world is small, so its
// stable memory is a few pages, where the mainnet set's reads each touch
// pages of their own (about 2.5 page reads a lookup, Appendix A).

import Array "mo:core/Array";
import Debug "mo:core/Debug";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";

import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import Sign "../test/support/Sign";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("The mempool's upload");
    bench.description("Mempool.mo's filter, inspect, collect and admit on a synthetic world");

    let sizes = [300, 100, 50, 25];
    let rows = List.empty<Text>();
    for (n in sizes.values()) {
      rows.add("filter, " # n.toText() # " txs");
      rows.add("inspect's filter, " # n.toText() # " txs");
      rows.add("inspect, " # n.toText() # " txs");
      rows.add("collect, " # n.toText() # " txs");
      rows.add("admit, " # n.toText() # " txs");
    };
    rows.add("inspect, a single tx");
    bench.rows(rows.toArray());
    bench.cols(["instructions"]);

    let KEY = 0x1234_5678_9abc;
    let script = Sign.p2wpkh(KEY);
    let d = Sha256.new(#sha256);
    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    let seed = w.take(0);
    let txs = 300;
    // 4 in 5 transactions spend two coins, 1 in 5 three.
    func inputsOf(i : Nat) : Nat = if (i % 5 == 4) 3 else 2;
    var coins = 0;
    for (i in Nat.range(0, txs + 1)) coins += inputsOf(i);
    let fan = w.pay([seed], Array.tabulate<B.Out>(coins, func(_) = (1_000_000, script)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, coins);

    // Transaction i: its coins, paid to two outputs less a fee of 2,000.
    let raws = List.empty<Blob>();
    var next = 0;
    for (i in Nat.range(0, txs + 1)) {
      let ins = Array.tabulate<(Blob, Nat, Nat)>(inputsOf(i), func(k) = (cs[next + k].txid, cs[next + k].vout, cs[next + k].amount));
      next += inputsOf(i);
      let total = 1_000_000 * ins.size();
      let outs : [B.Out] = [(total / 2, W.p2wpkh(10 + i)), (total - total / 2 - 2_000 : Nat, script)];
      raws.add(Sign.spendP2wpkh(d, KEY, ins, outs).full);
    };
    let all = raws.toArray();
    let single = [all[txs]];
    var bytes = 0;
    for (r in all.sliceToArray(0, txs).values()) bytes += r.size();
    Debug.print("batch of " # txs.toText() # ": " # bytes.toText() # " bytes");

    let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };
    func batch(n : Nat) : [Blob] = all.sliceToArray(0, n);

    func measured(f : (() -> Nat64) -> ()) {
      let start = Prim.performanceCounter(0);
      f(func() : Nat64 = Prim.performanceCounter(0) - start);
    };

    // Each check once, outside the measured cells.
    let pool = Mempool.new();
    for (n in sizes.values()) {
      let items = pool.filter(base, d, batch(n), true, func() = false);
      for (it in items.values()) switch (it.outcome) {
        case (#ok _) {};
        case (#known) Runtime.trap("known");
        case (#rejected r) Runtime.trap("rejected: " # r);
      };
      let (cost, _) = Mempool.batchCost(items);
      Debug.print(n.toText() # " txs: an estimated " # cost.toText() # " in the update");
      switch (Mempool.sizeError(items)) { case (?e) Debug.print(n.toText() # ": " # e); case null {} };
      if (not Mempool.sample(items, 7, func() = 0)) Runtime.trap("the sample fails for " # n.toText());
      measured(func(counter) = Debug.print(n.toText() # " txs: inspect " # (if (pool.inspect(base, d, batch(n), 7, counter)) "passes" else "rejects") # " at " # counter().toText()));
      let col = Mempool.collect(items);
      for (f in col.failed.values()) switch f { case (?why) Runtime.trap(why); case null {} };
      let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
      let groups = Mempool.groups(col.checks);
      Debug.print(n.toText() # " txs: " # col.checks.size().toText() # " checks, " # groups.size().toText() # " verifier calls");
      let fresh = Mempool.new();
      for (v in fresh.admit(base, base, d, items, col, verdicts, 0).values()) switch (v.outcome) {
        case (#admitted) {};
        case _ Runtime.trap("not admitted: " # debug_show v.outcome);
      };
    };
    if (not pool.inspect(base, d, single, 7, func() = 0)) Runtime.trap("inspect rejects the single");

    bench.runner(
      func(row, _col) {
        if (row == "inspect, a single tx") return measured(func(counter) = ignore pool.inspect(base, d, single, 7, counter));
        for (n in sizes.values()) {
          let suffix = ", " # n.toText() # " txs";
          if (row == "filter" # suffix) return ignore pool.filter(base, d, batch(n), true, func() = false);
          if (row == "inspect's filter" # suffix) return ignore pool.filter(base, d, batch(n), false, func() = false);
          // To where it rejects, if it does (the setup prints which).
          if (row == "inspect" # suffix) return measured(func(counter) = ignore pool.inspect(base, d, batch(n), 7, counter));
          if (row == "collect" # suffix) return ignore Mempool.collect(pool.filter(base, d, batch(n), true, func() = false));
          if (row == "admit" # suffix) {
            let items = pool.filter(base, d, batch(n), true, func() = false);
            let col = Mempool.collect(items);
            let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
            let start = Prim.performanceCounter(0);
            ignore Mempool.new().admit(base, base, d, items, col, verdicts, 0);
            Debug.print("admit " # n.toText() # ": " # (Prim.performanceCounter(0) - start).toText());
            return;
          };
        };
      }
    );
    bench;
  };
};
