// What the mempool's upload costs (Mempool.mo, main.mo's `push_mempool`),
// on a synthetic world (test/support/World): batches of transactions as
// the spec's "Cost" models them, 2.2 inputs each on average (4 in 5 with
// two P2WPKH inputs, 1 in 5 with three), two outputs, every input signed
// (test/support/Sign), all spending outputs in the UTXO set:
//   - the filter alone (parsing, txids, the inputs' lookups, the policy):
//     what the update does first;
//   - `inspect`: the filter without the header reads, and the batch's
//     checks; no signature is verified; it has 200M instructions;
//   - the update before its verifier call: the filter and the checks
//     collected (the interpreter on every input);
//   - admission in the callback, into an empty mempool: each transaction
//     checked again and stored.
// And a single transaction's `inspect`, and the filter and admission of
// 200 children of one mempool transaction with 2,000 outputs (each child
// spends one; 24 pass the descendant limit): the work that grew with
// children times outputs before the family lookups were kept per batch.
// And step 2d's conflicts kept: 100 replacements (fee bumps) of 100
// mempool transactions, filtered, inspected and admitted (admission
// alone, against 100 transactions without conflicts); a 26th version of
// a coin that 25 versions spend (its group full), filtered, and admitted
// ranked first, evicting the last; a version's conflicts and its
// replacement tree in that group; and the sync, a block mining the first
// of the 25 (24 lost), against a block of one transaction and an empty
// mempool.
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
      rows.add("inspect, " # n.toText() # " txs");
      rows.add("collect, " # n.toText() # " txs");
      rows.add("admit, " # n.toText() # " txs");
    };
    rows.add("inspect, a single tx");
    rows.add("filter, 200 children of a 2,000-output parent");
    rows.add("admit, 200 children of a 2,000-output parent");
    rows.add("admission only, 100 txs");
    rows.add("filter, 100 replacements");
    rows.add("inspect, 100 replacements");
    rows.add("admission only, 100 replacements");
    rows.add("filter, a 26th version of 25");
    rows.add("admission only, a 26th version of 25, evicting the last");
    rows.add("conflicts, a version of 25");
    rows.add("rbf, a tree of 25 versions");
    // Last: they add blocks to the world.
    rows.add("a block of 1 tx, an empty mempool");
    rows.add("a block mining 1 of 25 versions");
    rows.add("a block double-spending 1 tx, kept");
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
    var coins = 4; // the last four: a double-spend's, a block's, the group's, the parent's
    for (i in Nat.range(0, txs + 1)) coins += inputsOf(i);
    let fan = w.pay([seed], Array.tabulate<B.Out>(coins, func(_) = (1_000_000, script)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, coins);

    // Transaction i: its coins, paid to two outputs less a fee of 2,000;
    // for the first 100, a replacement: the change less 2,000 more.
    let raws = List.empty<Blob>();
    let bumps = List.empty<Blob>();
    var next = 0;
    for (i in Nat.range(0, txs + 1)) {
      let ins = Array.tabulate<(Blob, Nat, Nat)>(inputsOf(i), func(k) = (cs[next + k].txid, cs[next + k].vout, cs[next + k].amount));
      next += inputsOf(i);
      let total = 1_000_000 * ins.size();
      let outs : [B.Out] = [(total / 2, W.p2wpkh(10 + i)), (total - total / 2 - 2_000 : Nat, script)];
      raws.add(Sign.spendP2wpkh(d, KEY, ins, outs).full);
      if (i < 100) bumps.add(Sign.spendP2wpkh(d, KEY, ins, [(total / 2, W.p2wpkh(10 + i)), (total - total / 2 - 4_000 : Nat, script)]).full);
    };
    let all = raws.toArray();
    let repl = bumps.toArray();
    // 25 versions of one coin, the fee 1,000 more each; a 26th above them.
    let gc = cs[coins - 2 : Nat];
    let vs = Array.tabulate<B.Tx>(26, func(i) = Sign.spendP2wpkh(d, KEY, [(gc.txid, gc.vout, gc.amount)], [(gc.amount - 1_000 * (i + 1) : Nat, script)]));
    let bc = cs[coins - 3 : Nat];
    let lone = Sign.spendP2wpkh(d, KEY, [(bc.txid, bc.vout, bc.amount)], [(bc.amount - 2_000 : Nat, script)]);
    // A version in the mempool, and the one a block holds, which pays
    // another script: a double-spend of it (step 2d.1).
    let dc = cs[coins - 4 : Nat];
    let dsLost = Sign.spendP2wpkh(d, KEY, [(dc.txid, dc.vout, dc.amount)], [(dc.amount - 2_000 : Nat, script)]);
    let dsMined = Sign.spendP2wpkh(d, KEY, [(dc.txid, dc.vout, dc.amount)], [(dc.amount - 3_000 : Nat, W.p2wpkh(8))]);
    // The parent: 2,000 outputs of 450, from the last coin; its children.
    let pc = cs[coins - 1 : Nat];
    let parent = Sign.spendP2wpkh(d, KEY, [(pc.txid, pc.vout, pc.amount)], Array.tabulate<B.Out>(2_000, func(_) = (450, script)));
    let kids = Array.tabulate<Blob>(200, func(i) = Sign.spendP2wpkh(d, KEY, [(parent.txid, i, 450)], [(350, script)]).full);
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
      switch (Mempool.sizeError(items, 0)) { case (?e) Debug.print(n.toText() # ": " # e); case null {} };
      measured(func(counter) = Debug.print(n.toText() # " txs: inspect " # (if (pool.inspect(base, d, batch(n))) "passes" else "rejects") # " at " # counter().toText()));
      let col = Mempool.collect(items);
      for (f in col.failed.values()) switch f { case (?why) Runtime.trap(why); case null {} };
      let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
      let groups = Mempool.groups(col.checks);
      Debug.print(n.toText() # " txs: " # col.checks.size().toText() # " checks, " # groups.size().toText() # " verifier calls");
      let fresh = Mempool.new();
      for (v in fresh.admit(base, base, d, items, col, verdicts, 0, func() = false).values()) switch (v.outcome) {
        case (#admitted) {};
        case _ Runtime.trap("not admitted: " # debug_show v.outcome);
      };
    };
    if (not pool.inspect(base, d, single)) Runtime.trap("inspect rejects the single");

    // The parent in a mempool of its own.
    let family = Mempool.new();
    do {
      let items = family.filter(base, d, [parent.full], true, func() = false);
      let col = Mempool.collect(items);
      let vs = family.admit(base, base, d, items, col, Array.tabulate<Bool>(col.checks.size(), func(_) = true), 0, func() = false);
      if (vs[0].outcome != #admitted) Runtime.trap("the parent: " # debug_show vs[0].outcome);
      var passed = 0;
      for (it in family.filter(base, d, kids, true, func() = false).values()) switch (it.outcome) {
        case (#ok _) passed += 1;
        case _ {};
      };
      Debug.print("children passing the filter: " # passed.toText());
    };

    // Admitted as one batch, every check passing.
    func admitAll(m : Mempool.State, raws : [Blob]) : Nat64 {
      let items = m.filter(base, d, raws, true, func() = false);
      let col = Mempool.collect(items);
      let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
      let start = Prim.performanceCounter(0);
      for (v in m.admit(base, base, d, items, col, verdicts, 0, func() = false).values()) switch (v.outcome) {
        case (#admitted) {};
        case _ Runtime.trap("not admitted: " # debug_show v.outcome);
      };
      Prim.performanceCounter(0) - start;
    };
    // The 100 transactions the replacements replace; the 25 versions.
    let rep = Mempool.new();
    ignore admitAll(rep, batch(100));
    func group() : Mempool.State {
      let g = Mempool.new();
      for (i in Nat.range(0, 25)) ignore admitAll(g, [vs[i].full]);
      g;
    };
    let grp = group();
    switch (grp.get(vs[24].txid)) {
      case (?e) if (e.replaces != [vs[23].txid]) Runtime.trap("the 25th replaces " # debug_show e.replaces);
      case null Runtime.trap("the 25th");
    };
    // Admission alone (each cell runs once): a batch filtered and its
    // checks collected outside the cell, into a mempool made outside it.
    type Prepared = { m : Mempool.State; items : [Mempool.Item]; col : Mempool.Collected; verdicts : [Bool] };
    func prepared(m : Mempool.State, raws : [Blob]) : Prepared {
      let items = m.filter(base, d, raws, true, func() = false);
      let col = Mempool.collect(items);
      { m; items; col; verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true) };
    };
    func admitPrepared(p : Prepared) {
      for (v in p.m.admit(base, base, d, p.items, p.col, p.verdicts, 0, func() = false).values()) switch (v.outcome) {
        case (#admitted) {};
        case _ Runtime.trap("not admitted: " # debug_show v.outcome);
      };
    };
    let plain = prepared(Mempool.new(), batch(100));
    let bumped = do {
      let m = Mempool.new();
      ignore admitAll(m, batch(100));
      prepared(m, repl);
    };
    let full = prepared(group(), [vs[25].full]);
    let dsPool = Mempool.new();
    ignore admitAll(dsPool, [dsLost.full]);

    bench.runner(
      func(row, _col) {
        if (row == "filter, 100 replacements") return ignore rep.filter(base, d, repl, true, func() = false);
        if (row == "inspect, 100 replacements") {
          if (not rep.inspect(base, d, repl)) Runtime.trap("inspect rejects the replacements");
          return;
        };
        if (row == "admission only, 100 txs") return admitPrepared(plain);
        if (row == "admission only, 100 replacements") {
          admitPrepared(bumped);
          if (bumped.m.status().count != 200) Runtime.trap("not 200");
          return;
        };
        if (row == "filter, a 26th version of 25") return ignore grp.filter(base, d, [vs[25].full], true, func() = false);
        if (row == "admission only, a 26th version of 25, evicting the last") {
          admitPrepared(full);
          if (full.m.status().evicted != 1) Runtime.trap("not evicted");
          return;
        };
        if (row == "conflicts, a version of 25") {
          switch (grp.conflicts(w.chain, vs[0].txid, 0)) {
            case (?c) if (c.versions.size() != 24) Runtime.trap("versions: " # c.versions.size().toText());
            case null Runtime.trap("no conflicts");
          };
          return;
        };
        if (row == "rbf, a tree of 25 versions") return ignore grp.rbf(w.chain, vs[0].txid, 0);
        if (row == "a block of 1 tx, an empty mempool") {
          let empty = Mempool.new();
          w.onApply := func(a) = empty.applied(w.chain, w.raw, a, 0);
          let blk = w.blockOf([(lone, [(bc.amount - 2_000 : Nat, script)], 2_000)], W.p2wpkh(4), true);
          let start = Prim.performanceCounter(0);
          ignore w.upload(blk, 10, 10_000_000);
          Debug.print("a block of 1 tx: " # (Prim.performanceCounter(0) - start).toText());
          w.notHalted();
          return;
        };
        if (row == "a block mining 1 of 25 versions") {
          w.onApply := func(a) = grp.applied(w.chain, w.raw, a, 0);
          let blk = w.blockOf([(vs[24], [(gc.amount - 25_000 : Nat, script)], 25_000)], W.p2wpkh(5), true);
          let start = Prim.performanceCounter(0);
          ignore w.upload(blk, 10, 10_000_000);
          Debug.print("a block mining 1 of 25: " # (Prim.performanceCounter(0) - start).toText());
          w.notHalted();
          let st = grp.status();
          if (st.count != 0 or st.dropped != 24 or st.gone != 25) Runtime.trap(debug_show (st.count, st.dropped, st.gone));
          return;
        };
        if (row == "a block double-spending 1 tx, kept") {
          w.onApply := func(a) = dsPool.applied(w.chain, w.raw, a, 0);
          let blk = w.blockOf([(dsMined, [(dc.amount - 3_000 : Nat, W.p2wpkh(8))], 3_000)], W.p2wpkh(6), true);
          let start = Prim.performanceCounter(0);
          ignore w.upload(blk, 10, 10_000_000);
          Debug.print("a block double-spending 1: " # (Prim.performanceCounter(0) - start).toText());
          w.notHalted();
          let st = dsPool.status();
          if (st.count != 0 or st.dropped != 1 or st.double_spends != 1) Runtime.trap(debug_show (st.count, st.dropped, st.double_spends));
          return;
        };
        if (row == "inspect, a single tx") return ignore pool.inspect(base, d, single);
        if (row == "filter, 200 children of a 2,000-output parent") return ignore family.filter(base, d, kids, true, func() = false);
        if (row == "admit, 200 children of a 2,000-output parent") {
          let items = family.filter(base, d, kids, true, func() = false);
          let col = Mempool.collect(items);
          let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
          // Into a copy of the parent's mempool: a fresh one with the parent.
          let m = Mempool.new();
          let pi = m.filter(base, d, [parent.full], true, func() = false);
          let pcol = Mempool.collect(pi);
          ignore m.admit(base, base, d, pi, pcol, Array.tabulate<Bool>(pcol.checks.size(), func(_) = true), 0, func() = false);
          let start = Prim.performanceCounter(0);
          ignore m.admit(base, base, d, items, col, verdicts, 0, func() = false);
          Debug.print("admit 200 children: " # (Prim.performanceCounter(0) - start).toText());
          return;
        };
        for (n in sizes.values()) {
          let suffix = ", " # n.toText() # " txs";
          if (row == "filter" # suffix) return ignore pool.filter(base, d, batch(n), true, func() = false);
          if (row == "inspect" # suffix) return ignore pool.inspect(base, d, batch(n));
          if (row == "collect" # suffix) return ignore Mempool.collect(pool.filter(base, d, batch(n), true, func() = false));
          if (row == "admit" # suffix) {
            let items = pool.filter(base, d, batch(n), true, func() = false);
            let col = Mempool.collect(items);
            let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
            let start = Prim.performanceCounter(0);
            ignore Mempool.new().admit(base, base, d, items, col, verdicts, 0, func() = false);
            Debug.print("admit " # n.toText() # ": " # (Prim.performanceCounter(0) - start).toText());
            return;
          };
        };
      }
    );
    bench;
  };
};
