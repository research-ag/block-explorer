// What the mempool view costs (step 2e, Mempool.mo), on the synthetic
// world of bench/mempool.bench.mo: 300 transactions, 2.2 inputs each on
// average (4 in 5 with two P2WPKH inputs, 1 in 5 with three), two
// outputs, a fee of 2,000, all spending outputs in the UTXO set:
//   - admission into a full mempool (the global cap at the bytes of
//     transactions 100 to 199): 100 fee bumps of transactions 0 to 99
//     (fee 4,000, not in the mempool), each evicting the lowest ranked;
//     against bench/mempool.bench.mo's "admission only, 100 txs";
//   - the reads of a mempool of the 300: the projected blocks (with a
//     template of 20,000 vB, so that three fill), the fee estimates,
//     `/mempool`, the lowest ranked transaction's place, and a script that
//     all 300 pay and spend from; that script's `/utxo`: the 300's outputs
//     and the set's 660, which they spend and the route walks past, and
//     its first output alone; a place read again (the projection read), at
//     the top and the bottom of a band of 240: "in front"'s walk;
//   - the sync: a block mining the first 100 of the 300, its txids first
//     (read as what it holds, `heldOf`; the projected blocks and the
//     estimates with it, these walking the band of 240 to its end, the
//     100 it holds checked on the way), then applied.
// A file of its own: bench/mempool.bench.mo's init is near the 40B of a
// message, mostly signing.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-view                # leave it out of the commit
//
// The work only, as bench/query.bench.mo: the world is small, so its
// stable memory is a few pages.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";

import Header "mo:bitcoin-primitives/Header";

import Esplora "../src/block_explorer/Esplora";
import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import Sign "../test/support/Sign";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("The mempool view");
    bench.description("Mempool.mo's global cap, projected blocks, estimates and reads (step 2e) on a synthetic world");

    bench.rows([
      "admission only, 100 txs, the cap full",
      "projected blocks, 3 of 20,000 vB, of 300 txs",
      "fee estimates, 300 txs",
      "/mempool, 300 txs",
      "a tx's place, 300 txs",
      "a script's mempool, 300 txs",
      "its /utxo: 300 unconfirmed, 660 of the set spent by them",
      "its /utxo?limit=1",
      "a tx's place read again, the top of a band of 240",
      "a tx's place read again, the lowest of a band of 240",
      // Last: they add a block to the world.
      "a block of 100 of 300 txs: its header and txids",
      "what that block holds, 100 of 300 txs",
      "projected blocks, 3 of 10,000 vB, that block holding 100 of 300 txs",
      "fee estimates read again, a band of 240 walked, that block holding 100",
      "a block mining 100 of 300 txs",
    ]);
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
    for (i in Nat.range(0, txs)) coins += inputsOf(i);
    let fan = w.pay([seed], Array.tabulate<B.Out>(coins, func(_) = (1_000_000, script)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, coins);

    // Transaction i: its coins, paid to two outputs less a fee of 2,000;
    // for the first 100, a fee bump (the change less 2,000 more), and the
    // block that mines them.
    let raws = List.empty<Blob>();
    let bumps = List.empty<Blob>();
    let mined = List.empty<W.Paid>();
    var next = 0;
    for (i in Nat.range(0, txs)) {
      let ins = Array.tabulate<(Blob, Nat, Nat)>(inputsOf(i), func(k) = (cs[next + k].txid, cs[next + k].vout, cs[next + k].amount));
      next += inputsOf(i);
      let total = 1_000_000 * ins.size();
      let outs : [B.Out] = [(total / 2, W.p2wpkh(10 + i)), (total - total / 2 - 2_000 : Nat, script)];
      let t = Sign.spendP2wpkh(d, KEY, ins, outs);
      raws.add(t.full);
      if (i < 100) {
        bumps.add(Sign.spendP2wpkh(d, KEY, ins, [(total / 2, W.p2wpkh(10 + i)), (total - total / 2 - 4_000 : Nat, script)]).full);
        mined.add((t, outs, 2_000));
      };
    };
    let all = raws.toArray();

    let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };

    // Filtered and its checks collected, every check passing.
    type Prepared = { m : Mempool.State; items : [Mempool.Item]; col : Mempool.Collected; verdicts : [Bool] };
    func prepared(m : Mempool.State, raws : [Blob]) : Prepared {
      let items = m.filter(base, d, raws, true, func() = false);
      for (it in items.values()) switch (it.outcome) {
        case (#ok _) {};
        case (#known) Runtime.trap("known");
        case (#rejected r) Runtime.trap("rejected: " # r);
      };
      let col = Mempool.collect(items);
      { m; items; col; verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true) };
    };
    func admitPrepared(p : Prepared) {
      for (v in p.m.admit(base, base, d, p.items, p.col, p.verdicts, 0, func() = false).values()) switch (v.outcome) {
        case (#admitted) {};
        case _ Runtime.trap("not admitted: " # debug_show v.outcome);
      };
    };

    // The cap at the bytes of transactions 100 to 199; the bumps of 0 to
    // 99, each above all of them, with the inputs of its place among them,
    // so each evicts one.
    let capped = do {
      let m = Mempool.new();
      admitPrepared(prepared(m, all.sliceToArray(100, 200)));
      m.cap := m.bytes;
      prepared(m, bumps.toArray());
    };
    // The view's mempool: the 300, three blocks of 20,000 vB.
    let view = Mempool.new();
    admitPrepared(prepared(view, all));
    view.template := 4 * 20_000;
    if (view.countedN != txs) Runtime.trap("counted: " # view.countedN.toText());
    let viewed = func() : Mempool.Viewer = Mempool.viewer(view, w.chain, w.raw, func() = false);
    let lowest = switch (view.ranking.minEntry()) {
      case (?(_, (t, _, _))) t;
      case null Runtime.trap("no ranking");
    };
    // The view read once: a transaction's place again costs its band's
    // walk ("in front"), from the top of the band of 8 to 10 sat/vB (the
    // 240 with two inputs) or its lowest.
    let cached = Mempool.viewer(view, w.chain, w.raw, func() = false);
    ignore cached.projection();
    var low : ?Blob = null;
    var top : ?Blob = null;
    var inBand = 0;
    for ((k, (t, _, _)) in view.ranking.entries()) if (Mempool.perKvb(k.1) >= 8_000 and Mempool.perKvb(k.1) < 10_000) {
      if (low == null) low := ?t;
      top := ?t;
      inBand += 1;
    };
    if (inBand != 240) Runtime.trap("the band: " # inBand.toText());
    var heldBlock : ?B.Blk = null;
    var heldView : ?Mempool.Viewer = null;
    // The band of 240's vsize less the 100 the block holds: where the
    // estimates' 4th target ends, so that it walks the band to its end.
    let bandLeft = do {
      let minedIds = Map.empty<Blob, ()>();
      for ((t, _, _) in mined.values()) minedIds.add(Blob.compare, t.txid, ());
      var v = 0;
      for ((k, (t, x, _)) in view.ranking.entries()) if (Mempool.perKvb(k.1) >= 8_000 and Mempool.perKvb(k.1) < 10_000 and not minedIds.containsKey(Blob.compare, t)) v += x;
      v;
    };
    let scripthash = do {
      d.reset();
      d.writeBlob(script);
      d.sum();
    };

    // The script's `/utxo`, which lists `n`.
    func utxos(query_ : Text, n : Nat) {
      let pool = view.pool(w.chain, w.raw, ?w.eng(), 0, func() = false);
      let r = Esplora.handleWith(w.chain, w.raw, ?w.eng(), ?pool, d, func() = "", { method = "GET"; url = "/api/scripthash/" # Header.bytesToHex(scripthash) # "/utxo" # query_; headers = []; body = "" });
      let ?body = r.body.decodeUtf8() else Runtime.trap("not text");
      var listed = 0;
      for (_ in body.split(#text "\"txid\"")) listed += 1;
      if (r.status_code != 200 or listed != n + 1) Runtime.trap("utxo: " # listed.toText() # " listed");
    };

    bench.runner(
      func(row, _col) {
        if (row == "admission only, 100 txs, the cap full") {
          admitPrepared(capped);
          let st = capped.m.status();
          if (st.trimmed < 100 or st.count != 100) Runtime.trap("the cap full: " # st.count.toText() # " left, " # st.trimmed.toText() # " evicted");
          return;
        };
        if (row == "projected blocks, 3 of 20,000 vB, of 300 txs") {
          let bs = viewed().projection().blocks;
          if (bs.size() != 3 or not bs[2].full) Runtime.trap("blocks: " # debug_show bs);
          return;
        };
        if (row == "fee estimates, 300 txs") return ignore viewed().estimates();
        if (row == "/mempool, 300 txs") return ignore viewed().info();
        if (row == "a tx's place, 300 txs") {
          if (viewed().view(lowest) == null) Runtime.trap("no view");
          return;
        };
        if (row == "a script's mempool, 300 txs") {
          let m = viewed().script(scripthash);
          if (m.tx_count != txs) Runtime.trap("script: " # m.tx_count.toText());
          return;
        };
        if (row == "its /utxo: 300 unconfirmed, 660 of the set spent by them") return utxos("", txs);
        if (row == "its /utxo?limit=1") return utxos("?limit=1", 1);
        if (row == "a tx's place read again, the top of a band of 240") {
          let ?t = top else Runtime.trap("no top");
          let ?v = cached.view(t) else Runtime.trap("no view");
          if (v.in_front == null) Runtime.trap("not in front");
          return;
        };
        if (row == "a tx's place read again, the lowest of a band of 240") {
          let ?t = low else Runtime.trap("no lowest");
          let ?v = cached.view(t) else Runtime.trap("no view");
          if (v.in_front == null) Runtime.trap("not in front");
          return;
        };
        if (row == "a block of 100 of 300 txs: its header and txids") {
          heldBlock := ?w.blockOf(mined.toArray(), W.p2wpkh(6), true);
          return;
        };
        if (row == "what that block holds, 100 of 300 txs") {
          let v = viewed();
          let n = v.held().held.size();
          if (n != 100) Runtime.trap("held: " # n.toText());
          heldView := ?v;
          return;
        };
        if (row == "projected blocks, 3 of 10,000 vB, that block holding 100 of 300 txs") {
          let ?v = heldView else Runtime.trap("no view");
          // Three full blocks of the 200 left, so that the estimates' 1 to
          // 3 don't cap the 4th at the min relay fee.
          view.template := 4 * 10_000;
          let bs = v.projection().blocks;
          if (bs.size() != 3 or not bs[2].full) Runtime.trap("blocks: " # debug_show bs);
          return;
        };
        if (row == "fee estimates read again, a band of 240 walked, that block holding 100") {
          let ?v = heldView else Runtime.trap("no view");
          view.blockVsize := bandLeft / 4;
          let es = v.estimates();
          if (es[3].rate < 8_000) Runtime.trap("target 4: " # es[3].rate.toText());
          return;
        };
        if (row == "a block mining 100 of 300 txs") {
          w.onApply := func(a) = view.applied(w.chain, w.raw, a, 0);
          let ?b = heldBlock else Runtime.trap("no block");
          ignore w.upload(b, 10, 10_000_000);
          w.notHalted();
          if (view.status().count != 200) Runtime.trap("left: " # view.status().count.toText());
          return;
        };
      }
    );
    bench;
  };
};
