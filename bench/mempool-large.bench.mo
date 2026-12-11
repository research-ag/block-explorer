// What a large single transaction costs the mempool's upload (Mempool.mo),
// on a synthetic world (test/support/World): one transaction spending N
// Taproot key-path inputs (one 64-byte witness item each, not a valid
// signature: nothing here verifies one) to one output. For 400, 683 and
// 1,200 inputs: on mainnet one of 400 passed `inspect` and one of 683
// didn't (spec, step 2c), and two of 1,203 and 1,197 were refused on
// 2026-12-11. Rows:
//   - parse and txid: BitcoinTx.parse and the txid's double SHA-256, the
//     filter's first steps;
//   - `inspect`: since 2026-12-11 sampled for a transaction of more than
//     Mempool.INSPECT_INPUTS inputs that comes alone, as these do: the
//     checks that read no coin, and its first INSPECT_INPUTS coins (before,
//     the filter without the header reads, to its end; the IC's
//     inspect_message traps at 200M);
//   - the filter: the precheck's and the update's (`full`);
//   - collect: the interpreter on every input, the checks the update
//     gives the verifier.
// And the filter's parts for 1,200 inputs, those of its steps a test can
// call: what is left of `inspect` is the private checks (the mempool's
// spenders, the family and the cap's, here with an empty mempool).
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-large               # leave it out of the commit
//
// The work only, as bench/mempool.bench.mo: the world's stable memory is a
// few pages, while each of mainnet's input lookups reads pages of its own.
// On mainnet `inspect` took about 0.4M an input (spec, step 2c). The
// results: the spec's Appendix A, "Calibration, a large transaction".

import Array "mo:core/Array";
import Debug "mo:core/Debug";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import BitcoinTx "mo:bitcoin-primitives/Tx";
import Script "mo:bitcoin-primitives/Script";

import Chain "../src/block_explorer/Chain";
import Mempool "../src/block_explorer/Mempool";
import Policy "../src/block_explorer/Policy";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "../test/support/Blocks";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("A large transaction");
    bench.description("Mempool.mo's filter, inspect and collect on one transaction of N Taproot inputs");

    let sizes = [400, 683, 1_200];
    let rows = List.empty<Text>();
    for (n in sizes.values()) {
      rows.add("parse and txid, " # n.toText() # " inputs");
      rows.add("inspect, " # n.toText() # " inputs");
      rows.add("filter, " # n.toText() # " inputs");
      rows.add("collect, " # n.toText() # " inputs");
    };
    let PARTS = ["parse", "txid", "Policy.checkTx", "Policy.standardTx", "outpoints", "coin lookups", "Policy.standardInputs", "Policy.sigopCost", "costOf"];
    for (p in PARTS.values()) rows.add("1200 inputs: " # p);
    bench.rows(rows.toArray());
    bench.cols(["instructions"]);

    let d = Sha256.new(#sha256);
    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    let seed = w.take(0);
    let most = sizes[sizes.size() - 1];
    let taproot = Script.witness(1, B.fill(32, 7));
    let fan = w.pay([seed], Array.tabulate<B.Out>(most, func(_) = (100_000, taproot)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, most);

    // N inputs to one P2WPKH output, a fee of about 3.5 sat/vB.
    func big(n : Nat) : Blob {
      let ins = Array.tabulate<B.In>(n, func(k) = (cs[k].txid, cs[k].vout));
      B.tx(d, ins, [(n * 100_000 - n * 200 - 1_000 : Nat, W.p2wpkh(10))], ?64, 0).full;
    };
    let raws = sizes.map<Nat, Blob>(big);

    let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };

    // Each passes, outside the measured cells; its items for collect.
    let pool = Mempool.new();
    let items = List.empty<[Mempool.Item]>();
    for (i in sizes.keys()) {
      let its = pool.filter(base, d, [raws[i]], true, func() = false);
      switch (its[0].outcome) {
        case (#ok _) {};
        case (#known) Runtime.trap("known");
        case (#rejected r) Runtime.trap(sizes[i].toText() # " inputs rejected: " # r);
      };
      if (not pool.inspect(base, d, [raws[i]])) Runtime.trap(sizes[i].toText() # " inputs: inspect rejects");
      let col = Mempool.collect(its);
      for (f in col.failed.values()) switch f { case (?why) Runtime.trap(why); case null {} };
      Debug.print(sizes[i].toText() # " inputs: " # raws[i].size().toText() # " bytes, " # col.checks.size().toText() # " checks");
      items.add(its);
    };

    // The 1,200's parsed transaction and the outputs it spends.
    let last = sizes.size() - 1 : Nat;
    let #ok tx = BitcoinTx.parse(raws[last]) else Runtime.trap("parse");
    let spent = switch (items.at(last)[0].outcome) {
      case (#ok ok) ok.spent;
      case _ Runtime.trap("not ok");
    };
    let scripts = spent.map<BitcoinTx.Output, Blob>(func o = o.script);

    bench.runner(
      func(row, _col) {
        switch (row) {
          case "1200 inputs: parse" return ignore BitcoinTx.parse(raws[last]);
          case "1200 inputs: txid" return ignore BitcoinTx.txid(d, raws[last], tx);
          case "1200 inputs: Policy.checkTx" return ignore Policy.checkTx(tx);
          case "1200 inputs: Policy.standardTx" return ignore Policy.standardTx(tx);
          case "1200 inputs: outpoints" return for (i in tx.inputs.values()) ignore Policy.outpoint(i.prevTxid, i.prevVout);
          case "1200 inputs: coin lookups" return for (i in tx.inputs.values()) {
            let ?(f, _) = base.chain.txIndexOf(i.prevTxid) else Runtime.trap("no index");
            ignore base.en.state.set.get(f, i.prevVout.toNat());
          };
          case "1200 inputs: Policy.standardInputs" return ignore Policy.standardInputs(tx, scripts);
          case "1200 inputs: Policy.sigopCost" return ignore Policy.sigopCost(tx, scripts);
          case "1200 inputs: costOf" return ignore Mempool.costOf(tx, spent);
          case _ {};
        };
        for (i in sizes.keys()) {
          let n = sizes[i].toText() # " inputs";
          if (row == "parse and txid, " # n) {
            let #ok tx = BitcoinTx.parse(raws[i]) else Runtime.trap("parse");
            return ignore BitcoinTx.txid(d, raws[i], tx);
          };
          if (row == "inspect, " # n) return ignore pool.inspect(base, d, [raws[i]]);
          if (row == "filter, " # n) return ignore pool.filter(base, d, [raws[i]], true, func() = false);
          if (row == "collect, " # n) return ignore Mempool.collect(items.at(i));
        };
        Runtime.trap("no row " # row);
      }
    );

    bench;
  };

};
