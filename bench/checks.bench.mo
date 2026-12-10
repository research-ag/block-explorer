// What the checks query (Checks.mo; main.mo's `script_checks`) costs,
// with its Candid encoding (`to_candid`), on a synthetic world
// (test/support/World): a block of
//   - a 100 kB transaction of 679 P2PKH inputs, the legacy signature
//     hash's worst case (step 2a: 4.75B in the interpreter alone), answered
//     in parts: each answer stops where the 4B budget ends;
//   - a transaction of 1,700 P2TR key-path inputs, about the most a
//     standard one holds (97,750 vB), in one answer;
//   - 1,000 transactions of one P2WPKH input each, a page of them.
// The signatures are well-formed, not valid: the query collects checks and
// verifies none.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench checks --query              # leave it out of the commit
//
// The work only, as bench/query.bench.mo: the world is small, so its
// stable memory is a few pages, where the mainnet set's reads each touch
// pages of their own. The check script measures them on mainnet.

import Array "mo:core/Array";
import Debug "mo:core/Debug";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Interpreter "mo:bitcoin-primitives/Interpreter";
import Script "mo:bitcoin-primitives/Script";

import Checks "../src/block_explorer/Checks";
import Query "../src/block_explorer/Query";
import B "../test/support/Blocks";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("The checks query");
    bench.description("Checks.run with its Candid encoding, on a synthetic world");

    let rows = [
      "100 kB, 679 P2PKH inputs: answer 1",
      "100 kB, 679 P2PKH inputs: answer 2",
      "1,700 P2TR key-path inputs",
      "a page of 1,000 P2WPKH transactions",
    ];
    bench.rows(rows);
    bench.cols(["instructions"]);

    // A key with a valid encoding, a strict-DER signature of 71 bytes with
    // low S and SIGHASH_ALL, and the scripts they spend.
    let key = B.join(["\02", B.fill(32, 1)]);
    let sig = B.join(["\30\44\02\20", B.fill(32, 2), "\02\20", B.fill(32, 3), "\01"]);
    let p2pkh = Script.p2pkh(Interpreter.hash160(key));
    let p2wpkh = Script.witness(0, Interpreter.hash160(key));
    let p2tr = Script.witness(1, B.fill(32, 4));
    func push(b : Blob) : Blob = B.join([B.le(b.size(), 1), b]);

    let d = Sha256.new(#sha256);
    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    ignore w.fund(W.p2wpkh(2));
    let seed = w.take(0);
    let legacyIns = 679;
    let taprootIns = 1_700;
    let smalls = 1_000;
    func scriptAt(i : Nat) : Blob = if (i < legacyIns) p2pkh else if (i < legacyIns + taprootIns) p2tr else p2wpkh;
    let fan = w.pay([seed], Array.tabulate<B.Out>(legacyIns + taprootIns + smalls, func(i) = (1_000_000, scriptAt(i))), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let coins = w.takeWhere(func(c) = c.txid == fan.0.txid, legacyIns + taprootIns + smalls);

    // A transaction of `cs`, each input's scriptSig and witness given.
    func spend(cs : [W.Coin], scriptSig : Blob, witness : [Blob]) : W.Paid {
      var sum = 0;
      for (c in cs.values()) sum += c.amount;
      let outs = [(sum - 10_000 : Nat, W.p2wpkh(9))];
      let (_, _, fee) = w.pay(cs, outs, null, 0);
      let parts = List.empty<Blob>();
      parts.add(B.cs(cs.size()));
      for (c in cs.values()) parts.add(B.join([c.txid, B.le(c.vout, 4), B.cs(scriptSig.size()), scriptSig, "\ff\ff\ff\ff"]));
      parts.add(B.cs(1));
      parts.add(B.join([B.le(outs[0].0, 8), B.cs(outs[0].1.size()), outs[0].1]));
      let body = B.join(parts.toArray());
      let stripped = B.join([B.le(2, 4), body, B.le(0, 4)]);
      let full = if (witness.size() == 0) stripped else {
        let one = B.join([B.cs(witness.size()), B.join(witness.map<Blob, Blob>(func(x) = B.join([B.cs(x.size()), x])))]);
        B.join([B.le(2, 4), "\00\01", body, B.join(Array.tabulate<Blob>(cs.size(), func(_) = one)), B.le(0, 4)]);
      };
      ({ full; stripped; txid = B.dsha(d, stripped); wtxid = B.dsha(d, full) }, outs, fee);
    };
    let legacy = spend(coins.sliceToArray(0, legacyIns), B.join([push(sig), push(key)]), []);
    let taproot = spend(coins.sliceToArray(legacyIns, legacyIns + taprootIns), "", [B.fill(64, 5)]);
    let paid = List.empty<W.Paid>();
    paid.add(legacy);
    paid.add(taproot);
    for (i in Nat.range(0, smalls)) paid.add(spend([coins[legacyIns + taprootIns + i]], "", [sig, key]));
    let x = w.blockOf(paid.toArray(), W.p2wpkh(4), true);
    ignore w.upload(x, 10, 100_000_000);
    w.notHalted();
    Debug.print("legacy " # legacy.0.full.size().toText() # " bytes, taproot " # B.weight(taproot.0).toText() # " WU");

    // The budget counts from the run's start: at install the counter holds
    // the world's making too.
    func run(req : Checks.Request) : Checks.Reply {
      let start = Prim.performanceCounter(0);
      func counter() : Nat64 = Prim.performanceCounter(0) - start;
      let r = Checks.run(Query.Reads(w.chain, w.raw, ?w.eng(), Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, counter), null), counter, req);
      ignore to_candid (r);
      switch r {
        case (#ok x) {
          for (t in x.txs.values()) for (i in t.inputs.values()) switch (i.result) {
            case (#ok _) {};
            case (#err e) Runtime.trap("an input failed: " # e);
          };
          x;
        };
        case (#err e) Runtime.trap(debug_show e);
      };
    };
    func byTxid(t : W.Paid, input : Nat) : Checks.Request = { tx = #txid(t.0.txid); input; flags = null };

    // The legacy transaction's answers, walked once here: each cell runs
    // one from where the one before stopped.
    let starts = List.empty<Nat>();
    var input = 0;
    label walk loop {
      starts.add(input);
      let r = run(byTxid(legacy, input));
      let t = r.txs[0];
      var interp : Nat64 = 0;
      for (i in t.inputs.values()) interp += i.instructions;
      Debug.print("legacy answer from " # input.toText() # ": " # t.inputs.size().toText() # " inputs, read " # t.read.toText() # ", context " # t.context.toText() # ", inputs " # interp.toText());
      switch (r.next) {
        case (?c) input := c.input;
        case null break walk;
      };
    };
    if (starts.size() != 2) Runtime.trap(starts.size().toText() # " answers, not 2");

    let cases : [() -> ()] = [
      func() = ignore run(byTxid(legacy, starts.at(0))),
      func() = ignore run(byTxid(legacy, starts.at(1))),
      func() {
        let r = run(byTxid(taproot, 0));
        if (r.next != null) Runtime.trap("the P2TR transaction in parts");
      },
      func() {
        let r = run({ tx = #block { id = #hash(x.hash); position = 3; max = 1_000 }; input = 0; flags = null });
        if (r.txs.size() != smalls) Runtime.trap("a page of " # r.txs.size().toText());
      },
    ];
    for (c in cases.values()) c();

    bench.runner(
      func(row, _col) {
        for (i in rows.keys()) if (rows[i] == row) cases[i]();
      }
    );
    bench;
  };
};
