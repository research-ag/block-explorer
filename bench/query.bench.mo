// What the typed query's parts (Query.mo; main.mo's `get`) cost, with
// their Candid encoding (`to_candid`), beside the JSON routes that read
// the same (Esplora.handle), on a synthetic world (test/support/World):
//   - a transaction of 14,000 outputs to 7,000 scripts, two each (P2WPKH,
//     P2TR and P2PKH in turn);
//   - a block X of transactions spending one output of each script (so
//     no input empties its address, and each prevout's script is found by
//     searching the deletion index through the blocks after X, the dearest
//     path): one of 1,000 inputs with a 107-byte witness, one of 100, one
//     of 1, 25 of 40 inputs without witness (a page of `/block/:hash/txs`),
//     and 1,021 of 1 input and 2 outputs;
//   - 90 blocks after X, each with a transaction that empties an address
//     (so every block's index has an entry, and each search reads its
//     filter);
//   - a script paid 1,000 times, in those blocks.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench query --query               # leave it out of the commit
//
// The work only: the world is small, so its stable memory is a few pages,
// where the mainnet set's reads each touch pages of their own (Appendix A
// of docs/utxo-set-spec.md, "Calibration, the typed query").

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Prim "mo:⛔";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Header "mo:bitcoin-primitives/Header";

import Chain "../src/block_explorer/Chain";
import Esplora "../src/block_explorer/Esplora";
import Query "../src/block_explorer/Query";
import B "../test/support/Blocks";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("The typed query's parts, and the JSON routes beside them");
    bench.description("Query.mo's parts with their Candid encoding, and Esplora.handle, on a synthetic world");

    let rows = [
      "tx, 1 input (witness)",
      "tx, 100 inputs (witness)",
      "tx, 1,000 inputs (witness)",
      "/tx/:txid, the same 1,000 inputs",
      "page, 25 transactions of 40 inputs",
      "/block/:hash/txs, the same 25",
      "page, 1,000 transactions of 1 input and 2 outputs",
      "tx, 14,000 outputs' spent flags",
      "script, a page of 1,000 UTXOs",
      "blocks, 100",
    ];
    bench.rows(rows);
    bench.cols(["instructions"]);

    let d = Sha256.new(#sha256);
    func be(b : Blob) : Text = Header.bytesToHex(b.toArray().reverse().toBlob());
    func script(i : Nat) : Blob = switch (i % 3) {
      case 0 W.p2wpkh(10_000 + i);
      case 1 B.join(["\51\20", B.fill(32, i)]);
      case _ B.join(["\76\a9\14", B.fill(20, i), "\88\ac"]);
    };

    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    ignore w.fund(W.p2wpkh(2));
    let seed = w.take(0);
    let scripts = 7_000;
    let fan = w.pay([seed], Array.tabulate<B.Out>(2 * scripts, func(i) = (100_000, script(i / 2))), null, 0);
    let fanBlock = w.blockOf([fan], W.p2wpkh(3), false);
    ignore w.upload(fanBlock, 10, 10_000_000);
    w.notHalted();
    // One coin of each script, in order.
    let firsts = w.takeWhere(func(c) = c.txid == fan.0.txid and c.vout % 2 == 0, scripts);
    var next = 0;
    func coins(n : Nat) : [W.Coin] {
      let c = Array.tabulate<W.Coin>(n, func(i) = firsts[next + i]);
      next += n;
      c;
    };
    func spend(cs : [W.Coin], outs : Nat, witness : ?Nat) : W.Paid {
      var sum = 0;
      for (c in cs.values()) sum += c.amount;
      w.pay(cs, Array.tabulate<B.Out>(outs, func(i) = ((sum - 1_000 : Nat) / outs, W.p2wpkh(50_000 + next + i))), witness, 0);
    };
    let t1000 = spend(coins(1_000), 1, ?107);
    let t100 = spend(coins(100), 1, ?107);
    let t1 = spend(coins(1), 1, ?107);
    // Positions 1 to 3 those, 4 to 24 small ones, 25 to 49 the wide ones
    // (a page of `/block/:hash/txs`), 50 to 1,049 small ones.
    let paid = List.empty<W.Paid>();
    paid.add(t1000);
    paid.add(t100);
    paid.add(t1);
    for (_ in Nat.range(0, 21)) paid.add(spend(coins(1), 2, null));
    for (_ in Nat.range(0, 25)) paid.add(spend(coins(40), 1, null));
    for (_ in Nat.range(0, 1_000)) paid.add(spend(coins(1), 2, null));
    let x = w.blockOf(paid.toArray(), W.p2wpkh(4), true);
    ignore w.upload(x, 10, 100_000_000);
    w.notHalted();

    // 90 blocks after X: each empties an address (a coinbase's), and pays
    // the 1,000-UTXO script 11 or 12 times.
    let many = W.p2wpkh(5);
    for (k in Nat.range(0, 90)) {
      let c = w.takeWhere(func(c) = c.script != many and c.txid != fan.0.txid and c.amount > 1_000_000, 1);
      let n = if (k < 10) 12 else 11;
      let t = w.pay(c, Array.tabulate<B.Out>(n, func(i) = (1_000 + i, many)), null, k);
      ignore w.upload(w.blockOf([t], W.p2wpkh(6_000 + k), false), 10, 1_000_000);
      w.notHalted();
    };
    assert w.log.floor < x.height;

    // The budget counts from the read's start: at install the counter
    // holds the world's making too.
    func reads() : Query.Reads {
      let start = Prim.performanceCounter(0);
      Query.Reads(w.chain, w.raw, ?w.eng(), Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = Prim.performanceCounter(0) - start), null);
    };
    func whole(t : Query.Tx) : Query.Tx {
      if (t.prevouts_missing != null or t.spent_missing != null) Runtime.trap("not whole: " # debug_show (t.prevouts_missing, t.spent_missing));
      t;
    };
    func tx(t : W.Paid) = ignore to_candid (whole(Query.tx(reads(), t.0.txid)));
    func get(url : Text) {
      let r = Esplora.handle(w.chain, w.raw, ?w.eng(), d, func() = "", { method = "GET"; url; headers = []; body = "" });
      if (r.status_code != 200) Runtime.trap(url # ": " # r.status_code.toText() # " " # (switch (r.body.decodeUtf8()) { case (?t) t; case null "" }));
    };
    let xb = switch (w.chain.byHashInternal(x.hash)) { case (?b) b; case null Runtime.trap("no block X") };
    func page(start : Nat, max : Nat) {
      switch (Query.page(reads(), xb, start, max)) {
        case (#ok p) {
          if (p.txs.size() != max) Runtime.trap("a page of " # p.txs.size().toText());
          for (t in p.txs.values()) ignore whole(t);
          ignore to_candid (p);
        };
        case (#err e) Runtime.trap(debug_show e);
      };
    };

    let routes : [() -> ()] = [
      func() = tx(t1),
      func() = tx(t100),
      func() = tx(t1000),
      func() = get("/api/tx/" # be(t1000.0.txid)),
      func() = page(25, 25),
      func() = get("/api/block/" # be(x.hash) # "/txs/25"),
      func() = page(50, 1_000),
      func() = ignore to_candid (Query.tx(reads(), fan.0.txid)),
      func() = switch (Query.utxos(reads(), d, many, null, 1_000)) {
        case (#ok u) { assert u.utxos.size() == 1_000; ignore to_candid (u) };
        case (#err e) Runtime.trap(debug_show e);
      },
      func() = ignore to_candid (Query.blocks(w.chain, w.raw, ?w.eng(), null, 100)),
    ];
    // Each once here: a failing part traps at install, not as a number.
    for (r in routes.values()) r();

    bench.runner(
      func(row, _col) {
        for (i in rows.keys()) if (rows[i] == row) routes[i]();
      }
    );
    bench;
  };
};
