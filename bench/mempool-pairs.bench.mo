// What it costs to admit parents below the min relay fee, each with the
// child right after it that pays for both (Mempool.mo: `Ok.waits`), in one
// batch: the filter, and the admission in the callback, which looks at each
// child twice. Pairs of one input and one output each, spending outputs in
// the UTXO set; and as many transactions without such a parent. What a
// transaction takes shouldn't grow with the batch by more than theirs does.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-pairs               # leave it out of the commit

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";

import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import Sign "../test/support/Sign";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("A parent its child pays for");
    bench.description("Mempool.mo's filter and admit on batches of such pairs, and of transactions that pay for themselves");

    let sizes = [25, 100, 400];
    let rows = List.empty<Text>();
    for (n in sizes.values()) for (what in ["filter, ", "admit, "].values()) {
      rows.add(what # n.toText() # " pairs");
      rows.add(what # (2 * n).toText() # " transactions, each paying");
    };
    bench.rows(rows.toArray());
    bench.cols(["instructions"]);

    let KEY = 0x1234_5678_9abc;
    let AMOUNT = 1_000_000;
    let script = Sign.p2wpkh(KEY);
    let d = Sha256.new(#sha256);
    let w = W.World(12, 0);
    ignore w.fund(W.p2wpkh(1));
    let seed = w.take(0);
    let most = sizes[2];
    let fan = w.pay([seed], Array.tabulate<B.Out>(2 * most, func(_) = (AMOUNT, script)), null, 0);
    ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
    w.notHalted();
    let cs = w.takeWhere(func(c) = c.txid == fan.0.txid, 2 * most);

    // One signature for all, which fails its check: admission takes the
    // checks as passed.
    let witness = do {
      let (sig, pub) = (Sign.sign(KEY, B.fill(32, 7), 1), Sign.publicKey(KEY));
      B.join([B.cs(2), B.cs(sig.size()), sig, B.cs(pub.size()), pub]);
    };
    func spend(txid : Blob, vout : Nat, value : Nat) : B.Tx {
      let { stripped; txid = id } = B.txSeq(d, [(txid, vout)], [(value, script)], null, 0, 0xffff_ffff);
      let body = stripped.toArray().sliceToArray(4, stripped.size() - 4 : Nat).toBlob();
      { full = B.join([B.le(2, 4), "\00\01", body, witness, B.le(0, 4)]); stripped; txid = id; wtxid = id };
    };
    let pairs = List.empty<Blob>();
    let others = List.empty<Blob>();
    for (i in Nat.range(0, most)) {
      let p = spend(cs[i].txid, cs[i].vout, AMOUNT);
      pairs.add(p.full);
      pairs.add(spend(p.txid, 0, AMOUNT - 2_000).full);
    };
    for (c in cs.values()) others.add(spend(c.txid, c.vout, AMOUNT - 1_000).full);

    let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };
    // Each batch filtered and its checks collected outside the cell, each
    // cell into a mempool of its own.
    type Prepared = { row : Text; raws : [Blob]; m : Mempool.State; items : [Mempool.Item]; col : Mempool.Collected };
    func prepared(row : Text, raws : [Blob]) : Prepared {
      let m = Mempool.new();
      let items = m.filter(base, d, raws, true, func() = false);
      { row; raws; m; items; col = Mempool.collect(items) };
    };
    let cells = List.empty<Prepared>();
    for (n in sizes.values()) {
      cells.add(prepared(n.toText() # " pairs", pairs.toArray().sliceToArray(0, 2 * n)));
      cells.add(prepared((2 * n).toText() # " transactions, each paying", others.toArray().sliceToArray(0, 2 * n)));
    };

    bench.runner(
      func(row, _col) {
        for (c in cells.values()) {
          if (row == "filter, " # c.row) return ignore c.m.filter(base, d, c.raws, true, func() = false);
          if (row == "admit, " # c.row) {
            for (v in c.m.admit(base, base, d, c.items, c.col, Array.repeat(true, c.col.checks.size()), 0, func() = false).values()) {
              if (v.outcome != #admitted) Runtime.trap("not admitted: " # debug_show v.outcome);
            };
            return;
          };
        };
      }
    );
    bench;
  };
};
