// What the routes of step 1f cost as queries, and the fee percentiles of
// a full block (Core's rule, by weight), on a synthetic world
// (test/support/World):
//   - one transaction of 10,000 outputs (MAX_OUTSPENDS), its first 500
//     to one script (UTXO_LIMIT: a page of one transaction);
//   - 100 blocks of 5 transactions, each paying a second script once: 500
//     UTXOs of 500 transactions in 100 blocks (a page whose every item
//     finds its own transaction, and every fifth its own block).
//
//   mops toolchain use pocket-ic 16.1.0   # not pinned, so CI doesn't fetch it;
//   mops bench routes --query             # leave it out of the commit
//
// The work only: the world is small, so its stable memory is a few pages,
// where the mainnet set's reads each touch pages of their own (Appendix A
// of docs/utxo-set-spec.md, "Calibration, after step 1g").

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat16 "mo:core/Nat16";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Header "mo:bitcoin-primitives/Header";

import BlockEngine "../src/block_explorer/BlockEngine";
import Esplora "../src/block_explorer/Esplora";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("Step 1f's routes, and the fee percentiles");
    bench.description("Esplora.handle on a synthetic world; BlockEngine.percentiles at a full block's transactions");

    let rows = [
      "/scripthash/:hash, 500 UTXOs",
      "/scripthash/:hash/utxo, 500 of one transaction",
      "/scripthash/:hash/utxo, 500 of 500 transactions in 100 blocks",
      "/tx/:txid/outspends, 10,000 outputs",
      "/tx/:txid/outspend/:vout",
      "/blocks, 10 with their fee fields",
      "/block/:hash, with its fee fields",
      "percentiles, 24,000 transactions (finishBlock's)",
    ];
    bench.rows(rows);
    bench.cols(["instructions"]);

    let d = Sha256.new(#sha256);
    func shaHex(b : Blob) : Text {
      d.reset();
      d.writeBlob(b);
      Header.bytesToHex(d.sum());
    };
    func be(b : Blob) : Text = Header.bytesToHex(b.toArray().reverse().toBlob());

    let w = W.World(12, 0);
    let a = W.p2wpkh(7); // 500 UTXOs of the big transaction
    let feeder = W.p2wpkh(8); // 500 coins to pay b with
    let b = W.p2wpkh(9); // 500 UTXOs of 500 transactions
    ignore w.fund(W.p2wpkh(1));
    let coin = w.take(0);
    let outs = Array.tabulate<(Nat, Blob)>(
      10_000,
      func(i) = (10_000, if (i < 500) a else if (i < 1_000) feeder else W.p2wpkh(100 + i)),
    );
    let big = w.pay([coin], outs, null, 0);
    let bigBlock = w.blockOf([big], W.p2wpkh(2), false);
    ignore w.upload(bigBlock, 10, 1_000_000);
    w.notHalted();
    let bigTxid = be(big.0.txid);

    for (k in Nat.range(0, 100)) {
      let coins = w.takeWhere(func(c) = c.script == feeder, 5);
      let txs = coins.map<W.Coin, W.Paid>(func(c) = w.pay([c], [(c.amount - 100 - k : Nat, b)], null, 0));
      let blk = w.blockOf(txs, W.p2wpkh(3), false);
      ignore w.upload(blk, 10, 1_000_000);
      w.notHalted();
    };
    let tipHash = be(w.tip);

    // 24,000 transactions of a full block, as `finishBlock` reads them: a
    // rate and a weight each in the block's list.
    let n = 24_000;
    let rates = List.empty<Nat32>();
    var seed : Nat32 = 12345;
    for (_ in Nat.range(0, n)) {
      seed := seed *% 1_103_515_245 +% 12_345;
      rates.add(BlockEngine.feeRate((seed >> 8).toNat() % 50_000, 560 + (seed >> 20).toNat() % 400));
      rates.add(560 + (seed >> 4) % 400);
    };

    func get(url : Text) {
      let r = Esplora.handle(w.chain, w.raw, ?w.eng(), d, func() = "", { method = "GET"; url; headers = []; body = "" });
      if (r.status_code != 200) Runtime.trap(url # ": " # r.status_code.toText() # " " # (switch (r.body.decodeUtf8()) { case (?t) t; case null "" }));
    };

    let routes : [() -> ()] = [
      func() = get("/api/scripthash/" # shaHex(a)),
      func() = get("/api/scripthash/" # shaHex(a) # "/utxo"),
      func() = get("/api/scripthash/" # shaHex(b) # "/utxo"),
      func() = get("/api/tx/" # bigTxid # "/outspends"),
      func() = get("/api/tx/" # bigTxid # "/outspend/9999"),
      func() = get("/api/blocks/" # w.height.toText()),
      func() = get("/api/block/" # tipHash),
      func() = ignore BlockEngine.percentiles(Array.tabulate<Nat64>(n, func i = BlockEngine.pack(rates.at(2 * i), rates.at(2 * i + 1)))),
    ];
    // Each once here: a failing route traps at install, not as a number.
    for (r in routes.values()) r();

    bench.runner(
      func(row, _col) {
        for (i in rows.keys()) if (rows[i] == row) routes[i]();
      }
    );
    bench;
  };
};
