// What the mempool's ranking (Mempool.mo's `settle`) costs a block that
// confirms chains link by link, as blocks 980,028–980,034 of runes mints
// do (docs/mempool-canister-plan.md on PR #123, "A finding: the mempool's
// settle, once a block"): chains of LINKS transactions in the mempool, of
// which the block confirms the first 20 (or 12) of each, link by link,
// and the rest stay, so that every link it confirms changes their
// packages: what is quadratic is a chain's length, so CHAINS chains cost
// CHAINS times one.
// Columns:
//   - settled after every spend, as before (`settleEachInput`);
//   - settled once a block and once a step (Mempool.applied's #finish and
//     #rest);
//   - no mempool: the engine alone, so that a cell less this one is
//     Mempool.mo's share.
// Rows: the links confirmed, and the block applied in one step (as
// main.mo's steps of BlockEngine.APPLY_LIMIT, 20B, apply a mainnet block),
// in 10 (as its 1.8B steps did) or in about 100 (the budget rounded up:
// 96), each of as many inputs and outputs. Each cell is the block's raw
// upload (B.uploadRaw: stored in one push, then the steps).
// Both mempools of a row must end with the same ranking.
//
// The transactions are Taproot key-path spends with a 64-byte witness
// item that isn't a signature (as bench/mempool-large.bench.mo's): every
// check is taken to pass.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-settle              # leave it out of the commit
//
// The work only, as bench/query.bench.mo: the world is small, so its
// stable memory is a few pages, while on mainnet each page touched is
// charged.

import Array "mo:core/Array";
import Debug "mo:core/Debug";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Script "mo:bitcoin-primitives/Script";

import BlockEngine "../src/block_explorer/BlockEngine";
import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("A block confirming chains link by link");
    bench.description("The block's raw upload, Mempool.mo settling after every spend or once a block and once a step");

    let CHAINS = 50;
    let LINKS = 24;
    let FEE = 300;
    let COLS = ["each spend", "once a step", "no mempool"];
    // A row: the links of each chain the block confirms, and the steps
    // it's applied in. The bench's init is one message: its worlds and
    // admissions must fit in 40B (200 chains don't).
    let ROWS = [(20, 1), (20, 10), (20, 100), (12, 1)];
    func rowName((n, k) : (Nat, Nat)) : Text = CHAINS.toText() # " chains of " # LINKS.toText() # ", " # n.toText() # " of each confirmed, in " # k.toText() # (if (k == 1) " step" else " steps");
    bench.rows(ROWS.map<(Nat, Nat), Text>(rowName));
    bench.cols(COLS);

    let d = Sha256.new(#sha256);
    let taproot = Script.witness(1, B.fill(32, 7));

    // A world with CHAINS coins of 100,000 paid to `taproot`: every world
    // alike, so the chains are valid in each.
    func world() : (W.World, [W.Coin]) {
      let w = W.World(12, 0);
      ignore w.fund(W.p2wpkh(1));
      let seed = w.take(0);
      let fan = w.pay([seed], Array.tabulate<B.Out>(CHAINS, func(_) = (100_000, taproot)), null, 0);
      ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
      w.notHalted();
      (w, w.takeWhere(func(c) = c.txid == fan.0.txid, CHAINS));
    };

    // The chains, each link spending the last one's output, FEE less.
    let chains = do {
      let (_, coins) = world();
      Array.tabulate<[W.Paid]>(
        CHAINS,
        func(k) {
          let out = List.empty<W.Paid>();
          var prev = (coins[k].txid, coins[k].vout);
          var amount = coins[k].amount;
          for (_ in Nat.range(0, LINKS)) {
            amount := amount - FEE : Nat;
            let t = B.tx(d, [prev], [(amount, taproot)], ?64, 0);
            out.add((t, [(amount, taproot)], FEE));
            prev := (t.txid, 0);
          };
          out.toArray();
        },
      );
    };

    // A cell's world, its mempool with the chains (each a batch), and the
    // block of their first `n` links, whose header and txids the chain
    // has, with its `units`. With `each` null, no mempool: the engine
    // alone.
    type Cell = { w : W.World; m : Mempool.State; blk : B.Blk; units : Nat; hooked : Bool };

    // What a block takes of a step's budget: BlockEngine.applyTx asks
    // `budget()` before each input and each output, the coinbase's outputs
    // included (its payout and the witness commitment), not its input.
    func unitsOf(b : B.Blk) : Nat {
      var u = 0;
      for (i in Nat.range(0, b.txs.size())) {
        let ?io = BlockEngine.parseIO(b.txs[i].full) else Runtime.trap("transaction " # i.toText() # " doesn't parse");
        u += io.outputs.size() + (if (i == 0) 0 else io.inputs.size());
      };
      u;
    };

    func ceilDiv(a : Nat, b : Nat) : Nat = (a + b - 1 : Nat) / b;

    func cell(n : Nat, each : ?Bool) : Cell {
      let (w, _) = world();
      let m = Mempool.new();
      let confirmed = chains.map<[W.Paid], [W.Paid]>(func c = c.sliceToArray(0, n)).flatten();
      let ?settleEachInput = each else {
        let blk = w.blockOf(confirmed, W.p2wpkh(5), true);
        return { w; m; blk; units = unitsOf(blk); hooked = false };
      };
      m.settleEachInput := settleEachInput;
      let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
        case (#ok b) b;
        case (#err e) Runtime.trap("base: " # e);
      };
      for (c in chains.values()) {
        let items = m.filter(base, d, c.map<W.Paid, Blob>(func p = p.0.full), true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = Array.tabulate<Bool>(col.checks.size(), func(_) = true);
        for (v in m.admit(base, base, d, items, col, verdicts, 0, func() = false).values()) switch (v.outcome) {
          case (#admitted) {};
          case o Runtime.trap("not admitted: " # debug_show o);
        };
      };
      // After the admissions: its txids in the chain, the block holds them.
      let blk = w.blockOf(confirmed, W.p2wpkh(5), true);
      w.onApply := func(a : BlockEngine.Apply) = m.applied(w.chain, w.raw, a, 0);
      { w; m; blk; units = unitsOf(blk); hooked = true };
    };

    let cells = ROWS.map<(Nat, Nat), [Cell]>(func((n, _)) = [cell(n, ?true), cell(n, ?false), cell(n, null)]);
    // Each row's ranking after its first mempool, for its second.
    let rankings = Array.repeat<Text>("", ROWS.size()).toVarArray();

    bench.runner(
      func(row, col) {
        let ?r = ROWS.findIndex(func(x : (Nat, Nat)) : Bool = rowName(x) == row) else Runtime.trap("row " # row);
        let ?c = COLS.findIndex(func(name : Text) : Bool = name == col) else Runtime.trap("col " # col);
        let (n, k) = ROWS[r];
        let x = cells[r][c];
        // The block's inputs and outputs in `k` steps: one push, then the
        // steps, as many as the budget makes.
        let perCall = ceilDiv(x.units, k);
        let start = Prim.performanceCounter(0);
        let calls = x.w.upload(x.blk, 1_000_000, perCall);
        let total = Prim.performanceCounter(0) - start;
        x.w.notHalted();
        if (calls != 1 + ceilDiv(x.units, perCall)) Runtime.trap(row # ": " # calls.toText() # " calls");
        Debug.print(row # ", " # col # ": " # calls.toText() # " calls, " # total.toText());
        if (not x.hooked) return;
        let st = x.m.status();
        if (st.count != CHAINS * (LINKS - n : Nat) or st.removed != CHAINS * n) Runtime.trap(debug_show (st.count, st.removed));
        if (x.m.dirty.size() + x.m.regroup.size() > 0) Runtime.trap("not settled");
        let ranking = debug_show (x.m.ranking.entries().toArray());
        if (rankings[r] == "") rankings[r] := ranking else if (rankings[r] != ranking) Runtime.trap(row # ": the rankings differ");
      }
    );
    bench;
  };
};
