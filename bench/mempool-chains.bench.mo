// What long chains of unconfirmed transactions cost the mempool
// (Mempool.mo), at the length Core's limit allowed until v31.0 (24 in the
// mempool, the 25th coming) and at its cluster limit (63, the 64th
// coming). Columns: the chain's length before. Rows:
//   - one transaction after the chain's last, and a fee bump of the last:
//     the filter, and admission alone;
//   - the whole chain in one batch: the filter, `inspect` (it has 200M
//     instructions), and admission alone;
//   - a fee bump where the first has 100 descendants, 36 of them versions
//     that lose: the lowest goes for it (the longer column only);
//   - the projected blocks (an update's `viewer`) of CHAINS chains, with
//     random fees, and with fees that fall by 10 sat a link;
//   - a block that confirms the first of each of CHAINS chains, and the
//     same block without a mempool: the difference is Mempool.mo's share,
//     mostly `settle`, every package of every chain again.
//
// The transactions are Taproot key-path spends with a 64-byte witness item
// that isn't a signature, as bench/mempool-settle.bench.mo's: every check
// is taken to pass.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-chains              # leave it out of the commit
//
// The work only, as bench/query.bench.mo: the world is small, so its
// memory is a few pages, while on mainnet each page touched is charged.

import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Bench "mo:bench";
import Sha256 "mo:sha2/Sha256";
import Script "mo:bitcoin-primitives/Script";

import Mempool "../src/block_explorer/Mempool";
import B "../test/support/Blocks";
import W "../test/support/World";

module {

  public func init() : Bench.Bench {
    let bench = Bench.Bench();
    bench.name("Long chains in the mempool");
    bench.description("Mempool.mo on chains at Core's old limit and at its cluster limit");

    let LENGTHS = [24, 63];
    let CHAINS = 20;
    let ROWS = [
      "filter, one tx after the last",
      "admission only, one tx after the last",
      "filter, a fee bump of the last",
      "admission only, a fee bump of the last",
      "filter, the chain in one batch",
      "inspect, the chain in one batch",
      "admission only, the chain in one batch",
      "filter, a fee bump, 100 descendants",
      "admission only, a fee bump, 100 descendants",
      "projected blocks, 20 chains, random fees",
      "projected blocks, 20 chains, falling fees",
      "a block confirming the first of 20 chains",
      "the same block, no mempool",
    ];
    bench.rows(ROWS);
    bench.cols(LENGTHS.map<Nat, Text>(func n = n.toText() # " before"));

    let d = Sha256.new(#sha256);
    let taproot = Script.witness(1, B.fill(32, 7));
    let AMOUNT = 1_000_000;
    type Out = (Blob, Nat, Nat);

    // A world with CHAINS + 1 coins of AMOUNT paid to `taproot`, every
    // world alike.
    func world() : (W.World, [Out]) {
      let w = W.World(12, 0);
      ignore w.fund(W.p2wpkh(1));
      let seed = w.take(0);
      let fan = w.pay([seed], Array.tabulate<B.Out>(CHAINS + 1, func(_) = (AMOUNT, taproot)), null, 0);
      ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 10, 10_000_000);
      w.notHalted();
      (w, w.takeWhere(func(c) = c.txid == fan.0.txid, CHAINS + 1).map<W.Coin, Out>(func c = (c.txid, c.vout, c.amount)));
    };
    let (w, coins) = world();
    let base = switch (Mempool.base(w.chain, w.raw, ?w.eng())) {
      case (#ok b) b;
      case (#err e) Runtime.trap("base: " # e);
    };

    func pay(from : Out, fee : Nat) : (B.Tx, Out) {
      let t = B.tx(d, [(from.0, from.1)], [(from.2 - fee : Nat, taproot)], ?64, 0);
      (t, (t.txid, 0, from.2 - fee : Nat));
    };
    // `n` links from `from`, the k-th paying `fee(k)`: the transactions,
    // the output the last one spends, and its own.
    func chainOf(from : Out, n : Nat, fee : Nat -> Nat) : ([B.Tx], Out, Out) {
      let out = List.empty<B.Tx>();
      var before = from;
      var last = from;
      for (k in Nat.range(0, n)) {
        before := last;
        let (t, o) = pay(last, fee(k));
        out.add(t);
        last := o;
      };
      (out.toArray(), before, last);
    };
    func raws(ts : [B.Tx]) : [Blob] = ts.map<B.Tx, Blob>(func t = t.full);

    type Prepared = { m : Mempool.State; items : [Mempool.Item]; col : Mempool.Collected; verdicts : [Bool] };
    func prepared(m : Mempool.State, batch : [Blob]) : Prepared {
      let items = m.filter(base, d, batch, true, func() = false);
      let col = Mempool.collect(items);
      { m; items; col; verdicts = Array.repeat<Bool>(true, col.checks.size()) };
    };
    func admit(p : Prepared) {
      for (v in p.m.admit(base, base, d, p.items, p.col, p.verdicts, 0, func() = false).values()) switch (v.outcome) {
        case (#admitted) {};
        case o Runtime.trap("not admitted: " # debug_show o);
      };
    };
    func holding(ts : [B.Tx]) : Mempool.State {
      let m = Mempool.new();
      admit(prepared(m, raws(ts)));
      m;
    };
    func filtered(m : Mempool.State, batch : [Blob]) {
      for (it in m.filter(base, d, batch, true, func() = false).values()) switch (it.outcome) {
        case (#ok _) {};
        case o Runtime.trap("rejected: " # debug_show o);
      };
    };

    var r = 12_345;
    func random(n : Nat) : Nat {
      r := (r * 1_103_515_245 + 12_345) % 0x8000_0000;
      (r / 0x1_0000) % n;
    };

    let cells = LENGTHS.map<Nat, { filterOne : Mempool.State; one : Prepared; oneRaw : [Blob]; bump : Prepared; bumpRaw : [Blob]; whole : [Blob]; wholeP : Prepared; full : ?(Mempool.State, [Blob], Prepared); view : Mempool.State; falling : Mempool.State; chains : [[B.Tx]] }>(
      func n {
        let (ts, before, last) = chainOf(coins[0], n, func(_) = 300);
        let (after, _) = pay(last, 300);
        let (bump, _) = pay(before, 600);
        let many = Array.tabulate<[B.Tx]>(CHAINS, func c = chainOf(coins[c + 1], n, func(_) = 100 + random(2_000)).0);
        let view = Mempool.new();
        for (c in many.values()) admit(prepared(view, raws(c)));
        let falling = Mempool.new();
        for (c in Nat.range(0, CHAINS)) admit(prepared(falling, raws(chainOf(coins[c + 1], n, func k = 1_000 - 10 * k : Nat).0)));
        // The first, 63 after it, and other versions of the last 12, three
        // of each, that lose.
        let full = if (n < 63) null else {
          func state() : (Mempool.State, Out) {
            let m = holding(ts.concat([after]));
            var from = coins[0];
            var k = 0;
            var at = from;
            for (t in ts.concat([after]).values()) {
              if (k >= 52 and k < 64) for (v in [100, 110, 120].values()) if (m.status().count < 101) admit(prepared(m, [pay(from, v + k).0.full]));
              at := from;
              from := (t.txid, 0, from.2 - 300 : Nat);
              k += 1;
            };
            if (m.status().count != 100) Runtime.trap("the full family: " # m.status().count.toText());
            admit(prepared(m, [pay(at, 400).0.full]));
            (m, at);
          };
          let (m, at) = state();
          let raw = [pay(at, 700).0.full];
          ?(m, raw, prepared(state().0, raw));
        };
        {
          filterOne = holding(ts);
          one = prepared(holding(ts), [after.full]);
          oneRaw = [after.full];
          bump = prepared(holding(ts), [bump.full]);
          bumpRaw = [bump.full];
          whole = raws(ts);
          wholeP = prepared(Mempool.new(), raws(ts));
          full;
          view;
          falling;
          chains = many;
        };
      }
    );

    // The blocks: each cell a world of its own.
    func block(chains : [[B.Tx]], hooked : Bool) : (W.World, Mempool.State, B.Blk) {
      let (w1, cs) = world();
      let m = Mempool.new();
      let b1 = switch (Mempool.base(w1.chain, w1.raw, ?w1.eng())) { case (#ok b) b; case (#err e) Runtime.trap(e) };
      if (hooked) for (c in chains.values()) {
        let items = m.filter(b1, d, raws(c), true, func() = false);
        let col = Mempool.collect(items);
        ignore m.admit(b1, b1, d, items, col, Array.repeat<Bool>(true, col.checks.size()), 0, func() = false);
      };
      let first = Array.tabulate<W.Paid>(chains.size(), func c {
        let t = chains[c][0];
        let out = switch (m.get(t.txid)) { case (?e) e.outputs[0].value.toNat(); case null firstOut(t.txid) };
        (t, [(out, taproot)], cs[c + 1].2 - out : Nat);
      });
      let blk = w1.blockOf(first, W.p2wpkh(5), true);
      if hooked w1.onApply := func(a) = m.applied(w1.chain, w1.raw, a, 0);
      (w1, m, blk);
    };
    func firstOut(txid : Blob) : Nat {
      for (c in cells.values()) switch (c.view.get(txid)) { case (?e) return e.outputs[0].value.toNat(); case null {} };
      Runtime.trap("not in the view");
    };
    let blocks = cells.map(func c = (block(c.chains, true), block(c.chains, false)));

    bench.runner(
      func(row, col) {
        let ?k = LENGTHS.findIndex(func(n : Nat) : Bool = n.toText() # " before" == col) else Runtime.trap(col);
        let n = LENGTHS[k];
        let c = cells[k];
        if (row == ROWS[0]) return filtered(c.filterOne, c.oneRaw);
        if (row == ROWS[1]) return admit(c.one);
        if (row == ROWS[2]) return filtered(c.filterOne, c.bumpRaw);
        if (row == ROWS[3]) return admit(c.bump);
        if (row == ROWS[4]) return filtered(Mempool.new(), c.whole);
        if (row == ROWS[5]) {
          if (not Mempool.new().inspect(base, d, c.whole)) Runtime.trap("inspect");
          return;
        };
        if (row == ROWS[6]) return admit(c.wholeP);
        if (row == ROWS[7]) return switch (c.full) { case (?(m, raw, _)) filtered(m, raw); case null {} };
        if (row == ROWS[8]) return switch (c.full) {
          case (?(_, _, p)) {
            admit(p);
            if (p.m.status().evicted == 0) Runtime.trap("none evicted");
          };
          case null {};
        };
        if (row == ROWS[9] or row == ROWS[10]) {
          if (Mempool.viewer(if (row == ROWS[9]) c.view else c.falling, w.chain, w.raw, func() = false).projection().blocks.size() == 0) Runtime.trap("no block");
          return;
        };
        let (w1, m, blk) = if (row == ROWS[11]) blocks[k].0 else blocks[k].1;
        ignore w1.upload(blk, 10, 10_000_000);
        w1.notHalted();
        if (row == ROWS[11] and m.status().count != CHAINS * (n - 1 : Nat)) Runtime.trap("left: " # m.status().count.toText());
      }
    );
    bench;
  };
};
