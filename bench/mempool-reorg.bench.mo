// What a reorg costs the mempool's notes of what its undone block had
// confirmed (step 2d.2, Mempool.mo's `Undone`): a block of TXS
// transactions of INPUTS inputs each, two outputs, never in the mempool.
// Rows:
//   - the block undone, its transactions noted;
//   - the new branch's block, after the undo, holding the same
//     transactions: each note found by its inputs, and dropped at the
//     block's end;
//   - the new branch's block double-spending each of them: logged at the
//     block's end.
// Columns: the mempool without the notes (the undo's #unspend isn't told
// to it, as before 2d.2), and with them. So a row's difference is their
// cost.
//
//   mops toolchain use pocket-ic 15.0.0   # not pinned, so CI doesn't fetch it;
//   mops bench mempool-reorg               # leave it out of the commit
//
// The work only, as bench/mempool-settle.bench.mo: the world is small.

import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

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
    bench.name("A reorg's notes of what was confirmed");
    bench.description("A block undone, then one of the new branch, with and without step 2d.2's notes");

    let TXS = 250;
    let INPUTS = 2;
    let AMOUNT = 100_000;
    let ROWS = ["undone", "held again", "double-spent"];
    let COLS = ["no notes", "notes"];
    bench.rows(ROWS);
    bench.cols(COLS);

    let d = Sha256.new(#sha256);
    let taproot = Script.witness(1, B.fill(32, 7));
    let other = Script.witness(1, B.fill(32, 9));

    // A world whose block of the transactions is applied, and the new
    // branch's, longer, is known: marked to be undone, and undone already
    // but in the first row.
    type Cell = { w : W.World; m : Mempool.State; next : B.Blk; notes : Bool };
    func cell(row : Nat, notes : Bool) : Cell {
      let w = W.World(12, 0);
      ignore w.fund(W.p2wpkh(1));
      let seed = w.take(0);
      let fan = w.pay([seed], Array.repeat<B.Out>((AMOUNT, taproot), TXS * INPUTS), null, 0);
      ignore w.upload(w.blockOf([fan], W.p2wpkh(3), false), 1_000_000, 10_000_000);
      w.notHalted();
      let coins = w.takeWhere(func(c) = c.txid == fan.0.txid, TXS * INPUTS);
      func spends(script : Blob) : [W.Paid] = Array.tabulate<W.Paid>(
        TXS,
        func i {
          let outs = [(AMOUNT, script), ((INPUTS - 1) * AMOUNT - 1_000 : Nat, script)];
          (B.tx(d, coins.sliceToArray(i * INPUTS, (i + 1) * INPUTS).map<W.Coin, B.In>(func c = (c.txid, c.vout)), outs, ?64, 0), outs, 1_000);
        },
      );
      let m = Mempool.new();
      w.onApply := func(a : BlockEngine.Apply) = switch a {
        case (#unspend _) if notes m.applied(w.chain, w.raw, a, 0);
        case _ m.applied(w.chain, w.raw, a, 0);
      };
      let mark = w.mark();
      ignore w.upload(w.blockOf(spends(taproot), W.p2wpkh(4), true), 1_000_000, 10_000_000);
      w.notHalted();
      w.back(mark);
      let next = w.blockOf(spends(if (row == 2) other else taproot), W.p2wpkh(5), true);
      ignore w.blockOf([], W.p2wpkh(6), false);
      if (row > 0) ignore B.drain(d, w.raw, w.chain, w.eng(), 10_000_000);
      { w; m; next; notes };
    };
    let cells = Array.tabulate<[Cell]>(3, func r = [cell(r, false), cell(r, true)]);

    bench.runner(
      func(row, col) {
        let ?r = ROWS.indexOf(row) else Runtime.trap("row " # row);
        let ?c = COLS.indexOf(col) else Runtime.trap("col " # col);
        let x = cells[r][c];
        if (r == 0) ignore B.drain(d, x.w.raw, x.w.chain, x.w.eng(), 10_000_000) else ignore x.w.upload(x.next, 1_000_000, 10_000_000);
        x.w.notHalted();
        let st = x.m.status();
        let got = (x.m.undone.size, x.m.undoneSpends.size, st.double_spends_reorged);
        let want = if (not x.notes or r == 1) (0, 0, 0) else (TXS, TXS * INPUTS, if (r == 2) TXS else 0);
        if (got != want or st.returning != (if (r == 1) 0 else TXS)) Runtime.trap(debug_show (got, want, st.returning));
      }
    );
    bench;
  };
};
