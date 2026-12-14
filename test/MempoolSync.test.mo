// @testmode wasi
// Tests for the mempool (Mempool.mo) on synthetic worlds
// (support/World) whose coins are P2WPKH outputs of one key, spent by
// transactions signed for real (support/Sign), so that the checks the
// interpreter collects pass or fail as a verifier would say (Check.verify,
// the Motoko verification, stands in for the verifier canister):
//   - the sync: a transaction in a block whose txids are complete is
//     confirmed and leaves the routes' view; applied by the raw upload it
//     is removed, its child stays; a block spending an outpoint of a
//     mempool transaction drops it with its descendants..
//
// The mempool's tests are five files (Mempool, MempoolSync, MempoolConflicts,
// MempoolView, MempoolSettle.test.mo) sharing support/MempoolHarness, so that no one
// wasmtime process holds them all: see the harness for why.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Check "mo:bitcoin-primitives/Check";
import BlockEngine "../src/block_explorer/BlockEngine";
import RawBlocks "../src/block_explorer/RawBlocks";
import Mempool "../src/block_explorer/Mempool";
import Query "../src/block_explorer/Query";
import B "support/Blocks";
import Sign "support/Sign";
import W "support/World";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  base;
  upload;
  expectOutcomes;
  has;
  inspect;
  hex;
  occurrences;
  route;
  reads;
  bodyOf;
} = H.Harness();

// --- The sync -------------------------------------------------------------

suite(
  "the sync",
  func() {
    test(
      "confirmed with the block's txids, removed when applied; the child stays",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(40), true);
        // Its txids are complete: confirmed, out of the routes' view.
        switch (s.pool.witnessOf(s.w.chain, s.w.raw, a.txid)) {
          case (?#confirmed c) assert c.height == blk.height;
          case _ assert false;
        };
        assert s.pool.witnessOf(s.w.chain, s.w.raw, b.txid) == ? #pending;
        assert s.pool.pool(s.w.chain, s.w.raw, ?s.w.eng(), s.clock.ns, func() = false).raw(a.txid) == null;
        // Applied: removed; its outputs are the set's, the child's input.
        ignore s.w.upload(blk, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and has(s, b.txid);
        let st = s.pool.status();
        assert st.count == 1 and st.removed == 1 and st.dropped == 0 and st.bytes == b.full.size();
        assert s.pool.spender(s.w.chain, s.coins[0].txid, s.coins[0].vout) == null;
        // The child keeps its prevout as it was admitted: A's output, in
        // the set now.
        switch (s.pool.get(b.txid)) {
          case (?e) assert e.spent == [{ value = (AMOUNT - 1_000 : Nat).toNat64(); script = SCRIPT }];
          case null assert false;
        };
      },
    );
    test(
      "a block spending a mempool transaction's outpoint drops it with its descendants",
      func() {
        let s = setup(3);
        let c = pay([inOf(s.coins[0]), inOf(s.coins[2])], 1_000);
        let d = pay([out0(c, 2 * AMOUNT - 1_000)], 1_000);
        let e = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [c.full, d.full, e.full]), ["admitted", "admitted", "admitted"]);
        let c2 = pay([inOf(s.coins[0])], 5_000);
        ignore s.w.upload(s.w.blockOf([(c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000)], W.p2wpkh(41), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, c.txid) and not has(s, d.txid) and has(s, e.txid);
        let st = s.pool.status();
        assert st.count == 1 and st.dropped == 2 and st.removed == 0 and st.bytes == e.full.size();
        // The block applied whole: C's other coin is free again, and C2's
        // output is spendable.
        assert s.pool.spender(s.w.chain, s.coins[2].txid, s.coins[2].vout) == null;
        expectOutcomes(upload(s, [pay([inOf(s.coins[2])], 2_000).full, pay([out0(c2, AMOUNT - 5_000)], 1_000).full]), ["admitted", "admitted"]);
      },
    );
    test(
      "a block undone in progress puts back what its spends removed and dropped",
      func() {
        let s = setup(5);
        // A is mined as it is, C's first outpoint by C2; D is C's child.
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1]), inOf(s.coins[3])], 1_000);
        let d = pay([out0(c, 2 * AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, c.full, d.full]), ["admitted", "admitted", "admitted"]);
        let st0 = s.pool.status();
        let sum0 = s.pool.summary(0);
        let byRate0 = s.pool.page(s.w.chain, #fee_rate, true, 0, 10);
        let byTime0 = s.pool.page(s.w.chain, #first_seen, false, 0, 10);
        let parent = (s.w.tip, s.w.height);
        let c2 = pay([inOf(s.coins[1])], 5_000);
        // One more transaction, to pause in.
        let fan = pay([inOf(s.coins[2])], 1_000);
        let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(42), true);
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
        // Stored; then the coinbase (2 outputs), A and C2 applied, and the
        // last transaction's input: paused before its output.
        ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
        assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(7)) == null;
        switch (BlockEngine.status(s.w.eng()).in_progress) {
          case (?p) assert p.applied == 3;
          case null Runtime.trap("nothing in progress");
        };
        assert not has(s, a.txid) and not has(s, c.txid) and not has(s, d.txid);
        // Out of the summary and the pages too.
        let sum1 = s.pool.summary(0);
        assert sum1.count == 0 and sum1.vsize == 0 and sum1.oldest == null;
        assert sum1.bands.all(func(b : Mempool.Band) : Bool = b.count == 0 and b.vsize == 0);
        assert s.pool.page(s.w.chain, #vsize, true, 0, 10).rows.size() == 0;
        // C's other outpoint stays reserved for it while the block is in
        // progress: not the mempool's spender of it (an upload spending it
        // is its conflict, kept: "conflicts kept").
        assert s.pool.spender(s.w.chain, s.coins[3].txid, s.coins[3].vout) == null;
        // An output of the block in progress (C2's) isn't spendable yet.
        expectOutcomes(upload(s, [pay([out0(c2, AMOUNT - 5_000)], 1_000).full]), ["bad-txns-inputs-missingorspent"]);
        // What the block removed and dropped still counts against the cap.
        let cap = s.pool.cap;
        s.pool.cap := st0.bytes;
        expectOutcomes(upload(s, [pay([inOf(s.coins[4])], 1_000).full]), ["mempool full"]);
        s.pool.cap := cap;
        // Displaced by two headers on its parent: undone, and the three are back.
        var prev = parent.0;
        for (i in Nat.range(0, 2)) {
          let h = B.mkBlock(SHA, prev, parent.1 + 1 + i, [(1 + i, W.p2wpkh(900 + i))], [], false);
          B.addHeader(SHA, s.w.chain, h);
          s.w.raw.syncSet(s.w.chain, ?s.w.eng());
          prev := h.hash;
        };
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        assert BlockEngine.status(s.w.eng()).in_progress == null;
        assert has(s, a.txid) and has(s, c.txid) and has(s, d.txid);
        let st = s.pool.status();
        assert st.count == 3 and st.bytes == st0.bytes and st.fees == st0.fees and st.removed == 0 and st.dropped == 0;
        // The summary and the pages as before, each in its place again: an
        // entry put back keeps its admission's number.
        assert s.pool.summary(0) == sum0;
        assert s.pool.page(s.w.chain, #fee_rate, true, 0, 10) == byRate0;
        assert s.pool.page(s.w.chain, #first_seen, false, 0, 10) == byTime0;
        assert s.pool.spender(s.w.chain, c.txid, 0) == ?(d.txid, 0);
        assert s.pool.spender(s.w.chain, s.coins[3].txid, s.coins[3].vout) == ?(c.txid, 1);
        switch (s.pool.family(c.txid)) {
          case (?f) assert f.children == [d.txid] and f.descendants == 1;
          case null assert false;
        };
      },
    );
    test(
      "a block in progress keeps room in a family for the parent it mined",
      func() {
        for (finish in [false, true].values()) {
          let s = setup(2);
          let chain = List.empty<B.Tx>();
          var prev = inOf(s.coins[0]);
          for (i in Nat.range(0, 25)) {
            let t = pay([prev], 1_000);
            chain.add(t);
            prev := out0(t, prev.2 - 1_000);
          };
          let a = chain.at(0);
          for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
          let parent = (s.w.tip, s.w.height);
          // A block mines A, and one more transaction to pause in.
          let fan = pay([inOf(s.coins[1])], 1_000);
          let blk = s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (fan, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(if finish 71 else 70), true);
          B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
          ignore B.get(B.pushStep(SHA, s.w.raw, s.w.chain, s.w.eng(), blk.hash, 0, blk.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(0)));
          assert s.w.raw.step(s.w.chain, SHA, s.w.eng(), B.steps(5)) == null;
          switch (BlockEngine.status(s.w.eng()).in_progress) {
            case (?p) assert p.applied == 2;
            case null Runtime.trap("nothing in progress");
          };
          assert not has(s, a.txid);
          // Y, a child of the last descendant, would have 25 ancestors with
          // A, which an undo puts back.
          let y = pay([prev], 1_000);
          expectOutcomes(upload(s, [y.full]), ["too many unconfirmed ancestors"]);
          if (finish) {
            // Applied whole: A is confirmed, and Y has 24.
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            expectOutcomes(upload(s, [y.full]), ["admitted"]);
          } else {
            // Undone: A is back, with its 24 descendants.
            var h = parent.0;
            for (i in Nat.range(0, 2)) {
              let hd = B.mkBlock(SHA, h, parent.1 + 1 + i, [(1 + i, W.p2wpkh(910 + i))], [], false);
              B.addHeader(SHA, s.w.chain, hd);
              s.w.raw.syncSet(s.w.chain, ?s.w.eng());
              h := hd.hash;
            };
            ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
            assert BlockEngine.status(s.w.eng()).in_progress == null;
            assert has(s, a.txid) and s.pool.status().count == 25;
            switch (s.pool.family(a.txid)) {
              case (?f) assert f.descendants == 24;
              case null assert false;
            };
          };
        };
      },
    );
    test(
      "a known transaction gone while the batch waited is rejected",
      func() {
        let s = setup(3);
        let a = pay([inOf(s.coins[0])], 1_000);
        let c = pay([inOf(s.coins[1])], 1_000);
        expectOutcomes(upload(s, [a.full, c.full]), ["admitted", "admitted"]);
        let b = pay([inOf(s.coins[2])], 1_000);
        let before = base(s.w);
        let items = s.pool.filter(before, SHA, [a.full, c.full, b.full], true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        // While the verifier answers, a block mines A, and C2, which spends
        // C's input.
        let c2 = pay([inOf(s.coins[1])], 5_000);
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000), (c2, [(AMOUNT - 5_000 : Nat, SCRIPT)], 5_000)], W.p2wpkh(72), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and not has(s, c.txid);
        expectOutcomes(s.pool.admit(before, base(s.w), SHA, items, col, verdicts, 0, func() = false), ["txn-already-known: in a block", "bad-txns-inputs-missingorspent", "admitted"]);
      },
    );
    test(
      "a parent back after an undo has its child again",
      func() {
        let s = setup(2);
        let a = pay([inOf(s.coins[0])], 1_000);
        let b = pay([out0(a, AMOUNT - 1_000)], 1_000);
        expectOutcomes(upload(s, [a.full, b.full]), ["admitted", "admitted"]);
        let m = s.w.mark();
        let parent = (s.w.tip, s.w.height);
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(43), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and has(s, b.txid);
        // A longer branch without A: the block is undone, A's outputs leave
        // the set, and A comes back through an upload.
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(44), false);
        let e2 = s.w.blockOf([], W.p2wpkh(45), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        assert s.w.raw.newest == ?(e2.hash, parent.1 + 2);
        // The typed query: B waits, its prevout as it was admitted (2d
        // keeps it with the entry), its fee known.
        let waiting = Query.tx(reads(s, Query.REPLY_BYTES), b.txid);
        assert waiting.prevouts_missing == null and waiting.fee == ?1_000;
        // Its package is its own (2e): A is in no block, nor in the mempool.
        assert (do ? { waiting.mempool!.view!.package_fee }) == ?1_000;
        assert bodyOf(waiting).inputs[0].prevout == ?{ value = (AMOUNT - 1_000 : Nat).toNat64(); script = SCRIPT };
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        let back = Query.tx(reads(s, Query.REPLY_BYTES), b.txid);
        assert back.prevouts_missing == null and bodyOf(back).inputs[0].prevout != null;
        // A back: B's package has it again.
        assert (do ? { back.mempool!.view!.package_fee }) == ?2_000;
        switch (s.pool.family(a.txid)) {
          case (?f) assert f.children == [b.txid] and f.descendants == 1;
          case null assert false;
        };
        // Admitted twice, listed once.
        let (_, recent) = route(s, "/api/mempool/recent");
        assert occurrences(recent, hex(a.txid)) == 1 and occurrences(recent, hex(b.txid)) == 1;
        // A block spending A's input another way drops A and B with it.
        let a2 = pay([inOf(s.coins[0])], 7_000);
        ignore s.w.upload(s.w.blockOf([(a2, [(AMOUNT - 7_000 : Nat, SCRIPT)], 7_000)], W.p2wpkh(46), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, a.txid) and not has(s, b.txid);
        assert s.pool.status().count == 0 and s.pool.status().bytes == 0;
      },
    );
    test(
      "a parent back after an undo, at the limits: a chain of 25 again",
      func() {
        let s = setup(1);
        let chain = List.empty<B.Tx>();
        var prev = inOf(s.coins[0]);
        for (i in Nat.range(0, 25)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let a = chain.at(0);
        for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(53), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(54), false);
        let e2 = s.w.blockOf([], W.p2wpkh(55), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // The filter, as the precheck: with A back first in the batch, a
        // child of the last descendant would have 25 ancestors.
        let y = pay([prev], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [a.full, y.full], true, func() = false);
        assert (switch (items[0].outcome, items[1].outcome) { case (#ok _, #rejected r) r.contains(#text "too many unconfirmed ancestors"); case _ false });
        // And with Y first: A would have Y as its 25th descendant.
        let items2 = s.pool.filter(base(s.w), SHA, [y.full, a.full], true, func() = false);
        assert (switch (items2[0].outcome, items2[1].outcome) { case (#ok _, #rejected r) r.contains(#text "too many descendants"); case _ false });
        // A back: 24 descendants, the last with 24 ancestors.
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        switch (s.pool.family(a.txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "parents back after an undo whose descendants overlap: counted once",
      func() {
        let s = setup(1);
        // P pays two outputs; A spends one; C spends A's and P's other;
        // 12 more after C. P's family is 15.
        let half = AMOUNT / 2;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let a = pay([(p.txid, 0, half)], 1_000);
        let c = pay([(a.txid, 0, half - 1_000 : Nat), (p.txid, 1, half - 1_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(c, 2 * half - 3_000 : Nat);
        for (i in Nat.range(0, 12)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [p.full, a.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines P and A; undone, they come back together.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(56), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and not has(s, a.txid) and has(s, c.txid);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(57), false);
        let e2 = s.w.blockOf([], W.p2wpkh(58), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // C and its 12 are P's and A's descendants both: P's family is
        // 15 again, not 28.
        expectOutcomes(upload(s, [p.full, a.full]), ["admitted", "admitted"]);
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.descendants == 14;
          case null assert false;
        };
        // And one at a time, through the store's counts.
        let m2 = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(59), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m2);
        let f1 = s.w.blockOf([], W.p2wpkh(60), false);
        let f2 = s.w.blockOf([], W.p2wpkh(61), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(f1, 10, 10_000_000);
        ignore s.w.upload(f2, 10, 10_000_000);
        s.w.notHalted();
        expectOutcomes(upload(s, [p.full]), ["admitted"]);
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        assert s.pool.status().count == 15;
      },
    );
    test(
      "a batch of parents back after an undo, sharing descendants through each other",
      func() {
        let s = setup(1);
        // P pays two outputs; X spends one, A the other; C spends X's and
        // A's; 12 more after C. P's family is 16.
        let half = AMOUNT / 2;
        let p = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let x = pay([(p.txid, 0, half)], 1_000);
        let a = pay([(p.txid, 1, half - 1_000 : Nat)], 1_000);
        let c = pay([(x.txid, 0, half - 1_000 : Nat), (a.txid, 0, half - 2_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(c, 2 * half - 4_000 : Nat);
        for (i in Nat.range(0, 12)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [p.full, x.full, a.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines P, X and A; undone, they come back in one batch.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(p, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (x, [(half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(62), true), 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, p.txid) and not has(s, x.txid) and not has(s, a.txid) and has(s, c.txid);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(63), false);
        let e2 = s.w.blockOf([], W.p2wpkh(64), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // C and its 12 reach P through X and through A: counted once.
        expectOutcomes(upload(s, [p.full, x.full, a.full]), ["admitted", "admitted", "admitted"]);
        switch (s.pool.family(p.txid)) {
          case (?f) assert f.descendants == 15;
          case null assert false;
        };
      },
    );
    test(
      "a parent back after an undo in a batch under the global cap: its descendants rank with it",
      func() {
        let s = setup(5);
        // Q and its child D; a block mines Q, undone: D stays, Q is out.
        let q = pay([inOf(s.coins[0])], 20_000);
        let d = pay([out0(q, AMOUNT - 20_000)], 100);
        expectOutcomes(upload(s, [q.full, d.full]), ["admitted", "admitted"]);
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(q, [(AMOUNT - 20_000 : Nat, SCRIPT)], 20_000)], W.p2wpkh(81), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(82), false);
        let e2 = s.w.blockOf([], W.p2wpkh(83), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        assert not has(s, q.txid) and has(s, d.txid);
        // S spends X; V outranks U, which doesn't count; R counts.
        let x = inOf(s.coins[1]);
        let z = inOf(s.coins[2]);
        let sx = pay([x], 1_000);
        let v = pay([z], 3_000);
        let r = pay([inOf(s.coins[4])], 300);
        expectOutcomes(upload(s, [sx.full, v.full, r.full]), ["admitted", "admitted", "admitted"]);
        let u = pay([z, inOf(s.coins[3])], 400);
        expectOutcomes(upload(s, [u.full]), ["admitted"]);
        // P spends D and X: below S until Q is back, above it after. C1,
        // its child, doesn't count, and U goes for it; once Q passes, C2,
        // C1's child, counts, and R goes for it.
        let p = pay([out0(d, AMOUNT - 20_100), x], 500);
        let pOut = 2 * AMOUNT - 20_600 : Nat;
        let c1 = pay([out0(p, pOut)], 20_000);
        let c2 = pay([out0(c1, pOut - 20_000 : Nat)], 20_000);
        s.pool.cap := s.pool.status().bytes + p.full.size() + c1.full.size() + q.full.size() + 2 - u.full.size();
        let batch = [p.full, c1.full, q.full, c2.full];
        assert inspect(s, batch);
        expectOutcomes(upload(s, batch), ["admitted", "admitted", "admitted", "admitted"]);
        assert has(s, c2.txid) and not has(s, u.txid);
      },
    );
    test(
      "a parent back after an undo has the batch's earlier descendants",
      func() {
        let s = setup(1);
        // R pays two outputs; 23 in a chain after its first.
        let half = AMOUNT / 2;
        let r = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let chain = List.empty<B.Tx>();
        var prev = (r.txid, 0, half);
        for (i in Nat.range(0, 23)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        for (v in upload(s, [r.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full))).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(r, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(73), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(74), false);
        let e2 = s.w.blockOf([], W.p2wpkh(75), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // Y extends the chain, R comes back, X spends R's other output:
        // R's 23, Y and X are 25 descendants, one too many.
        let y = pay([prev], 1_000);
        let x = pay([(r.txid, 1, half - 1_000 : Nat)], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [y.full, r.full, x.full], true, func() = false);
        assert (switch (items[0].outcome, items[1].outcome, items[2].outcome) { case (#ok _, #ok _, #rejected t) t.contains(#text "too many descendants of an ancestor"); case _ false });
        expectOutcomes(upload(s, [y.full, r.full, x.full]), ["admitted", "admitted", "too many descendants of an ancestor"]);
      },
    );
    test(
      "parents back after an undo, after a batch descendant: counted once",
      func() {
        let s = setup(1);
        // R pays D0 and A; D1 spends D0's and A's outputs; D2 to D21 after
        // it. R's family is 24.
        let half = AMOUNT / 2;
        let r = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
        let d0 = pay([(r.txid, 0, half)], 1_000);
        let a = pay([(r.txid, 1, half - 1_000 : Nat)], 1_000);
        let d1 = pay([out0(d0, half - 1_000 : Nat), out0(a, half - 2_000 : Nat)], 1_000);
        let chain = List.empty<B.Tx>();
        var prev = out0(d1, 2 * half - 4_000 : Nat);
        for (i in Nat.range(0, 20)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let all = [r.full, d0.full, a.full, d1.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
        for (v in upload(s, all).values()) assert v.outcome == #admitted;
        // A block mines R and A; undone, they come back after Y, which
        // extends D21.
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(r, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000), (a, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(76), true), 10, 10_000_000);
        s.w.notHalted();
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(77), false);
        let e2 = s.w.blockOf([], W.p2wpkh(78), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // R's family with Y and A is 25: Y, R's through R's return, isn't
        // counted again for A.
        let y = pay([prev], 1_000);
        let items = s.pool.filter(base(s.w), SHA, [y.full, r.full, a.full], true, func() = false);
        for (it in items.values()) assert (switch (it.outcome) { case (#ok _) true; case _ false });
        expectOutcomes(upload(s, [y.full, r.full, a.full]), ["admitted", "admitted", "admitted"]);
        switch (s.pool.family(r.txid)) {
          case (?f) assert f.descendants == 24;
          case null assert false;
        };
      },
    );
    test(
      "a parent back after two undos reaches the mempool through the batch",
      func() {
        for (n in [21, 20].values()) {
          let s = setup(1);
          // A pays P and X; P, R, C and n after C in a chain.
          let half = AMOUNT / 2;
          let a = Sign.spendP2wpkh(SHA, KEY, [inOf(s.coins[0])], [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)]);
          let p = pay([(a.txid, 0, half)], 1_000);
          let r = pay([out0(p, half - 1_000 : Nat)], 1_000);
          let c = pay([out0(r, half - 2_000 : Nat)], 1_000);
          let chain = List.empty<B.Tx>();
          var prev = out0(c, half - 3_000 : Nat);
          for (i in Nat.range(0, n)) {
            let t = pay([prev], 1_000);
            chain.add(t);
            prev := out0(t, prev.2 - 1_000);
          };
          let all = [a.full, p.full, r.full, c.full].concat(chain.toArray().map<B.Tx, Blob>(func t = t.full));
          for (v in upload(s, all).values()) assert v.outcome == #admitted;
          // A block mines A, the next P and R.
          let m1 = s.w.mark();
          ignore s.w.upload(s.w.blockOf([(a, [(half, SCRIPT), (half - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(79), true), 10, 10_000_000);
          s.w.notHalted();
          let m2 = s.w.mark();
          ignore s.w.upload(s.w.blockOf([(p, [(half - 1_000 : Nat, SCRIPT)], 1_000), (r, [(half - 2_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(80), true), 10, 10_000_000);
          s.w.notHalted();
          // The second undone: P comes back, R doesn't.
          s.w.back(m2);
          let e1 = s.w.blockOf([], W.p2wpkh(81), false);
          let e2 = s.w.blockOf([], W.p2wpkh(82), false);
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          ignore s.w.upload(e1, 10, 10_000_000);
          ignore s.w.upload(e2, 10, 10_000_000);
          s.w.notHalted();
          expectOutcomes(upload(s, [p.full]), ["admitted"]);
          // The first undone too: P waits for A.
          s.w.back(m1);
          let fs = Array.tabulate<B.Blk>(4, func i = s.w.blockOf([], W.p2wpkh(83 + i), false));
          ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
          for (f in fs.values()) ignore s.w.upload(f, 10, 10_000_000);
          s.w.notHalted();
          assert has(s, p.txid) and has(s, c.txid) and not has(s, a.txid) and not has(s, r.txid);
          // [R, A, X]: A reaches C and its n through R, in the batch. With
          // X, A's family is n + 5.
          let x = pay([(a.txid, 1, half - 1_000 : Nat)], 1_000);
          let items = s.pool.filter(base(s.w), SHA, [r.full, a.full, x.full], true, func() = false);
          let expected = if (n == 21) ["admitted", "admitted", "too many descendants of an ancestor"] else ["admitted", "admitted", "admitted"];
          assert (switch (items[0].outcome, items[1].outcome, items[2].outcome) { case (#ok _, #ok _, #rejected t) n == 21 and t.contains(#text "too many descendants of an ancestor"); case (#ok _, #ok _, #ok _) n == 20; case _ false });
          expectOutcomes(upload(s, [r.full, a.full, x.full]), expected);
        };
      },
    );
    test(
      "a parent back after an undo, over the descendant limit",
      func() {
        let s = setup(1);
        // A and 24 descendants: the limit.
        let chain = List.empty<B.Tx>();
        var prev = inOf(s.coins[0]);
        for (i in Nat.range(0, 25)) {
          let t = pay([prev], 1_000);
          chain.add(t);
          prev := out0(t, prev.2 - 1_000);
        };
        let a = chain.at(0);
        for (v in upload(s, chain.toArray().map<B.Tx, Blob>(func t = t.full)).values()) assert v.outcome == #admitted;
        let m = s.w.mark();
        ignore s.w.upload(s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(50), true), 10, 10_000_000);
        s.w.notHalted();
        // Without A, the chain has room for one more.
        expectOutcomes(upload(s, [pay([prev], 1_000).full]), ["admitted"]);
        s.w.back(m);
        let e1 = s.w.blockOf([], W.p2wpkh(51), false);
        let e2 = s.w.blockOf([], W.p2wpkh(52), false);
        ignore B.drain(SHA, s.w.raw, s.w.chain, s.w.eng(), 1_000);
        ignore s.w.upload(e1, 10, 10_000_000);
        ignore s.w.upload(e2, 10, 10_000_000);
        s.w.notHalted();
        // A back would have 25 descendants.
        expectOutcomes(upload(s, [a.full]), ["too-long-mempool-chain: too many descendants"]);
        assert not has(s, a.txid) and s.pool.status().count == 25;
      },
    );
    test(
      "a block indexed while the verifier answers: rejected in the callback",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let before = base(s.w);
        let items = s.pool.filter(before, SHA, [a.full], true, func() = false);
        let col = Mempool.collect(items);
        let verdicts = col.checks.map<Check.Check, Bool>(Check.verify);
        // The txid upload indexes a block holding A; the set doesn't move.
        ignore s.w.blockOf([(a, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(47), true);
        expectOutcomes(s.pool.admit(before, base(s.w), SHA, items, col, verdicts, 0, func() = false), ["txn-already-known: in a block"]);
        assert not has(s, a.txid);
      },
    );
    test(
      "a block holding a mempool transaction with another witness",
      func() {
        let s = setup(1);
        let a = pay([inOf(s.coins[0])], 1_000);
        let a2 = Sign.spendP2wpkhNonce(SHA, KEY, [inOf(s.coins[0])], [(AMOUNT - 1_000 : Nat, SCRIPT)], 5);
        assert a2.txid == a.txid and a2.wtxid != a.wtxid;
        expectOutcomes(upload(s, [a.full]), ["admitted"]);
        let blk = s.w.blockOf([(a2, [(AMOUNT - 1_000 : Nat, SCRIPT)], 1_000)], W.p2wpkh(48), true);
        // Txids complete, wtxids not yet: confirmed, the witness unknown.
        switch (s.pool.info(s.w.chain, s.w.raw, a.txid, func() = false)) {
          case (?i) assert i.status == #confirmed { height = blk.height; same_witness = null } and i.wtxid == a.wtxid;
          case null assert false;
        };
        B.uploadWtxids(SHA, s.w.raw, s.w.chain, s.w.eng(), blk);
        switch (s.pool.info(s.w.chain, s.w.raw, a.txid, func() = false)) {
          case (?i) assert i.status == #confirmed { height = blk.height; same_witness = ?false };
          case null assert false;
        };
      },
    );
  },
);
