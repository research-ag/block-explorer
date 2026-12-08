// @testmode wasi
// The block engine's synthetic worst cases (step 1c.3 of
// docs/utxo-set-spec.md): 24K inputs, 111K outputs, 100 scripts of 10 KB
// (freed late since step 1e), and a block emptying 24K multisig addresses. Each transaction is over
// the limit of applying, ends its chunk, and is applied across
// continue_raw() calls; the set is then compared with the model.
//
// The budget here is a count of inputs and outputs per call; the
// instructions they take are measured on a replica (test/e2e).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";
import BuddyAlloc "mo:buddy-alloc";

import RawBlocks "../src/block_explorer/RawBlocks";
import UndoLog "../src/block_explorer/UndoLog";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import M "support/SetModel";
import W "support/World";

let D = Sha256.new(#sha256);

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);

// `n` bytes, distinct for each `i`, starting with OP_1 (so spendable).
func longScript(n : Nat, i : Nat) : Blob = B.join(["\51", B.le(i, 4), B.fill(n - 5 : Nat, i)]);

// A bare 1-of-1 multisig with a compressed key: 37 bytes, distinct by `i`.
func multisig(i : Nat) : Blob = B.join(["\51\21\02", B.le(i, 4), B.fill(28, i), "\51\ae"]);

// Upload `b` with `perCall` steps a call; the number of calls, and the
// engine not halted.
func upload(w : W.World, b : B.Blk, perCall : Nat) : Nat {
  let calls = w.upload(b, 10, perCall);
  w.notHalted();
  calls;
};

// The allocator's live blocks: one per long script, of a record or
// waiting for its late free.
func liveAllocs(w : W.World) : Nat {
  var n = 0;
  for (k in BuddyAlloc.stats(w.engine.set.alloc).liveBlocks.values()) n += k;
  n;
};

func expectCalls(calls : Nat, atLeast : Nat) {
  if (calls < atLeast) Runtime.trap(calls.toText() # " calls, expected at least " # atLeast.toText());
};

suite(
  "block engine: worst cases",
  func() {
    test(
      "24K inputs from one address",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let outs = Array.tabulate<B.Out>(24_001, func(i) = if (i < 24_000) (1_000, p2wpkh(7)) else (c.amount - 24_010_000 : Nat, p2wpkh(8)));
        let b2 = w.blockOf([w.pay([c], outs, null, 0)], p2wpkh(2), false);
        expectCalls(upload(w, b2, 4_000), 6);
        w.checkSet();

        let coins = w.takeWhere(func(x) = x.script == p2wpkh(7), 24_000);
        let t = w.pay(coins, [(23_990_000, p2wpkh(9))], null, 1);
        assert t.0.full.size() > 980_000 and t.0.full.size() <= 1_000_000;
        let b3 = w.blockOf([t], p2wpkh(2), false);
        expectCalls(upload(w, b3, 4_000), 6);
        w.expectFees(b3, func(_) = 10_000);
        assert w.engine.set.addressOf(D, p2wpkh(7)) == null;
        w.checkSet();
      },
    );

    test(
      "111K outputs to one script, then 20K spent from the middle of its list",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let outs = Array.tabulate<B.Out>(111_001, func(i) = if (i < 111_000) (1, "") else (c.amount - 121_000 : Nat, p2wpkh(8)));
        let t = w.pay([c], outs, null, 0);
        assert t.0.full.size() < RawBlocks.PIECE;
        let b2 = w.blockOf([t], p2wpkh(2), false);
        expectCalls(upload(w, b2, 10_000), 11);
        w.expectFees(b2, func(_) = 10_000);
        switch (w.engine.set.addressOf(D, "")) {
          case (?r) assert r.count == 111_000 and r.balance == 111_000;
          case null Runtime.trap("no record for the empty script");
        };
        w.checkSet();

        let coins = w.takeWhere(func(x) = x.script == "" and x.vout >= 40_000 and x.vout < 60_000, 20_000);
        let b3 = w.blockOf([w.pay(coins, [(10_000, p2wpkh(9))], null, 1)], p2wpkh(2), false);
        expectCalls(upload(w, b3, 10_000), 2);
        switch (w.engine.set.addressOf(D, "")) {
          case (?r) assert r.count == 91_000;
          case null Runtime.trap("no record for the empty script");
        };
        w.checkSet();
      },
    );

    test(
      "100 scripts of 10 KB, spent, freed once their block leaves the window, and their space reused",
      func() {
        let w = W.World(12, 0);
        w.window(1, UndoLog.RING_BYTES);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let outs = Array.tabulate<B.Out>(101, func(i) = if (i < 100) (1_000, longScript(10_000, i)) else (c.amount - 110_000 : Nat, p2wpkh(8)));
        let b2 = w.blockOf([w.pay([c], outs, null, 0)], p2wpkh(2), false);
        assert b2.txs[1].full.size() > 1_000_000;
        ignore upload(w, b2, 30);
        w.checkSet();
        let pages = w.engine.set.stats().allocPages;

        // Spent: the records go, but their scripts stay allocated while
        // block 3 is in the window (step 1e: an undo re-creates them).
        let coins = w.takeWhere(func(x) = x.script.size() == 10_000, 100);
        let b3 = w.blockOf([w.pay(coins, [(90_000, p2wpkh(9))], null, 1)], p2wpkh(2), false);
        ignore upload(w, b3, 30);
        for (i in Nat.range(0, 100)) assert w.engine.set.addressOf(D, longScript(10_000, i)) == null;
        w.checkSet();
        assert liveAllocs(w) == 100;
        // The next block drops block 3's log and frees them.
        ignore w.fund(p2wpkh(3));
        assert liveAllocs(w) == 0 and w.log.floor == 3 and UndoLog.pendingFrees(w.log) == 0;

        // 100 new ones take the freed space.
        let change = w.takeWhere(func(x) = x.script == p2wpkh(8), 1);
        let outs4 = Array.tabulate<B.Out>(100, func(i) = (1_000, longScript(10_000, 1_000 + i)));
        let b4 = w.blockOf([w.pay(change, outs4, null, 2)], p2wpkh(2), false);
        ignore upload(w, b4, 30);
        assert w.engine.set.stats().allocPages == pages;
        w.checkSet();
      },
    );

    test(
      "a block emptying 24K multisig addresses, and its undo",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        ignore w.fund(p2wpkh(1));
        let c1 = w.take(0);
        let c2 = w.take(0);
        let t1 = w.pay([c1], Array.tabulate<B.Out>(12_000, func(i) = (1_000, multisig(i))), null, 0);
        let t2 = w.pay([c2], Array.tabulate<B.Out>(12_000, func(i) = (1_000, multisig(12_000 + i))), null, 1);
        let b3 = w.blockOf([t1, t2], p2wpkh(2), false);
        expectCalls(upload(w, b3, 4_000), 6);
        let s = w.engine.set.stats();
        assert s.addressesOther >= 24_000;
        w.checkSet();

        let coins = w.takeWhere(func(x) = x.script.size() == 37, 24_000);
        assert coins.size() == 24_000;
        let before = w.dump();
        let parent = w.tip;
        let b4 = w.blockOf([w.pay(coins, [(24_000_000, p2wpkh(9))], null, 2)], p2wpkh(2), false);
        expectCalls(upload(w, b4, 4_000), 6);
        assert w.engine.set.stats().addressesOther == s.addressesOther - 24_000;
        for (i in Nat.range(0, 24_000)) if (i % 97 == 0) assert w.engine.set.addressOf(D, multisig(i)) == null;
        w.checkSet();
        assert liveAllocs(w) >= 24_000; // freed late

        // Undone (step 1e): two headers on block 3 displace it; 24K
        // Removed and Address deleted pairs, 4,000 a call.
        let x4 = B.mkBlock(D, parent, 4, [(1, p2wpkh(99))], [], false);
        B.addHeader(D, w.chain, x4);
        B.addHeader(D, w.chain, B.mkBlock(D, x4.hash, 5, [(1, p2wpkh(99))], [], false));
        expectCalls(B.drain(D, w.raw, w.chain, w.eng(), 4_000), 6);
        w.notHalted();
        M.expectSameDump(w.dump(), before);
        w.checkInvariants();
      },
    );
  },
);
