// @testmode wasi
// Tests for the block engine (step 1c.3 of docs/utxo-set-spec.md): blocks
// stored by the raw upload and applied to the UTXO set by the chain's
// steps, from a cursor across them, with the record's fee fields, the
// three checks, and inspect/update parity for the rejections. Since step 1e a failed
// check undoes what its block applied and flags it; the undo log's own
// tests and the reorgs are in UndoLog.test.mo and Reorg.test.mo.
//
// The chains are synthetic (no proof of work) from genesis, but the
// transactions spend real outpoints. The set is checked against the
// reference model of the UtxoSet tests, with the invariant checker. The
// synthetic worst cases are in BlockEngineWorst.test.mo; mainnet blocks are
// applied in the end-to-end test (test/e2e).

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";

import BlockEngine "../src/block_explorer/BlockEngine";
import RawBlocks "../src/block_explorer/RawBlocks";
import B "support/Blocks";
import M "support/SetModel";
import W "support/World";

let D = Sha256.new(#sha256);

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);

// ---------------------------------------------------------------------------
// Random blocks.
// ---------------------------------------------------------------------------

// A random block: up to `maxTx` transactions of 1 to 3 inputs from the
// wallet (outputs of earlier transactions in the block included) and 1 to 4
// outputs to scripts of the pool, a coinbase taking the subsidy and the fees
// or a little less. Uploaded with random chunks and budgets; the record's
// fee fields are checked.
func randomBlock(w : W.World, rng : M.Rng, pool : [Blob], maxTx : Nat) {
  let committed = rng.chance(50);
  let first = w.nextF;
  let txs = List.empty<B.Tx>();
  let fees = List.empty<Nat>();
  var k = 0;
  let nTx = rng.below(maxTx + 1);
  while (k < nTx and w.wallet.size() > 0) {
    let coins = List.empty<W.Coin>();
    let nIn = 1 + rng.below(Nat.min(3, w.wallet.size()));
    while (coins.size() < nIn) coins.add(w.take(rng.below(w.wallet.size())));
    var inSum = 0;
    for (c in coins.values()) inSum += c.amount;
    let fee = rng.below(Nat.min(inSum, 20_000) + 1);
    var rest = inSum - fee : Nat;
    let nOut = 1 + rng.below(4);
    let outs = Array.tabulate<B.Out>(
      nOut,
      func(o) {
        let a = if (o + 1 == nOut) rest else rng.below(rest / 2 + 1);
        rest -= a;
        (a, pool[rng.below(pool.size())]);
      },
    );
    let witness = if (committed and rng.chance(60)) ?(1 + rng.below(80)) else null;
    let (t, _, f) = w.pay(coins.toArray(), outs, witness, k);
    assert f == fee;
    txs.add(t);
    fees.add(fee);
    // Received now, so later transactions of the block may spend them.
    w.received(t.txid, first + 1 + k, outs);
    k += 1;
  };
  var feeSum = 0;
  for (f in fees.values()) feeSum += f;
  let max = BlockEngine.subsidy(w.height + 1) + feeSum;
  let pay = max - rng.below(Nat.min(max, 1_000) + 1) : Nat;
  let a = rng.below(pay + 1);
  let payouts = if (rng.chance(50)) [(pay, pool[rng.below(pool.size())])] else [(a, pool[rng.below(pool.size())]), (pay - a : Nat, pool[rng.below(pool.size())])];
  let b = w.block(payouts, txs.toArray(), committed);
  w.received(b.txs[0].txid, first, payouts);
  ignore w.upload(b, 1 + rng.below(5), 1 + rng.below(12));
  w.notHalted();
  w.expectFees(b, func(i) = fees.at(i - 1 : Nat));
};

func randomRun(keyBytes : Nat, seed : Nat64, blocks : Nat) {
  let rng = M.Rng(seed);
  let pool = M.scriptPool(2);
  let w = W.World(keyBytes, 0);
  var i = 0;
  while (i < blocks) {
    randomBlock(w, rng, pool, if (i < 3) 0 else 10);
    if (i % 5 == 4) w.checkSet();
    i += 1;
  };
  w.checkSet();
  assert w.engine.blocks == blocks;
  assert BlockEngine.status(w.eng()).in_progress == null;
};

// ---------------------------------------------------------------------------
// Failed checks.
// ---------------------------------------------------------------------------

// Block `hash` failed a check with a reason containing `why`: what it
// applied is undone (`drain`), and the raw upload stands before it
// (#invalidBlock), without a halt, with the set as it was before the
// block (`before`, a full dump). inspect and the update reject alike.
func expectInvalid(w : W.World, hash : Blob, before : [Text]) {
  ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
  let e = w.raw.expectedSet(w.chain, ?w.eng());
  assert e.raw == #invalidBlock { hash };
  w.notHalted();
  assert w.log.undoing == null;
  assert BlockEngine.status(w.eng()).in_progress == null;
  M.expectSameDump(w.dump(), before);
  w.checkInvariants();
  assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), hash, 0, [#whole("\00\00\00\00\00\00")], B.steps(100))) == "the raw upload stands before a block that failed a check";
  assert not w.raw.workPending(w.chain, w.eng());
};

// A world with one coin of 50 BTC at block 1, and block 2 holding the
// transactions `build` makes of it, the coinbase taking `pay` (given the
// fees). Block 2 is uploaded, and what the chain's steps then have to do
// is done. With the dump of the set before block 2.
func spendBlock(build : W.Coin -> [B.Tx], pay : Nat -> Nat, committed : Bool, badTxid : ?Nat) : (W.World, B.Blk, [Text]) {
  let w = W.World(12, 0);
  ignore w.fund(p2wpkh(1));
  let before = w.dump();
  let c = w.take(0);
  let txs = build(c);
  w.height += 1;
  let b = B.mkBlockWith(D, w.tip, w.height, [(pay(BlockEngine.subsidy(w.height)), p2wpkh(2))], txs, committed, badTxid);
  B.add(D, w.chain, b);
  w.tip := b.hash;
  ignore B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(1_000));
  ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
  (w, b, before);
};

func uploadBlockWtxids(w : W.World, b : B.Blk) = B.uploadWtxids(D, w.raw, w.chain, w.eng(), b);

// ---------------------------------------------------------------------------

suite(
  "block engine",
  func() {
    test(
      "subsidy, fee rates and percentiles",
      func() {
        assert BlockEngine.subsidy(0) == 5_000_000_000;
        assert BlockEngine.subsidy(209_999) == 5_000_000_000;
        assert BlockEngine.subsidy(210_000) == 2_500_000_000;
        assert BlockEngine.subsidy(840_000) == 312_500_000;
        assert BlockEngine.subsidy(63 * 210_000) == 0; // 5e9 >> 63
        assert BlockEngine.subsidy(64 * 210_000) == 0;
        // Core's rate, fee * 4 / weight, but in milli-sat/vB, rounded down.
        assert BlockEngine.feeRate(1_000, 1_000) == 4_000;
        assert BlockEngine.feeRate(1_000, 999) == 4_004;
        assert BlockEngine.feeRate(19_300, 767) == 100_651; // 100.6519
        assert BlockEngine.feeRate(1, 12) == 333;
        assert BlockEngine.feeRate(1, 4_001) == 0; // 0.0009998
        assert BlockEngine.feeRate(0, 100) == 0;
        assert BlockEngine.feeRate(5, 0) == 0;
        assert BlockEngine.feeRate(2_100_000_000_000_000, 4) == 0xffff_ffff;
        func p(txs : [(Nat32, Nat32)]) : [Nat] = BlockEngine.percentiles(txs.map(func(t : (Nat32, Nat32)) : Nat64 = BlockEngine.pack(t.0, t.1)));
        assert p([]) == [0, 0, 0, 0, 0, 0, 0];
        assert p([(7, 400)]) == [7, 7, 7, 7, 7, 7, 7];
        // Equal weights: the first at which the cumulative weight reaches
        // q of the total (10, 25, 50, 75, 90 of 10 transactions).
        assert p([(10, 1), (9, 1), (8, 1), (7, 1), (6, 1), (5, 1), (4, 1), (3, 1), (2, 1), (1, 1)]) == [1, 1, 3, 5, 8, 9, 10];
        assert p([(5, 1), (1, 1), (3, 1)]) == [1, 1, 1, 3, 5, 5, 5];
        // By weight, not by count: one heavy transaction takes the middle.
        assert p([(1, 100), (2, 100), (50, 4_000), (3, 100), (90, 100)]) == [1, 50, 50, 50, 50, 50, 90];
        // A share reached exactly: 1 of 4 at 25%, 2 of 4 at 50%.
        assert p([(4, 1), (3, 1), (2, 1), (1, 1)]) == [1, 1, 1, 2, 3, 4, 4];
        // Block 759,892's 13 transactions (fee, weight from test/fixtures/Block759892.mo):
        // mempool.space's feeRange is [1, 2, 2, 9, 33, 45, 100], and Core's
        // getblockstats the same. The old rule (by count, fee over vsize)
        // gave 1.014, 2.006, 2.31, 6.347, 10.741, 45.522, 100.52.
        let b759892 : [(Nat, Nat)] = [(19_300, 767), (5_144, 449), (18_418, 2_175), (1_912, 712), (2_223, 984), (852, 437), (895, 564), (643, 442), (355, 609), (409, 708), (380, 755), (289, 573), (205, 806)];
        let rates = BlockEngine.percentiles(b759892.map(func(t : (Nat, Nat)) : Nat64 = BlockEngine.pack(BlockEngine.feeRate(t.0, t.1), t.1.toNat32())));
        assert rates == [1_017, 2_013, 2_310, 9_036, 33_872, 45_826, 100_651];
        assert rates.map(func(r : Nat) : Nat = r / 1000) == [1, 2, 2, 9, 33, 45, 100];
        // Rounded down to whole sat/vB, the seven rates are always Core's:
        // those of the transactions' rates each rounded down (feeRate), also
        // where many share a whole rate.
        var seed : Nat64 = 1;
        func next(n : Nat) : Nat {
          seed := seed *% 6_364_136_223_846_793_005 +% 1_442_695_040_888_963_407;
          (seed >> 33).toNat() % n;
        };
        for (round in Nat.range(0, 200)) {
          let txs = Array.tabulate<(Nat, Nat)>(1 + next(40), func _ = (next(1_500), 400 + next(3_600)));
          func seven(rate : (Nat, Nat) -> Nat32) : [Nat] = BlockEngine.percentiles(txs.map(func(t : (Nat, Nat)) : Nat64 = BlockEngine.pack(rate(t.0, t.1), t.1.toNat32())));
          let exact = seven(BlockEngine.feeRate);
          let core = seven(func(fee, weight) = (fee * 4 / weight).toNat32());
          assert exact.map(func(r : Nat) : Nat = r / 1000) == core;
        };
      },
    );

    test(
      "a block begun before Core's rule gets zero rates, its fees as before",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        ignore w.fund(p2wpkh(2));
        let c1 = w.take(0);
        let c2 = w.take(0);
        let t1 = w.pay([c1], [(c1.amount - 1_000 : Nat, p2wpkh(3))], null, 0);
        let t2 = w.pay([c2], [(c2.amount - 5_000 : Nat, p2wpkh(4))], null, 1);
        let b3 = w.blockOf([t1, t2], p2wpkh(5), true);
        uploadBlockWtxids(w, b3);
        let entries = b3.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        // The coinbase and t1 applied by the code before, one entry each.
        let ok = B.get(B.pushStep(D, w.raw, w.chain, w.eng(), b3.hash, 0, [entries[0], entries[1]], func() = true));
        assert ok.pos == 2 and not ok.complete;
        switch (w.engine.block) {
          case (?b) {
            assert b.rates.size() == 2;
            b.rates.clear();
            b.rates.add(4_000 : Nat32); // t1's rate by vsize, as before
          };
          case null Runtime.trap("nothing in progress");
        };
        ignore B.get(B.pushStep(D, w.raw, w.chain, w.eng(), b3.hash, 2, [entries[2]], func() = true));
        w.notHalted();
        let r = w.record(3);
        assert r.fees == 6_000;
        assert r.feeRates == [0, 0, 0, 0, 0, 0, 0];
      },
    );

    test(
      "random spend graphs against the model",
      func() {
        randomRun(12, 1, 40);
        randomRun(1, 2, 30); // every address key collides
      },
    );

    test(
      "a transaction across steps; storing doesn't wait for applying",
      func() {
        let w = W.World(12, 0);
        // Block 2: 300 outputs of 0.01 BTC to one address, and change.
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let outs = Array.tabulate<B.Out>(301, func(i) = if (i < 300) (1_000_000, p2wpkh(5)) else (c.amount - 300_010_000 : Nat, p2wpkh(6)));
        let t1 = w.pay([c], outs, null, 0);
        let b2 = w.blockOf([t1], p2wpkh(2), false);
        ignore w.upload(b2, 10, 1_000);
        w.notHalted();
        w.checkSet();

        // Block 3: one transaction spends the 300 to 200 outputs, applied 7
        // inputs or outputs per step.
        let coins = w.takeWhere(func(x) = x.script == p2wpkh(5), 300);
        assert coins.size() == 300;
        let outs2 = Array.tabulate<B.Out>(200, func(i) = (1_400_000, p2wpkh(7 + i % 3)));
        let t2 = w.pay(coins, outs2, ?20, 1);
        assert t2.2 == 20_000_000;
        let b3 = w.blockOf([t2], p2wpkh(2), true);
        uploadBlockWtxids(w, b3);
        let entries = b3.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        let ok = B.get(B.pushStep(D, w.raw, w.chain, w.eng(), b3.hash, 0, entries, B.steps(7)));
        assert ok.pos == 2 and not ok.complete;
        // The bytes are stored whole; applying waits for the next step,
        // and storing for block 4's txids, not for applying.
        assert w.raw.workPending(w.chain, w.eng());
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #waiting { reason = #txids };
        switch (w.raw.statusSet(w.chain, ?w.eng()).stored) {
          case (?s) assert s.height == 3 and s.hash == b3.hash;
          case null Runtime.trap("nothing stored");
        };
        assert w.raw.statusSet(w.chain, ?w.eng()).in_progress == null;
        switch (BlockEngine.status(w.eng()).in_progress) {
          case (?p) assert p.height == 3 and p.applied == 1 and p.input == ?5 and p.output == ?0;
          case null Runtime.trap("nothing in progress");
        };
        // The block is stored: both reject its chunks again.
        assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), b3.hash, 2, entries)) == "the raw upload is waiting: #txids";
        let calls = B.drain(D, w.raw, w.chain, w.eng(), 7);
        assert calls == (2 + 300 + 200 - 7 + 6) / 7; // the coinbase's 2 outputs and 5 inputs in the push
        w.notHalted();
        assert BlockEngine.status(w.eng()).in_progress == null;
        switch (w.raw.expectedSet(w.chain, ?w.eng()).raw) { case (#waiting _) {}; case _ assert false };
        w.expectFees(b3, func(_) = 20_000_000);
        w.checkSet();
        // No work is pending now.
        assert not w.raw.workPending(w.chain, w.eng());
      },
    );

    test(
      "a missing outpoint: the block is undone and flagged",
      func() {
        let (w, b, before) = spendBlock(func(c) = [B.tx(D, [(c.txid, 1)], [(1, p2wpkh(3))], null, 0)], func(s) = s, false, null);
        expectInvalid(w, b.hash, before);
        // Spent twice in one block: the first spend and its outputs are
        // undone too.
        let (w2, b2, before2) = spendBlock(
          func(c) = [B.tx(D, [(c.txid, 0)], [(1, p2wpkh(3))], null, 0), B.tx(D, [(c.txid, 0)], [(1, p2wpkh(4))], null, 1)],
          func(s) = s,
          false,
          null,
        );
        expectInvalid(w2, b2.hash, before2);
        // An unknown transaction.
        let (w3, b3, before3) = spendBlock(func(_) = [B.tx(D, [(B.fill(32, 5), 0)], [(1, p2wpkh(3))], null, 0)], func(s) = s, false, null);
        expectInvalid(w3, b3.hash, before3);
      },
    );

    test(
      "a coinbase paying more than the subsidy and fees: the whole block is undone and flagged",
      func() {
        // Fee 1,000: the coinbase may take the subsidy + 1,000, not 1 more.
        let (ok, _, _) = spendBlock(func(c) = [B.tx(D, [(c.txid, 0)], [(c.amount - 1_000 : Nat, p2wpkh(3))], null, 0)], func(s) = s + 1_000, false, null);
        ok.notHalted();
        assert ok.record(2).fees == 1_000;
        let (w, b, before) = spendBlock(func(c) = [B.tx(D, [(c.txid, 0)], [(c.amount - 1_000 : Nat, p2wpkh(3))], null, 0)], func(s) = s + 1_001, false, null);
        assert w.raw.recordAt(2) == null;
        expectInvalid(w, b.hash, before);
      },
    );

    test(
      "outputs paying more than 21M BTC: flagged before the set adds them, and undone",
      func() {
        // Block 2 of a coinbase alone, paying `payouts`; the reason it
        // failed.
        func coinbaseOnly(payouts : [B.Out]) : Text {
          let w = W.World(12, 0);
          ignore w.fund(p2wpkh(1));
          let before = w.dump();
          w.height += 1;
          let b = B.mkBlock(D, w.tip, w.height, payouts, [], false);
          B.add(D, w.chain, b);
          w.tip := b.hash;
          let why = B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, [#whole(b.txs[0].full)], B.steps(1_000)));
          expectInvalid(w, b.hash, before);
          why;
        };
        let max = BlockEngine.MAX_MONEY;
        // Two outputs of 2^63 to one script: their balance, 2^64, would
        // wrap to 0 in its 8 bytes, and the undo couldn't subtract them.
        assert coinbaseOnly([(2 ** 63, p2wpkh(2)), (2 ** 63, p2wpkh(2))]) == "block 2 failed a check: transaction 0, output 0: the outputs pay more than 21M BTC";
        assert coinbaseOnly([(max, p2wpkh(2)), (1, p2wpkh(2))]) == "block 2 failed a check: transaction 0, output 1: the outputs pay more than 21M BTC";
        // At the bound: the coinbase check fails instead, at the end.
        assert coinbaseOnly([(max - 1 : Nat, p2wpkh(2)), (1, p2wpkh(2))]).contains(#text "the coinbase pays 2100000000000000, more than");
        // A transaction's outputs are bounded as well, before its inputs
        // are compared with them.
        let (w, b, before) = spendBlock(func(c) = [B.tx(D, [(c.txid, 0)], [(1_000, p2wpkh(3)), (max, p2wpkh(3))], null, 0)], func(s) = s, false, null);
        expectInvalid(w, b.hash, before);
      },
    );

    test(
      "a transaction paying out more than its inputs: undone and flagged",
      func() {
        let (w, b, before) = spendBlock(func(c) = [B.tx(D, [(c.txid, 0)], [(c.amount + 1, p2wpkh(3))], null, 0)], func(s) = s, false, null);
        expectInvalid(w, b.hash, before);
      },
    );

    test(
      "a txid that doesn't match: flagged, and undone when it comes after applied transactions",
      func() {
        // Committed: the wtxid matches, the txid doesn't (a second check).
        // In the block's first chunk: nothing applied, nothing to undo.
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let before = w.dump();
        let c = w.take(0);
        let t = B.tx(D, [(c.txid, 0)], [(c.amount, p2wpkh(3))], ?10, 0);
        w.height += 1;
        let b = B.mkBlockWith(D, w.tip, w.height, [(BlockEngine.subsidy(2), p2wpkh(2))], [t], true, ?1);
        B.add(D, w.chain, b);
        w.tip := b.hash;
        uploadBlockWtxids(w, b);
        let r = B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(1_000));
        assert B.errText(r).contains(#text "failed a check: the txid of transaction 1 doesn't match");
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #invalidBlock { hash = b.hash };
        assert w.log.count == 1; // block 1's log only
        expectInvalid(w, b.hash, before);

        // In a later chunk: the coinbase and transaction 1 are applied, and
        // undone.
        let w2 = W.World(12, 0);
        ignore w2.fund(p2wpkh(1));
        let before2 = w2.dump();
        let c2 = w2.take(0);
        let t1 = B.tx(D, [(c2.txid, 0)], [(c2.amount - 1_000 : Nat, p2wpkh(3))], ?10, 0);
        let t2 = B.tx(D, [(t1.txid, 0)], [(c2.amount - 2_000 : Nat, p2wpkh(4))], ?10, 1);
        w2.height += 1;
        let b2 = B.mkBlockWith(D, w2.tip, w2.height, [(BlockEngine.subsidy(2), p2wpkh(2))], [t1, t2], true, ?2);
        B.add(D, w2.chain, b2);
        w2.tip := b2.hash;
        uploadBlockWtxids(w2, b2);
        ignore B.get(B.pushStep(D, w2.raw, w2.chain, w2.eng(), b2.hash, 0, [#whole(b2.txs[0].full), #whole(b2.txs[1].full)], B.steps(1_000)));
        let r2 = B.pushStep(D, w2.raw, w2.chain, w2.eng(), b2.hash, 2, [#whole(b2.txs[2].full)], B.steps(1_000));
        assert B.errText(r2).contains(#text "failed a check: the txid of transaction 2 doesn't match");
        assert w2.raw.expectedSet(w2.chain, ?w2.eng()).raw == #undo { hash = b2.hash };
        expectInvalid(w2, b2.hash, before2);
      },
    );

    test(
      "a failed check, in the step that applies the block, marks the undo",
      func() {
        // One input of 50 BTC paying out 50 BTC + 1.
        func world() : (W.World, B.Blk) {
          let w = W.World(12, 0);
          ignore w.fund(p2wpkh(1));
          let c = w.take(0);
          let t = B.tx(D, [(c.txid, 0)], [(c.amount + 1, p2wpkh(3))], null, 0);
          w.height += 1;
          let b = B.mkBlockWith(D, w.tip, w.height, [(BlockEngine.subsidy(w.height), p2wpkh(2))], [t], false, null);
          B.add(D, w.chain, b);
          w.tip := b.hash;
          (w, b);
        };
        let why = "block 2 failed a check: transaction 1 pays out more than its inputs";
        let (w, b) = world();
        let before = w.dump();
        let entries = b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full));
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, entries, B.steps(1_000))) == why;
        // The mark: what the block applied is undone first.
        assert w.raw.expectedSet(w.chain, ?w.eng()).raw == #undo { hash = b.hash };
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, entries, B.steps(1_000))) == "a block is being undone";
        expectInvalid(w, b.hash, before);
        // Paused after the coinbase, then failing in the next step.
        let (w2, b2) = world();
        let before2 = w2.dump();
        ignore B.get(B.pushStep(D, w2.raw, w2.chain, w2.eng(), b2.hash, 0, b2.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(1)));
        assert w2.raw.workPending(w2.chain, w2.eng());
        assert w2.raw.step(w2.chain, D, w2.eng(), B.steps(1_000)) == ?why;
        assert w2.raw.expectedSet(w2.chain, ?w2.eng()).raw == #undo { hash = b2.hash };
        expectInvalid(w2, b2.hash, before2);
      },
    );

    test(
      "the uploads wait while the snapshot loads",
      func() {
        let w = W.World(12, 1);
        let b = w.block([(1, p2wpkh(1))], [], false);
        let e = w.raw.expectedSet(w.chain, ?w.eng());
        assert e.raw == #loading { chunk = 0; count = 1 };
        assert e.wtxids == #loading { chunk = 0; count = 1 };
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b.hash, 0, [#whole(b.txs[0].full)], B.steps(10))) == "the snapshot is loading";
      },
    );

    test(
      "a chunk is limited by inspect's hashing alone: no estimate of applying",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        func junk(inputs : Nat, seed : Nat) : Blob = B.tx(D, Array.tabulate<B.In>(inputs, func(i) = (B.fill(32, seed + i), 0)), [(1, p2wpkh(1))], null, seed).full;
        // 2,000 inputs, or three of 450, were over the estimate of applying
        // before (about 2.9B and 1.92B): they pass it now, and fail as the
        // wrong block.
        assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), w.tip, 0, [#whole(junk(2_000, 1)), #whole(junk(1, 2))])) == "the raw upload is waiting: #txids";
        assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), w.tip, 0, [#whole(junk(450, 3)), #whole(junk(450, 4)), #whole(junk(450, 5))])) == "the raw upload is waiting: #txids";
        // Over inspect's limit: 1.6 MB.
        assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), w.tip, 0, [#whole(B.fill(800_000, 1)), #whole(B.fill(800_000, 2))])).contains(#text "is over 190000000");
      },
    );
  },
);
