// @testmode wasi
// Reorgs through the raw upload, with the undo log (step 1e of
// docs/utxo-set-spec.md, "Undo log" and its "Reorgs"): the mark, the undo
// in the steps of the chain that applies, the halt below the window, and
// late frees.
//
// Property tests: a block applied and then undone gives back the set's
// full dump, links resolved to keys; applied again, the same dump as
// applied once; and an undo step stops only between two inputs or
// outputs, every call making progress. Then the chain's sequences:
// A -> B; the wtxid upload waiting while a block is undone; one input per
// undo step; A -> B -> A, switching back in the middle of a block's undo,
// and what queries show then;
// a reorg during a partly applied transaction; a reorg below the window,
// and below a window an undo has shortened; an invalid block that a reorg
// replaces; and the collision case of the spec's undo log, across three
// blocks.
//
// The chains are synthetic (no proof of work): a branch with more blocks
// has more work. A competing branch of headers alone is enough to make the
// set undo a block.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";
import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";
import BuddyAlloc "mo:buddy-alloc";
import Script "mo:bitcoin-primitives/Script";

import BlockEngine "../src/block_explorer/BlockEngine";
import Chain "../src/block_explorer/Chain";
import RawBlocks "../src/block_explorer/RawBlocks";
import UndoLog "../src/block_explorer/UndoLog";
import UtxoSet "../src/block_explorer/UtxoSet";
import B "support/Blocks";
import M "support/SetModel";
import W "support/World";

let D = Sha256.new(#sha256);

func p2wpkh(seed : Nat) : Blob = W.p2wpkh(seed);

// ---------------------------------------------------------------------------
// Blocks and branches.
// ---------------------------------------------------------------------------

// A random block on the world's tip, added to the chain but not uploaded:
// 1 to `maxTx` transactions of 1 to 3 inputs from the wallet (outputs of
// earlier transactions in the block included) and 1 to 4 outputs to
// scripts of the pool; the coinbase takes the subsidy and the fees. Every
// output is received.
func build(w : W.World, rng : M.Rng, pool : [Blob], maxTx : Nat) : B.Blk {
  let committed = rng.chance(50);
  let first = w.nextF;
  let txs = List.empty<B.Tx>();
  var feeSum = 0;
  var k = 0;
  let nTx = 1 + rng.below(maxTx);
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
    let (t, _, _) = w.pay(coins.toArray(), outs, witness, k);
    txs.add(t);
    feeSum += fee;
    // Received now, so later transactions of the block may spend them.
    w.received(t.txid, first + 1 + k, outs);
    k += 1;
  };
  let payouts = [(BlockEngine.subsidy(w.height + 1) + feeSum, pool[rng.below(pool.size())])];
  let b = w.block(payouts, txs.toArray(), committed);
  w.received(b.txs[0].txid, first, payouts);
  b;
};

// Headers alone of `n` empty blocks on block `hash` at `height`: a
// competing branch. `tag` keeps branches apart. Each push syncs the raw
// upload and the set, as push_header does (main.mo), so the mark is set
// by the header that makes the switch.
func headers(w : W.World, hash : Blob, height : Nat, n : Nat, tag : Nat) : [B.Blk] {
  var prev = hash;
  let out = List.empty<B.Blk>();
  for (i in Nat.range(0, n)) {
    let b = B.mkBlock(D, prev, height + 1 + i, [(1 + tag, p2wpkh(900 + tag))], [], false);
    B.addHeader(D, w.chain, b);
    w.raw.syncSet(w.chain, ?w.eng());
    prev := b.hash;
    out.add(b);
  };
  out.toArray();
};

func upload(w : W.World, b : B.Blk, rng : M.Rng) {
  ignore w.upload(b, 1 + rng.below(5), 1 + rng.below(12));
  w.notHalted();
};

func expectRaw(w : W.World, want : RawBlocks.RawNext) {
  let got = w.raw.expectedSet(w.chain, ?w.eng()).raw;
  if (got != want) Runtime.trap("expected next " # debug_show got # ", not " # debug_show want);
};

func newestIs(w : W.World, b : (Blob, Nat)) {
  if (w.raw.newest != ?b) Runtime.trap("the newest applied block is " # debug_show w.raw.newest # ", not " # debug_show ?b);
};

// The newest block stored whole is `b` (status `stored`).
func storedIs(w : W.World, b : (Blob, Nat)) {
  switch (w.raw.statusSet(w.chain, ?w.eng()).stored) {
    case (?s) if (s.hash != b.0 or s.height != b.1) Runtime.trap("the newest block stored whole is " # s.height.toText() # ", not " # b.1.toText());
    case null Runtime.trap("nothing stored");
  };
};

// Store block `b` (the next), its wtxids then its transactions in one
// chunk, without a step.
func storeAll(w : W.World, b : B.Blk) {
  B.uploadWtxids(D, w.raw, w.chain, w.eng(), b);
  let ok = B.get(B.pushBoth(D, w.raw, w.chain, w.eng(), b.hash, 0, b.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full))));
  assert ok.complete;
};

func unwrap<A>(x : ?A) : A = switch x { case (?a) a; case null Runtime.trap("null") };

// ---------------------------------------------------------------------------
// The undo.
// ---------------------------------------------------------------------------

// Each log's end when the undo started: an undo paused at it has done
// nothing of that log yet.
func endsOf(log : UndoLog.State) : Map.Map<Blob, Nat64> {
  let out = Map.empty<Blob, Nat64>();
  for (h in Nat.range(log.floor + 1, log.floor + log.count + 1)) switch (UndoLog.at(log, h)) {
    case (?l) out.add(Blob.compare, l.hash, l.end);
    case null {};
  };
  out;
};

// A paused undo stopped between two inputs or outputs: its cursor, the
// marked log's end, is the log's end before the undo, the start of a
// transaction's records, or the start of a group (spec: never between an
// Address deleted record and its Removed record, nor between Probed
// records and their Added record).
func checkPause(w : W.World, ends : Map.Map<Blob, Nat64>) {
  let ?h = w.log.undoing else return;
  let l = switch (UndoLog.newest(w.log)) { case (?l) l; case null Runtime.trap("a mark without a log") };
  assert l.hash == h;
  if (?l.end == ends.get(Blob.compare, l.hash) or l.end == l.start) return;
  var t = l.begun;
  while (t > 1 and l.start + l.txStarts[t - 1 : Nat].toNat64() > l.end) t -= 1;
  let from = l.start + l.txStarts[t - 1 : Nat].toNat64();
  if (from == l.end) return;
  var pos = from;
  var prev : ?Nat8 = null;
  while (pos < l.end) {
    let (k, n) = UndoLog.peek(w.log, pos);
    prev := ?k;
    pos += n.toNat64();
  };
  assert pos == l.end;
  let (k, _) = UndoLog.peek(w.log, l.end);
  if (not UndoLog.startsGroup(k, prev)) Runtime.trap("an undo step stopped inside a group");
};

// Where the undo stands: the number of logs, and the newest one's end.
func undoAt(w : W.World) : (Nat, Nat64) = (w.log.count, switch (UndoLog.newest(w.log)) { case (?l) l.end; case null 0 });

// One step of an undo, `perCall` units: it must pop a log or move the
// marked log's end down.
func undoCall(w : W.World, perCall : Nat) {
  let marked = w.log.undoing;
  let (n, end) = undoAt(w);
  assert w.raw.step(w.chain, D, w.eng(), B.steps(perCall)) == null;
  let (n2, end2) = undoAt(w);
  if (not (n2 < n or (n2 == n and end2 < end))) Runtime.trap("an undo call made no progress: mark " # debug_show marked # ", end " # end.toText());
};

// Steps while the raw upload says #undo, `perCall` units a step, each pause
// checked (checkPause) with the set's invariants. The steps.
func undo(w : W.World, perCall : Nat) : Nat {
  let ends = endsOf(w.log);
  var calls = 0;
  loop {
    switch (w.raw.expectedSet(w.chain, ?w.eng()).raw) {
      case (#undo _) {
        undoCall(w, perCall);
        calls += 1;
        checkPause(w, ends);
        w.checkInvariants();
      };
      case _ return calls;
    };
  };
};

// The allocator holds one block per long script of a record, plus one per
// late free: in the window's logs or queued.
func checkAllocs(w : W.World) {
  var live = 0;
  for (k in BuddyAlloc.stats(w.engine.set.alloc).liveBlocks.values()) live += k;
  var long = 0;
  for (r in w.engine.set.records()) if (UtxoSet.longScript(r.typ, r.payload) != null) long += 1;
  var late = UndoLog.pendingFrees(w.log);
  for (h in Nat.range(w.log.floor + 1, w.log.floor + w.log.count + 1)) switch (UndoLog.at(w.log, h)) {
    case (?l) late += l.frees.size();
    case null {};
  };
  if (live != long + late) Runtime.trap(live.toText() # " allocations, " # long.toText() # " long scripts and " # late.toText() # " late frees");
};

// A world funded with `n` blocks of coinbases to scripts of the pool.
func funded(keyBytes : Nat, pool : [Blob], n : Nat) : W.World {
  let w = W.World(keyBytes, 0);
  for (i in Nat.range(0, n)) ignore w.fund(pool[i % pool.size()]);
  w;
};

// The records of a log, oldest first.
func recordsOf(log : UndoLog.State, l : UndoLog.BlockLog) : [UndoLog.Record] {
  let out = List.empty<UndoLog.Record>();
  var at = l.start;
  while (at < l.end) {
    let (r, n) = UndoLog.read(log, at);
    out.add(r);
    at += n.toNat64();
  };
  out.toArray();
};

// ---------------------------------------------------------------------------

// Apply random blocks one by one; undo each (headers of a competing branch
// of two blocks on its parent) and compare with the dump before it; then
// switch back (two more blocks on it), apply it again and compare with the
// dump after it.
func applyUndoRun(keyBytes : Nat, seed : Nat64, blocks : Nat) {
  let rng = M.Rng(seed);
  let pool = M.scriptPool(if (keyBytes == 1) 30 else 2);
  let w = funded(keyBytes, pool, 4);
  for (i in Nat.range(0, blocks)) {
    let before = w.dump();
    let parent = (w.tip, w.height);
    let b = build(w, rng, pool, 12);
    upload(w, b, rng);
    w.checkSet();
    checkAllocs(w);
    let after = w.dump();
    let m = w.mark();

    ignore headers(w, parent.0, parent.1, 2, i);
    assert w.log.undoing == ?b.hash; // set by the header push
    expectRaw(w, #undo { hash = b.hash });
    ignore undo(w, 1 + rng.below(8));
    M.expectSameDump(w.dump(), before);
    newestIs(w, parent);
    assert w.raw.recordAt(b.height) == null;
    assert w.log.undoing == null and w.log.undone == i + 1;
    checkAllocs(w);

    // Back: b's branch, two blocks longer.
    w.back(m);
    let b1 = w.blockOf([], pool[rng.below(pool.size())], false);
    let b2 = w.blockOf([], pool[rng.below(pool.size())], false);
    upload(w, b, rng);
    M.expectSameDump(w.dump(), after);
    upload(w, b1, rng);
    upload(w, b2, rng);
    w.checkSet();
    checkAllocs(w);
  };
};

suite(
  "reorgs with the undo log",
  func() {
    test(
      "apply then undo gives the same dump; applied again, the same dump as once",
      func() {
        applyUndoRun(12, 1, 10);
        applyUndoRun(1, 2, 10); // every address key collides
        applyUndoRun(2, 3, 8);
      },
    );

    test(
      "A -> B: the set follows the tip to a branch of other transactions",
      func() {
        let rng = M.Rng(21);
        let pool = M.scriptPool(2);
        let w = funded(12, pool, 4);
        let fork = w.mark();
        let atFork = w.dump();
        let a = List.empty<B.Blk>();
        for (_ in Nat.range(0, 3)) {
          let b = build(w, rng, pool, 10);
          upload(w, b, rng);
          a.add(b);
        };
        w.checkSet();
        // B: four blocks from the same coins, the fourth's header the
        // switch.
        w.back(fork);
        let bs = List.empty<B.Blk>();
        for (_ in Nat.range(0, 4)) bs.add(build(w, rng, pool, 10));
        expectRaw(w, #undo { hash = a.at(2).hash });
        // While the set is in transition, raw chunks are refused, by
        // inspect and the update alike.
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), bs.at(0).hash, 0, [#whole(bs.at(0).txs[0].full)], B.steps(10))) == "a block is being undone";
        let calls = undo(w, 3);
        assert calls >= 3;
        M.expectSameDump(w.dump(), atFork);
        newestIs(w, (fork.tip, fork.height));
        assert w.log.count == 4 and w.log.undone == 3;
        for (b in bs.values()) upload(w, b, rng);
        w.checkSet();
        checkAllocs(w);
        newestIs(w, (bs.at(3).hash, bs.at(3).height));
      },
    );

    test(
      "while a block is undone, the wtxid upload waits: none starts above the fork point",
      func() {
        let rng = M.Rng(41);
        let pool = M.scriptPool(2);
        let w = funded(12, pool, 4);
        let fork = w.mark();
        let atFork = w.dump();
        let a = List.empty<B.Blk>();
        for (_ in Nat.range(0, 2)) {
          let b = build(w, rng, pool, 10);
          upload(w, b, rng);
          a.add(b);
        };
        // B: three committed blocks of a witness transaction each; the
        // third, above A's newest, is the switch.
        w.back(fork);
        let bs = List.empty<B.Blk>();
        for (_ in Nat.range(0, 3)) {
          let c = w.take(0);
          bs.add(w.blockOf([w.pay([c], [(c.amount - 1_000 : Nat, pool[0])], ?20, 0)], pool[1], true));
        };
        let b3 = bs.at(2);
        expectRaw(w, #undo { hash = a.at(1).hash });
        // Without the wait, B3 (above A's newest) would be expected now,
        // and its upload, under way while the undo moves the newest block
        // down, would give way to B1's and could never go on.
        assert w.raw.expectedSet(w.chain, ?w.eng()).wtxids == #waiting { reason = #ahead };
        let first = B.errText(w.raw.pushWtxidsSet(w.chain, D, b3.hash, #first { w = b3.w; reserved = b3.reserved }, [b3.wtxids[0]], Bitcoin.merkleTree(b3.wtxids).rightPeaks(1), true, ?w.eng()));
        assert first == "the wtxid upload is waiting: #ahead";
        ignore undo(w, 3);
        M.expectSameDump(w.dump(), atFork);
        newestIs(w, (fork.tip, fork.height));
        switch (w.raw.expectedSet(w.chain, ?w.eng()).wtxids) {
          case (#wtxids { hash; offset = 0 }) assert hash == bs.at(0).hash;
          case x Runtime.trap("expected B1's wtxids, not " # debug_show x);
        };
        for (b in bs.values()) upload(w, b, rng);
        w.checkSet();
        newestIs(w, (b3.hash, b3.height));
      },
    );

    test(
      "an undo step restores one input: two adjacent Removed records take two steps",
      func() {
        // Two coins at each of two scripts; a transaction spends one of
        // each, so neither address is deleted and its records are Removed,
        // Removed, Added.
        let w = W.World(12, 0);
        for (s in [1, 1, 2, 2].values()) ignore w.fund(p2wpkh(s));
        let before = w.dump();
        let parent = (w.tip, w.height);
        let c1 = w.takeWhere(func(x) = x.script == p2wpkh(1), 1);
        let c2 = w.takeWhere(func(x) = x.script == p2wpkh(2), 1);
        let ins = [c1[0], c2[0]];
        let t = w.pay(ins, [(c1[0].amount + c2[0].amount - 1_000 : Nat, p2wpkh(3))], null, 0);
        let b = w.blockOf([t], p2wpkh(4), false);
        ignore w.upload(b, 10, 1_000);
        let l = switch (UndoLog.newest(w.log)) { case (?l) l; case null Runtime.trap("no log") };
        let recs = recordsOf(w.log, l);
        // The coinbase's Added; then the transaction's.
        if (recs.size() != 4) Runtime.trap("records " # debug_show recs);
        switch (recs[0], recs[1], recs[2], recs[3]) {
          case (#added _, #removed r1, #removed r2, #added _) {
            assert UtxoSet.outpointOf(r1.key) == (ins[0].f, ins[0].vout);
            assert UtxoSet.outpointOf(r2.key) == (ins[1].f, ins[1].vout);
          };
          case _ Runtime.trap("records " # debug_show recs);
        };
        // The position between the two Removed records, by their sizes.
        let between = l.start + (UndoLog.encode(recs[0]).size() + UndoLog.encode(recs[1]).size()).toNat64();
        ignore headers(w, parent.0, parent.1, 2, 3);
        assert w.log.undoing == ?b.hash;
        undoCall(w, 1); // the output
        assert w.engine.set.get(ins[0].f, ins[0].vout) == null and w.engine.set.get(ins[1].f, ins[1].vout) == null;
        undoCall(w, 1); // the second input alone
        assert w.engine.set.get(ins[0].f, ins[0].vout) == null;
        assert w.engine.set.get(ins[1].f, ins[1].vout) != null;
        switch (UndoLog.newest(w.log)) { case (?l) assert l.end == between; case null assert false };
        w.checkInvariants();
        undoCall(w, 1); // the first input
        assert w.engine.set.get(ins[0].f, ins[0].vout) != null;
        ignore undo(w, 1); // the coinbase
        M.expectSameDump(w.dump(), before);
        newestIs(w, parent);
      },
    );

    test(
      "A -> B -> A, switching back in the middle of a block's undo",
      func() {
        for (switchAt in [1, 2].values()) {
          let rng = M.Rng(30 + switchAt.toNat64());
          let pool = M.scriptPool(2);
          let w = funded(12, pool, 4);
          let fork = w.mark();
          let dumps = List.empty<[Text]>(); // after each A block
          let a = List.empty<B.Blk>();
          for (_ in Nat.range(0, 3)) {
            let b = build(w, rng, pool, 10);
            upload(w, b, rng);
            a.add(b);
            dumps.add(w.dump());
          };
          let tipA = w.mark();
          w.back(fork);
          ignore headers(w, fork.tip, fork.height, 4, 7);
          assert w.log.undoing == ?a.at(2).hash; // set by the header push
          // Undo A3 (switchAt 1) or A3 and part of A2 (switchAt 2), then
          // stop in the middle of a block.
          let marked = a.at(3 - switchAt : Nat);
          let ends = endsOf(w.log);
          var calls = 0;
          label steps loop {
            undoCall(w, 1);
            checkPause(w, ends);
            calls += 1;
            if (calls > 1_000) Runtime.trap("no pause in the middle of the block");
            if (w.log.undoing == ?marked.hash) switch (UndoLog.newest(w.log)) {
              case (?l) if (l.end > l.start and ?l.end != ends.get(Blob.compare, l.hash)) break steps;
              case null {};
            };
          };
          // A, two blocks longer than B: the marked block is still undone
          // to its start, and the rule stops there.
          w.back(tipA);
          let a4 = build(w, rng, pool, 6);
          let a5 = build(w, rng, pool, 6);
          expectRaw(w, #undo { hash = marked.hash });
          ignore undo(w, 2);
          M.expectSameDump(w.dump(), dumps.at(2 - switchAt : Nat));
          newestIs(w, (a.at(2 - switchAt : Nat).hash, a.at(2 - switchAt : Nat).height));
          // The undone blocks are applied again, then A4 and A5.
          for (i in Nat.range(3 - switchAt : Nat, 3)) {
            upload(w, a.at(i), rng);
            M.expectSameDump(w.dump(), dumps.at(i));
          };
          upload(w, a4, rng);
          upload(w, a5, rng);
          w.checkSet();
          checkAllocs(w);
        };
      },
    );

    test(
      "a switch back during an undo: queries leave the marked block's record out",
      func() {
        let rng = M.Rng(50);
        let pool = M.scriptPool(2);
        let w = funded(12, pool, 4);
        let fork = w.mark();
        let a1 = build(w, rng, pool, 10);
        upload(w, a1, rng);
        let a2 = build(w, rng, pool, 10);
        upload(w, a2, rng);
        let tipA = w.mark();
        w.back(fork);
        ignore headers(w, fork.tip, fork.height, 3, 5);
        undoCall(w, 1); // A2 undone in part
        assert w.log.undoing == ?a2.hash;
        // A wins back before the undo is done: A2 is canonical again, its
        // record still stored.
        w.back(tipA);
        ignore build(w, rng, pool, 6);
        ignore build(w, rng, pool, 6);
        w.raw.syncSet(w.chain, ?w.eng());
        assert w.log.undoing == ?a2.hash and w.raw.recordAt(a2.height) != null;
        // What a query does first (main.mo's syncForRecords): A2's record
        // is left out, as after its undo.
        w.raw.hideMarked(?w.eng());
        w.raw.sync(w.chain);
        assert w.raw.recordAt(a2.height) == null and w.raw.recordAt(a1.height) != null;
        newestIs(w, (a1.hash, a1.height));
      },
    );

    test(
      "a reorg during a partly applied transaction",
      func() {
        let rng = M.Rng(40);
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let outs = Array.tabulate<B.Out>(301, func(i) = if (i < 300) (1_000_000, p2wpkh(5 + i % 4)) else (c.amount - 300_010_000 : Nat, p2wpkh(6)));
        let t1 = w.pay([c], outs, null, 0);
        let b2 = w.blockOf([t1], p2wpkh(2), false);
        upload(w, b2, rng);
        let before = w.dump();
        let parent = (w.tip, w.height);
        // Block 3: one transaction spends the 300 outputs to 200, paused in
        // its inputs.
        let coins = w.takeWhere(func(x) = x.amount == 1_000_000, 300);
        let t2 = w.pay(coins, Array.tabulate<B.Out>(200, func(i) = (1_400_000, p2wpkh(20 + i % 7))), ?20, 1);
        let b3 = w.blockOf([t2], p2wpkh(2), true);
        let m3 = w.mark();
        B.uploadWtxids(D, w.raw, w.chain, w.eng(), b3);
        ignore B.get(B.pushStep(D, w.raw, w.chain, w.eng(), b3.hash, 0, b3.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(40)));
        assert w.raw.step(w.chain, D, w.eng(), B.steps(50)) == null;
        switch (BlockEngine.status(w.eng()).in_progress) {
          case (?p) switch (p.input) {
            case (?i) assert p.applied == 1 and i > 0 and i < 300;
            case null Runtime.trap("no cursor");
          };
          case null Runtime.trap("nothing in progress");
        };
        // Displaced: the block in progress is undone from its partial log.
        ignore headers(w, parent.0, parent.1, 2, 1);
        expectRaw(w, #undo { hash = b3.hash });
        ignore undo(w, 9);
        M.expectSameDump(w.dump(), before);
        newestIs(w, parent);
        assert BlockEngine.status(w.eng()).in_progress == null;
        assert w.raw.status(w.chain).in_progress == null;
        assert w.log.count == 2; // blocks 1 and 2
        checkAllocs(w);
        // Back: block 3 is applied again, from its start.
        w.back(m3);
        let b4 = w.blockOf([], p2wpkh(3), false);
        let b5 = w.blockOf([], p2wpkh(3), false);
        upload(w, b3, rng);
        upload(w, b4, rng);
        upload(w, b5, rng);
        w.checkSet();
        checkAllocs(w);
      },
    );

    test(
      "a reorg below the window halts; at the floor it doesn't, even after an undo shortened the window",
      func() {
        // Blocks 1 to 6 in a window of 3: the floor is 3.
        func world() : (W.World, [W.Mark]) {
          let w = W.World(12, 0);
          w.window(3, UndoLog.RING_BYTES);
          let marks = List.empty<W.Mark>();
          marks.add(w.mark());
          for (i in Nat.range(1, 7)) {
            ignore w.fund(p2wpkh(i));
            marks.add(w.mark());
          };
          assert w.log.floor == 3 and w.log.count == 3;
          (w, marks.toArray());
        };
        func expectHalted(w : W.World) {
          expectRaw(w, #halted);
          switch (w.engine.halted) {
            case (?t) assert t.contains(#text "a reorg below the window");
            case null Runtime.trap("not halted");
          };
          assert w.raw.expectedSet(w.chain, ?w.eng()).wtxids == #halted;
          assert not w.raw.workPending(w.chain, w.eng());
        };

        // A fork point below the floor: halted at once, nothing undone.
        do {
          let (w, marks) = world();
          let before = w.dump();
          ignore headers(w, marks[2].tip, 2, 5, 1);
          expectHalted(w);
          M.expectSameDump(w.dump(), before);
        };

        // Undo to 4, apply X5: the window is 4 and X5, the floor still 3.
        // A fork point at 2 halts, though 2 is a window's length below X5.
        func shortened() : W.World {
          let (w, marks) = world();
          w.back(marks[4]);
          let x5 = w.blockOf([], p2wpkh(50), false);
          ignore headers(w, x5.hash, 5, 2, 2);
          expectRaw(w, #undo { hash = marks[6].tip });
          ignore undo(w, 1);
          ignore w.upload(x5, 10, 10);
          w.notHalted();
          assert w.log.floor == 3 and w.log.count == 2;
          newestIs(w, (x5.hash, 5));
          w;
        };
        do {
          let w = shortened();
          ignore headers(w, (switch (w.chain.canonicalAt(2)) { case (?b) b.hash; case null Runtime.trap("no 2") }), 2, 6, 3);
          expectHalted(w);
        };
        // A fork point at the floor: X5 and 4 are undone, down to 3.
        do {
          let w = shortened();
          let three = switch (w.chain.canonicalAt(3)) { case (?b) b.hash; case null Runtime.trap("no 3") };
          ignore headers(w, three, 3, 5, 4);
          ignore undo(w, 1);
          w.notHalted();
          newestIs(w, (three, 3));
          assert w.log.count == 0 and w.log.floor == 3 and w.log.undone == 4;
        };
      },
    );

    test(
      "a block that failed a check is undone, and a reorg that replaces it lets the raw upload go on",
      func() {
        let rng = M.Rng(50);
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let before = w.dump();
        let m = w.mark();
        let c = w.take(0);
        // Block 2 pays out more than its input.
        let bad = B.tx(D, [(c.txid, 0)], [(c.amount + 1, p2wpkh(3))], null, 0);
        w.height += 1;
        let b2 = B.mkBlockWith(D, w.tip, w.height, [(BlockEngine.subsidy(2), p2wpkh(2))], [bad], false, null);
        B.add(D, w.chain, b2);
        assert B.errText(B.pushStep(D, w.raw, w.chain, w.eng(), b2.hash, 0, b2.txs.map<B.Tx, RawBlocks.Entry>(func(t) = #whole(t.full)), B.steps(1_000))).contains(#text "pays out more than its inputs");
        ignore undo(w, 1);
        expectRaw(w, #invalidBlock { hash = b2.hash });
        M.expectSameDump(w.dump(), before);
        // X2 and X3 replace it.
        w.back(m);
        let x2 = build(w, rng, M.scriptPool(2), 5);
        let x3 = build(w, rng, M.scriptPool(2), 5);
        switch (w.raw.expectedSet(w.chain, ?w.eng()).raw) {
          case (#raw x) assert x.hash == x2.hash;
          case (#waiting _) {};
          case x Runtime.trap(debug_show x);
        };
        upload(w, x2, rng);
        upload(w, x3, rng);
        w.checkSet();
        assert w.raw.status(w.chain).invalid_block == null;
      },
    );

    test(
      "late frees: queued when a log leaves the window, done by the steps without holding the upload; dropped by an undo",
      func() {
        let rng = M.Rng(60);
        let w = W.World(12, 0);
        w.window(2, UndoLog.RING_BYTES);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        // Block 2: 40 multisig addresses (long scripts).
        func multisig(i : Nat) : Blob = M.multisig(1, 33, 5_000 + i);
        let t1 = w.pay([c], Array.tabulate<B.Out>(41, func(i) = if (i < 40) (1_000, multisig(i)) else (c.amount - 50_000 : Nat, p2wpkh(2))), null, 0);
        let b2 = w.blockOf([t1], p2wpkh(2), false);
        upload(w, b2, rng);
        checkAllocs(w);
        // Block 3 empties them: 40 late frees in its log.
        let before3 = w.dump();
        let p3 = (w.tip, w.height);
        let coins = w.takeWhere(func(x) = x.amount == 1_000, 40);
        let b3 = w.blockOf([w.pay(coins, [(30_000, p2wpkh(3))], null, 1)], p2wpkh(2), false);
        let m3 = w.mark();
        upload(w, b3, rng);
        switch (UndoLog.newest(w.log)) { case (?l) assert l.frees.size() == 40; case null assert false };
        checkAllocs(w);
        let after3 = w.dump();
        // Undone: the records are re-created with their scripts, and the
        // frees go with the log.
        ignore headers(w, p3.0, p3.1, 2, 1);
        ignore undo(w, 7);
        M.expectSameDump(w.dump(), before3);
        checkAllocs(w);
        assert UndoLog.pendingFrees(w.log) == 0;
        // Back, block 3 again, then three blocks: block 3 leaves the window
        // with the second, whose call does 5 steps.
        w.back(m3);
        let b4 = w.blockOf([], p2wpkh(4), false);
        let b5 = w.blockOf([], p2wpkh(5), false);
        let b6 = w.blockOf([], p2wpkh(6), false);
        upload(w, b3, rng);
        M.expectSameDump(w.dump(), after3);
        upload(w, b4, rng);
        assert w.log.floor == 2;
        // Block 5: one output in the step after its push, then 4 frees, and
        // later steps the rest. The raw upload goes on meanwhile.
        ignore B.get(B.pushStep(D, w.raw, w.chain, w.eng(), b5.hash, 0, [#whole(b5.txs[0].full)], B.steps(5)));
        assert w.log.floor == 3;
        assert UndoLog.pendingFrees(w.log) == 36;
        assert w.raw.workPending(w.chain, w.eng());
        expectRaw(w, #raw { hash = b6.hash; pos = 0; piece = null });
        checkAllocs(w);
        assert B.drain(D, w.raw, w.chain, w.eng(), 10) == 4;
        assert UndoLog.pendingFrees(w.log) == 0;
        checkAllocs(w);
        upload(w, b6, rng);
        w.checkSet();
      },
    );

    test(
      "the collision case: Probed records, across three blocks",
      func() {
        // A and B collide on their 1-byte key K0, both P2WPKH.
        let w = W.World(1, 0);
        func key(s : Blob) : Blob = w.engine.set.addressKey(D, (do { D.reset(); D.writeBlob(s); D.sum() }), 0);
        // Away from the keys of the other scripts here.
        let used = [1, 7, 8, 9, 10].map<Nat, Blob>(func(i) = key(p2wpkh(i)));
        var pair : ?(Blob, Blob) = null;
        label find for (i in Nat.range(100, 400)) for (j in Nat.range(i + 1, 400)) {
          let k = key(p2wpkh(i));
          if (p2wpkh(i) != p2wpkh(j) and k == key(p2wpkh(j)) and used.find(func(u : Blob) : Bool = u == k) == null) { pair := ?(p2wpkh(i), p2wpkh(j)); break find };
        };
        let (a, b) = switch pair { case (?p) p; case null Runtime.trap("no colliding pair") };
        let rng = M.Rng(70);
        ignore w.fund(p2wpkh(1));
        ignore w.fund(a); // A at K0
        let atFork = w.dump();
        let fork = (w.tip, w.height);
        // X: A's last UTXO spent, A deleted.
        let ca = w.takeWhere(func(x) = x.script == a, 1);
        let fee = w.takeWhere(func(x) = x.script == p2wpkh(1), 1);
        let x = w.blockOf([w.pay(ca, [(ca[0].amount, p2wpkh(7))], null, 0)], p2wpkh(8), false);
        upload(w, x, rng);
        assert w.engine.set.addressOf(D, a) == null;
        let afterX = w.dump();
        // Y: an output pays B, which lands at K0.
        let y = w.blockOf([w.pay(fee, [(1_000, b), (fee[0].amount - 2_000 : Nat, p2wpkh(9))], null, 1)], p2wpkh(8), false);
        upload(w, y, rng);
        switch (w.engine.set.addressOf(D, b)) { case (?r) assert r.key == key(b) and not r.probed; case null assert false };
        let afterY = w.dump();
        // Z: an output pays A again: it passes B, setting B's flag, and
        // lands at K1.
        let change = w.takeWhere(func(x) = x.script == p2wpkh(9), 1);
        let z = w.blockOf([w.pay(change, [(1_000, a), (change[0].amount - 2_000 : Nat, p2wpkh(10))], null, 2)], p2wpkh(8), false);
        upload(w, z, rng);
        switch (w.engine.set.addressOf(D, b)) { case (?r) assert r.probed; case null assert false };
        switch (w.engine.set.addressOf(D, a)) { case (?r) assert r.key != key(a); case null assert false };
        switch (UndoLog.newest(w.log)) {
          case (?l) {
            var probed = 0;
            for (r in recordsOf(w.log, l).values()) switch r { case (#probed p) if (p.key == key(b)) probed += 1; case _ {} };
            assert probed == 1;
          };
          case null assert false;
        };
        w.checkSet();
        // Undone, block by block: without the Probed record, B would stay
        // at K0, probed and empty, and re-creating A would find K0 taken.
        ignore headers(w, fork.0, fork.1, 4, 1);
        let ends = endsOf(w.log);
        func undoOne() {
          let marked = w.log.undoing;
          while (w.log.undoing == marked) {
            undoCall(w, 1);
            checkPause(w, ends);
          };
        };
        // One block per call sequence: stop at each block boundary.
        expectRaw(w, #undo { hash = z.hash });
        undoOne();
        M.expectSameDump(w.dump(), afterY);
        expectRaw(w, #undo { hash = y.hash });
        undoOne();
        M.expectSameDump(w.dump(), afterX);
        expectRaw(w, #undo { hash = x.hash });
        undoOne();
        M.expectSameDump(w.dump(), atFork);
        w.checkInvariants();
      },
    );

    test(
      "storing runs RAW_AHEAD blocks ahead of applying, and the steps catch up",
      func() {
        let w = W.World(12, 0);
        ignore w.fund(p2wpkh(1));
        let c = w.take(0);
        let t = w.pay([c], [(c.amount - 1_000 : Nat, p2wpkh(3))], ?10, 0);
        let b2 = w.blockOf([t], p2wpkh(2), true);
        let b3 = w.blockOf([], p2wpkh(4), false);
        let b4 = w.blockOf([], p2wpkh(5), false);
        // Blocks 2 and 3 stored, nothing applied: block 4 waits.
        storeAll(w, b2);
        expectRaw(w, #raw { hash = b3.hash; pos = 0; piece = null });
        storeAll(w, b3);
        expectRaw(w, #waiting { reason = #applying });
        assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), b4.hash, 0, [#whole(b4.txs[0].full)])) == "the raw upload is waiting: #applying";
        storedIs(w, (b3.hash, 3));
        newestIs(w, (w.chain.canonicalAt(1) |> unwrap(_).hash, 1));
        assert w.ahead.size() == 1;
        // A step of 4 units applies block 2 (its coinbase's two outputs,
        // the payout and the witness commitment, then the transaction's
        // input and output) and pauses before block 3, which becomes the
        // block in progress: block 4 may be stored.
        assert w.raw.workPending(w.chain, w.eng());
        assert w.raw.step(w.chain, D, w.eng(), B.steps(4)) == null;
        newestIs(w, (b2.hash, 2));
        assert w.ahead.size() == 0;
        expectRaw(w, #raw { hash = b4.hash; pos = 0; piece = null });
        storeAll(w, b4);
        expectRaw(w, #waiting { reason = #applying });
        storedIs(w, (b4.hash, 4));
        // The steps catch up.
        assert B.drain(D, w.raw, w.chain, w.eng(), 1_000) == 1;
        newestIs(w, (b4.hash, 4));
        storedIs(w, (b4.hash, 4));
        expectRaw(w, #waiting { reason = #txids });
        assert w.raw.statusSet(w.chain, ?w.eng()).in_progress == null;
        w.checkSet();
        assert w.record(2).fees == 1_000;
        assert w.record(4).outputsTotal == w.record(3).outputsTotal + 1;
      },
    );

    test(
      "blocks stored ahead: dropped by a reorg that displaces them, or with the block below them",
      func() {
        // A reorg above the block in progress: only block 3 goes.
        do {
          let w = W.World(12, 0);
          ignore w.fund(p2wpkh(1));
          let b2 = w.blockOf([], p2wpkh(2), false);
          let b3 = w.blockOf([], p2wpkh(3), false);
          storeAll(w, b2);
          storeAll(w, b3);
          ignore headers(w, b2.hash, 2, 2, 1);
          assert w.ahead.size() == 0;
          assert w.log.undoing == null;
          storedIs(w, (b2.hash, 2));
          expectRaw(w, #waiting { reason = #txids });
          ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
          newestIs(w, (b2.hash, 2));
        };
        // A reorg that displaces the block being applied, begun: it is
        // undone, and block 3 goes with it.
        do {
          let w = W.World(12, 0);
          let b1 = w.fund(p2wpkh(1));
          let before = w.dump();
          let b2 = w.blockOf([], p2wpkh(2), false);
          let b3 = w.blockOf([], p2wpkh(3), false);
          storeAll(w, b2);
          storeAll(w, b3);
          assert w.raw.step(w.chain, D, w.eng(), B.steps(0)) == null; // begun, nothing applied
          ignore headers(w, b1.hash, 1, 3, 2);
          assert w.ahead.size() == 0;
          expectRaw(w, #undo { hash = b2.hash });
          ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
          newestIs(w, (b1.hash, 1));
          storedIs(w, (b1.hash, 1));
          M.expectSameDump(w.dump(), before);
        };
        // A failed check while block 2 is applied: block 3 goes with it.
        do {
          let w = W.World(12, 0);
          ignore w.fund(p2wpkh(1));
          let before = w.dump();
          let c = w.take(0);
          let t = B.tx(D, [(c.txid, 0)], [(c.amount + 1, p2wpkh(3))], null, 0);
          w.height += 1;
          let b2 = B.mkBlockWith(D, w.tip, w.height, [(BlockEngine.subsidy(w.height), p2wpkh(2))], [t], false, null);
          B.add(D, w.chain, b2);
          w.tip := b2.hash;
          w.nextF += 2;
          let b3 = w.blockOf([], p2wpkh(4), false);
          storeAll(w, b2);
          storeAll(w, b3);
          assert w.raw.step(w.chain, D, w.eng(), func() = true) == ?"block 2 failed a check: transaction 1 pays out more than its inputs";
          assert w.ahead.size() == 0;
          expectRaw(w, #undo { hash = b2.hash });
          ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
          expectRaw(w, #invalidBlock { hash = b2.hash });
          assert not w.raw.workPending(w.chain, w.eng());
          M.expectSameDump(w.dump(), before);
        };
        // A block stored ahead that fails a second check in its second
        // chunk: it alone is dropped and flagged; block 2 is still applied.
        do {
          let w = W.World(12, 0);
          ignore w.fund(p2wpkh(1));
          let b2 = w.blockOf([], p2wpkh(2), false);
          let c = w.take(0);
          let t = B.tx(D, [(c.txid, 0)], [(c.amount, p2wpkh(3))], ?10, 0);
          w.height += 1;
          let b3 = B.mkBlockWith(D, w.tip, w.height, [(BlockEngine.subsidy(w.height), p2wpkh(5))], [t], true, ?1);
          B.add(D, w.chain, b3);
          w.tip := b3.hash;
          storeAll(w, b2);
          B.uploadWtxids(D, w.raw, w.chain, w.eng(), b3);
          ignore B.get(B.pushBoth(D, w.raw, w.chain, w.eng(), b3.hash, 0, [#whole(b3.txs[0].full)]));
          assert w.ahead.size() == 1;
          assert B.errText(B.pushBoth(D, w.raw, w.chain, w.eng(), b3.hash, 1, [#whole(b3.txs[1].full)])).contains(#text "block 3 failed a check: the txid of transaction 1 doesn't match");
          assert w.ahead.size() == 0;
          assert w.log.undoing == null;
          expectRaw(w, #invalidBlock { hash = b3.hash });
          ignore B.drain(D, w.raw, w.chain, w.eng(), 1_000);
          newestIs(w, (b2.hash, 2));
          expectRaw(w, #invalidBlock { hash = b3.hash });
        };
      },
    );
  },
);
