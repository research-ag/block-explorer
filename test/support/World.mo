// Test support for the block engine: a world of a chain from genesis, the
// raw upload, the engine with its UTXO set, the reference model, and a
// wallet of the unspent outpoints to build transactions from.

import Array "mo:core/Array";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";
import Script "mo:bitcoin-primitives/Script";

import BlockEngine "../../src/block_explorer/BlockEngine";
import DeletionIndex "../../src/block_explorer/DeletionIndex";
import Chain "../../src/block_explorer/Chain";
import RawBlocks "../../src/block_explorer/RawBlocks";
import UndoLog "../../src/block_explorer/UndoLog";
import UtxoSet "../../src/block_explorer/UtxoSet";
import B "Blocks";
import M "SetModel";

module {

  public type Coin = { txid : Blob; f : Nat; vout : Nat; amount : Nat; script : Blob };

  public func p2wpkh(seed : Nat) : Blob = Script.witness(0, M.bytes(20, seed));

  // Where a world stands: its tip, the wallet and the model, to build a
  // competing branch from (World.back).
  public type Mark = { tip : Blob; height : Nat; nextF : Nat; wallet : [Coin]; coins : [(M.Outpoint, UtxoSet.Coin)] };

  // A transaction with its outputs and its fee.
  public type Paid = (B.Tx, [B.Out], Nat);

  // `pinCount`: the snapshot's chunk count; 0 for none.
  public class World(keyBytes : Nat, pinCount : Nat) {
    let d = Sha256.new(#sha256);
    let cg = B.newChain();
    public let chain : Chain.State = cg.0;
    public var tip : Blob = cg.1;
    public var height = 0;
    public var nextF = 1; // the genesis coinbase is F 0
    // Re-seated by the loader's tests, for a snapshot above genesis.
    public var raw = RawBlocks.newState(0);
    public var engine = BlockEngine.new(UtxoSet.testConfig(keyBytes), { root = ""; count = pinCount; height = 0; hash = cg.1 });
    // The undo log (step 1e), its floor at the snapshot's block. Re-seated
    // with the engine (`seat`), or for a smaller window or ring.
    public var log = UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, 0, cg.1);
    // The deletion index (step 1g), re-seated with the log.
    public var index = DeletionIndex.forLog(log);
    public let model = M.Model();
    public let wallet = List.empty<Coin>();

    // From which height the records' fee rates are served (main.mo's
    // `ratesFrom`): every block here, unless a test sets it.
    public var ratesFrom = 0;

    // The engine with its log and index, as the raw upload takes it.
    // What the raw upload does goes to `onApply` (the mempool's sync, in
    // its tests).
    public var onApply : BlockEngine.Apply -> () = BlockEngine.noApply;

    // The raw upload's blocks stored ahead of the block being applied
    // (main.mo's `rawAhead`). Cleared with `raw` when a test re-seats it.
    public let ahead = List.empty<RawBlocks.Progress>();

    public func eng() : BlockEngine.Engine = { state = engine; log; index; ratesFrom; onApply; ahead };

    // A new engine, its log's floor at `height` and `hash` (the snapshot's
    // block), with the window and ring of the log before.
    public func seat(e : BlockEngine.State, height : Nat, hash : Blob) {
      engine := e;
      log := UndoLog.new(log.window, log.ringBytes, height, hash);
      index := DeletionIndex.forLog(log);
    };

    // Where the world stands (Mark).
    public func mark() : Mark = {
      tip;
      height;
      nextF;
      wallet = wallet.toArray();
      coins = model.coins.entries().toArray();
    };

    // Back to `m`: the next block builds on its tip, from its wallet and
    // model. The chain and the uploads are untouched.
    public func back(m : Mark) {
      tip := m.tip;
      height := m.height;
      nextF := m.nextF;
      wallet.clear();
      for (c in m.wallet.values()) wallet.add(c);
      model.coins.clear();
      for ((o, c) in m.coins.values()) model.coins.add(M.compareOutpoint, o, c);
    };

    // The set's full dump (M.fullDump).
    public func dump() : [Text] = M.fullDump(engine.set);

    // A log with a window of `n` blocks and a ring of `ringBytes`, before
    // any block is applied.
    public func window(n : Nat, ringBytes : Nat64) {
      if (log.count != 0) Runtime.trap("World.window: blocks are logged already");
      log := UndoLog.new(n, ringBytes, log.floor, log.floorHash);
      index := DeletionIndex.forLog(log);
    };

    // Take the coin at `i` of the wallet (swapped with the last).
    public func take(i : Nat) : Coin {
      let c = wallet.at(i);
      let last = wallet.size() - 1 : Nat;
      wallet.put(i, wallet.at(last));
      ignore wallet.removeLast();
      c;
    };

    // Take up to `n` coins that `pred` holds for, in wallet order.
    public func takeWhere(pred : Coin -> Bool, n : Nat) : [Coin] {
      let taken = List.empty<Coin>();
      let kept = List.empty<Coin>();
      for (c in wallet.values()) if (taken.size() < n and pred(c)) taken.add(c) else kept.add(c);
      wallet.clear();
      for (c in kept.values()) wallet.add(c);
      taken.toArray();
    };

    // The outputs of the transaction at F `f`, into the model and the
    // wallet.
    public func received(txid : Blob, f : Nat, outs : [B.Out]) {
      for (v in outs.keys()) {
        let (amount, script) = outs[v];
        model.add(f, v, amount, script);
        if (not Script.isUnspendable(script)) wallet.add({ txid; f; vout = v; amount; script });
      };
    };

    // A transaction spending `coins` (taken from the wallet already) to
    // `outs`, the rest as fee. The coins leave the model.
    public func pay(coins : [Coin], outs : [B.Out], witness : ?Nat, lock : Nat) : Paid {
      var inSum = 0;
      for (c in coins.values()) { inSum += c.amount; ignore model.spend(c.f, c.vout) };
      var outSum = 0;
      for ((a, _) in outs.values()) outSum += a;
      (B.tx(d, coins.map<Coin, B.In>(func(c) = (c.txid, c.vout)), outs, witness, lock), outs, inSum - outSum : Nat);
    };

    // The next block, of `others` with a coinbase paying `payouts`, added to
    // the chain (header and txids). Nothing received.
    public func block(payouts : [B.Out], others : [B.Tx], committed : Bool) : B.Blk {
      height += 1;
      let b = B.mkBlock(d, tip, height, payouts, others, committed);
      B.add(d, chain, b);
      tip := b.hash;
      nextF += b.txs.size();
      b;
    };

    // The next block, of `txs`, its coinbase taking the subsidy and the
    // fees to `script`; every output received.
    public func blockOf(txs : [Paid], script : Blob, committed : Bool) : B.Blk {
      let first = nextF;
      var fees = 0;
      for ((_, _, f) in txs.values()) fees += f;
      let payout = [(BlockEngine.subsidy(height + 1) + fees, script)];
      let b = block(payout, txs.map<Paid, B.Tx>(func(t) = t.0), committed);
      received(b.txs[0].txid, first, payout);
      for (i in txs.keys()) received(txs[i].0.txid, first + 1 + i, txs[i].1);
      b;
    };

    // Upload block `b` (the next): see B.uploadRaw. The number of calls.
    public func upload(b : B.Blk, perChunk : Nat, perCall : Nat) : Nat = B.uploadRaw(d, raw, chain, eng(), b, perChunk, perCall);

    // A block of its coinbase alone, taking the subsidy to `script`,
    // uploaded.
    public func fund(script : Blob) : B.Blk {
      let b = blockOf([], script, false);
      ignore upload(b, 10, 1_000);
      notHalted();
      b;
    };

    // The set's invariants (UtxoSet.check), without the model.
    public func checkInvariants() = M.expectClean(engine.set.check(d));

    public func checkSet() {
      M.expectClean(engine.set.check(d));
      M.expectNone(M.diff(engine.set, model));
    };

    public func record(h : Nat) : RawBlocks.Record = switch (raw.recordAt(h)) {
      case (?r) r;
      case null Runtime.trap("no record at " # h.toText());
    };

    public func notHalted() {
      switch (engine.halted) { case (?why) Runtime.trap("halted: " # why); case null {} };
    };

    // Block `b`'s record has the fees and fee rates of `fee(i)` for each
    // transaction i >= 1.
    public func expectFees(b : B.Blk, fee : Nat -> Nat) {
      let (fees, rates) = B.expectedFees(b, fee);
      let r = record(b.height);
      if (r.fees != fees) Runtime.trap("fees " # r.fees.toText() # ", expected " # fees.toText());
      if (r.feeRates != rates) Runtime.trap("fee rates " # debug_show r.feeRates # ", expected " # debug_show rates);
    };
  };
};
