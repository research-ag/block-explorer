// A canister for step 1c's end-to-end test (docs/utxo-set-spec.md, 1c.5)
// on a local replica, with mainnet data staged from our node
// (scripts/body-uploader/src/set-e2e.ts drives it):
//
//   1. a chain rooted at a mainnet header at its real height: placeholders
//      below it (`fill_placeholders`), the txids of the snapshot's old
//      transactions (`seed_txids`, in F order, renumbered from 0 by the
//      converter's --rebase), then the root (`init_root`) and the chain
//      above it, headers unchecked and bodies as push_body takes them;
//   2. the snapshot at the root's height, pinned (`pin`) and loaded chunk
//      by chunk with proofs (`load_chunk`), on the set with mainnet roots;
//   3. the blocks above it replayed through the wtxid and raw uploads:
//      push_raw stores, and a chain of self-calls applies, one step of
//      BlockEngine.APPLY_LIMIT a message, as block_explorer's ("Storing
//      apart from applying");
//   4. each replayed block's fee fields (`record_at`) compared with the
//      node's; the set read out (`dump_page`) and compared with the node's
//      dumptxoutset at the tip, by outpoint, amount and script.
//
// With step 1e's undo log (floor at the pin, block_explorer's window and
// ring), set-e2e's reorg run (REORG=1) pushes competing headers over
// applied blocks: the chain's steps undo them (#undo), started by the
// header push that sets the mark, and apply the winning branch again.
//
// inspect checks the uploads and the loader as block_explorer's would
// (full = false). Each update records its instructions, for the cost model.
//
// Not deployed anywhere but a local replica; anyone can reset it.

import Prim "mo:⛔";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Error "mo:core/Error";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Time "mo:core/Time";

import Sha256 "mo:sha2/Sha256";

import BlockEngine "../../src/block_explorer/BlockEngine";
import DeletionIndex "../../src/block_explorer/DeletionIndex";
import Chain "../../src/block_explorer/Chain";
import Headers "../../src/block_explorer/Headers";
import RawBlocks "../../src/block_explorer/RawBlocks";
import RawProgress "../../src/block_explorer/RawProgress";
import UndoLog "../../src/block_explorer/UndoLog";
import UtxoSet "../../src/block_explorer/UtxoSet";

actor SetHarness {

  type Cost = {
    method : Text;
    instructions : Nat;
    inputs : Nat; // applied in the call
    outputs : Nat;
    bytes : Nat; // brought by the call
    coins : Nat; // loaded in the call
  };

  type Entry = { txid : Blob; vout : Nat; amount : Nat; script : Blob };

  transient let sha = Sha256.new(#sha256);
  transient var chain : Chain.State = Chain.emptyForTestAt(Headers.KEY_SIZE);
  transient var raw : RawBlocks.State = RawBlocks.newState(0);
  transient var engine : ?BlockEngine.State = null;
  transient var log : ?UndoLog.State = null; // step 1e: the engine's undo log
  transient var index : ?DeletionIndex.State = null; // step 1g: the deletion index
  transient let ahead = List.empty<RawProgress.Progress>(); // the blocks stored ahead
  transient let costs = List.empty<Cost>();

  func now() : Nat = Prim.performanceCounter(0).toNat();

  func budget() : Bool = now() < BlockEngine.APPLY_LIMIT;

  func theEngine() : BlockEngine.State = switch engine {
    case (?e) e;
    case null Prim.trap("not pinned");
  };

  // The engine with its log and index, as block_explorer's live().
  func live() : ?BlockEngine.Engine = switch (engine, log, index) {
    case (?state, ?log, ?index) ?{ state; log; index; ratesFrom = 0; onApply = BlockEngine.noApply; ahead };
    case _ null;
  };

  public func reset() : async () { resetAt(Headers.KEY_SIZE) };

  // As `reset`, with header keys of the full hash (Headers.HASH_SIZE), so
  // that headers need no proof of work: the 28-byte production key takes
  // only hashes whose last 4 bytes are zero. For the synthetic branches of
  // the reorg runs (set-e2e REORG, reorg-depth).
  public func reset_any_work() : async () { resetAt(Headers.HASH_SIZE) };

  func resetAt(keySize : Nat) {
    chain := Chain.emptyForTestAt(keySize);
    raw := RawBlocks.newState(0);
    engine := null;
    log := null;
    index := null;
    ahead.clear();
    held := false;
    costs.clear();
  };

  // Placeholders, at most `limit` this call, up to `height` headers.
  public func fill_placeholders(height : Nat, limit : Nat) : async Nat {
    chain.fillPlaceholdersForTest(height, limit);
  };

  // The txids of transactions below the root, with their heights, in F
  // order. Returns the next F.
  public func seed_txids(entries : [(Blob, Nat32)]) : async Nat {
    chain.seedTxidsForTest(entries.map<(Blob, Nat32), (Blob, Nat)>(func((t, h)) = (t, h.toNat())));
  };

  // The root header at `height`; the raw upload starts above it.
  public shared ({ caller }) func init_root(root_header : Blob, height : Nat) : async () {
    chain.initRootAtForTest(sha, root_header, height, (Time.now() / 1_000_000_000).toNat().toNat32(), caller);
    raw := RawBlocks.newState(height);
  };

  // The snapshot: its root, chunk count, height and block hash (internal);
  // the undo log's floor at the pin, with block_explorer's window and ring.
  public func pin(root : Blob, count : Nat, height : Nat, hash : Blob) : async () {
    engine := ?BlockEngine.new(UtxoSet.MAINNET, { root; count; height; hash });
    let l = UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, height, hash);
    log := ?l;
    index := ?DeletionIndex.forLog(l);
  };

  // A header, then a sync, as block_explorer's push_header: a reorg it
  // causes sets the mark at once (or halts the set, below the window), and
  // set_status agrees with expected_next. Its instructions are recorded:
  // a push that reorgs rolls back every displaced block's txids in the
  // message (reorg-depth.ts measures how deep it can go).
  public shared ({ caller }) func push_header(raw_header : Blob) : async Result.Result<Nat, Text> {
    let was = marked();
    let r = chain.pushUnchecked(sha, raw_header, Time.now() / 1_000_000_000, caller).mapOk(func(ok) = ok.height);
    raw.syncSet(chain, live());
    costs.add({ method = "push_header"; instructions = now(); inputs = 0; outputs = 0; bytes = raw_header.size(); coins = 0 });
    if (not was and marked()) ignore await* startChain();
    r;
  };

  public func push_body(block_hash_internal : Blob, txids : [Blob], coinbase_tx : Blob) : async Result.Result<Nat, Text> {
    chain.pushBody(block_hash_internal, txids, coinbase_tx).mapOk(func(ok) = ok.height);
  };

  public func load_chunk(index : Nat, chunk : Blob, proof : [Blob]) : async Result.Result<BlockEngine.LoadOk, Text> {
    let r = theEngine().loadChunk(chain, sha, index, chunk, proof, true);
    switch r {
      case (#ok ok) costs.add({ method = "load_chunk"; instructions = now(); inputs = 0; outputs = 0; bytes = chunk.size(); coins = ok.coins });
      case (#err _) {};
    };
    r;
  };

  // What load_chunk's checks before any hash take, in instructions
  // (precheckChunk, in a query): what a stray or out-of-order call costs,
  // since inspect makes no check of load_chunk.
  public query func load_check_cost(index : Nat, chunk : Blob, proof : [Blob]) : async Result.Result<Nat, Text> {
    let r = theEngine().precheckChunk(chain, index, chunk, proof);
    let n = now();
    r.mapOk(func(_) = n);
  };

  public func push_wtxids(
    block_hash_internal : Blob,
    start : RawBlocks.WtxidStart,
    wtxids : [Blob],
    proof : [Blob],
  ) : async Result.Result<RawBlocks.WtxidOk, Text> {
    raw.pushWtxidsSet(chain, sha, block_hash_internal, start, wtxids, proof, true, live());
  };

  // The applied inputs and outputs of a call, from the engine's counters.
  func record(method : Text, bytes : Nat, f : () -> ()) {
    let e = theEngine();
    let (i0, o0) = (e.inputs, e.outputs);
    f();
    costs.add({ method; instructions = now(); inputs = e.inputs - i0 : Nat; outputs = e.outputs - o0 : Nat; bytes; coins = 0 });
  };

  public func push_raw(block_hash_internal : Blob, pos : Nat, entries : [RawBlocks.Entry]) : async Result.Result<RawBlocks.RawOk, Text> {
    var r : Result.Result<RawBlocks.RawOk, Text> = #err("");
    var bytes = 0;
    for (e in entries.values()) bytes += switch e {
      case (#whole b) b.size();
      case (#head b) b.size();
      case (#tail t) t.bytes.size();
      case (#middle m) m.bytes.size();
    };
    record("push_raw", bytes, func() { r := raw.pushRawSet(chain, sha, block_hash_internal, pos, entries, true, live()) });
    ignore await* startChain();
    r;
  };

  // The chain that applies, as block_explorer's (main.mo): one flag, the
  // loop awaiting one self-call per step, the `try` around the loop. Each
  // step is recorded as "step". `held` (set-e2e's reorg run, to see the
  // mark before the undo): no chain starts, and a running one ends after
  // its step.
  transient var held = false;
  transient var chainStarted : ?Int = null;
  transient var chainSteps : Nat = 0;
  transient var lastError : ?Text = null;
  transient var lastFailedCheck : ?Text = null;

  func workPending() : Bool = switch (live()) {
    case (?en) raw.workPending(chain, en);
    case null false;
  };

  func applyStep() {
    let ?en = live() else return;
    record("step", 0, func() {
      switch (raw.step(chain, sha, en, budget)) {
        case (?why) lastFailedCheck := ?why;
        case null {};
      };
    });
    chainSteps += 1;
  };

  func runChain() : async () {
    try {
      while (not held and workPending()) { await async { applyStep() } };
    } catch e {
      lastError := ?e.message();
    } finally {
      chainStarted := null;
    };
  };

  func startChain() : async* Bool {
    if (held or chainStarted != null or not workPending()) return false;
    chainStarted := ?Time.now();
    try {
      ignore runChain();
      true;
    } catch e {
      chainStarted := null;
      lastError := ?("the chain's send failed: " # e.message());
      false;
    };
  };

  func marked() : Bool = switch log {
    case (?l) l.undoing != null;
    case null false;
  };

  public func resume() : async Bool { await* startChain() };

  public func hold(h : Bool) : async () { held := h };

  // Where the chain stands: whether it runs, whether work is pending, the
  // steps so far, and the last trap or failed check.
  public query func applying() : async { running : Bool; pending : Bool; steps : Nat; last_error : ?Text; last_failed_check : ?Text } {
    {
      running = chainStarted != null;
      pending = workPending();
      steps = chainSteps;
      last_error = lastError;
      last_failed_check = lastFailedCheck;
    };
  };

  public query func expected_next() : async RawBlocks.Expected = raw.expectedSet(chain, live());

  public query func status() : async RawBlocks.Status = raw.status(chain);

  // A replayed block's record: its fee fields above all.
  public query func record_at(height : Nat) : async ?RawBlocks.Record = raw.recordAt(height);

  public query func set_status() : async ?BlockEngine.Status = switch (live()) {
    case (?en) ?BlockEngine.status(en);
    case null null;
  };

  public query func costs_from(from : Nat) : async [Cost] {
    let n = costs.size();
    if (from >= n) return [];
    costs.toArray().sliceToArray(from, n);
  };

  // The live entries of a UTXO map (`high`: the one for vouts of 2^16 and
  // up) from leaf `from`, until about `max_bytes`; with txids, from the
  // txid trie. `next` is where the next page starts.
  public query func dump_page(high : Bool, from : Nat, max_bytes : Nat) : async { entries : [Entry]; next : Nat; leaves : Nat } {
    let set = theEngine().set;
    let out = List.empty<Entry>();
    var i = from;
    var bytes = 0;
    var leaves = 0;
    label pages loop {
      let p = set.dumpPage(high, i, 64);
      leaves := p.leaves;
      for (e in p.entries.values()) {
        let txid = switch (chain.txidAtIndex(e.f)) { case (?(t, _)) t; case null Prim.trap("no txid at " # e.f.toText()) };
        out.add({ txid; vout = e.vout; amount = e.amount; script = e.script });
        bytes += 50 + e.script.size();
      };
      i := Nat.min(i + 64, leaves);
      if (i >= leaves or bytes >= max_bytes) break pages;
    };
    { entries = out.toArray(); next = i; leaves };
  };

  // The set's invariants (UtxoSet.checkRecords), over leaves
  // [from, from + n) of one record map, going on with `walk`, at most
  // UtxoSet.CHECK_BUDGET units of work, as block_explorer's check_page: the
  // violations, at most 50 a page, and where the next page starts. A query:
  // it reads only, and its limit is above an update's.
  public query func check_page(other : Bool, from : Nat, n : Nat, walk : ?UtxoSet.Walk) : async UtxoSet.CheckPage {
    theEngine().set.checkRecords(sha, other, from, n, walk, UtxoSet.CHECK_BUDGET);
  };

  // The totals over all pages (UtxoSet.checkTotals).
  public query func check_totals(listed : Nat, flagged : Nat) : async [Text] {
    theEngine().set.checkTotals(listed, flagged);
  };

  public query func set_stats() : async ?UtxoSet.Stats = switch engine {
    case (?e) ?e.set.stats();
    case null null;
  };

  system func inspect({
    caller : Principal;
    arg : Blob;
    msg : {
      #check_page : () -> (Bool, Nat, Nat, ?UtxoSet.Walk);
      #applying : () -> ();
      #check_totals : () -> (Nat, Nat);
      #costs_from : () -> Nat;
      #dump_page : () -> (Bool, Nat, Nat);
      #expected_next : () -> ();
      #fill_placeholders : () -> (Nat, Nat);
      #hold : () -> Bool;
      #init_root : () -> (Blob, Nat);
      #load_check_cost : () -> (Nat, Blob, [Blob]);
      #load_chunk : () -> (Nat, Blob, [Blob]);
      #pin : () -> (Blob, Nat, Nat, Blob);
      #push_body : () -> (Blob, [Blob], Blob);
      #push_header : () -> Blob;
      #push_raw : () -> (Blob, Nat, [RawBlocks.Entry]);
      #push_wtxids : () -> (Blob, RawBlocks.WtxidStart, [Blob], [Blob]);
      #record_at : () -> Nat;
      #reset : () -> ();
      #resume : () -> ();
      #reset_any_work : () -> ();
      #seed_txids : () -> [(Blob, Nat32)];
      #set_stats : () -> ();
      #set_status : () -> ();
      #status : () -> ();
    };
  }) : Bool {
    ignore caller;
    ignore arg;
    switch msg {
      case (#push_wtxids fetch) {
        let (hash, start, wtxids, proof) = fetch();
        isOk(raw.pushWtxidsSet(chain, sha, hash, start, wtxids, proof, false, live()));
      };
      case (#push_raw fetch) {
        let (hash, pos, entries) = fetch();
        isOk(raw.pushRawSet(chain, sha, hash, pos, entries, false, live()));
      };
      case (#resume _) not held and chainStarted == null and workPending();
      case (#load_chunk _) true;
      case _ true;
    };
  };

  func isOk<A, E>(r : Result.Result<A, E>) : Bool = switch r {
    case (#ok _) true;
    case (#err _) false;
  };

};
