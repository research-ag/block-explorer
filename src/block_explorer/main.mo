// Bitcoin block-header importer with full reorg support.
//
// Headers are pushed: push_header(raw) takes a single 80-byte raw header
// (push_header_hex is the hex convenience wrapper), push_headers a batch.
// The canister makes no outgoing calls.
//
// Every accepted header is stored forever, indexed by hash. Forks are
// tracked; the canonical chain is whichever fork has the most cumulative
// proof-of-work.
//
// All chain state lives in top-level stable `let`s (the two tries plus a
// `Chain.State` bundle); EOP persists them directly, so no share/unshare or
// pre/post-upgrade hooks are needed.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Cycles "mo:core/Cycles";
import Error "mo:core/Error";
import Int "mo:core/Int";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Nat32 "mo:core/Nat32";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Time "mo:core/Time";
import Random "mo:core/Random";
import Timer "mo:core/Timer";

import Prim "mo:⛔";

import Sha256 "mo:sha2/Sha256";

import PT "mo:promtracker";
import StableTrie "mo:stable-trie/Enumeration";

import Header "mo:bitcoin-primitives/Header";
import HeaderValue "HeaderValue";
import Headers "Headers";
import BlockEngine "BlockEngine";
import DeletionIndex "DeletionIndex";
import Chain "Chain";
import Checks "Checks";
import Coinbases "Coinbases";
import Cost "Cost";
import Esplora "Esplora";
import Mempool "Mempool";
import Query "Query";
import RawBlocks "RawBlocks";
import RawProgress "RawProgress";
import SnapshotPin "SnapshotPin";
import TxRecords "TxRecords";
import UndoLog "UndoLog";
import UtxoSet "UtxoSet";

actor BlockExplorer {

  // ---------------------------------------------------------------------
  // Prometheus metrics — exposed via the Esplora HTTP handler at
  // `/metrics`. We only use PullValues here: every metric is derived
  // from data structures the canister already maintains for its own
  // operation, so there's a single source of truth per metric.
  //
  // System metrics (cycles_balance, rts_memory_size, rts_heap_size,
  // canister_version, …) come from `PT.allSystemMetrics`. Chain-
  // specific values are registered below once `chain` exists.
  // ---------------------------------------------------------------------
  transient let renderer = PT.Renderer();
  renderer.addCanisterLabel(BlockExplorer);
  renderer.addValue(PT.allSystemMetrics);

  // Stateful batch gauges (watermarks reset on upgrade, like the renderer).
  // Each Gauge emits <prefix>_last/_sum/_count plus high/low watermarks.
  // Hold-down 62 s (default is 302): gauge watermarks decay after roughly
  // one scrape interval instead of five minutes.
  transient let tracker = PT.Tracker.newWith([], 62);
  renderer.addValue(tracker.toValue());
  // Heap size (rts_heap_size) sampled at the end of each batch — including
  // batches stopped early by the heap limit.
  transient let heapAfterHeadersBatch = tracker.newGauge("headers_batch_max_heap_bytes", [], []);
  transient let heapAfterTxidsBatch = tracker.newGauge("txids_batch_max_heap_bytes", [], []);
  // Number of batch entries actually processed (may be less than submitted
  // when the batch halts on an error or the heap limit).
  transient let batchSizeHeaders = tracker.newGauge("headers_batch_processed_count", [], []);
  transient let batchSizeTxids = tracker.newGauge("txids_batch_processed_count", [], []);

  // Per-call Wasm instruction counters on push_body. Snapshot the ic0
  // performanceCounter(0) at three points — method entry (approximates the
  // Candid-decode cost of the `(blob, vec blob, blob)` argument), across
  // the Bitcoin.merkleRoot(txids) call inside chain.pushBody (handed in as a
  // callback-friendly ?Gauge; the inner function updates it with the delta
  // across the merkle recompute), and at method exit (total message
  // instructions). Over time this gives us the real distribution of each
  // cost: in particular how close push_body comes to the 40B update cap
  // and whether Bitcoin.merkleRoot alone would still fit in the 200M inspect
  // budget on today's traffic (the sha2 bench put it at ~158M for a
  // 6467-tx block).
  transient let pushBodyInsnsEntry = tracker.newGauge("push_body_insns_entry", [], []);
  transient let pushBodyInsnsMerkle = tracker.newGauge("push_body_insns_merkle", [], []);
  transient let pushBodyInsnsExit = tracker.newGauge("push_body_insns_exit", [], []);

  // The same three counters for push_body_chunk, the middle one across the
  // chunk's Chunks.advance (its Merkle work; with an empty proof a full root
  // check, comparable with push_body_insns_merkle). Exit minus entry minus
  // verify is then mostly the txid trie inserts. Plus the chunk's txid
  // count, to read the counters per txid.
  transient let pushBodyChunkInsnsEntry = tracker.newGauge("push_body_chunk_insns_entry", [], []);
  transient let pushBodyChunkInsnsVerify = tracker.newGauge("push_body_chunk_insns_verify", [], []);
  transient let pushBodyChunkInsnsExit = tracker.newGauge("push_body_chunk_insns_exit", [], []);
  transient let pushBodyChunkTxids = tracker.newGauge("push_body_chunk_txids", [], []);

  // Step 1d: the instructions of each accepted load_chunk (with its coins
  // and bytes, to read the per-coin term off the full set as it loads), of
  // each push_raw with the set, and (storing apart from applying) of each
  // step of the chain that applies.
  transient let loadChunkInsns = tracker.newGauge("load_chunk_insns", [], []);
  transient let loadChunkCoins = tracker.newGauge("load_chunk_coins", [], []);
  transient let loadChunkBytes = tracker.newGauge("load_chunk_bytes", [], []);
  transient let pushRawInsns = tracker.newGauge("push_raw_insns", [], []);
  transient let applyStepInsns = tracker.newGauge("apply_step_insns", [], []);

  // What the update messages cost, by source (Cost.mo): messages,
  // instructions, allocation, the GC after them, argument bytes; and the
  // verifier's calls and the cycles paid. Counters (`_total`), for rates
  // over a day without an upgrade.
  transient let cost = Cost.Meter(
    tracker,
    func() = Prim.performanceCounter(0).toNat(),
    // The call context's earlier messages: the two counters read back to
    // back, so that within a message the difference doesn't change.
    func() {
      let message = Prim.performanceCounter(0);
      (Prim.performanceCounter(1) - message).toNat();
    },
  );
  func blobsBytes(bs : [Blob]) : Nat {
    var n = 0;
    for (b in bs.values()) n += b.size();
    n;
  };

  // Stop processing further batch entries once the heap reaches this size.
  // Headroom below the 4 GB wasm32 ceiling for the response, the GC and the
  // next message. Callers learn how far the batch got from the result's
  // accepted/duplicate counts and retry the rest later.
  //
  // Constants are `transient` so upgrades pick up new values from the code —
  // a plain `let` in a persistent actor is stable and would silently keep
  // the value the canister was installed with.
  transient let HEAP_LIMIT : Nat = 1_073_741_824; // 1 GiB

  func heapExceeded() : Bool = Prim.rts_heap_size() >= HEAP_LIMIT;

  // One SHA-256 engine for the canister's whole lifetime (re-created on
  // upgrade), threaded into every hashing call: constructing a Digest costs
  // ~3.3 KB of heap, reuse via reset() is ~0.4 KB per hash. A module-level
  // instance is impossible (M0014), so the actor owns it. Safe to share:
  // each use is synchronous within one message, never held across an await.
  transient let sha = Sha256.new(#sha256);

  // ---------------------------------------------------------------------
  // Chain state.
  //
  // All chain state is held in top-level stable `let`s — the two stable-trie
  // Enumerations directly, and the heap structures bundled into `chain :
  // Chain.State` (see Chain.mo). There is no class, no share/unshare and no
  // pre/postupgrade hook: a top-level `let` initializer runs ONLY on fresh
  // install, so on upgrade EOP restores each value as-is. Operations use
  // dot-notation, e.g. `chain.push(...)` == `Chain.push(chain, ...)`.
  // ---------------------------------------------------------------------

  // Single top-level stable root. The two tries are fields (chain.headerTrie /
  // chain.txTrie); building them inline keeps each trie referenced from exactly
  // one place.
  let chain : Chain.State = Chain.newState(
    Chain.newHeaderTrie(Headers.KEY_SIZE),
    Chain.newTxTrie(Chain.TX_ROOT_ARIDITY),
  );

  func nowSecs() : Int { Time.now() / 1_000_000_000 };
  func nowSecsNat32() : Nat32 {
    let s = nowSecs();
    if (s <= 0) 0 else Nat.toNat32(Int.abs(s) % 0x1_0000_0000);
  };

  // Fresh install only: seed genesis. Runs on every actor start, but the
  // `initialized` guard (persisted) makes it a no-op after the first install.
  if (not chain.initialized) {
    chain.initGenesis(sha, nowSecsNat32(), Principal.fromActor(BlockExplorer));
  };

  // Step 1b of docs/utxo-set-spec.md (see RawBlocks.mo): the wtxid and
  // raw-transaction uploads, the raw-transaction buffer and the per-block
  // records. Its own top-level `let`, so Chain.State's stable type doesn't
  // change. The initializer runs once, on the upgrade that introduces it,
  // and pins the start height H0 there: the newest block whose txids, and
  // so its coinbase, are stored at that moment, but not below segwit
  // activation, where RawBlocks can't go (a fresh install: H0 = 481,824).
  // Coinbases.RESERVED_SCANNED_TO must be at least H0 (see there).
  let raw : RawBlocks.State = RawBlocks.newState(Nat.max(Coinbases.SEGWIT_HEIGHT, if (chain.bodiesHeight() == 0) 0 else chain.bodiesHeight() - 1 : Nat));

  // Step 1d of docs/utxo-set-spec.md: the UTXO set on mainnet, read by
  // step 1f's routes (Esplora.mo). The block engine (BlockEngine.mo) with
  // the set's mainnet roots, the snapshot SnapshotPin.PIN pinned, loaded
  // chunk by chunk (load_chunk), then the raw upload applying every block
  // above the snapshot's height S. Null until then: the canister behaves
  // as in 1b.
  //
  // Created by the statement below, which runs on every start: when a pin
  // is set and the header chain has reached S, so a fresh install stays as
  // in 1b. Creating it restarts the raw upload at S (RawBlocks.restartAt):
  // the records above S are dropped and the catch-up writes them again,
  // with the fee fields. If the restart can't be made (the raw upload below
  // S, or another block at S), the upgrade traps and the IC rolls it back.
  // A stable `var`, so that a reload after a halt can replace it.
  var engine : ?BlockEngine.State = null;

  // Step 1e: the set's undo log (UndoLog.mo), a stable value of its own
  // beside the engine, since the engine's stable type can't gain a field
  // without a migration, and a migration must not rewrite or walk the set
  // (about 161.6M coins). `live()` pairs the two for every raw call.
  //
  // Created by the statement below with the engine, its floor at the
  // snapshot's block; or, on the upgrade that introduces it, beside the
  // engine already there, its floor at the newest applied block (spec 1e:
  // "At the upgrade the window is empty and floor is the newest applied
  // block"). That upgrade traps if a block is applied in part, since what
  // it applied has no log: the raw uploader stops at a block boundary
  // first (STOP_AT). A block in progress that has changed nothing is
  // dropped, so that it begins again with its log.
  var undoLog : ?UndoLog.State = null;

  // "Storing apart from applying" (spec): the raw upload's blocks stored
  // above the block being applied (RawBlocks; at most RAW_AHEAD - 1), in
  // height order. A stable value of its own, as the log is, since
  // RawBlocks.State can't gain a field without a migration; `live()`
  // pairs it with the engine. Cleared when the raw upload restarts.
  let rawAhead : List.List<RawProgress.Progress> = List.empty();

  // Until the undo log (1e), the raw upload took a block only once this
  // many headers were above it. Set on every start: 0 since 1e, whose log
  // makes every applied block undoable.
  transient let RAW_LAG : Nat = 0;

  switch (engine, SnapshotPin.PIN) {
    case (null, ?pin) if (chain.tipHeight() >= pin.height) {
      switch (raw.restartAt(chain, pin.height, pin.hash)) {
        case (#ok) {
          rawAhead.clear();
          engine := ?BlockEngine.new(UtxoSet.MAINNET, pin);
          undoLog := ?UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, pin.height, pin.hash);
        };
        case (#err e) Runtime.trap("the snapshot's pin: " # e);
      };
    };
    case _ {};
  };
  switch (engine, undoLog) {
    case (?e, null) {
      switch (e.block) {
        case (?b) {
          if (BlockEngine.started(b)) Runtime.trap("the undo log's upgrade: block " # b.height.toText() # " is applied in part; stop the raw upload at a block boundary first");
          e.block := null;
        };
        case null {};
      };
      let (hash, height) = switch (raw.newest) {
        case (?n) n;
        case null Runtime.trap("the undo log's upgrade: no newest applied block");
      };
      undoLog := ?UndoLog.new(UndoLog.WINDOW, UndoLog.RING_BYTES, height, hash);
    };
    case _ {};
  };
  switch engine { case (?e) e.lag := RAW_LAG; case null {} };

  // Step 1g: the deletion index (DeletionIndex.mo), a stable value of its
  // own beside the log, as the log is beside the engine. Created by the
  // statement below with the log, on the upgrade that introduces it or
  // with a new engine. It indexes the blocks whose logs open after it, so
  // at that upgrade the window's blocks aren't indexed, and it covers the
  // whole window 100 blocks later (spec 1g; `/tx/:txid` answers for the
  // blocks it covers).
  var spentIndex : ?DeletionIndex.State = null;

  switch (undoLog, spentIndex) {
    case (?log, null) spentIndex := ?DeletionIndex.forLog(log);
    case _ {};
  };

  // The lowest height whose record's fee rates follow Core's rule
  // (`BlockEngine.feeRate`, as mempool.space's block API; Stage 1's
  // leftovers), so are served in `extras`. The blocks the engine began
  // before that rule hold rates by vsize and by count; their `extras` is
  // left out. Set by the statement below on the first start with an
  // engine: with a new engine, its first block (S + 1); on the upgrade that
  // introduces it, the next block to begin, or the block in progress if
  // it has no rate yet (each transaction then adds a rate and a weight).
  var ratesFrom : ?Nat = null;

  switch (engine, ratesFrom) {
    case (?e, null) {
      ratesFrom := ?(
        switch (e.block, raw.newest) {
          case (?b, _) if (b.rates.size() == 0) b.height else b.height + 1;
          case (null, ?(_, h)) h + 1;
          case (null, null) e.pin.height + 1;
        }
      );
    };
    case _ {};
  };

  // Step 2d.1: the versions a block double-spent (Mempool.Log), on the heap
  // and not transient: an upgrade keeps them, unlike the mempool around
  // them, and one that drops this field discards them.
  let doubleSpends : Mempool.Log = Mempool.newLog();

  // Step 2d.2: those of them that a block had confirmed before a reorg, by
  // txid, with the confirmations they had (Mempool.Reorged). Beside the
  // log: a field in its records would need a migration.
  let reorgedSpends : Mempool.Reorged = Mempool.newReorged();

  // Step 2f: the per-transaction records (TxRecords.mo), a Region kept
  // forever: each transaction the raw upload applies gets its time pending
  // and history, from its mempool entry. The upgrade that adds this field
  // starts it empty; the first block applied after it sets F₀.
  let txRecords : TxRecords.State = TxRecords.new();

  // The mempool's cap (Mempool.State.cap): its transactions' bytes, as
  // uploaded. Stable, so that an upgrade keeps what `set_mempool_cap` set;
  // Mempool.CAP_BYTES until then. The mempool below, built at every
  // start, takes it.
  var mempoolCap : Nat = Mempool.CAP_BYTES;

  // Whether the mempool's checks go to the verifier: the controllers'
  // switch (`set_signature_checks`), on until it's set. Stable, so that an
  // upgrade keeps it; an upgrade from a build without it reads it on.
  var signatureChecks : Bool = true;
  // The checks taken to pass with it off, since the last upgrade.
  transient var checksTrusted = 0;

  // Steps 2c and 2d: the mempool (Mempool.mo), conflicts kept. On the heap
  // and transient: an upgrade drops it (allowed through step 2e), and the
  // mempool uploader sends the node's whole mempool again at its start.
  // From step 2f on, an upgrade loses the first-seen times of what it
  // holds (the records of what is mined later say "not seen").
  transient let mempool = do {
    let m = Mempool.keeping(doubleSpends, reorgedSpends, txRecords);
    m.cap := mempoolCap;
    m;
  };

  // The verifier canister (verifier/, step 2b) on the explorer's subnet:
  // `verify_paid` answers whether each check passes, for the cycles the
  // call carries. The explorer takes its verdicts only as replies to its
  // own calls. A constant: every method but the controllers'
  // `set_mempool_cap` and `set_signature_checks` is open, and no call may
  // change it.
  transient let VERIFIER = "74vyd-jyaaa-aaaag-azlmq-cai";
  transient let verifier = actor (VERIFIER) : actor { verify_paid : [Checks.Check] -> async [Bool] };

  // What each verifier call carries, the verifier's DEPOSIT: it keeps
  // what the call cost it plus 5% (at most about 4.6B, for
  // Mempool.MAX_VERIFICATIONS), and the rest comes back with the reply.
  // With less, it rejects the call; a failed call refunds everything.
  transient let VERIFIER_DEPOSIT : Nat = 5_000_000_000;

  // What the raw upload does, for the mempool's sync (Mempool.applied):
  // the time, for how long a lost version is kept (step 2d).
  func mempoolApplied(a : BlockEngine.Apply) = mempool.applied(chain, raw, a, Time.now());

  // The engine with its undo log and its deletion index, for the raw
  // upload (step 1e) and the routes (1f, 1g); the mempool's hook on what
  // the raw upload spends (2c); and the blocks stored ahead.
  func live() : ?BlockEngine.Engine = switch (engine, undoLog, spentIndex, ratesFrom) {
    case (?state, ?log, ?index, ?from) ?{ state; log; index; ratesFrom = from; onApply = mempoolApplied; ahead = rawAhead };
    case _ null;
  };

  // A step's budget for applying: the instructions of the message so far,
  // against BlockEngine.APPLY_LIMIT.
  func budget() : Bool = Prim.performanceCounter(0) < BlockEngine.APPLY_LIMIT.toNat64();

  // ---------------------------------------------------------------------
  // Applying (spec "Storing apart from applying"): `push_raw` only
  // stores, and one chain of self-calls applies what's stored. The chain
  // is a loop that awaits one self-call per step (`async { applyStep() }`),
  // so each step is a message of its own, with its own instruction counter
  // and BlockEngine.APPLY_LIMIT as its budget; the loop's own messages only
  // check for work and send the next step. The `try` wraps the whole loop:
  // a step that traps comes back rejected, with its changes rolled back,
  // the `catch` keeps its message and the chain ends (caught in each pass,
  // the loop would send the same step again, and trap again, for good).
  //
  // One transient flag, `chainStarted`: null, or the time the running
  // chain started. Set by the starter, cleared only by the chain's
  // `finally`, null after an upgrade, so at most one chain runs. The
  // starters, each only when the flag is null and work is pending:
  // `push_raw`, at its end; a header push that sets the mark (it displaced
  // the newest applied block or the block being applied); the 0-second
  // timer set at every start; and `resume`. No fallbacks: a chain that
  // stops shows in `status` (`set.applying`), and is fixed by hand.
  // ---------------------------------------------------------------------

  transient var chainStarted : ?Int = null;
  transient var chainSteps : Nat = 0; // steps since the last start of the canister
  transient var lastStep : ?Int = null;
  // Why the last chain ended early: a step's trap, or a failed send.
  transient var lastError : ?{ time : Int; message : Text } = null;
  // The last failed check a step found (the block is flagged and undone).
  transient var lastFailedCheck : ?{ time : Int; message : Text } = null;

  // Work for the chain: what the raw upload stored (`raw.workPending`, which
  // syncs the set first), or the re-entry (step 2f, below).
  func workPending() : Bool {
    let applying = switch (live()) {
      case (?en) raw.workPending(chain, en);
      case null false;
    };
    applying or reentryReady();
  };

  // One step, in a self-call of its own.
  func applyStep() {
    let part = cost.start(true);
    let ?en = live() else return cost.stop(part, #apply, 0);
    switch (raw.step(chain, sha, en, budget)) {
      case (?why) lastFailedCheck := ?{ time = Time.now(); message = why };
      case null {};
    };
    chainSteps += 1;
    lastStep := ?Time.now();
    applyStepInsns.update(Prim.performanceCounter(0).toNat());
    cost.stop(part, #apply, 0);
  };

  // The loop. Step 2f: a re-entry batch, while one is ready, before any
  // step that applies; a trap in one holds the re-entry, not the chain.
  func runChain() : async () {
    // The loop's own messages: the first, and each after a step.
    let m = cost.begin(#chain);
    try {
      while (workPending()) {
        cost.pause(m);
        if (reentryReady()) {
          try { await reentryStep() } catch e {
            reentryError := ?{ time = Time.now(); message = e.message() };
            reentryHeld := true;
          };
        } else {
          await async { applyStep() };
        };
        cost.resume(m, #chain);
      };
      cost.end(m);
    } catch e {
      cost.resume(m, #chain);
      lastError := ?{ time = Time.now(); message = e.message() };
      cost.end(m);
    } finally {
      chainStarted := null;
    };
  };

  // Start the chain, without awaiting it, if the flag is null and work is
  // pending. If the send fails, the flag is cleared again. Whether it
  // started. A held re-entry is let go first.
  func startChain() : async* Bool {
    if (chainStarted != null) return false;
    reentryHeld := false;
    if (not workPending()) return false;
    chainStarted := ?Time.now();
    try {
      ignore runChain();
      true;
    } catch e {
      chainStarted := null;
      lastError := ?{ time = Time.now(); message = "the chain's send failed: " # e.message() };
      false;
    };
  };

  // ---------------------------------------------------------------------
  // The re-entry (step 2f): the transactions of a block applied whole that
  // an undo displaced come back from the raw buffer through the admission
  // checks, as an upload would (`push_mempool`), with their records'
  // first-seen times and history (Mempool.Returning). Part of the chain,
  // before what it applies: once the undo is done, the displaced
  // transactions re-enter before the new branch's blocks are applied, so
  // that a block of it that double-spends one drops it with its
  // descendants (and logs it), as for any mempool transaction. One batch a
  // self-call: at most REENTRY_BATCH transactions, parents first
  // (Mempool.reentryBatch), the filter's prefix within Mempool.BATCH_LIMIT
  // (Mempool.affordable). Each transaction is tried once: admitted, known,
  // or rejected; one whose bytes the ring dropped isn't tried. The
  // mempool's children of one that so doesn't come back are evicted
  // (Mempool.orphaned), but not of one a block of the new branch holds.
  // Ready while there's one to try and the set can be read (not while a
  // block is undone). A verifier call that fails holds it (the batch isn't
  // tried), so that applying goes on; the next start of the chain lets it
  // go (`startChain`: the next push_raw, or `resume`).
  // ---------------------------------------------------------------------

  transient let REENTRY_BATCH : Nat = 300;
  transient var reentryHeld = false;
  // Why the re-entry was last held: a verifier failure or a trap.
  transient var reentryError : ?{ time : Int; message : Text } = null;

  func reentryReady() : Bool {
    if (reentryHeld or not mempool.reentryPending()) return false;
    switch (Mempool.base(chain, raw, live())) {
      case (#ok _) true;
      case (#err _) false;
    };
  };

  // One batch, in a message of its own.
  func reentryStep() : async () {
    let m = cost.begin(#reentry);
    let b = switch (Mempool.base(chain, raw, live())) {
      case (#ok b) b;
      case (#err _) return cost.end(m);
    };
    let batch = mempool.reentryBatch(chain, raw, REENTRY_BATCH, MEMPOOL_ARG_LIMIT, Time.now());
    if (batch.size() == 0) return cost.end(m);
    let items = mempool.filter(b, sha, batch.map<(Blob, Blob), Blob>(func((_, t)) = t), true, func() = Prim.performanceCounter(0) > Mempool.FILTER_LIMIT.toNat64());
    let take = Mempool.affordable(items, Prim.performanceCounter(0).toNat());
    let tried = Array.tabulate<Blob>(Nat.max(take.size(), 1), func i = batch[i].0);
    if (take.size() > 0) switch (await* checkAndAdmit(b, take, m, #reentryCallback)) {
      case (#ok _) {};
      case (#err e) {
        // The verifier's failure holds the re-entry; a set that can't be
        // read after the call (a header push displaced the newest
        // applied block) makes it wait for the undo.
        switch (Mempool.base(chain, raw, live())) {
          case (#ok _) {
            reentryError := ?{ time = Time.now(); message = e };
            reentryHeld := true;
          };
          case (#err _) {};
        };
        return cost.end(m);
      };
    };
    mempool.reentryTried(chain, tried);
    cost.end(m);
  };

  // Whether a block is being undone (the mark).
  func marked() : Bool = switch undoLog {
    case (?l) l.undoing != null;
    case null false;
  };

  // Chain-level pull values, read from `chain` directly so the metric output
  // is always consistent with what the canister currently sees.
  renderer.addValue(PT.newValue("headers_total", [], func() = chain.size()));
  renderer.addValue(PT.newValue("tip_height", [], func() = chain.tipHeight()));
  renderer.addValue(PT.newValue("bodies_height", [], func() = chain.bodiesHeight()));
  renderer.addValue(PT.newValue("uploader_count", [], func() = chain.uploaderStats().size()));
  // Memory stats of both stable-trie Enumerations (stable_trie_node_count /
  // _leaf_count / _byte_size families, with a kind="used"|"total" label),
  // distinguished by a `trie` label.
  renderer.addValue([chain.headerTrie.toValue()].bundle([("trie", "headers")]));
  renderer.addValue([chain.txTrie.toValue()].bundle([("trie", "txids")]));
  // Heap data-structure stats: fork-store sizes and reorg history
  // (chain_fork_* / chain_reorg_* families), computed once per scrape.
  renderer.addValue(chain.heapStatsValue());
  // The UTXO set (step 1d): chunks loaded, coins, blocks applied, halted.
  func engineValue(f : BlockEngine.State -> Nat) : () -> Nat = func() = switch engine {
    case (?e) f(e);
    case null 0;
  };
  renderer.addValue(PT.newValue("set_chunks_loaded", [], engineValue(func(e) = e.loaded)));
  // By the set's own stats: on a map of the set, `.size()` here would be
  // stable-trie's Enumeration.size (the module main.mo imports; Map has the
  // same type), which counts freed leaves too.
  renderer.addValue(PT.newValue("set_utxos", [], engineValue(func(e) = e.set.stats().utxos)));
  renderer.addValue(PT.newValue("set_blocks_applied", [], engineValue(func(e) = e.blocks)));
  renderer.addValue(PT.newValue("set_halted", [], engineValue(func(e) = if (e.halted == null) 0 else 1)));
  // The chain that applies (storing apart from applying): whether one
  // runs, and its steps since the canister's last start.
  renderer.addValue(PT.newValue("set_apply_chain_running", [], func() = if (chainStarted == null) 0 else 1));
  renderer.addValue(PT.newValue("set_apply_steps", [], func() = chainSteps));
  // The mempool (step 2c): its transactions and bytes, its cap
  // (`set_mempool_cap`), and what came and went since the last upgrade.
  renderer.addValue(PT.newValue("mempool_txs", [], func() = mempool.status().count));
  renderer.addValue(PT.newValue("mempool_bytes", [], func() = mempool.bytes));
  renderer.addValue(PT.newValue("mempool_cap", [], func() = mempool.cap));
  // The signature checks' switch (`set_signature_checks`: 1 on, 0 off),
  // and the checks taken to pass with it off.
  renderer.addValue(PT.newValue("mempool_signature_checks", [], func() = if signatureChecks 1 else 0));
  renderer.addValue(PT.newValue("mempool_checks_trusted", [], func() = checksTrusted));
  renderer.addValue(PT.newValue("mempool_admitted", [], func() = mempool.admitted));
  renderer.addValue(PT.newValue("mempool_rejected", [], func() = mempool.rejected));
  renderer.addValue(PT.newValue("mempool_removed", [], func() = mempool.removed));
  renderer.addValue(PT.newValue("mempool_dropped", [], func() = mempool.dropped));
  // Step 2d: evicted by the per-group cap, or orphaned by an undo
  // (Mempool.orphaned); lost versions kept, and dropped since.
  renderer.addValue(PT.newValue("mempool_evicted", [], func() = mempool.evicted));
  renderer.addValue(PT.newValue("mempool_gone", [], func() = mempool.status().gone));
  renderer.addValue(PT.newValue("mempool_expired", [], func() = mempool.expired));
  // Step 2e: evicted by the global cap (with descendants); the ranking's
  // counted transactions and their vsize.
  renderer.addValue(PT.newValue("mempool_trimmed", [], func() = mempool.trimmed));
  renderer.addValue(PT.newValue("mempool_counted", [], func() = mempool.countedN));
  renderer.addValue(PT.newValue("mempool_counted_vsize", [], func() = mempool.countedVsize));
  // Step 2d.1: the double-spends kept, their heap (estimated), and those
  // the ceiling dropped (since the log began, across upgrades).
  renderer.addValue(PT.newValue("mempool_double_spends", [], func() = doubleSpends.txs.size));
  renderer.addValue(PT.newValue("mempool_double_spends_bytes", [], func() = doubleSpends.bytes));
  renderer.addValue(PT.newValue("mempool_double_spends_dropped", [], func() = doubleSpends.dropped));
  renderer.addValue(PT.newValue("mempool_double_spends_reorged", [], func() = reorgedSpends.txs.size));
  // Step 2f: the per-transaction records and the height of their first
  // block (0 while there's none); the transactions an undo displaced that
  // wait for their next record, those the re-entry hasn't tried, those
  // re-entered since the last upgrade, and whether the re-entry is held.
  renderer.addValue(PT.newValue("tx_records", [], func() = txRecords.count));
  renderer.addValue(PT.newValue("tx_records_from", [], func() = switch (txRecords.first) { case (?s) s.height; case null 0 }));
  renderer.addValue(PT.newValue("mempool_returning", [], func() = mempool.status().returning));
  renderer.addValue(PT.newValue("mempool_returning_untried", [], func() = mempool.status().returning_untried));
  renderer.addValue(PT.newValue("mempool_reentered", [], func() = mempool.reentered));
  renderer.addValue(PT.newValue("mempool_reentry_held", [], func() = if reentryHeld 1 else 0));
  // The undo log (step 1e): the floor, the logs in the window and their
  // bytes, whether a block is being undone, the pending frees, and the
  // blocks undone and dropped, ever.
  func logValue(f : UndoLog.State -> Nat) : () -> Nat = func() = switch undoLog {
    case (?l) f(l);
    case null 0;
  };
  renderer.addValue(PT.newValue("set_log_floor", [], logValue(func(l) = l.floor)));
  renderer.addValue(PT.newValue("set_log_blocks", [], logValue(func(l) = l.count)));
  renderer.addValue(PT.newValue("set_log_bytes", [], logValue(UndoLog.bytes)));
  renderer.addValue(PT.newValue("set_undoing", [], logValue(func(l) = if (l.undoing == null) 0 else 1)));
  renderer.addValue(PT.newValue("set_pending_frees", [], logValue(UndoLog.pendingFrees)));
  renderer.addValue(PT.newValue("set_blocks_undone", [], logValue(func(l) = l.undone)));
  renderer.addValue(PT.newValue("set_blocks_dropped", [], logValue(func(l) = l.dropped)));
  // The deletion index (step 1g): the window's blocks it has and their
  // entries, and the lowest height from which it covers the window (0:
  // none yet).
  func indexValue(f : (DeletionIndex.State, UndoLog.State) -> Nat) : () -> Nat = func() = switch (spentIndex, undoLog) {
    case (?i, ?l) f(i, l);
    case _ 0;
  };
  renderer.addValue(PT.newValue("set_spent_index_blocks", [], indexValue(func(i, l) = i.size(l).blocks)));
  renderer.addValue(PT.newValue("set_spent_index_entries", [], indexValue(func(i, l) = i.size(l).entries)));
  renderer.addValue(PT.newValue("set_spent_index_from", [], indexValue(func(i, l) = switch (i.coveredFrom(l)) { case (?h) h; case null 0 })));

  // ---------------------------------------------------------------------
  // Candid-facing types & projections.
  // ---------------------------------------------------------------------

  public type BlockInfo = {
    height : Nat;
    version : Nat32;
    prev_hash_be_hex : Text;
    merkle_root_be_hex : Text;
    time : Nat32;
    bits : Nat32;
    nonce : Nat32;
    hash_be_hex : Text;
    difficulty_x1e8 : Nat;
    cum_work : Nat;
    is_canonical : Bool;
    first_seen : Nat32; // unix seconds when first stored
    uploader : Principal; // principal that pushed this header
    coinbase_scriptsig : ?Blob; // 2-100 bytes miner data; null until coinbase stored
    witness : BlockWitness;
  };

  // The witness root W (internal byte order) and the witness reserved value,
  // from the block's raw-upload record. #none when the block has no record:
  // it isn't canonical, it is at or below the raw start height, or the raw
  // upload hasn't stored it yet. #uncommitted when the block has a record
  // but its coinbase carries no witness commitment.
  public type BlockWitness = {
    #none;
    #uncommitted;
    #committed : { w : Blob; reserved : Blob };
  };

  // Before a query reads the per-block records: the set-aware sync (the
  // mark, or a halt), the marked block's record left out (spec "In
  // transition"), then the records rolled back to the canonical chain.
  // Kept for this response only.
  func syncForRecords() {
    raw.syncSet(chain, live());
    raw.hideMarked(live());
    raw.sync(chain);
  };

  // Call syncForRecords() first, so the records are the canonical blocks'.
  func witnessOf(b : Chain.StoredBlock, isCanonical_ : Bool) : BlockWitness {
    if (not isCanonical_) return #none;
    let ?r = raw.recordAt(b.height) else return #none;
    let ?cb = chain.getCanonicalCoinbase(b.height) else return #uncommitted;
    if (Coinbases.witnessCommitted(cb) == ?true) #committed { w = r.w; reserved = r.reserved } else #uncommitted;
  };

  func toBlockInfo(b : Chain.StoredBlock, isCanonical_ : Bool) : BlockInfo {
    let v = b.value;
    let bits = HeaderValue.bitsOf(v);
    let target = Header.nBitsToTarget(bits);
    let difficulty_x1e8 : Nat = if (target == 0) 0 else Header.POW_LIMIT_TARGET * 100_000_000 / target;
    let prevHashLE = Chain.prevHashOf(b);
    let merkleLE = HeaderValue.merkleOf(v);
    {
      height = b.height;
      version = HeaderValue.versionOf(v);
      prev_hash_be_hex = Header.bytesToHex(Header.reverse32(prevHashLE));
      merkle_root_be_hex = Header.bytesToHex(Header.reverse32(merkleLE));
      time = HeaderValue.timeOf(v);
      bits;
      nonce = HeaderValue.nonceOf(v);
      hash_be_hex = Header.bytesToHex(Header.reverse32(b.hash));
      difficulty_x1e8;
      cum_work = b.cumWork;
      is_canonical = isCanonical_;
      first_seen = HeaderValue.firstSeenOf(v);
      uploader = chain.uploaderOf(b.hash);
      coinbase_scriptsig = chain.getScriptSig(b);
      witness = witnessOf(b, isCanonical_);
    };
  };

  // ---------------------------------------------------------------------
  // Push API.
  // ---------------------------------------------------------------------

  // The standard push interface (single and batched) is raw-byte based:
  // headers go in as 80-byte blobs, results come back as counts / raw
  // hashes — no hex anywhere on the path. push_header_hex is the single
  // hex convenience wrapper for manual / console use.

  public type BatchPushResult = {
    accepted : Nat; // number of headers successfully appended
    tip_height : Nat; // canonical tip height after the batch
    last_error : ?Text; // first failure encountered (stops the batch)
  };

  // Maximum headers per push_headers call.
  // 20_000 * 80 = 1_600_000 bytes of raw header data (under the 2 MB
  // ingress message limit).
  transient let MAX_PUSH_BATCH : Nat = 20_000;

  // A reorg reaches the raw upload and the UTXO set in the header push
  // that makes it: a halt it causes (a displaced snapshot block, applied
  // block or block in progress) is stored there and holds, even if the
  // chain switches back before the next raw call. Without this it would
  // be stored only by a raw call that gets past inspect, which refuses
  // them once the set is halted, and status would report a halt that
  // nothing keeps.
  func syncAfterHeaders() = raw.syncSet(chain, live());

  // A header push that sets the mark (it displaced the newest applied
  // block or the block being applied) starts the chain that applies, to
  // undo it ("Storing apart from applying"). `was`: whether the mark was
  // set before the push.
  func startOnMark(was : Bool) : async* () {
    if (not was and marked()) ignore await* startChain();
  };

  // Standard single push: raw 80-byte header in, raw hash out.
  public shared ({ caller }) func push_header(raw_header : Blob) : async Result.Result<Chain.PushOk, Text> {
    let part = cost.start(true);
    let was = marked();
    let r = chain.push(sha, raw_header, nowSecs(), caller);
    syncAfterHeaders();
    await* startOnMark(was);
    cost.stop(part, #header, raw_header.size());
    r;
  };

  // Hex convenience wrapper (single only): hex header in, hex hash out.
  public type PushOkHex = {
    height : Nat;
    hash_be_hex : Text;
    is_canonical : Bool;
    reorg_depth : Nat;
  };

  public shared ({ caller }) func push_header_hex(raw_hex : Text) : async Result.Result<PushOkHex, Text> {
    let part = cost.start(true);
    let was = marked();
    let r = chain.push(sha, Header.hexToBlob(raw_hex), nowSecs(), caller).mapOk(func(ok) = {
        height = ok.height;
        hash_be_hex = Header.bytesToHex(Header.reverse32(ok.hash));
        is_canonical = ok.is_canonical;
        reorg_depth = ok.reorg_depth;
      }, );
    syncAfterHeaders();
    await* startOnMark(was);
    cost.stop(part, #header, raw_hex.size());
    r;
  };

  // Loop body of push_headers. Pushes headers in order, halting at the
  // first rejection. After each header that switches the canonical chain
  // it syncs the raw upload and the set, so that a batch that switches
  // away and back again still halts the set on the first switch.
  func pushHeadersImpl(headers : [Blob], caller : Principal) : BatchPushResult {
    let now = nowSecs();
    var accepted : Nat = 0;
    var lastErr : ?Text = null;
    label loopH for (h in headers.values()) {
      switch (chain.push(sha, h, now, caller)) {
        case (#ok ok) {
          accepted += 1;
          if (ok.reorg_depth > 0) syncAfterHeaders();
        };
        case (#err msg) { lastErr := ?msg; break loopH };
      };
      if (heapExceeded()) {
        lastErr := ?("heap limit reached: batch stopped after " # debug_show accepted # " headers; retry the rest");
        break loopH;
      };
    };
    heapAfterHeadersBatch.update(Prim.rts_heap_size());
    batchSizeHeaders.update(accepted);
    {
      accepted;
      tip_height = chain.tipHeight();
      last_error = lastErr;
    };
  };

  // Push a batch of raw 80-byte headers in order. Stops at the first
  // rejection and reports how many were accepted plus the error message.
  public shared ({ caller }) func push_headers(headers : [Blob]) : async Result.Result<BatchPushResult, Text> {
    let part = cost.start(true);
    if (headers.size() > MAX_PUSH_BATCH) return cost.stopped(part, #header, blobsBytes(headers), #err("batch too large: max " # debug_show MAX_PUSH_BATCH # " headers per call"));
    let was = marked();
    let r = pushHeadersImpl(headers, caller);
    syncAfterHeaders();
    await* startOnMark(was);
    cost.stop(part, #header, blobsBytes(headers));
    #ok(r);
  };

  // ---------------------------------------------------------------------
  // Block bodies (canonical transaction index).
  //
  // Index a canonical block's transaction ids, verified against the
  // header's merkle root. Bodies must be uploaded in strict height order
  // (genesis first); the txid trie stores every canonical transaction
  // consecutively in chain order, and each block records the index of
  // its first transaction (firstTxIndex) in the header value.
  // ---------------------------------------------------------------------

  public type BodyBatchResult = {
    accepted : Nat; // bodies newly indexed in this call
    duplicate : Nat; // bodies already indexed; no-op'd
    last_error : ?Text; // first failure that halted the batch
  };

  // Closure that `Chain.pushBody` calls with the Wasm instruction delta
  // across the Bitcoin.merkleRoot(txids) step. Lives here so Chain.mo doesn't
  // need to know about promtracker. On the duplicate / early-rejection
  // paths that never reach the merkle recompute, Chain won't call this,
  // so the gauge only tracks real recomputation costs.
  func onMerkleInsns(delta : Nat64) { pushBodyInsnsMerkle.update(delta.toNat()) };

  public func push_body(
    block_hash_internal : Blob,
    txids : [Blob],
    coinbase_tx : Blob,
  ) : async Result.Result<Chain.PushBodyOk, Text> {
    let part = cost.start(true);
    pushBodyInsnsEntry.update(Prim.performanceCounter(0).toNat());
    let r = chain.pushBodyWithObserver(block_hash_internal, txids, coinbase_tx, ?onMerkleInsns);
    pushBodyInsnsExit.update(Prim.performanceCounter(0).toNat());
    cost.stop(part, #txids, block_hash_internal.size() + blobsBytes(txids) + coinbase_tx.size());
    r;
  };

  // Chunked upload of the canonical body at the txid tip (see txid_tip):
  // the block's txids in order, each chunk verified on arrival against the
  // header's Merkle root with `proof`, the proof for the leaves after the
  // chunk (merkle's MerkleTree.rightPeaks; empty for the last chunk).
  // `start` is #coinbase_tx (the raw witness-stripped coinbase) for the
  // first chunk, which starts at offset 0, and #offset (> 0, the txid tip's
  // offset) for every later chunk. A whole body in one chunk with an empty
  // proof is fine. Accepted txids are indexed right away; the body tip
  // advances when the last chunk is accepted. Canonical blocks only; fork
  // bodies go through push_body. See Chain.pushBodyChunk.
  public func push_body_chunk(
    block_hash_internal : Blob,
    start : Chain.ChunkStart,
    txids : [Blob],
    proof : [Blob],
  ) : async Result.Result<Chain.BodyChunkOk, Text> {
    let part = cost.start(true);
    pushBodyChunkInsnsEntry.update(Prim.performanceCounter(0).toNat());
    pushBodyChunkTxids.update(txids.size());
    let r = chain.pushBodyChunkWithObserver(block_hash_internal, start, txids, proof, ?onVerifyInsns);
    pushBodyChunkInsnsExit.update(Prim.performanceCounter(0).toNat());
    let startBytes = switch start { case (#coinbase_tx c) c.size(); case (#offset _) 0 };
    cost.stop(part, #txids, block_hash_internal.size() + startBytes + blobsBytes(txids) + blobsBytes(proof));
    r;
  };

  // Closure for Chain.pushBodyChunkWithObserver: the instruction delta across
  // Chunks.advance (see onMerkleInsns).
  func onVerifyInsns(delta : Nat64) { pushBodyChunkInsnsVerify.update(delta.toNat()) };

  // Batched upload; processes entries in order, stopping at the first
  // real failure (returned in last_error). Already-indexed bodies are
  // counted as duplicates and don't halt the batch.
  public func push_bodies(batch : [(Blob, [Blob], Blob)]) : async Result.Result<BodyBatchResult, Text> {
    let part = cost.start(true);
    if (batch.size() == 0) return cost.stopped(part, #txids, 0, #err("empty batch"));
    pushBodyInsnsEntry.update(Prim.performanceCounter(0).toNat());
    var accepted = 0;
    var duplicate = 0;
    var lastErr : ?Text = null;
    label loopB for ((block_hash, txids, coinbase_tx) in batch.values()) {
      switch (chain.pushBodyWithObserver(block_hash, txids, coinbase_tx, ?onMerkleInsns)) {
        case (#ok ok) if (ok.duplicate) duplicate += 1 else accepted += 1;
        case (#err msg) { lastErr := ?msg; break loopB };
      };
      if (heapExceeded()) {
        lastErr := ?("heap limit reached: batch stopped after " # debug_show (accepted + duplicate) # " bodies; retry the rest");
        break loopB;
      };
    };
    heapAfterTxidsBatch.update(Prim.rts_heap_size());
    batchSizeTxids.update(accepted + duplicate);
    pushBodyInsnsExit.update(Prim.performanceCounter(0).toNat());
    var bytes = 0;
    for ((h, txids, c) in batch.values()) bytes += h.size() + blobsBytes(txids) + c.size();
    cost.stop(part, #txids, bytes);
    #ok({ accepted; duplicate; last_error = lastErr });
  };

  // ---------------------------------------------------------------------
  // Coinbase storage & backfill.
  // ---------------------------------------------------------------------

  // Backfill a contiguous batch of canonical coinbases starting at
  // `start_height`, which must equal the current `coinbase_backfill_cursor`.
  // Each coinbase is validated against the canonical first-txid of its
  // height (self-authenticating — a wrong byte sequence bounces at the
  // dSHA check) and against the > 64-byte depth-of-tree pin. Stops at
  // the first failure; any entries verified before that point stay in
  // the region. Returns the number accepted. Open to any caller.
  public func push_coinbases_backfill(start_height : Nat, coinbases : [Blob]) : async Result.Result<{ accepted : Nat }, Text> {
    let part = cost.start(true);
    let r = chain.pushCoinbasesBackfill(start_height, coinbases);
    cost.stop(part, #coinbase, blobsBytes(coinbases));
    r;
  };

  // Backfill one fork block's coinbase (anytime, any order). Validated
  // against the fork body's first txid and the length pin. Idempotent.
  // Open to any caller.
  public func push_fork_coinbase(block_hash_internal : Blob, coinbase : Blob) : async Result.Result<(), Text> {
    let part = cost.start(true);
    let r = chain.pushForkCoinbase(block_hash_internal, coinbase);
    cost.stop(part, #coinbase, block_hash_internal.size() + coinbase.size());
    r;
  };

  // Raw (witness-stripped) coinbase bytes of the canonical block at
  // `height`. Null if the block isn't canonical, isn't known, or its
  // coinbase hasn't been backfilled past this height yet.
  public query func get_coinbase(height : Nat) : async ?Blob = chain.getCanonicalCoinbase(height);

  // Raw coinbase bytes of a fork block (BE display hash). Null unless
  // the fork body is known and its coinbase has been uploaded (either
  // alongside the body or via `push_fork_coinbase`).
  public query func get_fork_coinbase(block_hash_be_hex : Text) : async ?Blob {
    let bytes = Header.hexToBlob(block_hash_be_hex);
    if (bytes.size() != 32) return null;
    chain.getForkCoinbase(Header.reverse32(bytes));
  };

  // Backfill progress for the UI / operators.
  public query func coinbase_backfill_status() : async Chain.CoinbaseBackfillStatus = chain.coinbaseBackfillStatus();

  // tx_count of the canonical block at `height`, or null if its body
  // is not yet known.
  public query func tx_count_of(height : Nat) : async ?Nat = chain.txCountAt(height);

  // tx_count of any block (canonical or fork) by big-endian display hash,
  // or null if unknown / no body. Works for fork blocks whose bodies were
  // uploaded into the heap fork-body store.
  public query func tx_count_of_hash(hash_be_hex : Text) : async ?Nat {
    let bytes = Header.hexToBlob(hash_be_hex);
    if (bytes.size() != 32) return null;
    chain.txCountOfHash(Header.reverse32(bytes));
  };

  // Body summary (tx_count + first_tx_index) for a canonical block.
  public query func get_body(height : Nat) : async ?Chain.BodyInfo = chain.bodyAt(height);

  // All known blocks containing `txid` (32 bytes, internal LE): the
  // canonical block's height (if any) plus the big-endian display hashes of
  // every fork block that holds it. Callers that only care about the
  // canonical chain can ignore `fork_block_hashes_be`.
  public type TxLocation = {
    canonical_height : ?Nat;
    fork_block_hashes_be : [Text];
  };

  public query func lookup_txid(txid : Blob) : async TxLocation {
    let r = chain.lookupTxid(txid);
    {
      canonical_height = r.canonical;
      fork_block_hashes_be = r.forks.map(func(h) = Header.bytesToHex(Header.reverse32(h)), );
    };
  };

  // The next height whose body may be uploaded (= count of indexed bodies).
  public query func bodies_next_height() : async Nat = chain.bodiesHeight();

  // Where the next txid upload starts: the body tip's height and the offset
  // within that block (0 unless a chunked upload is in progress). The next
  // push_body_chunk must name this block and this offset.
  public query func txid_tip() : async Chain.TxidTip = chain.txidTip();

  // Total transactions indexed across the canonical chain.
  public query func total_indexed_txids() : async Nat = chain.totalIndexedTxids();

  // Summary of the indexed-transaction frontier for the UI.
  public type TxidStatus = {
    total_txids : Nat; // total canonical txids indexed
    txid_height : ?Nat; // highest canonical height whose body is indexed
    txid_tip_time : ?Nat32; // timestamp of the block at txid_height
  };

  public query func txid_status() : async TxidStatus = txidStatus();

  func txidStatus() : TxidStatus {
    let total = chain.totalIndexedTxids();
    let bh = chain.bodiesHeight(); // # canonical blocks with bodies; heights [0, bh)
    if (bh == 0) {
      return { total_txids = total; txid_height = null; txid_tip_time = null };
    };
    let h : Nat = bh - 1;
    let time = switch (chain.canonicalAt(h)) {
      case (?b) ?HeaderValue.timeOf(b.value);
      case null null;
    };
    { total_txids = total; txid_height = ?h; txid_tip_time = time };
  };

  // ---------------------------------------------------------------------
  // Transaction lookups.
  // ---------------------------------------------------------------------

  // One occurrence of a transaction: the block that contains it, with the
  // block's height, canonical/fork status, timestamp, and the tx's position
  // within the block.
  public type TxOccurrence = {
    block_hash_be_hex : Text;
    height : Nat;
    is_canonical : Bool;
    block_time : Nat32;
    position : Nat;
  };

  // A transaction view: every block (canonical + forks) that contains the
  // txid, plus its global serial number in the canonical tx ordering (if
  // it's in a canonical block).
  public type TxView = {
    txid_be_hex : Text;
    canonical_index : ?Nat;
    occurrences : [TxOccurrence];
  };

  // Find a transaction by big-endian display txid. Returns null if no known
  // block contains it.
  public query func find_tx(txid_be_hex : Text) : async ?TxView {
    let bytes = Header.hexToBlob(txid_be_hex);
    if (bytes.size() != 32) return null;
    let txid = Header.reverse32(bytes);
    let loc = chain.txLocations(txid);
    let canonOcc : ?TxOccurrence = switch (loc.canonical) {
      case (?c) switch (chain.canonicalAt(c.height)) {
        case (?b) ?{
          block_hash_be_hex = Header.bytesToHex(Header.reverse32(b.hash));
          height = c.height;
          is_canonical = true;
          block_time = HeaderValue.timeOf(b.value);
          position = c.position;
        };
        case null null;
      };
      case null null;
    };
    let forkOccs = loc.forks.map(func(f) {
        let t = switch (chain.byHashInternal(f.hash)) {
          case (?b) HeaderValue.timeOf(b.value);
          case null (0 : Nat32);
        };
        {
          block_hash_be_hex = Header.bytesToHex(Header.reverse32(f.hash));
          height = f.height;
          is_canonical = false;
          block_time = t;
          position = f.position;
        };
      }, );
    let occurrences = switch (canonOcc) {
      case (?o) Array.tabulate<TxOccurrence>(forkOccs.size() + 1, func(i) = if (i == 0) o else forkOccs[i - 1]);
      case null forkOccs;
    };
    if (occurrences.size() == 0) return null;
    ?{
      txid_be_hex = Header.bytesToHex(Header.reverse32(txid));
      canonical_index = switch (loc.canonical) { case (?c) ?c.index; case null null };
      occurrences;
    };
  };

  // The txid (big-endian display) at a global canonical serial index, or null.
  public query func txid_at_index(index : Nat) : async ?Text {
    switch (chain.txidAtIndex(index)) {
      case (?(t, _)) ?Header.bytesToHex(Header.reverse32(t));
      case null null;
    };
  };

  // The transaction ids (big-endian display) of a block, in block order,
  // paginated (limit capped at 1000). Works for canonical and fork blocks.
  public query func block_txids(block_hash_be_hex : Text, offset : Nat, limit : Nat) : async [Text] {
    let bytes = Header.hexToBlob(block_hash_be_hex);
    if (bytes.size() != 32) return [];
    let cap = if (limit > 1000) 1000 else limit;
    chain.blockTxids(Header.reverse32(bytes), offset, cap).map(func(t) = Header.bytesToHex(Header.reverse32(t)), );
  };

  // ---------------------------------------------------------------------
  // Raw blocks (step 1b, RawBlocks.mo): the wtxid upload and the
  // raw-transaction upload, block by block from the start height on.
  // Anyone can call: every chunk is checked against hashes already stored.
  // `expected_next` says what each upload expects, so the uploaders keep no
  // state of their own.
  // ---------------------------------------------------------------------

  // The next wtxid chunk of the block `expected_next` names in `wtxids`:
  // `start` is #first, with the witness root W and the witness reserved
  // value, for the chunk at offset 0, and #offset for every later one.
  // `proof` is the proof for the leaves after the chunk (merkle's
  // MerkleTree.rightPeaks), empty exactly for the last chunk. Traps on a
  // chunk the verifier rejects, so the upload stays as it was.
  public func push_wtxids(
    block_hash_internal : Blob,
    start : RawBlocks.WtxidStart,
    wtxids : [Blob],
    proof : [Blob],
  ) : async Result.Result<RawBlocks.WtxidOk, Text> {
    let part = cost.start(true);
    let r = raw.pushWtxidsSet(chain, sha, block_hash_internal, start, wtxids, proof, true, live());
    let startBytes = switch start { case (#first f) f.w.size() + f.reserved.size(); case (#offset _) 0 };
    cost.stop(part, #wtxids, block_hash_internal.size() + startBytes + blobsBytes(wtxids) + blobsBytes(proof));
    r;
  };

  // The next raw chunk of the block `expected_next` names in `raw`, from
  // transaction `pos`: whole transactions, or the pieces of one over 1 MiB,
  // or placeholders for those the mempool holds (see RawBlocks.Entry; which
  // ones: `raw_held`). A chunk is at most RawBlocks.INSPECT_LIMIT by
  // RawBlocks.chunkCost. The call only stores (with the UTXO set, up to
  // RawBlocks.RAW_AHEAD blocks above the newest applied one); at its end
  // it starts the chain that applies, if none runs.
  public func push_raw(
    block_hash_internal : Blob,
    pos : Nat,
    entries : [RawBlocks.Entry],
  ) : async Result.Result<RawBlocks.RawOk, Text> {
    let part = cost.start(true);
    let r = raw.pushRawHeld(chain, sha, block_hash_internal, pos, entries, true, live(), heldTx);
    switch engine { case (?_) pushRawInsns.update(Prim.performanceCounter(0).toNat()); case null {} };
    ignore await* startChain();
    var bytes = block_hash_internal.size();
    for (e in entries.values()) bytes += switch e {
      case (#whole b or #head b) b.size();
      case (#tail t) t.bytes.size() + t.midstate.size();
      case (#middle m) m.bytes.size() + m.midstate.size();
      case (#mempool) 0;
    };
    cost.stop(part, #raw, bytes);
    r;
  };

  // Start the chain that applies by hand, when none runs and work is
  // pending (`inspect` accepts the call only then): for a chain that
  // stopped, which `status` shows (`set.applying`), or a re-entry held
  // (step 2f, `mempool.reentry`). Whether it started.
  public func resume() : async Bool {
    let part = cost.start(true);
    let r = await* startChain();
    cost.stop(part, #other, 0);
    r;
  };

  // Step 1d: snapshot chunk `index`, the next one (`expected_next` says
  // #loading), with its proof against the pinned root (Snapshot.verify).
  // inspect makes no check of it: the update refuses a wrong index, size
  // or proof length before it hashes anything (precheckChunk), and checks
  // the proof before it decodes the chunk. A chunk runs over several rounds
  // (DTS), up to Snapshot.LOAD_LIMIT by the cut's formula: the one-time
  // load is the second exception to "one round per call", after the reorg
  // push.
  public func load_chunk(index : Nat, chunk : Blob, proof : [Blob]) : async Result.Result<BlockEngine.LoadOk, Text> {
    let part = cost.start(true);
    let ?e = engine else return cost.stopped(part, #load, chunk.size() + blobsBytes(proof), #err("no UTXO set"));
    let r = e.loadChunk(chain, sha, index, chunk, proof, true);
    cost.stop(part, #load, chunk.size() + blobsBytes(proof));
    switch r {
      case (#ok ok) {
        loadChunkInsns.update(Prim.performanceCounter(0).toNat());
        loadChunkCoins.update(ok.coins);
        loadChunkBytes.update(chunk.size());
      };
      case (#err _) {};
    };
    r;
  };

  public query func expected_next() : async RawBlocks.Expected = raw.expectedSet(chain, live());

  // The positions of block `block_hash_internal` whose transaction may come
  // to `push_raw` as a `#mempool` placeholder: `held`, a bitmap, bit i
  // (byte i / 8, from the low bit) for position i, set while the mempool
  // holds the position's txid with the block's wtxid (RawBlocks.heldBitmap),
  // and the instructions that took, page charges included: a lookup per
  // position, as push_raw's inspect makes one per placeholder. Null unless
  // the raw upload expects this block (`expected_next`'s `raw`) and its
  // txids, coinbase and wtxids are in.
  public query func raw_held(block_hash_internal : Blob) : async ?RawBlocks.HeldBitmap {
    let c0 = Prim.performanceCounter(0);
    let ?held = raw.heldBitmap(chain, block_hash_internal, live(), heldTx) else return null;
    ?{ held; instructions = (Prim.performanceCounter(0) - c0).toNat() };
  };

  // The mempool's transaction `txid` as a `#mempool` raw entry takes it.
  func heldTx(txid : Blob) : ?RawBlocks.Held = mempool.held(txid);

  // The newest stored block, the block in progress and its cursor, and
  // whether the uploads are halted or the raw upload stands before an
  // invalid block; with the UTXO set (step 1d), its pin, whether it loads,
  // whether it halted and why, the block being applied and its cursor, and
  // the maps' sizes; and (step 1e) its undo log: the floor, the window,
  // the pending frees, and the block being undone, if any (`undoing`: the
  // set is in transition). With the set, `newest` is the newest applied
  // block, in transition or not, `stored` the newest stored whole, and
  // `in_progress` the block being stored; `set.applying` is the chain that
  // applies (see `Applying`).
  // `mempool` is optional so that clients built against this interface
  // still decode the status of a canister without the mempool (a rollback).
  public type Status = RawBlocks.Status and { set : ?SetStatus; mempool : ?MempoolStatus };

  // Step 2f: the re-entry, whether it's held (a verifier call failed; the
  // next start of the chain lets it go) and why it was last held. The
  // signature checks' switch (`set_signature_checks`), and the checks taken
  // to pass with it off, since the last upgrade.
  public type MempoolStatus = Mempool.Status and {
    reentry : { held : Bool; last_error : ?{ time : Int; message : Text } };
    signature_checks : Bool;
    checks_trusted : Nat;
  };

  // The chain that applies, since the canister's last start (times in ns
  // since the epoch): `running_since`, the flag (null: no chain runs); its
  // steps and the time of the last one; why the last chain ended early (a
  // step's trap); and the last failed check a step found.
  public type Applying = {
    running_since : ?Int;
    // Whether the chain has work (RawBlocks.workPending): with
    // `running_since` null, a chain that stopped with work left, which
    // `resume` starts again.
    work_pending : Bool;
    steps : Nat;
    last_step : ?Int;
    last_error : ?{ time : Int; message : Text };
    last_failed_check : ?{ time : Int; message : Text };
  };

  public type SetStatus = BlockEngine.Status and { applying : Applying };

  public query func status() : async Status = statusNow();

  func statusNow() : Status {
    let en = live();
    {
      raw.statusSet(chain, en) with set = switch en {
        case (?x) ?{
          BlockEngine.status(x) with applying = {
            running_since = chainStarted;
            work_pending = workPending();
            steps = chainSteps;
            last_step = lastStep;
            last_error = lastError;
            last_failed_check = lastFailedCheck;
          }
        };
        case null null;
      };
      mempool = ?{
        mempool.status() with reentry = {
          held = reentryHeld;
          last_error = reentryError;
        };
        signature_checks = signatureChecks;
        checks_trusted = checksTrusted;
      };
    };
  };

  // ---------------------------------------------------------------------
  // The UTXO set read out, for step 1d's comparison with a node's
  // dumptxoutset. Queries: anyone can call.
  // The set is a set at one height only while `status` shows no block in
  // progress; a reader pages it while the raw upload stands still.
  // ---------------------------------------------------------------------

  public type DumpEntry = { txid : Blob; vout : Nat; amount : Nat; script : Blob };

  // The live entries of a UTXO map (`high`: the one for vouts of 2^16 and
  // up) among leaves [from, to), until about `max_bytes` (at most 1.5 MB)
  // or 16,384 leaves scanned, live or not, with their txids (internal
  // order) from the txid trie. `next` is where the next page starts; the
  // range is done when `next` is `to` or `leaves`. Pages can be read in any
  // order (UtxoSet.dumpPage), so readers can split the leaves between them.
  public query func dump_page(high : Bool, from : Nat, to : Nat, max_bytes : Nat) : async { entries : [DumpEntry]; next : Nat; leaves : Nat } {
    let ?e = engine else return { entries = []; next = 0; leaves = 0 };
    let cap = Nat.min(max_bytes, 1_500_000);
    let leaves = e.set.dumpPage(high, 0, 0).leaves;
    let end = Nat.min(Nat.min(to, leaves), from + 16_384);
    let out = List.empty<DumpEntry>();
    var i = from;
    var bytes = 0;
    while (i < end and bytes < cap) {
      let n = Nat.min(64, end - i : Nat);
      for (x in e.set.dumpPage(high, i, n).entries.values()) {
        let txid = switch (chain.txidAtIndex(x.f)) { case (?(t, _)) t; case null Runtime.trap("no txid at " # x.f.toText()) };
        out.add({ txid; vout = x.vout; amount = x.amount; script = x.script });
        bytes += 50 + x.script.size();
      };
      i += n;
    };
    { entries = out.toArray(); next = i; leaves };
  };

  // The set's invariants (UtxoSet.checkRecords) over leaves [from, from +
  // n) of one address map (`other`: the map of other scripts), n at most
  // 20,000, going on with `walk` from the page before: the violations, at
  // most 50 a page, the counts check_totals sums, and where the next page
  // starts (`next`, `walk`). A page does at most UtxoSet.CHECK_BUDGET units
  // of work (a leaf, a coin of a list), so a script with millions of coins
  // takes several pages.
  public query func check_page(other : Bool, from : Nat, n : Nat, walk : ?UtxoSet.Walk) : async UtxoSet.CheckPage {
    let ?e = engine else return { errs = ["no UTXO set"]; listed = 0; flagged = 0; leaves = 0; next = from; walk = null };
    e.set.checkRecords(sha, other, from, Nat.min(n, 20_000), walk, UtxoSet.CHECK_BUDGET);
  };

  // The totals over all of check_page's pages (UtxoSet.checkTotals).
  public query func check_totals(listed : Nat, flagged : Nat) : async [Text] {
    let ?e = engine else return ["no UTXO set"];
    e.set.checkTotals(listed, flagged);
  };

  // ---------------------------------------------------------------------
  // Ingress inspection.
  //
  // `canister_inspect_message` runs at the boundary node BEFORE an ingress
  // call is accepted — returning `false` rejects it outright, consuming
  // only the inspect-level budget (200M instructions per IC resource
  // limits, vs 40B for an update). We use it to mirror the input
  // validation each push does, so a garbage message dies at ingress
  // instead of burning an update's cycles only to be rejected a
  // few billion instructions later.
  //
  // The semantics are strictly: deny iff the real call would deny.
  // For singles that's a direct validate. For batches, the real call
  // returns a partial-success result (accepted = i < n) rather than
  // #err when a later entry is bad, so inspect only rejects when the
  // FIRST entry is bad — matching the real "nothing-stored" denial.
  //
  //   push_header, push_header_hex   — Chain.validatePush of the arg.
  //   push_headers                   — size-cap + validate the first header.
  //   push_body                      — Chain.validatePushBody of the arg:
  //                                    coinbase dSHA == txids[0] and the
  //                                    mutated-body check, but NOT the full
  //                                    Merkle root (over the 200M budget on
  //                                    large blocks).
  //   push_bodies                    — validate the first (hash, txids, cb).
  //   push_body_chunk                — Chain.validatePushBodyChunk: the
  //                                    call's own verification code
  //                                    (Chain.verifyBodyChunk) without its
  //                                    writes: block, start == txid tip
  //                                    (#coinbase_tx with dSHA == txids[0],
  //                                    or #offset), and the chunk and proof
  //                                    against the Merkle root (Chunks,
  //                                    equal-sibling checks included, so
  //                                    mutated bodies too). Unlike push_body
  //                                    this fits: ~180M for a 10000-txid
  //                                    chunk (the uploader's limit); chunks
  //                                    over ~11000 txids exceed the budget
  //                                    and are rejected.
  //   push_wtxids                    — RawBlocks.pushWtxids without `full`:
  //                                    the update's own checks, the chunk
  //                                    verified against W; its writes are
  //                                    discarded.
  //   push_raw                       — RawBlocks.pushRawHeld without `full`:
  //                                    one hash per transaction (or piece),
  //                                    a mempool lookup per `#mempool`
  //                                    entry, and the cost limit, no parse.
  //   resume                         — only when it would start the chain
  //                                    that applies: none runs and work is
  //                                    pending.
  //   load_chunk                     — accept, no check (step 1d). The
  //                                    update refuses a wrong index, size
  //                                    or proof length before it hashes
  //                                    anything (BlockEngine.precheckChunk),
  //                                    and the proof before it decodes the
  //                                    chunk.
  //   push_coinbases_backfill        — Chain.validatePushCoinbasesBackfillFirst.
  //   push_fork_coinbase             — Chain.validatePushForkCoinbase.
  //   set_mempool_cap                — a controller's call, within the
  //                                    bounds (MEMPOOL_CAP_MIN, _MAX).
  //   set_signature_checks           — a controller's call.
  //   http_request, plus all queries — accept (nothing to validate).
  //
  // See Chain.validate* for the per-method check-by-check mirror of the
  // real update's error path, kept in sync by convention.
  // ---------------------------------------------------------------------
  system func inspect({
    caller : Principal;
    arg : Blob;
    msg : {
      #blocks_by_uploader : () -> (p : Principal, offset : Nat, limit : Nat);
      #bodies_next_height : () -> ();
      #block_txids : () -> (block_hash_be_hex : Text, offset : Nat, limit : Nat);
      #check_page : () -> (other : Bool, from : Nat, n : Nat, walk : ?UtxoSet.Walk);
      #check_totals : () -> (listed : Nat, flagged : Nat);
      #coinbase_backfill_status : () -> ();
      #cycles_balance : () -> ();
      #dump_page : () -> (high : Bool, from : Nat, to : Nat, max_bytes : Nat);
      #expected_next : () -> ();
      #find_tx : () -> (txid_be_hex : Text);
      #get_body : () -> (height : Nat);
      #get_by_hash : () -> (hash_be_hex : Text);
      #get_coinbase : () -> (height : Nat);
      #get_fork_coinbase : () -> (block_hash_be_hex : Text);
      #get_view : () -> (height : ?Nat);
      #have_hashes : () -> (hashes_be_hex : [Text]);
      #header_db_memory_stats : () -> ();
      #http_request : () -> (req : Esplora.Request);
      #http_request_streaming_callback : () -> (token : Esplora.Token);
      #load_chunk : () -> (index : Nat, chunk : Blob, proof : [Blob]);
      #lookup_txid : () -> (txid : Blob);
      #push_bodies : () -> (batch : [(Blob, [Blob], Blob)]);
      #push_body : () -> (block_hash_internal : Blob, txids : [Blob], coinbase_tx : Blob);
      #push_body_chunk : () -> (block_hash_internal : Blob, start : Chain.ChunkStart, txids : [Blob], proof : [Blob]);
      #push_coinbases_backfill : () -> (start_height : Nat, coinbases : [Blob]);
      #push_fork_coinbase : () -> (block_hash_internal : Blob, coinbase : Blob);
      #push_header : () -> (raw_header : Blob);
      #push_header_hex : () -> (raw_hex : Text);
      #push_headers : () -> (headers : [Blob]);
      #push_raw : () -> (block_hash_internal : Blob, pos : Nat, entries : [RawBlocks.Entry]);
      #push_wtxids : () -> (block_hash_internal : Blob, start : RawBlocks.WtxidStart, wtxids : [Blob], proof : [Blob]);
      #raw_held : () -> (block_hash_internal : Blob);
      #resume : () -> ();
      #push_mempool : () -> (txs : [Blob]);
      #mempool_precheck : () -> (txs : [Blob]);
      #mempool_inspect : () -> (txs : [Blob]);
      #mempool_txids : () -> (start : ?Blob, max : Nat);
      #mempool_entry : () -> (txid : Blob);
      #get : () -> (req : QueryRequest);
      #rehash : () -> (start : Nat, n : Nat);
      #reorg_log : () -> (offset : Nat, limit : Nat);
      #script_checks : () -> (req : Checks.Request);
      #set_mempool_cap : () -> (bytes : Nat);
      #set_signature_checks : () -> (on : Bool);
      #status : () -> ();
      #total_indexed_txids : () -> ();
      #tx_count_of : () -> (height : Nat);
      #tx_count_of_hash : () -> (hash_be_hex : Text);
      #txid_at_index : () -> (index : Nat);
      #txid_status : () -> ();
      #txid_tip : () -> ();
      #uploader_leaderboard : () -> (top : Nat);
    };
  }) : Bool {
    let now = nowSecs();
    switch (msg) {
      case (#push_header fetch) {
        let raw = fetch();
        isOk(chain.validatePush(sha, raw, now));
      };
      case (#push_header_hex fetch) {
        let raw_hex = fetch();
        isOk(chain.validatePush(sha, Header.hexToBlob(raw_hex), now));
      };
      case (#push_headers fetch) {
        let headers = fetch();
        if (headers.size() == 0) return false;
        if (headers.size() > MAX_PUSH_BATCH) return false;
        // First-header validation: the real function stops at the first
        // #err, so when headers[0] is bad nothing is accepted — same
        // denial semantics as a single push_header of that header.
        isOk(chain.validatePush(sha, headers[0], now));
      };
      case (#push_body fetch) {
        let (hash, txids, cb) = fetch();
        isOk(chain.validatePushBody(hash, txids, cb));
      };
      case (#push_body_chunk fetch) {
        let (hash, start, txids, proof) = fetch();
        isOk(chain.validatePushBodyChunk(hash, start, txids, proof));
      };
      case (#push_bodies fetch) {
        let batch = fetch();
        if (batch.size() == 0) return false;
        let (hash, txids, cb) = batch[0];
        isOk(chain.validatePushBody(hash, txids, cb));
      };
      case (#push_wtxids fetch) {
        let (hash, start, wtxids, proof) = fetch();
        isOk(raw.pushWtxidsSet(chain, sha, hash, start, wtxids, proof, false, live()));
      };
      case (#push_raw fetch) {
        let (hash, pos, entries) = fetch();
        isOk(raw.pushRawHeld(chain, sha, hash, pos, entries, false, live(), heldTx));
      };
      case (#resume _) chainStarted == null and (workPending() or mempool.reentryPending());
      case (#load_chunk _) true;
      // Step 2c: the mempool's filter, without the signatures
      // (Mempool.inspect).
      case (#push_mempool fetch) {
        if (arg.size() > MEMPOOL_ARG_LIMIT) return false;
        inspectMempool(fetch());
      };
      case (#push_coinbases_backfill fetch) {
        let (start_height, coinbases) = fetch();
        if (coinbases.size() == 0) return false;
        isOk(chain.validatePushCoinbasesBackfillFirst(start_height, coinbases));
      };
      case (#push_fork_coinbase fetch) {
        let (hash, cb) = fetch();
        isOk(chain.validatePushForkCoinbase(hash, cb));
      };
      case (#set_mempool_cap fetch) Prim.isController(caller) and mempoolCapAllowed(fetch());
      case (#set_signature_checks _) Prim.isController(caller);
      case (_) true;
    };
  };

  // Helper: `Result.isOk` across the validate-only Chain entry points.
  // Keeps the inspect body tidy.
  transient func isOk<A, E>(r : Result.Result<A, E>) : Bool {
    switch (r) { case (#ok _) true; case (#err _) false };
  };

  // ---------------------------------------------------------------------
  // Queries.
  // ---------------------------------------------------------------------

  // Combined "page view" query: returns the tip, the requested block (if
  // any), all siblings at that height, total blocks stored and the current
  // fork list — everything the frontend needs for one screen, in a single
  // round trip.
  public type ChainView = {
    tip : BlockInfo;
    total_blocks : Nat;
    forks : [Chain.Fork];
    block : ?BlockInfo; // canonical block at the requested height
    siblings : [BlockInfo]; // all blocks at that height (incl. canonical)
  };

  public query func get_view(height : ?Nat) : async ChainView {
    syncForRecords();
    let tipBlock = chain.tipBlock();
    let h : Nat = switch height {
      case (?x) x;
      case null tipBlock.height;
    };
    let block_ : ?BlockInfo = switch (chain.canonicalAt(h)) {
      case (?b) ?toBlockInfo(b, true);
      case null null;
    };
    let siblings_ : [BlockInfo] = chain.allAt(h).map(func(b) = toBlockInfo(b, Chain.isOnCanonical(b)), );
    {
      tip = toBlockInfo(tipBlock, true);
      total_blocks = chain.size();
      forks = chain.forks();
      block = block_;
      siblings = siblings_;
    };
  };

  // Single-block lookup by hash (for the search box).
  public query func get_by_hash(hash_be_hex : Text) : async ?BlockInfo {
    syncForRecords();
    switch (chain.byHashBE(hash_be_hex)) {
      case (?b) ?toBlockInfo(b, Chain.isOnCanonical(b));
      case null null;
    };
  };

  // Batched membership check. Used by client-side pre-filters to avoid
  // shipping headers whose hash is already stored or whose parent is
  // unknown. Returns one Bool per input, in the same order.
  // Recompute the chain's hashes from stored headers over heights start..n
  // and return the hash of block n (internal LE order; null if n is beyond
  // the tip or start > n). The walk is seeded at `start` with that block's
  // stored prev_hash, so a sub-range can be verified without re-walking from
  // genesis — handy for chunking the work under the query instruction budget.
  // rehash(0, n) checks the whole chain up to n; rehash(n, n) checks block n
  // alone against its stored parent. A pure read-only integrity check.
  public query func rehash(start : Nat, n : Nat) : async ?Blob {
    chain.rehashChain(sha, start, n);
  };

  transient let MAX_HAVE_HASHES : Nat = 50_000;
  public query func have_hashes(hashes_be_hex : [Text]) : async [Bool] {
    if (hashes_be_hex.size() > MAX_HAVE_HASHES) {
      // Best-effort: trap rather than silently truncate.
      Runtime.trap("have_hashes: too many entries (max " # debug_show MAX_HAVE_HASHES # ")");
    };
    Array.tabulate<Bool>(
      hashes_be_hex.size(),
      func(i) = chain.hasHashBE(hashes_be_hex[i]),
    );
  };

  // Stable-trie memory stats (bytes used + node/leaf counts).
  public type StableTrieStats = {
    byte_size : Nat;
    leaf_count : Nat;
    node_count : Nat;
  };

  public query func header_db_memory_stats() : async StableTrieStats {
    let m = chain.memoryStats();
    {
      byte_size = m.total_bytes; // renamed in stable-trie 0.1.4; candid field kept
      leaf_count = m.used_leaf_count;
      node_count = m.used_node_count;
    };
  };

  // ---------------------------------------------------------------------
  // Uploader leaderboard.
  // ---------------------------------------------------------------------

  public type UploaderEntry = { uploader : Principal; count : Nat };

  // Top `top` uploaders by number of distinct headers stored,
  // descending. Ties broken by registration order (older first).
  // Pass 0 to get the full list.
  public query func uploader_leaderboard(top : Nat) : async [UploaderEntry] = leaderboard(top);

  func leaderboard(top : Nat) : [UploaderEntry] {
    let stats = chain.uploaderStats();
    let sorted = stats.sort<(Principal, Nat)>(func(a, b) = Nat.compare(b.1, a.1));
    let limit = if (top == 0 or top > sorted.size()) sorted.size() else top;
    Array.tabulate<UploaderEntry>(
      limit,
      func(i) = { uploader = sorted[i].0; count = sorted[i].1 },
    );
  };

  // Page through the headers uploaded by `p`, newest-first. `offset`
  // is 0 for the most recent. `limit` is capped at 1000 to keep
  // response sizes bounded. Returns [] for the anonymous principal
  // (we don't track its individual blocks; see Chain.uploaders).
  public query func blocks_by_uploader(p : Principal, offset : Nat, limit : Nat) : async [BlockInfo] {
    syncForRecords();
    let cap : Nat = if (limit > 1000) 1000 else limit;
    let hashes = chain.blocksByUploader(p, offset, cap);
    Array.tabulate<BlockInfo>(
      hashes.size(),
      func(i) {
        switch (chain.byHashInternal(hashes[i])) {
          case (?b) toBlockInfo(b, Chain.isOnCanonical(b));
          case null Runtime.trap(
            "blocks_by_uploader: hash " # debug_show hashes[i] # " missing"
          );
        };
      },
    );
  };

  // ---------------------------------------------------------------------
  // Reorg log.
  // ---------------------------------------------------------------------

  // Page through recorded reorg events, newest first. `offset` is 0 for
  // the most recent. `limit` is capped at 1000.
  public query func reorg_log(offset : Nat, limit : Nat) : async [Chain.ReorgEvent] {
    let all = chain.reorgs();
    let n = all.size();
    if (offset >= n) return [];
    let cap : Nat = if (limit > 1000) 1000 else limit;
    if (cap == 0) return [];
    let remaining : Nat = n - offset;
    let take = if (cap < remaining) cap else remaining;
    Array.tabulate<Chain.ReorgEvent>(
      take,
      func(k) = all[n - 1 - offset - k],
    );
  };

  // ---------------------------------------------------------------------
  // The typed query (Query.mo): one call for everything a view needs, read
  // from one state. The request names the parts the caller wants, each a
  // field (null: not wanted); the reply holds those parts, the others null.
  // Named `get`, not `query`: `query` is a Motoko keyword, and moc 2.2.5
  // exports a method `query_` as `query_` while its Candid says `query`,
  // so a client following the .did would find no such method.
  //
  //   chain     the tip and the header chain: get_view's tip, block count
  //             and forks, and txid_status;
  //   sync      the uploads and the UTXO set: status, expected_next,
  //             cycles_balance, the deletion index's coverage (the
  //             lowest height whose transactions have prevouts),
  //             `rates_from` (the lowest whose fee fields are served) and
  //             `records_from` (the lowest with per-transaction records);
  //   uploaders uploader_leaderboard(top);
  //   blocks    canonical blocks from a height (null: the tip) down, with
  //             their size, weight and fee fields (at most 100);
  //   block     one block: its BlockInfo, its siblings at its height, its
  //             summary (size, weight, fees) and median time, and with
  //             `txs` a page of its transactions (Query.page) from `start`,
  //             up to `max` (at most 1,000) as the budget allows;
  //   txs       transactions by txid (internal byte order), each with
  //             what Query.tx can read (at most 100 txids): in the best
  //             chain's indexed blocks, or else in the mempool
  //             (unconfirmed, step 2c); each output with its spender in
  //             the mempool;
  //   script    a script's unspent count and sum and a page of its UTXOs
  //             (Query.utxos), `max` of them (default and most 1,000);
  //             with its mempool (step 2e): what its transactions there
  //             pay it and spend of it, the newest of them, the outputs
  //             they pay it that none of them spends (at most 50, as
  //             `/utxo` lists them before the set's), and each UTXO's
  //             spender there;
  //   mempool   the mempool's transaction count and the last it admitted
  //             (step 2c, as `/mempool/recent`);
  //   mempool_summary  the mempool as a whole (Mempool.summary): its
  //             count, vsize and fees, the oldest, the vsize per fee-rate
  //             band, the admissions per minute;
  //   mempool_page  a page of the mempool's transactions (Mempool.page),
  //             sorted by first seen, fee rate or vsize, from `offset`,
  //             `limit` of them (at most 100);
  //   mempool_blocks  the projected blocks and the fee estimates (step
  //             2e, Query.mempoolBlocks: the next 3 blocks a miner's template
  //             would take, by package fee rate, and `/fee-estimates`);
  //             null where the budget ran out while they were read;
  //   double_spends  a page of the double-spends the explorer keeps (step
  //             2d.1, Query.doubleSpends, as `/api/mempool/double-spends`):
  //             25, newest first, after `after` (a txid of the list, internal
  //             byte order), each with what it is now; with `reorged`, only
  //             those a block had confirmed before a reorg (step 2d.2);
  //             #not_found for an `after` the list doesn't hold.
  //
  // The reply always holds the tip's height, hash and time, and the time
  // of the state it was read from (`state_time`: the replica's block time,
  // in ns since the epoch; inside a query `Time.now()` is the time of the
  // state the replica answers from). Replicas at one state agree on it, and
  // it grows with every round, so a client can tell a reply from a replica
  // that is behind: its state time is older than one it already has.
  //
  // The parts are read in this order: the fixed ones, then the script's
  // UTXOs, the transactions, and the block's page, which ends early where
  // the budget (Query.Budget: reply bytes and instructions) runs out; last,
  // what the mempool view adds (`mempool_blocks`, each transaction's
  // place, the script's mempool), from what the parts asked for left of
  // the budget, each null where it runs out.
  // ---------------------------------------------------------------------

  public type QueryRequest = {
    chain : ?();
    sync : ?();
    uploaders : ?Nat;
    blocks : ?{ from : ?Nat; count : Nat };
    block : ?{ id : Query.BlockId; txs : ?{ start : Nat; max : Nat } };
    txs : ?[Blob];
    script : ?{ script : Blob; after : ?Query.Outpoint; max : ?Nat };
    mempool : ?();
    mempool_summary : ?();
    mempool_page : ?{ sort : Mempool.Sort; descending : Bool; offset : Nat; limit : Nat };
    mempool_blocks : ?();
    double_spends : ?{ after : ?Blob; reorged : ?Bool };
  };

  public type ChainInfo = {
    tip : BlockInfo;
    total_blocks : Nat;
    forks : [Chain.Fork];
    txids : TxidStatus;
    txid_tip : Chain.TxidTip; // as `txid_tip`, from the same state
  };

  public type SyncInfo = {
    status : Status;
    expected : RawBlocks.Expected;
    cycles : Nat;
    spent_index_from : ?Nat;
    rates_from : ?Nat;
    // Step 2f: the height of the first block with per-transaction records
    // (null while there's none).
    records_from : ?Nat;
  };

  public type BlockDetail = {
    info : BlockInfo;
    siblings : [BlockInfo];
    summary : Query.BlockSummary;
    mediantime : Nat32;
    txs : ?{ #ok : Query.TxPage; #err : Query.Error };
  };

  public type QueryResponse = {
    state_time : Nat64;
    tip : { height : Nat; hash : Blob; time : Nat32 };
    chain : ?ChainInfo;
    sync : ?SyncInfo;
    uploaders : ?[UploaderEntry];
    blocks : ?[Query.BlockSummary];
    block : ?{ #ok : BlockDetail; #err : Query.Error };
    txs : ?{ #ok : [Query.Tx]; #err : Query.Error };
    script : ?{ #ok : Query.ScriptUtxos; #err : Query.Error };
    mempool : ?Query.Mempool;
    mempool_summary : ?Mempool.Summary;
    mempool_page : ?Mempool.Page;
    mempool_blocks : ?Query.MempoolBlocks;
    double_spends : ?{ #ok : [Esplora.DoubleSpend]; #err : Query.Error };
  };

  public query func get(req : QueryRequest) : async QueryResponse {
    syncForRecords();
    let en = live();
    let budget = Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, func() = Prim.performanceCounter(0));
    // The view's reads stop where the budget runs out (Mempool.viewer).
    let pool = mempool.pool(chain, raw, en, Time.now(), func() = budget.instructionsLeft() == 0);
    let reads = Query.Reads(chain, raw, en, budget, ?pool);
    let tipBlock = chain.tipBlock();
    let chainInfo = do ? {
      req.chain!;
      {
        tip = toBlockInfo(tipBlock, true);
        total_blocks = chain.size();
        forks = chain.forks();
        txids = txidStatus();
        txid_tip = chain.txidTip();
      };
    };
    let syncInfo = do ? {
      req.sync!;
      {
        status = statusNow();
        expected = raw.expectedSet(chain, en);
        cycles = Cycles.balance();
        spent_index_from = do ? { spentIndex!.coveredFrom(undoLog!)! };
        rates_from = ratesFrom;
        records_from = do ? { txRecords.first!.height };
      };
    };
    let uploaders = do ? { leaderboard(req.uploaders!) };
    let mempoolPart = do ? {
      req.mempool!;
      { count = mempool.status().count; recent = pool.recent() };
    };
    let mempoolSummary = do ? { req.mempool_summary!; mempool.summary(Time.now()) };
    let mempoolPage = do ? {
      let q = req.mempool_page!;
      mempool.page(chain, q.sort, q.descending, q.offset, q.limit);
    };
    let doubleSpendsPage = do ? { Query.doubleSpends(reads, req.double_spends!.after, req.double_spends!.reorged == ?true)! };
    let blocks = do ? {
      let q = req.blocks!;
      Query.blocks(chain, raw, en, q.from, q.count);
    };
    // The block, its page left for last.
    let found : ?{ #ok : (Chain.StoredBlock, BlockDetail); #err : Query.Error } = do ? {
      let q = req.block!;
      switch (Query.blockAt(chain, q.id)) {
        case null #err(#not_found("Block not found"));
        case (?b) #ok(
          b,
          {
            info = toBlockInfo(b, Chain.isOnCanonical(b));
            siblings = chain.allAt(b.height).map(func(s) = toBlockInfo(s, Chain.isOnCanonical(s)));
            summary = Query.summaryOf(chain, raw, en, b);
            mediantime = chain.mediantimeOf(b);
            txs = null;
          },
        );
      };
    };
    let scriptRead = do ? {
      let q = req.script!;
      Query.utxosOnly(reads, sha, q.script, q.after, switch (q.max) { case (?m) m; case null Query.UTXO_LIMIT });
    };
    let txsRead = do ? { Query.txsUnplaced(reads, req.txs!) };
    let block = do ? {
      switch (found!) {
        case (#err e) #err e;
        case (#ok(b, d)) #ok(
          switch (do ? { req.block!.txs! }) {
            case (?p) ({ d with txs = ?Query.page(reads, b, p.start, p.max) });
            case null d;
          }
        );
      };
    };
    // Last, what the mempool view adds, from what the parts asked for
    // left of the budget: the projected blocks, the transactions' places,
    // the script's mempool; each null where the budget ran out.
    let mempoolBlocks = do ? { req.mempool_blocks!; Query.mempoolBlocks(reads)! };
    let txs = do ? {
      switch (txsRead!) {
        case (#ok read) #ok(read.map<Query.Unplaced, Query.Tx>(func(x) = Query.placed(reads, x)));
        case (#err e) #err e;
      };
    };
    let script = do ? {
      switch (scriptRead!) {
        case (#ok u) #ok(Query.withMempool(reads, sha, req.script!.script, u));
        case (#err e) #err e;
      };
    };
    {
      state_time = Prim.time();
      tip = { height = tipBlock.height; hash = tipBlock.hash; time = HeaderValue.timeOf(tipBlock.value) };
      chain = chainInfo;
      sync = syncInfo;
      uploaders;
      blocks;
      block;
      txs;
      script;
      mempool = mempoolPart;
      mempool_summary = mempoolSummary;
      mempool_page = mempoolPage;
      mempool_blocks = mempoolBlocks;
      double_spends = doubleSpendsPage;
    };
  };

  // ---------------------------------------------------------------------
  // The checks query (Checks.mo, step 2b): a transaction's signature
  // checks as the script interpreter collects them, with its instruction
  // counts, for the transactions whose prevouts the explorer serves (the
  // undo log's window that the deletion index covers). By txid, or a page
  // of a block's; `next` says where to go on when the budget ends an
  // answer. The verifier canister's `verify` takes the checks as they are.
  // Not named after a keyword (see `get`).
  // ---------------------------------------------------------------------

  public query func script_checks(req : Checks.Request) : async Checks.Response {
    syncForRecords();
    let counter = func() : Nat64 = Prim.performanceCounter(0);
    let budget = Query.Budget(Query.REPLY_BYTES, Query.INSTRUCTIONS, counter);
    Checks.run(Query.Reads(chain, raw, live(), budget, null), counter, req);
  };

  // ---------------------------------------------------------------------
  // The mempool (step 2c, Mempool.mo): uploads, their precheck, the txids.
  // ---------------------------------------------------------------------

  // An upload's argument, at most: a batch of about 300 transactions, or a
  // single one of up to 400,000 weight units.
  transient let MEMPOOL_ARG_LIMIT : Nat = 1_900_000;

  // A batch of raw transactions, parents first, or a single one; each
  // one's outcome in order: #admitted, #known (in the mempool already) or
  // #rejected with Core's reason where it has one. `inspect` rejects a
  // batch in which any transaction fails the filter (`mempool_precheck`
  // says which); it verifies no signature. The update repeats
  // the filter, transaction by transaction, collects every input's checks
  // (the interpreter, under Mempool.FLAGS), has the verifier verify them,
  // at most Mempool.MAX_VERIFICATIONS a call and paid (VERIFIER_DEPOSIT),
  // unless the controllers switched that off (`set_signature_checks`: then
  // each check passes, and the admission runs in this message),
  // and admits in the callback, in batch order, each transaction whose
  // checks all pass and whose inputs are still there. #err: nothing was
  // admitted (the set can't be read, the batch is over its limit, or the
  // verifier call failed). A call from a canister has no `inspect`: its
  // count and bytes are checked here first, before the filter's work.
  public func push_mempool(txs : [Blob]) : async Result.Result<[Mempool.Verdict], Text> {
    let m = cost.begin(#mempool);
    var bytes = 0;
    for (t in txs.values()) bytes += t.size();
    m.argumentBytes := bytes;
    // A refusal, measured as the message it is.
    func refused(e : Text) : Result.Result<[Mempool.Verdict], Text> = cost.ended(m, #err e);
    if (txs.size() > Mempool.MAX_BATCH) return refused("over " # Mempool.MAX_BATCH.toText() # " transactions");
    if (bytes > MEMPOOL_ARG_LIMIT) return refused("over " # MEMPOOL_ARG_LIMIT.toText() # " bytes");
    let b = switch (Mempool.base(chain, raw, live())) {
      case (#ok b) b;
      case (#err e) return refused(e);
    };
    let items = mempool.filter(b, sha, txs, true, func() = Prim.performanceCounter(0) > Mempool.FILTER_LIMIT.toNat64());
    switch (Mempool.sizeError(items, Prim.performanceCounter(0).toNat())) { case (?e) return refused(e); case null {} };
    cost.ended(m, await* checkAndAdmit(b, items, m, #mempoolCallback));
  };

  // The checks of `items` (the filter's, on base `b`): collected, verified
  // by the verifier, at most Mempool.MAX_VERIFICATIONS a call, and admitted
  // in the callback, in order (Mempool.admit); with the signature checks
  // off (`set_signature_checks`), each taken to pass, and admitted in this
  // message. #err: nothing was admitted (the verifier call failed, or the
  // set can't be read after it).
  // `push_mempool`'s, and the re-entry's (step 2f).
  // `m`: the caller's measure (Cost.Measure), paused at each await and
  // resumed as `callback`; the caller ends it.
  func checkAndAdmit(b : Mempool.Base, items : [Mempool.Item], m : Cost.Measure, callback : Cost.Source) : async* Result.Result<[Mempool.Verdict], Text> {
    let col = Mempool.collect(items);
    // The switch as the batch begins (`set_signature_checks`): off, no
    // verifier call, and every check is taken to pass.
    let v = Mempool.verification(col.checks, signatureChecks);
    let groups = v.groups;
    checksTrusted += v.trusted.size();
    let verdicts = List.fromArray<Bool>(v.trusted);
    if (groups.size() > 0) {
      mempool.calls += groups.size();
      let calls = List.empty<async [Bool]>();
      for (g in groups.values()) {
        calls.add((with cycles = VERIFIER_DEPOSIT) verifier.verify_paid(g));
        cost.verifierCall(g.size());
      };
      // After a failure: its message, and the first call not awaited.
      var failure : ?(Text, Nat) = null;
      var answered = 0;
      try {
        label answers for (i in groups.keys()) {
          cost.pause(m);
          let r = await calls.at(i);
          cost.resume(m, callback);
          cost.verifierKept(VERIFIER_DEPOSIT, Cycles.refunded());
          answered += 1;
          mempool.calls -= 1;
          if (r.size() != groups[i].size()) {
            failure := ?("the verifier answered " # r.size().toText() # " verdicts for " # groups[i].size().toText() # " checks", i + 1);
            break answers;
          };
          for (v in r.values()) verdicts.add(v);
        };
      } catch (e) {
        // The failed call's callback, a message of its own. A rejected
        // call keeps nothing of the deposit (a trap rolls back its
        // accept), and `Cycles.refunded()` may not say so here.
        cost.resume(m, callback);
        mempool.calls -= 1;
        failure := ?("the verifier call failed: " # e.message(), answered + 1);
      };
      switch failure {
        case (?(e, from)) {
          // The calls after it, sent already: awaited only for what they
          // keep of the deposit (Cost), their answers dropped.
          for (j in Nat.range(from, groups.size())) {
            cost.pause(m);
            try {
              ignore await calls.at(j);
              cost.resume(m, callback);
              cost.verifierKept(VERIFIER_DEPOSIT, Cycles.refunded());
            } catch (_) cost.resume(m, callback);
            mempool.calls -= 1;
          };
          return #err e;
        };
        case null {};
      };
    };
    let b2 = switch (Mempool.base(chain, raw, live())) {
      case (#ok b) b;
      case (#err e) return #err("after the verifier call: " # e);
    };
    // The admission's stop counts its own instructions, ADMIT_LIMIT of
    // them: in the callback, or with no verifier call (the switch off, or
    // no checks) in this message, after the filter's and the scripts'. A
    // transaction alone may take more than a batch in those
    // (Mempool.sizeError), and the switch shouldn't refuse it.
    let from = Prim.performanceCounter(0);
    #ok(mempool.admit(b, b2, sha, items, col, verdicts.toArray(), Time.now(), func() = Prim.performanceCounter(0) - from > Mempool.ADMIT_LIMIT.toNat64()));
  };

  // What `push_mempool` would make of a batch now, without the signatures:
  // each transaction's outcome by the filter, #ok with its estimated cost
  // in the update. The uploader sends what passes, in batches whose costs
  // sum to at most Mempool.BATCH_LIMIT. #err: the set can't be read.
  // `inspect`'s verdict on a `push_mempool` of `txs`, after its check of
  // the argument's size (MEMPOOL_ARG_LIMIT).
  func inspectMempool(txs : [Blob]) : Bool = switch (Mempool.base(chain, raw, live())) {
    case (#ok b) mempool.inspect(b, sha, txs);
    case (#err _) false;
  };

  // What `inspect` would make of a `push_mempool` of `txs` now, and the
  // instructions it would take: the IC ends an `inspect` at 200M
  // instructions, a refusal like `false`, so a batch whose count is over
  // 200M is refused whatever `passes` says. The count is from the query's
  // start, its argument's decoding included, as `inspect`'s is; a query
  // has 5B, so this one runs to the end where `inspect` would stop.
  // Leaves out `inspect`'s check of the argument's size, at most
  // MEMPOOL_ARG_LIMIT bytes.
  public query func mempool_inspect(txs : [Blob]) : async { passes : Bool; instructions : Nat } {
    let passes = inspectMempool(txs);
    { passes; instructions = Prim.performanceCounter(0).toNat() };
  };

  public query func mempool_precheck(txs : [Blob]) : async Result.Result<[Mempool.Verdict], Text> {
    let b = switch (Mempool.base(chain, raw, live())) {
      case (#ok b) b;
      case (#err e) return #err e;
    };
    #ok(Mempool.verdicts(mempool.filter(b, sha, txs, true, func() = false)));
  };

  // The mempool's txids (internal byte order), at most `max` (up to
  // 10,000), from `start` (a previous page's `next`; null: the first), and
  // the cursor where the next page starts. In first-seen order, not txid
  // order (`Mempool.txids`): the cursor is opaque.
  public query func mempool_txids(start : ?Blob, max : Nat) : async { txids : [Blob]; next : ?Blob } {
    mempool.txids(start, Nat.min(max, 10_000));
  };

  // A mempool transaction (internal byte order): when it was first seen,
  // its fee and sizes, its parents and children in the mempool, and
  // whether a block whose txids are complete holds it, with the same
  // witness or another (null while the block's wtxids aren't complete).
  // Null if the mempool doesn't hold it (the raw upload applied it, or it
  // never came).
  public query func mempool_entry(txid : Blob) : async ?Mempool.Info {
    // Its view stops where the typed query's would (Query.INSTRUCTIONS).
    mempool.info(chain, raw, txid, func() = Prim.performanceCounter(0) >= Query.INSTRUCTIONS);
  };

  // The mempool's cap, in bytes of its transactions as uploaded: the
  // controllers' alone (with `set_signature_checks`, the canister's only
  // methods that aren't open), from MEMPOOL_CAP_MIN to MEMPOOL_CAP_MAX.
  // `status` (`mempool.cap`) and `/metrics` (`mempool_cap`) read it.
  // Raised, the mempool takes more at once. Lowered under what it holds,
  // nothing goes for it in this message: an upload then needs room as
  // when the mempool is full, from the ROOM_WALK lowest ranked below it
  // (Mempool.roomCheck), else it's "mempool full", in `inspect` too; an
  // undo's trim (Mempool.trimToCap) is bounded the same way; the lost
  // versions kept (step 2d), which only use the cap's slack, go at the
  // next upload or block (Mempool.expire); and blocks take the mempool
  // down under the cap.
  //
  // MEMPOOL_CAP_MAX: 300 MB, as Gate's (the user, 2026-12-18). The memory
  // a mempool byte takes, read on the live canister (2026-12-18): full at
  // 100 MB, it had 0.78 GB live at most and 2.35 GB of Wasm memory, 0.45
  // GB and 1.2 GB more than with a near-empty mempool. So 300 MB comes to
  // some 4.8 GB of Wasm memory, within Wasm64's 6 GiB. Past about 150 MB
  // the canister's `wasm_memory_limit` (3 GiB) must be raised first: at
  // it, the messages that grow memory trap (`push_mempool`, the apply
  // chain's steps).
  transient let MEMPOOL_CAP_MIN : Nat = 1_000_000;
  transient let MEMPOOL_CAP_MAX : Nat = 300_000_000;

  func mempoolCapAllowed(bytes : Nat) : Bool = bytes >= MEMPOOL_CAP_MIN and bytes <= MEMPOOL_CAP_MAX;

  public shared ({ caller }) func set_mempool_cap(bytes : Nat) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may set the mempool's cap");
    if (not mempoolCapAllowed(bytes)) Runtime.trap("the mempool's cap is from " # MEMPOOL_CAP_MIN.toText() # " to " # MEMPOOL_CAP_MAX.toText() # " bytes");
    mempoolCap := bytes;
    mempool.cap := bytes;
  };

  // The signature checks, the controllers' switch (`signatureChecks`, on
  // until it's set, kept across upgrades). Off, for a trusted uploader,
  // `push_mempool` and the re-entry (step 2f) make no verifier call (none
  // of VERIFIER_DEPOSIT's cycles, nor the callback's message) and take
  // every check to pass (Mempool.verification): a transaction with a bad
  // signature is admitted as a good one would be. Uploads are open to
  // anyone, so while it's off that holds for everyone's. The rest stays as
  // it is: the filter (the coins, the fee, standardness, the cluster
  // limits, the cap), the scripts, which still run (one that fails is
  // rejected), and `inspect`. A batch takes the switch as it begins.
  // `status` (`mempool.signature_checks`, and `mempool.checks_trusted`, the
  // checks taken to pass since the last upgrade) and `/metrics`
  // (`mempool_signature_checks`, `mempool_checks_trusted`) read it.
  public shared ({ caller }) func set_signature_checks(on : Bool) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may switch the signature checks");
    signatureChecks := on;
  };

  // ---------------------------------------------------------------------
  // Cycles.
  // ---------------------------------------------------------------------

  public query func cycles_balance() : async Nat { Cycles.balance() };

  // ---------------------------------------------------------------------
  // HTTP gateway: serves /metrics (Prometheus exposition) and a subset
  // of the Esplora REST API under /api/... See src/Esplora.mo for the
  // route list. We define `http_request` ourselves (rather than using
  // the PromHttp mixin) so the same handler can dispatch all routes.
  // ---------------------------------------------------------------------

  public query func http_request(req : Esplora.Request) : async Esplora.HttpResponse {
    // Esplora.handle syncs as syncForRecords() does, the set-aware sync
    // first, as in status(): it sets the mark (or a halt) that the next
    // update would store, so the routes that read the set (step 1f) and the
    // metrics see it. In a query: kept for this response only.
    let set = live();
    // The mempool view's reads stop at the typed query's budget, and the
    // route answers a 503, short of a query's limit (Esplora's "The
    // mempool view").
    let stop = func() : Bool = Prim.performanceCounter(0) >= Query.INSTRUCTIONS;
    let r = Esplora.handleWith(chain, raw, set, ?mempool.pool(chain, raw, set, Time.now(), stop), sha, renderer.renderExposition, req);
    // With the instructions so far (`x-instructions`), and for a body over
    // a reply the callback below.
    Esplora.toHttp(r, BlockExplorer.http_request_streaming_callback, Prim.performanceCounter(0));
  };

  // The next piece of a body over a reply (Esplora's "Bodies over a
  // reply"), for the HTTP gateway. Traps if the bytes have left the raw
  // buffer since the first piece: the gateway then ends the body short.
  public query func http_request_streaming_callback(token : Esplora.Token) : async Esplora.StreamingCallbackResponse {
    switch (Esplora.piece(raw, token)) {
      case (#ok p) p;
      case (#err why) Runtime.trap(why);
    };
  };

  // Every start: the mempool's hash indexes get a secret seed from
  // `raw_rand`, so that nobody can choose txids that pile into one run of a
  // table (Mempool.SEED until then; the mempool starts empty).
  ignore Timer.setTimer<system>(#seconds 0, func() : async () { mempool.reseed(await Random.nat64()) });

  // Every start (the upgrade can't make calls itself): start the chain if
  // work is left. Last in the actor: the chain may start the re-entry
  // (step 2f), which uses what's defined above.
  ignore Timer.setTimer<system>(#seconds 0, func() : async () { ignore await* startChain() });
};
