// The mempool (steps 2c and 2d in docs/utxo-set-spec.md, "Block uploads
// and the mempool"), conflicts kept.
//
// The upload: `push_mempool` (main.mo) takes a batch of raw transactions,
// parents first, or a single one. Three passes share one filter
// (`filter`), so that the update repeats the checks of its `inspect`:
//   - `inspect` rejects a batch when any transaction fails it (`inspect`
//     below), without the signatures: a rejected message costs nothing, and
//     gives no reason;
//   - the precheck query (`mempool_precheck`) answers each transaction's
//     outcome, so the uploader sends only what passes;
//   - the update takes each transaction on its own: it collects every
//     input's signature checks with the interpreter (`collect`), has the
//     verifier canister verify them, and admits in its callback (`admit`),
//     where each transaction's inputs are checked again against the state
//     the call returns to.
//
// The filter, per transaction: it parses; isn't in the mempool or a block
// already; Core's policy (Policy.mo: CheckTransaction, IsStandardTx,
// IsFinalTx, the inputs' existence and maturity, the fee over the min
// relay fee, AreInputsStandard, IsWitnessStandard, the sigop limit, BIP68,
// the ancestor and descendant limits); its conflicts (step 2d): none with
// a transaction a block holds or an earlier one of the batch, and a place
// in its conflict group's cap; the global cap. The scripts run under
// FLAGS.
//
// The store (step 2d, "Conflicts are kept"): each transaction with its
// outputs, available to its children, and a spent-by map, outpoint -> the
// set of its spenders (txid, vin), usually one. Transactions linked by
// shared outpoints form a conflict group, kept side by side: a group keeps
// GROUP_LIMIT versions, the highest fee rates. Each transaction's status
// (pending, replaced, double-spent, confirmed) is read from its group
// (`conflicts`): the ranking takes the first by fee rate, drops what
// conflicts with it, and repeats, as a miner would. What a version
// replaced when it came is kept (`replaces`), for the replacement trees
// (`rbf`). A version that loses to a mined transaction is lost, kept for
// LOST_KEPT, then dropped. A global cap on the transactions' bytes rejects
// uploads when full (2e replaces it with eviction); lost versions use only
// what's left under it. It lives on the heap, `transient` in main.mo: an
// upgrade drops it, and the uploader sends the node's whole mempool again
// at its start.
//
// The sync, chain -> mempool:
//   - confirmed: a transaction whose txid is in a block whose txids are
//     complete (Chain.indexedTxLocation). Read from the txid index, not
//     stored, so a reorg that displaces the block undoes it by itself.
//     Such a transaction stays, its outputs available to its children,
//     until the raw upload applies it;
//   - the witness: once the block's wtxids are complete, a confirmed
//     transaction's wtxid is compared with the block's (`witnessOf`);
//   - applied: the block engine reports every outpoint a raw transaction
//     spends (`applied`, BlockEngine.Engine.onApply). Of the mempool's
//     spenders of it, the transaction itself is removed, and every other
//     is lost with its descendants. Until the block is applied whole, they
//     are kept in a journal and their outpoints stay reserved; if the
//     block is undone, they come back. Applied whole, the lost ones are
//     kept for LOST_KEPT (`gone`), and so is the transaction itself if it
//     replaced or beat any.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Order "mo:core/Order";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Check "mo:bitcoin-primitives/Check";
import Interpreter "mo:bitcoin-primitives/Interpreter";

import Types "mo:esplora/Types";

import BlockEngine "BlockEngine";
import Chain "Chain";
import Checks "Checks";
import Esplora "Esplora";
import Policy "Policy";
import RawBlocks "RawBlocks";
import UtxoSet "UtxoSet";

module {

  // ------------------------------------------------------------------
  // Parameters.
  // ------------------------------------------------------------------

  // The script flags admission applies: Core's standard flags. NULLFAIL,
  // which the collecting interpreter relies on, is one of them; with
  // Interpreter.MANDATORY | Interpreter.NULLFAIL, only consensus and that.
  public let FLAGS : Nat32 = Interpreter.STANDARD;

  // The min relay fee, sat/kvB: Core's since v29.1 (100). Before, 1,000.
  public let MIN_RELAY_FEE : Nat = 100;

  // The global cap: the transactions' bytes, as uploaded.
  public let CAP_BYTES : Nat = 100_000_000;

  // The per-group cap (decided 2026-12-10): a conflict group keeps the
  // version with the highest fee rate plus up to CONFLICT_N more, the
  // next-highest. A new version that would rank below all of a full group
  // is rejected.
  public let CONFLICT_N : Nat = 24;
  public let GROUP_LIMIT : Nat = 25; // CONFLICT_N + 1

  // A new version whose group, with the groups it joins, would hold more
  // than this many is rejected, as Core rejects a replacement of more than
  // 100 clusters (MAX_REPLACEMENT_CANDIDATES): it bounds the walk.
  public let GROUP_WALK : Nat = 100;

  // How long a version lost to a mined transaction stays visible, from the
  // block that applied it (decided 2026-12-10: 24 hours, as mempool.space
  // keeps its replacement trees).
  public let LOST_KEPT : Int = 86_400_000_000_000; // 24 hours, in ns

  // Core's incremental relay fee, sat/kvB (v31.3's default): what a
  // replacement must add, for its label (`coreRefuses`).
  public let INCREMENTAL_FEE : Nat = 100;

  // `/api/mempool/replacements` and `/api/v1/replacements`: the latest
  // replacements.
  public let REPLACEMENTS : Nat = 25;

  // A batch's estimated cost in the update (`costOf`), as a raw chunk's:
  // over it, `inspect` rejects the batch, unless it holds one transaction
  // (spec, "A transaction over it alone": DTS).
  public let BATCH_LIMIT : Nat = 1_800_000_000;

  // The most transactions in a batch.
  public let MAX_BATCH : Nat = 1_000;

  // The verifications of one verifier call (Check.cost: a multisig unit
  // counts its keys): 3.9B instructions in the verifier.
  public let MAX_VERIFICATIONS : Nat = 2_500;

  // Where the update stops its filter, and the callback its admission:
  // the rest of the batch is rejected (OVER_UPDATE). The batch's estimate
  // (`sizeError`) counts the filter's instructions too.
  public let FILTER_LIMIT : Nat = 900_000_000;
  public let ADMIT_LIMIT : Nat = 1_800_000_000;

  // Core's ancestor and descendant limits: counts, each with the
  // transaction itself.
  public let MAX_ANCESTORS : Nat = 25;
  public let MAX_DESCENDANTS : Nat = 25;

  // `/mempool/recent`: the last admitted.
  public let RECENT : Nat = 10;

  // The summary's fee-rate bands (`Summary.bands`), each from its lower
  // bound, in sat/kvB: mempool.space's, 1 to 2,000 sat/vB, and below
  // 1 sat/vB the same steps a tenth as large, down to Core's min relay fee
  // (0.1 sat/vB). A transaction's band is its own fee rate's, fee over
  // vsize (`rateOf`); the first band also holds anything under 0.2 sat/vB,
  // the last everything from 2,000.
  public let BANDS : [Nat] = [
    100, 200, 300, 400, 500, 600, 800,
    1_000, 2_000, 3_000, 4_000, 5_000, 6_000, 8_000, 10_000, 12_000, 15_000,
    20_000, 30_000, 40_000, 50_000, 60_000, 70_000, 80_000, 90_000, 100_000,
    125_000, 150_000, 175_000, 200_000, 250_000, 300_000, 350_000, 400_000,
    500_000, 600_000, 700_000, 800_000, 900_000, 1_000_000,
    1_200_000, 1_400_000, 1_600_000, 1_800_000, 2_000_000,
  ];

  // The summary's admissions per minute (`Summary.incoming`): the last 30
  // minutes, the current one with them.
  public let INCOMING_MINUTES : Nat = 30;
  let MINUTE : Int = 60_000_000_000;

  // A page of the store (`page`): at most this many rows.
  public let PAGE_LIMIT : Nat = 100;

  // `/mempool/txids` checks each transaction against the txid index (a
  // stable lookup), so it answers up to this many.
  public let LIST_LIMIT : Nat = 10_000;

  // The update's cost besides the interpreter's (Checks.estimate): per
  // transaction (parsing, hashing, the policy, the store), per byte, per
  // input (the txid trie, the set, a header, the maps) and per output.
  public let COST_TX : Nat = 100_000;
  public let COST_BYTE : Nat = 300;
  public let COST_INPUT : Nat = 400_000;
  public let COST_OUTPUT : Nat = 20_000;

  // ------------------------------------------------------------------
  // Types.
  // ------------------------------------------------------------------

  public type Entry = {
    txid : Blob;
    wtxid : Blob;
    raw : Blob;
    outputs : [BitcoinTx.Output];
    // Each input's outpoint (Policy.outpoint), and its txid, in input
    // order.
    prevouts : [Blob];
    prevTxids : [Blob];
    fee : Nat;
    weight : Nat;
    // Core's virtual size, with the sigops (Policy.sigopVsize).
    vsize : Nat;
    time : Int; // first seen, nanoseconds
    // When it was admitted this time: its first-seen time, or later for
    // a lost version that came again (when it replaced those it did).
    admitted : Int;
    // Its admission's number: the store's admissions in order, so first
    // seen too. One put back after an undo keeps its own.
    seq : Nat;
    // The output each input spends, as it was when admitted (the routes'
    // prevouts, also once it's lost).
    spent : [BitcoinTx.Output];
    // It signals replaceability (BIP125): an input's sequence below
    // 0xfffffffe.
    rbf : Bool;
    // The versions it displaced when it came: those it conflicts with that
    // the ranking counted then and that it outranked (`admit`).
    replaces : [Blob];
    // Core would have refused it as a replacement (`coreRefuses`).
    coreRefuses : Bool;
  };

  // What became of a transaction the raw upload's block took out: applied
  // (#removed, its block's height), or lost to the transaction that spent
  // its outpoint.
  public type Fate = { #removed : Nat; #lost : Lost };

  // A lost version: the transaction it lost to, that one's block, how that
  // one relates to it (null if its outputs couldn't be read), and the
  // ancestor that lost when this is its descendant.
  public type Lost = { by : Blob; height : Nat; relation : ?Esplora.Relation; via : ?Blob };

  // A version kept after its block (`gone`): lost, or the mined one it
  // lost to (#mined, its height) when that one replaced or beat any;
  // `at`, when its block was applied whole.
  public type Gone = { entry : Entry; fate : { #mined : Nat; #lost : Lost }; at : Int; n : Nat };

  // Step 2d.1: a version a block double-spent (`relation`; one whose
  // winner's outputs couldn't be read is taken as the worse, as
  // `lossOf`), kept in the `Log`. What the reads need of it: its bytes,
  // the outputs its inputs spent, its figures and history; the
  // transaction it lost to and that one's block; when the block was
  // applied whole; the winner's figures, where the mempool had it; its
  // place in the log. A shape of its own, not `Entry`: the log outlives
  // the store's format.
  public type DoubleSpent = {
    raw : Blob;
    prevouts : [{ value : Nat; script : Blob }];
    fee : Nat;
    vsize : Nat;
    value : Nat;
    first_seen : Int;
    core_refuses : Bool;
    replaces : [Blob];
    replaced_by : ?Blob;
    by : Blob;
    height : Nat;
    at : Int;
    winner : ?{ first_seen : Int; fee : Nat; vsize : Nat; value : Nat };
    n : Nat;
  };

  // The double-spends kept: on the heap, but not transient (main.mo's
  // `doubleSpends`), so an upgrade keeps them, unlike the mempool; an
  // upgrade that drops the field discards them. By txid, in the order
  // they were kept; their heap, as `recordBytes` estimates it; and how
  // many the ceiling dropped (`keep`).
  public type Log = {
    txs : Map.Map<Blob, DoubleSpent>;
    order : Map.Map<Nat, Blob>;
    var n : Nat;
    var bytes : Nat;
    var dropped : Nat;
  };

  public func newLog() : Log = { txs = Map.empty(); order = Map.empty(); var n = 0; var bytes = 0; var dropped = 0 };

  // The log's ceiling, on its records' heap as `recordBytes` estimates it
  // (decided 2026-12-10): past it, the oldest go. About 5 years at the
  // rate seen after 2d's deploy; an attacker pays a mined transaction's
  // fee for each record, some 0.15 BTC to fill it. Within the heap's
  // headroom below main.mo's HEAP_LIMIT (1 GiB).
  public let LOG_CAP_BYTES : Nat = 100_000_000;

  // A record's heap beyond its bytes, scripts and txids: its fields, the
  // two maps' keys and their share of the maps' nodes (an estimate).
  let RECORD_OVERHEAD : Nat = 300;

  // A record's heap, estimated: what the log's ceiling counts.
  public func recordBytes(d : DoubleSpent) : Nat {
    var n = RECORD_OVERHEAD + d.raw.size() + 32 * d.replaces.size();
    for (o in d.prevouts.values()) n += 16 + o.script.size();
    n;
  };

  // The double-spends a page of the list holds (`doubleSpends`).
  public let DOUBLE_SPENDS_PAGE : Nat = 25;

  public type State = {
    // The double-spends kept (step 2d.1), which outlive this state, and
    // their ceiling (LOG_CAP_BYTES; tests set a smaller one). The ceiling
    // lives here, not in the log, so that a new value in the code applies
    // at the next upgrade.
    log : Log;
    var logCap : Nat;
    txs : Map.Map<Blob, Entry>;
    // Each outpoint's spenders: the store's, and the journal's, whose
    // outpoints stay reserved until the block in progress is applied
    // whole or undone.
    spentBy : Map.Map<Blob, [(Blob, Nat)]>;
    recent : List.List<Blob>;
    var bytes : Nat;
    var vsize : Nat;
    var fees : Nat;
    var cap : Nat; // CAP_BYTES; tests set a smaller one
    var admitted : Nat;
    var rejected : Nat;
    var removed : Nat; // applied by the raw upload
    var dropped : Nat; // lost: conflicting with an applied transaction, or its descendant
    var evicted : Nat; // by the per-group cap, with their descendants
    var expired : Nat; // lost versions dropped after LOST_KEPT, or for room
    var calls : Nat; // verifier calls in flight
    // The txid of the transaction the block engine applies (`spent`), by
    // its F, for the block in progress only, and its outputs once read
    // (to tell a lost version's relation to it).
    var lastF : ?Nat;
    var lastTxid : Blob;
    var lastOutputs : ?[BitcoinTx.Output];
    // What the block in progress removed and lost, put back if it's undone
    // (`applied`), and their bytes, which count against the cap until the
    // block is applied whole.
    journal : List.List<(Entry, Fate)>;
    var journalBytes : Nat;
    // Lost versions, and the mined ones they lost to, kept for LOST_KEPT
    // (`Gone`): by txid, in the order they came (`n`), and by the
    // transaction they lost to; their bytes, which use only what the cap
    // leaves.
    gone : Map.Map<Blob, Gone>;
    goneOrder : Map.Map<Nat, Blob>;
    lostTo : Map.Map<Blob, [Blob]>;
    var goneBytes : Nat;
    var goneN : Nat;
    // Who replaced whom (`Entry.replaces`, reversed), each entry while
    // the replaced version is in the store, the journal or kept; and the
    // latest replacements, oldest first.
    replacedBy : Map.Map<Blob, Blob>;
    replacements : List.List<Blob>;
    // The journal's transactions by txid: the limits count them as in the
    // mempool, since an undo puts them back (`linked`).
    journaled : Map.Map<Blob, Entry>;
    // The page indexes (`page`), each key to its txid: by admission (first
    // seen), by fee rate (`rateOf`) and by vsize, ties in admission order.
    // 2e's package rates can re-key the fee-rate index: a transaction's key
    // is then its package's rate, taken out and put back as that changes.
    byTime : Map.Map<Nat, Blob>;
    byRate : Map.Map<(Nat, Nat), Blob>;
    bySize : Map.Map<(Nat, Nat), Blob>;
    // The summary's bands (BANDS): each one's count and vsize.
    bandCount : [var Nat];
    bandVsize : [var Nat];
    // Admissions per minute, a ring of INCOMING_MINUTES slots: each the
    // minute's number (time / MINUTE), its admissions and their vsize.
    incoming : [var (Int, Nat, Nat)];
    var seq : Nat; // the next admission's number
  };

  // A mempool with a log of its own (tests, benches).
  public func new() : State = keeping(newLog());

  // A mempool that keeps its double-spends in `log`: main.mo's, which an
  // upgrade keeps.
  public func keeping(log : Log) : State = {
    log;
    var logCap = LOG_CAP_BYTES;
    txs = Map.empty();
    spentBy = Map.empty();
    recent = List.empty();
    var bytes = 0;
    var vsize = 0;
    var fees = 0;
    var cap = CAP_BYTES;
    var admitted = 0;
    var rejected = 0;
    var removed = 0;
    var dropped = 0;
    var evicted = 0;
    var expired = 0;
    var calls = 0;
    var lastF = null;
    var lastTxid = "";
    var lastOutputs = null;
    journal = List.empty();
    var journalBytes = 0;
    gone = Map.empty();
    goneOrder = Map.empty();
    lostTo = Map.empty();
    var goneBytes = 0;
    var goneN = 0;
    replacedBy = Map.empty();
    replacements = List.empty();
    journaled = Map.empty();
    byTime = Map.empty();
    byRate = Map.empty();
    bySize = Map.empty();
    bandCount = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    bandVsize = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    incoming = Array.repeat<(Int, Nat, Nat)>((-1, 0, 0), INCOMING_MINUTES).toVarArray();
    var seq = 0;
  };

  public type Status = {
    count : Nat;
    bytes : Nat;
    vsize : Nat;
    fees : Nat;
    cap : Nat;
    admitted : Nat;
    rejected : Nat;
    removed : Nat;
    dropped : Nat;
    calls : Nat;
    // Step 2d: evicted by the per-group cap; lost versions (and the mined
    // ones they lost to) kept now, and their bytes; those dropped since.
    evicted : Nat;
    gone : Nat;
    gone_bytes : Nat;
    expired : Nat;
    // Step 2d.1: the double-spends kept, their heap (estimated), and
    // those the ceiling dropped.
    double_spends : Nat;
    double_spends_bytes : Nat;
    double_spends_dropped : Nat;
  };

  public func status(self : State) : Status = {
    count = self.txs.size();
    bytes = self.bytes;
    vsize = self.vsize;
    fees = self.fees;
    cap = self.cap;
    admitted = self.admitted;
    rejected = self.rejected;
    removed = self.removed;
    dropped = self.dropped;
    calls = self.calls;
    evicted = self.evicted;
    gone = self.gone.size();
    gone_bytes = self.goneBytes;
    expired = self.expired;
    double_spends = self.log.txs.size();
    double_spends_bytes = self.log.bytes;
    double_spends_dropped = self.log.dropped;
  };

  // ------------------------------------------------------------------
  // The Mempool page (the typed query's `mempool_summary` and
  // `mempool_page`), read from what admission and removal keep.
  // ------------------------------------------------------------------

  // A fee-rate band: its lower bound (sat/kvB), its transactions and their
  // vsize.
  public type Band = { rate : Nat; count : Nat; vsize : Nat };

  // A minute's admissions: its start (ns since the epoch), how many and
  // their vsize.
  public type Minute = { start : Int; count : Nat; vsize : Nat };

  // The store as a whole: its transactions (`count`; a block whose txids
  // are complete may hold some until it's applied), their raw bytes, vsize
  // and fees; the oldest's first-seen time; the vsize per fee-rate band,
  // every band, the lowest first; and the admissions of the last
  // INCOMING_MINUTES minutes that had any, the oldest first, the current
  // minute (partial) last.
  public type Summary = {
    count : Nat;
    bytes : Nat;
    vsize : Nat;
    fees : Nat;
    oldest : ?Int;
    bands : [Band];
    incoming : [Minute];
  };

  public func summary(self : State, now : Int) : Summary {
    let m = now / MINUTE;
    let minutes = List.empty<Minute>();
    var i = 0;
    while (i < INCOMING_MINUTES) {
      let at = m - INCOMING_MINUTES + 1 + i;
      let (slotAt, count, vsize) = self.incoming[Int.abs(at) % INCOMING_MINUTES];
      if (slotAt == at and count > 0) minutes.add({ start = at * MINUTE; count; vsize });
      i += 1;
    };
    {
      count = self.txs.size();
      bytes = self.bytes;
      vsize = self.vsize;
      fees = self.fees;
      oldest = do ? {
        let (_, txid) = self.byTime.minEntry()!;
        self.txs.get(Blob.compare, txid)!.time;
      };
      bands = Array.tabulate<Band>(BANDS.size(), func b = { rate = BANDS[b]; count = self.bandCount[b]; vsize = self.bandVsize[b] });
      incoming = minutes.toArray();
    };
  };

  // How a page is sorted: by first seen, by the transaction's own fee rate
  // (`rateOf`), or by vsize; ties in admission order.
  public type Sort = { #first_seen; #fee_rate; #vsize };

  // A row: what the outputs pay (`value`), and the height of the block
  // holding the transaction once a block whose txids are complete does
  // (it leaves the store when that block is applied).
  public type Row = { txid : Blob; first_seen : Int; fee : Nat; vsize : Nat; value : Nat; block : ?Nat };

  // A page: the store's size, and the rows from `offset`.
  public type Page = { total : Nat; offset : Nat; rows : [Row] };

  // The rows from `offset` in `sort` order (`descending`: the newest, the
  // highest fee rate or the largest first), at most `limit` (PAGE_LIMIT).
  // Its cost is the rows it skips and a lookup in the txid index per row.
  public func page(self : State, chain : Chain.State, sort : Sort, descending : Bool, offset : Nat, limit : Nat) : Page {
    let n = Nat.min(limit, PAGE_LIMIT);
    func rows<K>(it : Iter.Iter<(K, Blob)>) : [Row] {
      let out = List.empty<Row>();
      var i = 0;
      label scan for ((_, txid) in it) {
        if (out.size() >= n) break scan;
        if (i >= offset) switch (self.txs.get(Blob.compare, txid)) {
          case (?e) {
            var value = 0;
            for (o in e.outputs.values()) value += o.value.toNat();
            let block = do ? { chain.indexedTxLocation(txid)!.height };
            out.add({ txid; first_seen = e.time; fee = e.fee; vsize = e.vsize; value; block });
          };
          case null {};
        };
        i += 1;
      };
      out.toArray();
    };
    {
      total = self.txs.size();
      offset;
      rows = switch (sort, descending) {
        case (#first_seen, true) rows(self.byTime.reverseEntries());
        case (#first_seen, false) rows(self.byTime.entries());
        case (#fee_rate, true) rows(self.byRate.reverseEntries());
        case (#fee_rate, false) rows(self.byRate.entries());
        case (#vsize, true) rows(self.bySize.reverseEntries());
        case (#vsize, false) rows(self.bySize.entries());
      };
    };
  };

  // What the checks read: the chain, the set (ready to read), and the next
  // block's height and the median time past of the newest applied block.
  public type Base = {
    chain : Chain.State;
    en : BlockEngine.Engine;
    next : Nat;
    mtp : Nat;
    // What the set has applied and undone, ever: while it stays the
    // same, so do the set's coins (`admit`).
    version : (Nat, Nat, Nat);
  };

  // The base, while the set can be read (Esplora.readySet), or why not.
  public func base(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine) : Result.Result<Base, Text> {
    let en = switch (Esplora.readySet(chain, raw, set)) {
      case (#ok en) en;
      case (#err(#not_found t or #unavailable t or #too_large t or #internal t)) return #err t;
    };
    let ?(hash, height) = raw.newest else return #err "no block applied yet";
    let ?b = chain.byHashInternal(hash) else return #err "the newest applied block isn't stored";
    #ok {
      chain;
      en;
      next = height + 1;
      mtp = chain.mediantimeOf(b).toNat();
      version = (en.state.inputs, en.state.outputs, en.log.undone);
    };
  };

  // A transaction of a batch, after the filter.
  public type Item = {
    raw : Blob;
    txid : Blob; // empty when it doesn't parse
    outcome : Outcome;
  };

  public type Outcome = {
    #ok : Ok;
    #known; // in the mempool already
    #rejected : Text;
  };

  public type Ok = {
    tx : BitcoinTx.Tx;
    spent : [BitcoinTx.Output];
    fee : Nat;
    sigops : Nat;
    vsize : Nat;
    // In-mempool or in-batch parents and ancestors, its descendants
    // already in the mempool (a parent back after an undo), and what each
    // ancestor gains in descendants: itself, and those of its descendants
    // that weren't the ancestor's already.
    parents : [Blob];
    ancestors : [Blob];
    below : [Blob];
    gains : [Nat];
    cost : Nat; // the update's estimate (`costOf`)
    // The store's transactions it conflicts with: they spend one of its
    // outpoints.
    conflicts : [Blob];
    // Its inputs' outpoints (Policy.outpoint), the spent-by map's keys.
    prevouts : [Blob];
    // Its descendants that spend an outpoint it or an ancestor spends:
    // they can never be mined with it, and go when it's admitted
    // (`familyCheck`).
    doomed : [Blob];
  };

  // A transaction's outcome, as the precheck query and the update answer
  // it: #ok passes the filter (precheck), with its estimated cost in the
  // update; #admitted is in the mempool (update).
  public type Verdict = {
    txid : Blob;
    outcome : { #ok : Nat; #admitted; #known; #rejected : Text };
  };

  // ------------------------------------------------------------------
  // The filter.
  // ------------------------------------------------------------------

  // The batch so far: its transactions that passed, by txid, the
  // outpoints they spend, and the descendants each ancestor gains. `ups`
  // and `downs` keep the mempool's ancestors and descendant counts once
  // looked up, so that many children of one transaction don't each walk
  // its family again (`admit` keeps them up to date as it inserts).
  type Batch = {
    passed : Map.Map<Blob, Ok>;
    spends : Map.Map<Blob, ()>;
    gains : Map.Map<Blob, Nat>;
    var bytes : Nat;
    ups : Map.Map<Blob, ?[Blob]>;
    downs : Map.Map<Blob, Nat>;
    // What the batch's earlier transactions, parents back after an undo,
    // gave the mempool's transactions below them, which the mempool's
    // links don't show while they're only in the batch: to each of their
    // ancestors, those descendants (`credited`); to each of those, their
    // ancestors (`inherited`).
    credited : Map.Map<Blob, [Blob]>;
    inherited : Map.Map<Blob, [Blob]>;
    // The batch's transactions that passed, by the parent (in the mempool
    // or the batch) whose output they spend: the batch's links, which the
    // spent-by map doesn't have.
    kids : Map.Map<Blob, [Blob]>;
  };

  func emptyBatch() : Batch = {
    passed = Map.empty();
    spends = Map.empty();
    gains = Map.empty();
    var bytes = 0;
    ups = Map.empty();
    downs = Map.empty();
    credited = Map.empty();
    inherited = Map.empty();
    kids = Map.empty();
  };

  func listed(m : Map.Map<Blob, [Blob]>, k : Blob) : [Blob] = switch (m.get(Blob.compare, k)) {
    case (?l) l;
    case null [];
  };

  func isIn(l : [Blob], x : Blob) : Bool = l.find(func(y : Blob) : Bool = y == x) != null;

  func union(a : [Blob], b : [Blob]) : [Blob] {
    let out = List.fromArray<Blob>(a);
    for (x in b.values()) if (out.find(func(y : Blob) : Bool = y == x) == null) out.add(x);
    out.toArray();
  };

  // The filter accepted `txid`: what it gives the mempool's transactions
  // below it, for the batch's later transactions (`limits`).
  func credit(batch : Batch, txid : Blob, ok : Ok) {
    if (ok.below.size() == 0) return;
    for (a in ok.ancestors.values()) batch.credited.add(Blob.compare, a, union(listed(batch.credited, a), ok.below));
    let up = [txid].concat(ok.ancestors);
    for (c in ok.below.values()) batch.inherited.add(Blob.compare, c, union(listed(batch.inherited, c), up));
  };

  // The coin an input spends: its output, and its height and whether it
  // is a coinbase's (the next block's height for a mempool coin).
  type Coin = { output : BitcoinTx.Output; height : Nat; coinbase : Bool; parent : ?Blob };

  // Without `full`, a coin of the set isn't looked at for being a
  // coinbase's (a header read).
  func coinOf(self : State, b : Base, batch : Batch, txid : Blob, vout : Nat32, full : Bool) : ?Coin {
    let v = vout.toNat();
    switch (batch.passed.get(Blob.compare, txid)) {
      case (?ok) return if (v < ok.tx.outputs.size()) ?{ output = ok.tx.outputs[v]; height = b.next; coinbase = false; parent = ?txid } else null;
      case null {};
    };
    switch (self.txs.get(Blob.compare, txid)) {
      case (?e) return if (v < e.outputs.size()) ?{ output = e.outputs[v]; height = b.next; coinbase = false; parent = ?txid } else null;
      case null {};
    };
    let ?(f, height) = b.chain.txIndexOf(txid) else return null;
    // An output of the block in progress isn't spendable yet: an undo of
    // the block would take it away from under its spender.
    if (height >= b.next) return null;
    let ?c = b.en.state.set.get(f, v) else return null;
    let first = if (not full) f + 1 else switch (b.chain.bodyAt(height)) {
      case (?body) body.first_tx_index;
      case null f + 1; // not complete: the coinbase came first, so this isn't it
    };
    ?{ output = { value = c.amount.toNat64(); script = c.script }; height; coinbase = f == first; parent = null };
  };

  // The ancestors of the mempool's or the batch's transaction `txid`,
  // itself not included, or null when there are more than MAX_ANCESTORS.
  // They include those the batch's earlier transactions gave it
  // (`credit`), and the journal's (`linked`).
  func ancestorsOf(self : State, batch : Batch, txid : Blob) : ?[Blob] {
    let up = switch (batch.passed.get(Blob.compare, txid)) {
      case (?ok) if (ok.ancestors.size() > MAX_ANCESTORS) null else ?ok.ancestors;
      case null switch (batch.ups.get(Blob.compare, txid)) {
        case (?up) up;
        case null {
          let up = storeAncestors(self, txid, MAX_ANCESTORS);
          batch.ups.add(Blob.compare, txid, up);
          up;
        };
      };
    };
    let more = listed(batch.inherited, txid);
    if (more.size() == 0) return up;
    let ?u = up else return null;
    let all = union(u, more);
    if (all.size() > MAX_ANCESTORS) null else ?all;
  };

  func storeAncestors(self : State, txid : Blob, limit : Nat) : ?[Blob] {
    let found = List.empty<Blob>();
    let queue = List.empty<Blob>();
    queue.add(txid);
    var i = 0;
    while (i < queue.size()) {
      switch (linked(self, queue.at(i))) {
        case (?e) for (p in e.prevTxids.values()) {
          if (linked(self, p) != null and found.find(func(x : Blob) : Bool = x == p) == null) {
            found.add(p);
            if (found.size() > limit) return null;
            queue.add(p);
          };
        };
        case null {};
      };
      i += 1;
    };
    ?found.toArray();
  };

  // The descendants of an ancestor: in the mempool (and the journal),
  // and gained in the batch.
  func descendantsOf(self : State, batch : Batch, a : Blob) : Nat {
    let gained = switch (batch.gains.get(Blob.compare, a)) { case (?n) n; case null 0 };
    let stored = switch (batch.downs.get(Blob.compare, a)) {
      case (?n) n;
      case null {
        let n = linkedDescendants(self, null, a, MAX_DESCENDANTS).size();
        batch.downs.add(Blob.compare, a, n);
        n;
      };
    };
    gained + stored;
  };

  // The links between the mempool's transactions aren't stored: a
  // transaction's parents are those of its inputs' txids in the mempool,
  // and its children the spenders of its outputs in the spent-by map. So
  // they hold whatever order transactions come and go in (a parent that
  // comes back after an undo has its children again).

  // The mempool's transactions that `e` spends an output of.
  func parentsOf(self : State, e : Entry) : [Blob] {
    let out = List.empty<Blob>();
    for (p in e.prevTxids.values()) {
      if (self.txs.containsKey(Blob.compare, p) and out.find(func(x : Blob) : Bool = x == p) == null) out.add(p);
    };
    out.toArray();
  };

  // The mempool's transactions that spend an output of `txid`, whether
  // or not `txid` is in the mempool (not the journal's, whose outpoints
  // are only reserved). The spent-by map's keys for its outputs are
  // contiguous (the txid, then the output's index), so this reads only
  // the spent ones, however many outputs it has.
  func childrenOf(self : State, txid : Blob) : [Blob] {
    let out = List.empty<Blob>();
    label scan for ((key, l) in self.spentBy.entriesFrom(Blob.compare, Policy.outpoint(txid, 0))) {
      if (not hasPrefix(key, txid)) break scan;
      for ((c, _) in l.values()) {
        if (self.txs.containsKey(Blob.compare, c) and out.find(func(x : Blob) : Bool = x == c) == null) out.add(c);
      };
    };
    out.toArray();
  };

  func hasPrefix(key : Blob, txid : Blob) : Bool {
    let n = txid.size();
    if (key.size() < n) return false;
    var i = 0;
    while (i < n) {
      if (key[i] != txid[i]) return false;
      i += 1;
    };
    true;
  };

  // The mempool's descendants of `txid`, whether or not `txid` is in the
  // mempool, up to `limit` + 1.
  func descendantsIn(self : State, txid : Blob, limit : Nat) : [Blob] = walkDown(self, txid, limit, func c = self.txs.containsKey(Blob.compare, c), func _ = []);

  // A transaction the limits count as in the mempool: the store's, or the
  // journal's, which an undo of the block in progress puts back. While a
  // block is in progress, a family stays within the limits with what it
  // removed or dropped; applied whole, it releases them.
  func linked(self : State, t : Blob) : ?Entry = switch (self.txs.get(Blob.compare, t)) {
    case (?e) ?e;
    case null self.journaled.get(Blob.compare, t);
  };

  // The descendants of `txid` the limits count, up to `limit` + 1: the
  // mempool's and the journal's, and with `batch`, the batch's
  // transactions that passed (`kids`).
  func linkedDescendants(self : State, batch : ?Batch, txid : Blob, limit : Nat) : [Blob] = walkDown(
    self,
    txid,
    limit,
    func c = self.txs.containsKey(Blob.compare, c) or self.journaled.containsKey(Blob.compare, c),
    func t = switch batch { case (?bt) listed(bt.kids, t); case null [] },
  );

  // The descendants of `txid`, up to `limit` + 1: the spenders of its
  // outputs in the spent-by map that `counts`, read as they come, so that
  // many children end the walk at the limit; and its `more` children.
  func walkDown(self : State, txid : Blob, limit : Nat, counts : Blob -> Bool, more : Blob -> [Blob]) : [Blob] {
    let seen = List.empty<Blob>();
    let queue = List.empty<Blob>();
    queue.add(txid);
    var i = 0;
    while (i < queue.size()) {
      let t = queue.at(i);
      label scan for ((key, l) in self.spentBy.entriesFrom(Blob.compare, Policy.outpoint(t, 0))) {
        if (not hasPrefix(key, t)) break scan;
        for ((c, _) in l.values()) {
          if (counts(c) and seen.find(func(x : Blob) : Bool = x == c) == null) {
            seen.add(c);
            if (seen.size() > limit) return seen.toArray();
            queue.add(c);
          };
        };
      };
      for (c in more(t).values()) if (seen.find(func(x : Blob) : Bool = x == c) == null) {
        seen.add(c);
        if (seen.size() > limit) return seen.toArray();
        queue.add(c);
      };
      i += 1;
    };
    seen.toArray();
  };

  // The update's estimated cost of transaction `tx` spending `spent`.
  public func costOf(tx : BitcoinTx.Tx, spent : [BitcoinTx.Output]) : Nat {
    var c = COST_TX + COST_BYTE * tx.size + COST_OUTPUT * tx.outputs.size() + Checks.COST_TX_BYTE * tx.size;
    for (k in tx.inputs.keys()) c += COST_INPUT + Checks.estimate(tx, k, spent[k].script);
    c;
  };

  // One transaction's checks against the mempool and the batch so far.
  // Without `full` (inspect), the two that read headers are left to the
  // update: a coinbase's maturity and BIP68. `stop()` ends the update's
  // checks at FILTER_LIMIT.
  func checkOne(self : State, b : Base, batch : Batch, raw : Blob, tx : BitcoinTx.Tx, txid : Blob, full : Bool, stop : () -> Bool) : Outcome {
    if (self.txs.containsKey(Blob.compare, txid)) return #known;
    if (batch.passed.containsKey(Blob.compare, txid)) return #rejected "duplicate in the batch";
    if (b.chain.txIndexOf(txid) != null) return #rejected "txn-already-known: in a block";
    if (self.bytes + self.journalBytes + batch.bytes + raw.size() > self.cap) return #rejected "mempool full";
    switch (Policy.checkTx(tx)) { case (?e) return #rejected e; case null {} };
    switch (Policy.standardTx(tx)) { case (?e) return #rejected e; case null {} };
    if (not Policy.final(tx, b.next, b.mtp)) return #rejected "non-final";
    let spent = List.empty<BitcoinTx.Output>();
    let coins = List.empty<(Nat, Nat)>();
    let parents = List.empty<Blob>();
    let conflicts = List.empty<Blob>();
    let keys = List.empty<Blob>();
    var inSum = 0;
    for (input in tx.inputs.values()) {
      if (stop()) return #rejected OVER_UPDATE;
      let key = Policy.outpoint(input.prevTxid, input.prevVout);
      keys.add(key);
      // Conflicts are kept (2d), but not two versions in one batch: their
      // group would be the batch's and the store's at once.
      if (batch.spends.containsKey(Blob.compare, key)) return #rejected CONFLICT_IN_BATCH;
      for (s in liveSpenders(self, key).values()) if (not isIn(conflicts.toArray(), s)) conflicts.add(s);
      let ?c = coinOf(self, b, batch, input.prevTxid, input.prevVout, full) else return #rejected "bad-txns-inputs-missingorspent";
      if (c.coinbase and b.next < c.height + Policy.COINBASE_MATURITY) return #rejected "bad-txns-premature-spend-of-coinbase";
      spent.add(c.output);
      inSum += c.output.value.toNat();
      // The median time past before the coin's block, for BIP68's time
      // locks only.
      let s = input.sequence;
      let timeLock = full and tx.version >= 2 and s & 0x8000_0000 == 0 and s & 0x40_0000 != 0;
      let mtp = if (not timeLock) 0 else if (c.parent != null) b.mtp else switch (b.chain.canonicalAt(Nat.max(c.height, 1) - 1 : Nat)) {
        case (?blk) b.chain.mediantimeOf(blk).toNat();
        case null 0;
      };
      coins.add((c.height, mtp));
      switch (c.parent) {
        case (?p) if (parents.find(func(x : Blob) : Bool = x == p) == null) parents.add(p);
        case null {};
      };
    };
    var outSum = 0;
    for (o in tx.outputs.values()) outSum += o.value.toNat();
    if (inSum < outSum) return #rejected "bad-txns-in-belowout";
    let fee = inSum - outSum : Nat;
    let spentArr = spent.toArray();
    let scripts = spentArr.map<BitcoinTx.Output, Blob>(func o = o.script);
    switch (Policy.standardInputs(tx, scripts)) { case (?e) return #rejected e; case null {} };
    let sigops = Policy.sigopCost(tx, scripts);
    if (sigops > Policy.MAX_STANDARD_TX_SIGOPS_COST) return #rejected "bad-txns-too-many-sigops";
    let vsize = Policy.sigopVsize(tx.weight, sigops);
    switch (Policy.trucSize(tx.version, vsize)) { case (?e) return #rejected e; case null {} };
    if (fee < Policy.feeAt(MIN_RELAY_FEE, vsize)) return #rejected "min relay fee not met";
    if (full and not Policy.sequenceLocks(tx, coins.toArray(), b.next, b.mtp)) return #rejected "non-BIP68-final";
    let prevouts = keys.toArray();
    let evicts = switch (conflictCheck(self, b.chain, txid, prevouts, conflicts.toArray(), fee, vsize)) {
      case (#ok e) e;
      case (#err e) return #rejected e;
    };
    // Ancestors: each parent and its ancestors.
    let (ancestors, below, gains) = switch (limits(self, batch, txid, parents.toArray())) {
      case (#ok l) l;
      case (#err e) return #rejected e;
    };
    let doomed = switch (familyCheck(self, batch, txid, prevouts, ancestors, below)) {
      case (#ok d) d;
      case (#err e) return #rejected e;
    };
    // An evicted version takes its descendants: one of them would be an
    // ancestor (the store's ancestors are closed upward).
    if (evicts.any(func(e : Blob) : Bool = isIn(ancestors, e))) return #rejected EVICTS_ANCESTOR;
    #ok {
      tx;
      spent = spentArr;
      fee;
      sigops;
      vsize;
      parents = parents.toArray();
      ancestors;
      below;
      gains;
      cost = costOf(tx, spentArr);
      conflicts = conflicts.toArray();
      prevouts;
      doomed;
    };
  };

  // Whether a transaction's family can be mined, as far as its inputs
  // tell: no two of it and its ancestors (the journal's included, which
  // an undo puts back) spend one outpoint, or `SPENDS_CONFLICTING`.
  // Conflicts are kept, so two of its parents can be versions of one
  // transaction. Its descendants (a parent back after an undo, its
  // waiting descendants) whose own ancestry (them and their other
  // ancestors) spends one of their outpoints, or one twice, never can be
  // mined with it: those are returned, for `insert` to evict.
  func familyCheck(self : State, batch : Batch, txid : Blob, prevouts : [Blob], ancestors : [Blob], below : [Blob]) : Result.Result<[Blob], Text> {
    if (ancestors.size() == 0 and below.size() == 0) return #ok([]);
    let spent = Map.empty<Blob, ()>();
    for (k in prevouts.values()) spent.add(Blob.compare, k, ());
    for (a in ancestors.values()) for (k in keysOf(self, batch, a).values()) {
      if (spent.containsKey(Blob.compare, k)) return #err SPENDS_CONFLICTING;
      spent.add(Blob.compare, k, ());
    };
    if (below.size() == 0) return #ok([]);
    // Its family, whose outpoints `spent` holds.
    let family = Map.empty<Blob, ()>();
    family.add(Blob.compare, txid, ());
    for (a in ancestors.values()) family.add(Blob.compare, a, ());
    let doomed = List.empty<Blob>();
    for (d in below.values()) {
      let ups = switch (ancestorsOf(self, batch, d)) { case (?u) u; case null [] };
      let more = Map.empty<Blob, ()>();
      let clash = [d].concat(ups).any(
        func(u : Blob) : Bool = not family.containsKey(Blob.compare, u) and keysOf(self, batch, u).any(
          func(k : Blob) : Bool {
            if (spent.containsKey(Blob.compare, k) or more.containsKey(Blob.compare, k)) return true;
            more.add(Blob.compare, k, ());
            false;
          }
        )
      );
      if (clash) doomed.add(d);
    };
    #ok(doomed.toArray());
  };

  // The outpoints a transaction of the batch, the store or the journal
  // spends.
  func keysOf(self : State, batch : Batch, t : Blob) : [Blob] = switch (batch.passed.get(Blob.compare, t)) {
    case (?ok) ok.prevouts;
    case null switch (linked(self, t)) {
      case (?e) e.prevouts;
      case null [];
    };
  };

  // ------------------------------------------------------------------
  // Conflict groups (step 2d).
  // ------------------------------------------------------------------

  public let CONFLICT_IN_BATCH = "txn-mempool-conflict: it conflicts with an earlier transaction of the batch; send it in a batch of its own";
  public let CONFLICT_IN_BLOCK = "bad-txns-inputs-missingorspent: a transaction a block holds spends an input";
  public let GROUP_FULL = "txn-mempool-conflict: its conflict group keeps 25 versions, all at a higher fee rate";
  public let GROUP_TOO_LARGE = "too many potential replacements";
  public let EVICTS_ANCESTOR = "txn-mempool-conflict: its conflict group's cap would evict one of its ancestors";
  public let EVICTED_IN_BATCH = "txn-mempool-conflict: its conflict group's cap evicted it for a later transaction of the batch";

  // The spenders of outpoint `key`: the store's and the journal's.
  func spendersAt(self : State, key : Blob) : [(Blob, Nat)] = switch (self.spentBy.get(Blob.compare, key)) {
    case (?l) l;
    case null [];
  };

  // The store's spenders of outpoint `key` (not the journal's).
  func liveSpenders(self : State, key : Blob) : [Blob] {
    let l = spendersAt(self, key);
    if (l.size() == 0) return [];
    let out = List.empty<Blob>();
    for ((s, _) in l.values()) if (self.txs.containsKey(Blob.compare, s)) out.add(s);
    out.toArray();
  };

  // Whether `e` conflicts with another transaction in the store.
  func hasConflict(self : State, e : Entry) : Bool = e.prevouts.any(
    func(k : Blob) : Bool = liveSpenders(self, k).any(func(s : Blob) : Bool = s != e.txid)
  );

  // The conflict group of a transaction spending `prevouts` (`txid`, which
  // isn't in it): the store's transactions linked to it by shared
  // outpoints, directly or through each other. Null past `limit`.
  func groupOf(self : State, txid : Blob, prevouts : [Blob], limit : Nat) : ?[Entry] {
    let seen = Map.empty<Blob, ()>();
    let scanned = Map.empty<Blob, ()>();
    let out = List.empty<Entry>();
    let queue = List.fromArray<Blob>(prevouts);
    var i = 0;
    while (i < queue.size()) {
      let k = queue.at(i);
      i += 1;
      if (not scanned.containsKey(Blob.compare, k)) {
        scanned.add(Blob.compare, k, ());
        for ((s, _) in spendersAt(self, k).values()) {
          if (s != txid and not seen.containsKey(Blob.compare, s)) switch (self.txs.get(Blob.compare, s)) {
            case (?e) {
              seen.add(Blob.compare, s, ());
              out.add(e);
              if (out.size() > limit) return null;
              for (p in e.prevouts.values()) queue.add(p);
            };
            case null {};
          };
        };
      };
    };
    ?out.toArray();
  };

  // A version, for the ranking: held by a block (a block whose txids are
  // complete holds it), its fee and vsize, its admission's number.
  type Member = { txid : Blob; fee : Nat; vsize : Nat; seq : Nat; prevouts : [Blob]; held : Bool };

  func memberOf(chain : Chain.State, e : Entry) : Member = {
    txid = e.txid;
    fee = e.fee;
    vsize = e.vsize;
    seq = e.seq;
    prevouts = e.prevouts;
    held = chain.indexedTxLocation(e.txid) != null;
  };

  // The ranking: what a block holds first, then the higher fee rate, then
  // the first seen.
  func rankOrder(a : Member, b : Member) : Order.Order {
    if (a.held != b.held) return if (a.held) #less else #greater;
    let l = a.fee * b.vsize;
    let r = b.fee * a.vsize;
    if (l != r) return if (l > r) #less else #greater;
    Nat.compare(a.seq, b.seq);
  };

  // The versions the ranking counts, in rank order: the first, then the
  // next that conflicts with none taken, and so on ("What counts in the
  // ranking"; 2d's rate is each one's own, 2e's will be its package's).
  func counted(ranked : [Member]) : Map.Map<Blob, ()> {
    let taken = Map.empty<Blob, ()>();
    let spent = Map.empty<Blob, ()>();
    for (m in ranked.values()) {
      if (not m.prevouts.any(func(k : Blob) : Bool = spent.containsKey(Blob.compare, k))) {
        taken.add(Blob.compare, m.txid, ());
        for (k in m.prevouts.values()) spent.add(Blob.compare, k, ());
      };
    };
    taken;
  };

  func shareOutpoint(a : [Blob], b : [Blob]) : Bool = a.any(func(k : Blob) : Bool = isIn(b, k));

  // A new version's conflicts, before it's admitted: none with a
  // transaction a block holds (Core: its input is spent), a group within
  // GROUP_WALK, and a place among the GROUP_LIMIT that rank first. What
  // its admission would evict (`insert`): the versions ranked past
  // GROUP_LIMIT, each with its descendants, so that none of them may be
  // its ancestor (`EVICTS_ANCESTOR`, checked with the limits).
  func conflictCheck(self : State, chain : Chain.State, txid : Blob, prevouts : [Blob], conflicts : [Blob], fee : Nat, vsize : Nat) : Result.Result<[Blob], Text> {
    if (conflicts.size() == 0) return #ok([]);
    for (c in conflicts.values()) if (chain.txIndexOf(c) != null) return #err CONFLICT_IN_BLOCK;
    let ?group = groupOf(self, txid, prevouts, GROUP_WALK) else return #err GROUP_TOO_LARGE;
    if (group.size() + 1 <= GROUP_LIMIT) return #ok([]);
    let me : Member = { txid; fee; vsize; seq = seqFor(self, txid); prevouts; held = false };
    let ranked = group.map<Entry, Member>(func e = memberOf(chain, e)).concat([me]).sort(rankOrder);
    var ahead = 0;
    while (ahead < ranked.size() and ranked[ahead].txid != txid) ahead += 1;
    if (ahead >= GROUP_LIMIT) return #err GROUP_FULL;
    #ok(ranked.sliceToArray(GROUP_LIMIT, ranked.size()).map<Member, Blob>(func m = m.txid));
  };

  // The admission number of `txid`: a kept version that comes again keeps
  // its own, so that it stays in its first-seen place (`byTime`).
  func seqFor(self : State, txid : Blob) : Nat = switch (self.gone.get(Blob.compare, txid)) {
    case (?g) g.entry.seq;
    case null self.seq;
  };

  // How `other` relates to `mine`, by what their outputs pay each script
  // (Esplora.Relation): a fee bump pays every script `mine` paid at least
  // as much, except one that it still pays, less (the change).
  public func relation(mine : [BitcoinTx.Output], other : [BitcoinTx.Output]) : Esplora.Relation {
    let theirs = Map.empty<Blob, Nat>();
    for (o in other.values()) theirs.add(Blob.compare, o.script, o.value.toNat() + (switch (theirs.get(Blob.compare, o.script)) { case (?v) v; case null 0 }));
    let ours = Map.empty<Blob, Nat>();
    for (o in mine.values()) ours.add(Blob.compare, o.script, o.value.toNat() + (switch (ours.get(Blob.compare, o.script)) { case (?v) v; case null 0 }));
    var shrank = 0;
    for ((script, v) in ours.entries()) if (v > 0) {
      let w = switch (theirs.get(Blob.compare, script)) { case (?w) w; case null 0 };
      if (w < v) {
        if (w == 0 or shrank > 0) return #double_spend;
        shrank += 1;
      };
    };
    #fee_bump;
  };

  // Whether Bitcoin Core v31.3 would refuse `fee` at `vsize` as a
  // replacement of `displaced` (the counted versions it conflicts with)
  // and their descendants `evicted`: it must pay at least what they pay
  // (rule 3), and more by the incremental relay fee on its own vsize (rule
  // 4). Core's rule 6, that the mempool's feerate diagram improves, is
  // taken as a fee rate at least each displaced one's; rule 5's 100
  // clusters is GROUP_WALK.
  public func coreRefuses(fee : Nat, vsize : Nat, displaced : [(Nat, Nat)], evicted : Nat) : Bool {
    if (displaced.size() == 0) return false;
    var sum = evicted;
    for ((f, v) in displaced.values()) {
      sum += f;
      if (fee * v < f * vsize) return true;
    };
    fee < sum + Policy.feeAt(INCREMENTAL_FEE, vsize);
  };

  // Core's ancestor and descendant limits for `txid`, spending outputs of
  // `parents`: its ancestors, its descendants already in the mempool or
  // the batch (a parent back after an undo has its children again) and
  // what each ancestor gains, or the reason it's over. Each count is with
  // the transaction itself, and counts a transaction once, whether it's
  // reached through the mempool, the journal (`linked`) or the batch's
  // earlier transactions (`kids`, `credit`).
  func limits(self : State, batch : Batch, txid : Blob, parents : [Blob]) : Result.Result<([Blob], [Blob], [Nat]), Text> {
    let ancestors = List.empty<Blob>();
    for (p in parents.values()) {
      let ?up = ancestorsOf(self, batch, p) else return #err "too-long-mempool-chain: too many unconfirmed ancestors";
      for (a in ([p].concat(up)).values()) {
        if (ancestors.find(func(x : Blob) : Bool = x == a) == null) ancestors.add(a);
      };
      if (ancestors.size() + 1 > MAX_ANCESTORS) return #err "too-long-mempool-chain: too many unconfirmed ancestors";
    };
    let below = linkedDescendants(self, ?batch, txid, MAX_DESCENDANTS);
    let down = below.size();
    if (down + 1 > MAX_DESCENDANTS) return #err "too-long-mempool-chain: too many descendants";
    let gains = List.empty<Nat>();
    for (a in ancestors.values()) {
      // Its descendants in the mempool may be the ancestor's already: a
      // descendant can spend an output of each.
      // A descendant in the batch is the ancestor's already if it was
      // when it passed, or a returning parent made it one since
      // (`inherited`).
      var gain = 1;
      if (down > 0) {
        let mine = linkedDescendants(self, null, a, MAX_DESCENDANTS);
        let got = listed(batch.credited, a);
        for (c in below.values()) {
          let had = isIn(mine, c) or isIn(got, c) or isIn(listed(batch.inherited, c), a) or (switch (batch.passed.get(Blob.compare, c)) { case (?ok) isIn(ok.ancestors, a); case null false });
          if (not had) gain += 1;
        };
      };
      if (descendantsOf(self, batch, a) + 1 + gain > MAX_DESCENDANTS) return #err "too-long-mempool-chain: too many descendants of an ancestor";
      gains.add(gain);
    };
    // Its descendants gain it and its ancestors: each one's count, itself
    // included, stays within the limit.
    for (c in below.values()) {
      let ?up = ancestorsOf(self, batch, c) else return #err "too-long-mempool-chain: too many unconfirmed ancestors of a descendant";
      let all = union(up, [txid].concat(ancestors.toArray()));
      if (all.size() + 1 > MAX_ANCESTORS) return #err "too-long-mempool-chain: too many unconfirmed ancestors of a descendant";
    };
    #ok((ancestors.toArray(), below, gains.toArray()));
  };

  // Why the update stopped its filter, or the callback its admission.
  public let OVER_UPDATE = "over the instructions the update can spend on a batch: send a smaller batch";

  // The batch's transactions, each checked against the mempool and the
  // transactions before it that passed, in order. `full` and `stop`: see
  // `checkOne`.
  public func filter(self : State, b : Base, d : Sha256.Digest, raws : [Blob], full : Bool, stop : () -> Bool) : [Item] {
    let batch = emptyBatch();
    raws.map<Blob, Item>(
      func raw {
        if (stop()) return { raw; txid = ""; outcome = #rejected OVER_UPDATE };
        let tx = switch (BitcoinTx.parse(raw)) {
          case (#ok t) t;
          case (#err e) return { raw; txid = ""; outcome = #rejected("TX decode failed: " # e) };
        };
        let txid = BitcoinTx.txid(d, raw, tx);
        let outcome = checkOne(self, b, batch, raw, tx, txid, full, stop);
        switch outcome {
          case (#ok ok) {
            batch.passed.add(Blob.compare, txid, ok);
            for (k in ok.prevouts.values()) batch.spends.add(Blob.compare, k, ());
            for (k in ok.ancestors.keys()) {
              let a = ok.ancestors[k];
              batch.gains.add(Blob.compare, a, ok.gains[k] + (switch (batch.gains.get(Blob.compare, a)) { case (?n) n; case null 0 }));
            };
            credit(batch, txid, ok);
            for (p in ok.parents.values()) batch.kids.add(Blob.compare, p, union(listed(batch.kids, p), [txid]));
            // A returning parent's descendants that the mempool's links
            // don't reach from it (`descendantsOf` counts those): the
            // batch's that passed before it, and the mempool's below them.
            if (ok.below.size() > 0) {
              let linkedOnly = linkedDescendants(self, null, txid, MAX_DESCENDANTS).size();
              let mine = ok.below.size() - Nat.min(linkedOnly, ok.below.size()) : Nat;
              if (mine > 0) batch.gains.add(Blob.compare, txid, mine + (switch (batch.gains.get(Blob.compare, txid)) { case (?n) n; case null 0 }));
            };
            batch.bytes += raw.size();
          };
          case _ {};
        };
        { raw; txid; outcome };
      }
    );
  };

  // The batch's estimated cost, and how many of its transactions are new
  // (#ok).
  public func batchCost(items : [Item]) : (Nat, Nat) {
    var cost = 0;
    var fresh = 0;
    for (it in items.values()) switch (it.outcome) {
      case (#ok ok) { cost += ok.cost; fresh += 1 };
      case _ {};
    };
    (cost, fresh);
  };

  // Whether the batch's size is one an update takes: 1 to MAX_BATCH
  // transactions, at most BATCH_LIMIT by its estimate unless it holds one.
  // `spent`: the instructions the update has spent so far (the filter's).
  public func sizeError(items : [Item], spent : Nat) : ?Text {
    if (items.size() == 0) return ?"an empty batch";
    if (items.size() > MAX_BATCH) return ?("over " # MAX_BATCH.toText() # " transactions");
    let (cost, fresh) = batchCost(items);
    if (fresh > 1 and spent + cost > BATCH_LIMIT) return ?("an estimated " # (spent + cost).toText() # " instructions, over the batch limit of " # BATCH_LIMIT.toText());
    null;
  };

  // The precheck query's answer.
  public func verdicts(items : [Item]) : [Verdict] = items.map<Item, Verdict>(
    func it = {
      txid = it.txid;
      outcome = switch (it.outcome) {
        case (#ok ok) #ok(ok.cost);
        case (#known) #known;
        case (#rejected r) #rejected r;
      };
    }
  );

  // ------------------------------------------------------------------
  // inspect.
  // ------------------------------------------------------------------

  // `inspect`'s filter: every transaction passes or is in the mempool, at
  // least one is new, the batch fits. No signature is verified: the update
  // verifies them all (spec, "`inspect` (Motoko) is the spam filter"). The
  // filter runs to the IC's 200M instructions for `inspect`: past them the
  // message traps, a refusal just the same.
  public func inspect(self : State, b : Base, d : Sha256.Digest, raws : [Blob]) : Bool {
    let items = filter(self, b, d, raws, false, func() = false);
    for (it in items.values()) switch (it.outcome) {
      case (#rejected _) return false;
      case _ {};
    };
    if (sizeError(items, 0) != null) return false;
    let (_, fresh) = batchCost(items);
    fresh > 0;
  };

  // ------------------------------------------------------------------
  // The update: collecting the checks, then admission.
  // ------------------------------------------------------------------

  // Each item's checks: a range of `checks`, or why its scripts fail.
  public type Collected = {
    checks : [Check.Check];
    ranges : [?(Nat, Nat)]; // per item: its checks [from, to), null if not #ok or failed
    failed : [?Text]; // per item: its scripts' failure
  };

  // Every input of every new transaction, run in the interpreter under
  // FLAGS. A script that fails says whether it fails under consensus's
  // flags too, as Core's reasons do.
  public func collect(items : [Item]) : Collected {
    let checks = List.empty<Check.Check>();
    let ranges = List.empty<?(Nat, Nat)>();
    let failed = List.empty<?Text>();
    for (it in items.values()) {
      switch (it.outcome) {
        case (#ok ok) {
          let from = checks.size();
          let out = List.empty<Check.Check>();
          let ctx = Interpreter.context(ok.tx, ok.spent);
          var why : ?Text = null;
          label inputs for (k in ok.tx.inputs.keys()) {
            switch (Interpreter.verifyInput(ctx, k, FLAGS, out)) {
              case (#ok) {};
              case (#err e) {
                let mandatory = Interpreter.verifyInput(ctx, k, Interpreter.MANDATORY, List.empty()) != #ok;
                why := ?((if mandatory "mandatory-script-verify-flag-failed (" else "non-mandatory-script-verify-flag (") # e # "), input " # k.toText());
                break inputs;
              };
            };
          };
          switch why {
            case (?w) { ranges.add(null); failed.add(?w) };
            case null {
              for (c in out.values()) checks.add(c);
              ranges.add(?(from, checks.size()));
              failed.add(null);
            };
          };
        };
        case _ { ranges.add(null); failed.add(null) };
      };
    };
    { checks = checks.toArray(); ranges = ranges.toArray(); failed = failed.toArray() };
  };

  // The checks in groups of at most MAX_VERIFICATIONS, one verifier call
  // each, in order.
  public func groups(checks : [Check.Check]) : [[Check.Check]] {
    let out = List.empty<[Check.Check]>();
    let cur = List.empty<Check.Check>();
    var cost = 0;
    for (c in checks.values()) {
      let k = Check.cost(c);
      if (cost + k > MAX_VERIFICATIONS and cur.size() > 0) {
        out.add(cur.toArray());
        cur.clear();
        cost := 0;
      };
      cur.add(c);
      cost += k;
    };
    if (cur.size() > 0) out.add(cur.toArray());
    out.toArray();
  };

  // What may have changed for a transaction that passed the filter while
  // the set stayed the same: another upload admitted it, or versions it
  // conflicts with (its group's cap), or evicted its parents; the txid
  // upload indexed a block that holds it or a version; the cap; the
  // ancestor and descendant limits.
  func recheck(self : State, b : Base, batch : Batch, raw : Blob, txid : Blob, ok : Ok) : Outcome {
    if (self.txs.containsKey(Blob.compare, txid)) return #known;
    if (b.chain.txIndexOf(txid) != null) return #rejected "txn-already-known: in a block";
    if (self.bytes + self.journalBytes + raw.size() > self.cap) return #rejected "mempool full";
    for (p in ok.parents.values()) if (not self.txs.containsKey(Blob.compare, p)) return #rejected "bad-txns-inputs-missingorspent";
    let conflicts = List.empty<Blob>();
    for (k in ok.prevouts.values()) for (s in liveSpenders(self, k).values()) if (not isIn(conflicts.toArray(), s)) conflicts.add(s);
    let evicts = switch (conflictCheck(self, b.chain, txid, ok.prevouts, conflicts.toArray(), ok.fee, ok.vsize)) {
      case (#ok e) e;
      case (#err e) return #rejected e;
    };
    switch (limits(self, batch, txid, ok.parents)) {
      case (#ok((ancestors, below, gains))) {
        let doomed = switch (familyCheck(self, batch, txid, ok.prevouts, ancestors, below)) {
          case (#ok d) d;
          case (#err e) return #rejected e;
        };
        if (evicts.any(func(e : Blob) : Bool = isIn(ancestors, e))) return #rejected EVICTS_ANCESTOR;
        #ok { ok with ancestors; below; gains; conflicts = conflicts.toArray(); doomed };
      };
      case (#err e) #rejected e;
    };
  };

  // Core's reason for a transaction that conflicts with one of its own
  // ancestors: it can never be mined.
  public let SPENDS_CONFLICTING = "bad-txns-spends-conflicting-tx";

  // Admission, in the verifier's callback: `verdicts` holds one per check
  // of `col`, in order. Each new transaction, in batch order, whose checks
  // all pass is checked again against the mempool as it is now (with the
  // transactions admitted before it) and admitted; any other is rejected,
  // and so is a child of a rejected one, whose input is then missing.
  //
  // `before` is the filter's base, `b` the callback's. While the set
  // stayed the same (`version`), its coins did, and so did the mempool's
  // transactions, which only the raw upload removes: only what other
  // uploads admitted since is checked again (`recheck`), on the heap.
  // Otherwise each transaction gets the filter's checks again.
  // The mempool's families looked up once (`memo`, kept up to date as
  // transactions are inserted). `stop()`: the rest are rejected.
  public func admit(self : State, before : Base, b : Base, d : Sha256.Digest, items : [Item], col : Collected, verdicts : [Bool], now : Int, stop : () -> Bool) : [Verdict] {
    let same = before.version == b.version and before.next == b.next;
    let memo = emptyBatch();
    // The kept versions past LOST_KEPT go first: one that comes again is
    // a new transaction then.
    expire(self, now);
    var evictedAny = false;
    let out = Array.tabulate<Verdict>(
      items.size(),
      func i {
        let it = items[i];
        let rejected = func(r : Text) : Verdict {
          self.rejected += 1;
          { txid = it.txid; outcome = #rejected r };
        };
        switch (it.outcome) {
          // Known when the filter ran; gone since, a block mined or
          // dropped it.
          case (#known) if (self.txs.containsKey(Blob.compare, it.txid)) ({ txid = it.txid; outcome = #known }) else rejected(if (b.chain.txIndexOf(it.txid) != null) "txn-already-known: in a block" else "bad-txns-inputs-missingorspent");
          case (#rejected r) rejected r;
          case (#ok ok) {
            if (stop()) return rejected OVER_UPDATE;
            switch (col.failed[i]) { case (?w) return rejected w; case null {} };
            switch (col.ranges[i]) {
              case (?(from, to)) {
                var k = from;
                while (k < to) {
                  if (not verdicts[k]) return rejected "mandatory-script-verify-flag-failed (a signature check failed)";
                  k += 1;
                };
              };
              case null return rejected "no checks collected";
            };
            switch (if (same) recheck(self, b, memo, it.raw, it.txid, ok) else checkOne(self, b, memo, it.raw, ok.tx, it.txid, true, func() = false)) {
              case (#known) ({ txid = it.txid; outcome = #known });
              case (#rejected r) rejected r;
              case (#ok now_) {
                let evicted = insert(self, b.chain, d, it.raw, it.txid, now_, now);
                // Its ancestors gain it and its descendants; a returning
                // parent gives its descendants new ancestors. What the
                // group's cap evicted leaves the families looked up.
                if (evicted) {
                  evictedAny := true;
                  memo.ups.clear();
                  memo.downs.clear();
                } else {
                  for (k in now_.ancestors.keys()) switch (memo.downs.get(Blob.compare, now_.ancestors[k])) {
                    case (?n) memo.downs.add(Blob.compare, now_.ancestors[k], n + now_.gains[k]);
                    case null {};
                  };
                  if (now_.below.size() > 0) memo.ups.clear();
                };
                { txid = it.txid; outcome = #admitted };
              };
            };
          };
        };
      },
    );
    // One the cap evicted for a later one of the batch isn't there: not
    // admitted (counted as admitted, then evicted).
    if (not evictedAny) return out;
    out.map<Verdict, Verdict>(func v = switch (v.outcome) {
      case (#admitted or #known) if (self.txs.containsKey(Blob.compare, v.txid)) v else ({ txid = v.txid; outcome = #rejected EVICTED_IN_BATCH });
      case _ v;
    });
  };

  // Admit `txid`. With conflicts (`ok.conflicts`): the counted versions it
  // conflicts with are what Core would evict, and it replaces them if the
  // ranking counts it in their place; whether Core would have refused it
  // is kept as a label. Then its group keeps the GROUP_LIMIT that rank
  // first, the rest evicted with their descendants. Whether any was
  // evicted.
  func insert(self : State, chain : Chain.State, d : Sha256.Digest, raw : Blob, txid : Blob, ok : Ok, now : Int) : Bool {
    let prevouts = ok.prevouts;
    let seq = seqFor(self, txid);
    let me : Member = { txid; fee = ok.fee; vsize = ok.vsize; seq; prevouts; held = false };
    // Its descendants that can never be mined with it go first, with
    // theirs (`familyCheck`).
    var dropped = false;
    for (t in ok.doomed.values()) {
      if ((self.txs.containsKey(Blob.compare, t) or self.journaled.containsKey(Blob.compare, t)) and evict(self, t, ?txid)) dropped := true;
    };
    let conflicts = if (dropped) ok.conflicts.filter(func(c : Blob) : Bool = self.txs.containsKey(Blob.compare, c)) else ok.conflicts;
    var group : [Member] = [];
    var replaces : [Blob] = [];
    var refuses = false;
    if (conflicts.size() > 0) {
      // A group over GROUP_WALK was rejected (`conflictCheck`).
      let entries = switch (groupOf(self, txid, prevouts, GROUP_WALK)) { case (?g) g; case null [] };
      group := entries.map<Entry, Member>(func e = memberOf(chain, e)).sort(rankOrder);
      let before = counted(group);
      let displaced = List.empty<Entry>();
      for (c in conflicts.values()) if (before.containsKey(Blob.compare, c)) switch (self.txs.get(Blob.compare, c)) {
        case (?e) displaced.add(e);
        case null {};
      };
      // Their descendants, each once, which Core evicts with them.
      let below = List.empty<Blob>();
      for (e in displaced.values()) for (t in descendantsIn(self, e.txid, MAX_DESCENDANTS).values()) {
        if (not isIn(below.toArray(), t) and not displaced.any(func(x : Entry) : Bool = x.txid == t)) below.add(t);
      };
      var belowFees = 0;
      for (t in below.values()) switch (self.txs.get(Blob.compare, t)) { case (?e) belowFees += e.fee; case null {} };
      refuses := coreRefuses(ok.fee, ok.vsize, displaced.toArray().map<Entry, (Nat, Nat)>(func e = (e.fee, e.vsize)), belowFees);
      let after = counted(group.concat([me]).sort(rankOrder));
      if (after.containsKey(Blob.compare, txid)) replaces := displaced.toArray().map<Entry, Blob>(func e = e.txid);
    };
    // A kept version that comes again keeps when it was first seen, its
    // admission's number (`seqFor`), and its history: what it replaced
    // and what replaced it, when it came.
    let (time, history) = switch (self.gone.get(Blob.compare, txid)) {
      case (?g) {
        let by = self.replacedBy.get(Blob.compare, txid);
        forget(self, txid);
        switch by { case (?b) self.replacedBy.add(Blob.compare, txid, b); case null {} };
        (g.entry.time, g.entry.replaces);
      };
      case null (now, []);
    };
    let e : Entry = {
      txid;
      wtxid = if (ok.tx.segwit) BitcoinTx.wtxid(d, raw) else txid;
      raw;
      outputs = ok.tx.outputs;
      prevouts;
      prevTxids = ok.tx.inputs.map<BitcoinTx.Input, Blob>(func i = i.prevTxid);
      fee = ok.fee;
      weight = ok.tx.weight;
      vsize = ok.vsize;
      time;
      admitted = now;
      seq;
      spent = ok.spent;
      rbf = ok.tx.inputs.any(func(i : BitcoinTx.Input) : Bool = i.sequence < 0xffff_fffe);
      replaces = union(history, replaces);
      coreRefuses = refuses;
    };
    if (seq == self.seq) self.seq += 1;
    add(self, e);
    self.admitted += 1;
    let m = now / MINUTE;
    let slot = Int.abs(m) % INCOMING_MINUTES;
    let (at, count, vsize) = self.incoming[slot];
    self.incoming[slot] := if (at == m) (m, count + 1, vsize + e.vsize) else (m, 1, e.vsize);
    self.recent.add(txid);
    if (self.recent.size() > 2 * RECENT) trim(self.recent, RECENT);
    if (replaces.size() > 0) {
      for (r in replaces.values()) self.replacedBy.add(Blob.compare, r, txid);
      self.replacements.add(txid);
      if (self.replacements.size() > 2 * REPLACEMENTS) trim(self.replacements, REPLACEMENTS);
    };
    // The per-group cap: those past GROUP_LIMIT go, with their
    // descendants (not this one: it ranks within it, and none of them is
    // its ancestor, `conflictCheck`).
    let evicted = group.size() + 1 > GROUP_LIMIT and capGroup(self, group.concat([me]).sort(rankOrder), ?txid);
    expire(self, now);
    dropped or evicted;
  };

  // A group, `ranked`, keeps the GROUP_LIMIT that rank first; the rest
  // still in the store are evicted with their descendants, not `keep`.
  // Whether any was.
  func capGroup(self : State, ranked : [Member], keep : ?Blob) : Bool {
    var evicted = false;
    var i = GROUP_LIMIT;
    while (i < ranked.size()) {
      let t = ranked[i].txid;
      if (?t != keep and self.txs.containsKey(Blob.compare, t) and evict(self, t, keep)) evicted := true;
      i += 1;
    };
    evicted;
  };

  // `root` evicted for good with its descendants: the store's, and the
  // journal's, which an undo would otherwise put back without their
  // parent. Not if `keep` is among them (`conflictCheck` rules that out).
  func evict(self : State, root : Blob, keep : ?Blob) : Bool {
    let below = walkDown(self, root, GROUP_WALK, func c = self.txs.containsKey(Blob.compare, c) or self.journaled.containsKey(Blob.compare, c), func _ = []);
    switch keep { case (?k) if (isIn(below, k)) return false; case null {} };
    for (t in [root].concat(below).values()) {
      switch (self.txs.get(Blob.compare, t)) {
        case (?e) dropEntry(self, e);
        case null switch (self.journaled.get(Blob.compare, t)) {
          case (?e) unjournal(self, e);
          case null {};
        };
      };
      self.evicted += 1;
    };
    true;
  };

  // A journaled transaction out of the journal for good, its outpoints
  // released, counted as evicted rather than removed or lost.
  func unjournal(self : State, e : Entry) {
    var fate : ?Fate = null;
    let rest = self.journal.filter(func((x, f) : (Entry, Fate)) : Bool { if (x.txid == e.txid) { fate := ?f; false } else true });
    self.journal.clear();
    for (j in rest.values()) self.journal.add(j);
    switch fate {
      case (?#removed _) self.removed -= Nat.min(1, self.removed);
      case (?#lost _) self.dropped -= Nat.min(1, self.dropped);
      case null {};
    };
    self.journaled.remove(Blob.compare, e.txid);
    self.journalBytes -= Nat.min(e.raw.size(), self.journalBytes);
    for (k in e.prevouts.values()) removeSpender(self, k, e.txid);
    self.replacedBy.remove(Blob.compare, e.txid);
  };

  // The newest `n` of `l`, oldest first.
  func trim(l : List.List<Blob>, n : Nat) {
    let keep = l.toArray().sliceToArray(l.size() - n : Nat, l.size());
    l.clear();
    for (t in keep.values()) l.add(t);
  };

  // Spender (`txid`, `vin`) of outpoint `key`, once.
  func addSpender(self : State, key : Blob, txid : Blob, vin : Nat) {
    let l = spendersAt(self, key);
    if (l.any(func((s, _) : (Blob, Nat)) : Bool = s == txid)) return;
    self.spentBy.add(Blob.compare, key, l.concat([(txid, vin)]));
  };

  func removeSpender(self : State, key : Blob, txid : Blob) {
    let l = spendersAt(self, key);
    let rest = l.filter(func((s, _) : (Blob, Nat)) : Bool = s != txid);
    if (rest.size() == l.size()) return;
    if (rest.size() == 0) self.spentBy.remove(Blob.compare, key) else self.spentBy.add(Blob.compare, key, rest);
  };

  // `e` out of the store for good, its outpoints released (the group's
  // cap).
  func dropEntry(self : State, e : Entry) {
    for (k in e.prevouts.values()) removeSpender(self, k, e.txid);
    takeOut(self, e);
    self.replacedBy.remove(Blob.compare, e.txid);
  };

  // `e` out of the store and its counts, its outpoints left as they are.
  func takeOut(self : State, e : Entry) {
    self.txs.remove(Blob.compare, e.txid);
    self.bytes -= Nat.min(e.raw.size(), self.bytes);
    self.vsize -= Nat.min(e.vsize, self.vsize);
    self.fees -= Nat.min(e.fee, self.fees);
    unindex(self, e);
  };

  // `e` into the store.
  func add(self : State, e : Entry) {
    self.txs.add(Blob.compare, e.txid, e);
    for (k in e.prevouts.keys()) addSpender(self, e.prevouts[k], e.txid, k);
    self.bytes += e.raw.size();
    self.vsize += e.vsize;
    self.fees += e.fee;
    let rate = rateOf(e.fee, e.vsize);
    self.byTime.add(Nat.compare, e.seq, e.txid);
    self.byRate.add(comparePair, (rate, e.seq), e.txid);
    self.bySize.add(comparePair, (e.vsize, e.seq), e.txid);
    let b = bandOf(rate);
    self.bandCount[b] += 1;
    self.bandVsize[b] += e.vsize;
  };

  // `add`'s page indexes and band, `e` taken out of them.
  func unindex(self : State, e : Entry) {
    let rate = rateOf(e.fee, e.vsize);
    self.byTime.remove(Nat.compare, e.seq);
    self.byRate.remove(comparePair, (rate, e.seq));
    self.bySize.remove(comparePair, (e.vsize, e.seq));
    let b = bandOf(rate);
    self.bandCount[b] -= Nat.min(1, self.bandCount[b]);
    self.bandVsize[b] -= Nat.min(e.vsize, self.bandVsize[b]);
  };

  // A transaction's own fee rate, in sat/kvB.
  public func rateOf(fee : Nat, vsize : Nat) : Nat = if (vsize == 0) 0 else fee * 1000 / vsize;

  // The band (BANDS) of a fee rate in sat/kvB.
  public func bandOf(rate : Nat) : Nat {
    var b = BANDS.size() - 1 : Nat;
    while (b > 0 and BANDS[b] > rate) b -= 1;
    b;
  };

  func comparePair(a : (Nat, Nat), b : (Nat, Nat)) : Order.Order = switch (Nat.compare(a.0, b.0)) {
    case (#equal) Nat.compare(a.1, b.1);
    case o o;
  };

  // ------------------------------------------------------------------
  // The sync: the raw upload's spends.
  // ------------------------------------------------------------------

  // What the block engine does (BlockEngine.Engine.onApply). A spend acts
  // at once (`spent`), so that an upload can't take the outpoint while
  // the block is in progress; what it removes and drops goes into the
  // journal, and the outpoints they spend stay reserved for them (an
  // upload spending one is admitted as their conflict, which an undo
  // keeps beside them). The block applied whole, its
  // spends stand: the reservations are released and the journal is
  // cleared. An undo begins: the block in progress, if any, is the first
  // undone, so what its spends removed and dropped comes back.
  // `now`: when the block engine reports it (lost versions are kept for
  // LOST_KEPT from the block that applied their conflict). A lost version
  // the block double-spent goes into the log too (step 2d.1), not its
  // descendants.
  public func applied(self : State, chain : Chain.State, raw : RawBlocks.State, a : BlockEngine.Apply, now : Int) {
    switch a {
      case (#spend(f, txid, vout)) spent(self, chain, raw, f, txid, vout);
      case (#finish) {
        for ((e, fate) in self.journal.values()) {
          if (not self.txs.containsKey(Blob.compare, e.txid)) release(self, e);
          switch fate {
            case (#lost l) {
              remember(self, e, #lost l, now);
              if (l.via == null and l.relation != ? #fee_bump) keep(self, e, l, now);
            };
            case (#removed _) {};
          };
        };
        // An applied transaction that replaced or beat any is kept too,
        // for their history.
        // One that isn't is gone for good, and so is its link to what
        // replaced it.
        for ((e, fate) in self.journal.values()) switch fate {
          case (#removed h) if (not self.txs.containsKey(Blob.compare, e.txid)) {
            if (e.replaces.size() > 0 or self.lostTo.containsKey(Blob.compare, e.txid)) remember(self, e, #mined h, now) else self.replacedBy.remove(Blob.compare, e.txid);
          };
          case (#lost _) {};
        };
        self.journal.clear();
        self.journaled.clear();
        self.journalBytes := 0;
        self.lastF := null;
        expire(self, now);
      };
      case (#undo) {
        restore(self, chain);
        self.lastF := null;
      };
    };
  };

  // The journal's transactions back into the store, each unless it's
  // there again. Their outpoints stayed reserved for them; another
  // version that came meanwhile is a conflict of theirs, kept, and their
  // group keeps the GROUP_LIMIT that rank first, as after an admission
  // (one past GROUP_WALK isn't capped).
  func restore(self : State, chain : Chain.State) {
    let back = List.empty<Entry>();
    for ((e, fate) in self.journal.values()) {
      if (not self.txs.containsKey(Blob.compare, e.txid)) {
        add(self, e);
        back.add(e);
        switch fate {
          case (#removed _) self.removed -= Nat.min(1, self.removed);
          case (#lost _) self.dropped -= Nat.min(1, self.dropped);
        };
      };
    };
    self.journal.clear();
    self.journaled.clear();
    self.journalBytes := 0;
    for (e in back.values()) if (self.txs.containsKey(Blob.compare, e.txid) and hasConflict(self, e)) {
      switch (groupOf(self, e.txid, e.prevouts, GROUP_WALK)) {
        case (?g) if (g.size() + 1 > GROUP_LIMIT) ignore capGroup(self, g.concat([e]).map<Entry, Member>(func x = memberOf(chain, x)).sort(rankOrder), null);
        case null {};
      };
    };
  };

  // A journaled transaction's reservations, released.
  func release(self : State, e : Entry) {
    for (key in e.prevouts.values()) removeSpender(self, key, e.txid);
  };

  // Output `vout` of `prevTxid` is spent by the transaction at F `f`,
  // which the raw upload applies. Of the mempool's spenders of it, that
  // transaction is removed, and each other is lost with its descendants.
  // The applied transaction's txid is looked up once for its inputs, and
  // never across an undo or a block (`applied`); its outputs, to tell a
  // lost version's relation to it, only when one is lost.
  func spent(self : State, chain : Chain.State, raw : RawBlocks.State, f : Nat, prevTxid : Blob, vout : Nat) {
    if (self.txs.size() == 0 or vout >= 0x1_0000_0000) return;
    let spenders = liveSpenders(self, Policy.outpoint(prevTxid, vout.toNat32()));
    if (spenders.size() == 0) return;
    if (self.lastF != ?f) {
      self.lastF := ?f;
      self.lastTxid := switch (chain.txidAtIndex(f)) { case (?(t, _)) t; case null "" };
      self.lastOutputs := null;
    };
    let height = switch (chain.txidAtIndex(f)) { case (?(_, h)) h; case null 0 };
    for (s in spenders.values()) switch (self.txs.get(Blob.compare, s)) {
      case (?e) {
        if (s == self.lastTxid) {
          removeAll(self, [e], #removed height);
          self.removed += 1;
        } else {
          let rel = do ? { relation(e.outputs, appliedOutputs(self, chain, raw, f)!) };
          let gone = subtree(self, s);
          for (g in gone.values()) removeAll(self, [g], #lost { by = self.lastTxid; height; relation = rel; via = if (g.txid == s) null else ?s });
          self.dropped += gone.size();
        };
      };
      // Taken out by an earlier spender's subtree.
      case null {};
    };
  };

  // The outputs of the transaction at F `f`, which the raw upload applies:
  // the mempool's copy, or its bytes in the raw buffer.
  func appliedOutputs(self : State, chain : Chain.State, raw : RawBlocks.State, f : Nat) : ?[BitcoinTx.Output] {
    switch (self.lastOutputs) { case (?o) return ?o; case null {} };
    let outs = switch (self.txs.get(Blob.compare, self.lastTxid)) {
      case (?w) ?w.outputs;
      case null switch (self.journaled.get(Blob.compare, self.lastTxid)) {
        case (?w) ?w.outputs;
        case null do ? {
          let (_, height) = chain.txidAtIndex(f)!;
          let blk = chain.canonicalAt(height)!;
          let body = chain.bodyAt(height)!;
          let bytes = raw.txBytes(blk.hash, f - body.first_tx_index : Nat)!;
          switch (BitcoinTx.parse(bytes)) { case (#ok t) t.outputs; case (#err _) null! };
        };
      };
    };
    self.lastOutputs := outs;
    outs;
  };

  // `e` kept after its block, for LOST_KEPT: lost, or mined.
  func remember(self : State, e : Entry, fate : { #mined : Nat; #lost : Lost }, now : Int) {
    if (self.gone.containsKey(Blob.compare, e.txid)) {
      let by = self.replacedBy.get(Blob.compare, e.txid);
      forget(self, e.txid);
      switch by { case (?b) self.replacedBy.add(Blob.compare, e.txid, b); case null {} };
    };
    self.gone.add(Blob.compare, e.txid, { entry = e; fate; at = now; n = self.goneN });
    self.goneOrder.add(Nat.compare, self.goneN, e.txid);
    self.goneN += 1;
    self.goneBytes += e.raw.size();
    switch fate {
      case (#lost l) self.lostTo.add(Blob.compare, l.by, listed(self.lostTo, l.by).concat([e.txid]));
      case (#mined _) {};
    };
  };

  // A record out of the log.
  func unlog(log : Log, txid : Blob) {
    let ?d = log.txs.take(Blob.compare, txid) else return;
    log.order.remove(Nat.compare, d.n);
    log.bytes -= Nat.min(recordBytes(d), log.bytes);
  };

  // `e`, lost to `l.by`, which double-spent it, into the log, with the
  // winner's figures where the mempool had it (journaled, removed by this
  // block). One the log holds (it came again and lost again) keeps its
  // place, so that a page's cursor stays where it was. Past the ceiling,
  // the oldest records go, never this one.
  func keep(self : State, e : Entry, l : Lost, now : Int) {
    let log = self.log;
    let n = switch (log.txs.get(Blob.compare, e.txid)) {
      case (?old) old.n;
      case null { log.n += 1; log.n - 1 : Nat };
    };
    unlog(log, e.txid);
    let winner = do ? {
      let w = self.journaled.get(Blob.compare, l.by)!;
      { first_seen = w.time; fee = w.fee; vsize = w.vsize; value = valueOf(w) };
    };
    let d : DoubleSpent = {
      raw = e.raw;
      prevouts = prevoutsOf(e);
      fee = e.fee;
      vsize = e.vsize;
      value = valueOf(e);
      first_seen = e.time;
      core_refuses = e.coreRefuses;
      replaces = e.replaces;
      replaced_by = self.replacedBy.get(Blob.compare, e.txid);
      by = l.by;
      height = l.height;
      at = now;
      winner;
      n;
    };
    log.txs.add(Blob.compare, e.txid, d);
    log.order.add(Nat.compare, n, e.txid);
    log.bytes += recordBytes(d);
    if (log.bytes <= self.logCap) return;
    // The oldest first, skipping this one, till what they hold brings the
    // log within the ceiling.
    var over : Nat = log.bytes - self.logCap;
    let oldest = List.empty<Blob>();
    label pick for ((_, t) in log.order.entries()) {
      if (over == 0) break pick;
      if (t != e.txid) switch (log.txs.get(Blob.compare, t)) {
        case (?r) {
          oldest.add(t);
          over -= Nat.min(recordBytes(r), over);
        };
        case null {};
      };
    };
    for (t in oldest.values()) {
      unlog(log, t);
      log.dropped += 1;
    };
  };

  // A double-spend the log keeps, for the reads, with the height of the
  // block that holds its winner now: only while a block whose txids are
  // complete holds the winner. Its block undone, it's no double-spend
  // till a block holds the winner again, maybe at another height. While
  // one does, the transaction is neither in the store nor in a block: it
  // spends what the winner spends. The kept version, within LOST_KEPT,
  // answers first.
  func logged(self : State, chain : Chain.State, txid : Blob) : ?(DoubleSpent, Nat) {
    let ?d = self.log.txs.get(Blob.compare, txid) else return null;
    let ?w = chain.indexedTxLocation(d.by) else return null;
    ?(d, w.height);
  };

  // A kept version, for the reads: within LOST_KEPT (`expire` drops it at
  // the next admission or block; a read before doesn't see it).
  func kept(self : State, txid : Blob, now : Int) : ?Gone = switch (self.gone.get(Blob.compare, txid)) {
    case (?g) if (g.at + LOST_KEPT > now) ?g else null;
    case null null;
  };

  // A kept version dropped.
  func forget(self : State, txid : Blob) {
    let ?g = self.gone.get(Blob.compare, txid) else return;
    self.gone.remove(Blob.compare, txid);
    self.replacedBy.remove(Blob.compare, txid);
    self.goneOrder.remove(Nat.compare, g.n);
    self.goneBytes -= Nat.min(g.entry.raw.size(), self.goneBytes);
    switch (g.fate) {
      case (#lost l) {
        let rest = listed(self.lostTo, l.by).filter(func(t : Blob) : Bool = t != txid);
        if (rest.size() == 0) self.lostTo.remove(Blob.compare, l.by) else self.lostTo.add(Blob.compare, l.by, rest);
      };
      case (#mined _) {};
    };
  };

  // The kept versions past LOST_KEPT dropped, and the oldest while they're
  // over what the cap leaves them.
  func expire(self : State, now : Int) {
    label sweep loop {
      let ?(_, t) = self.goneOrder.minEntry() else break sweep;
      let ?g = self.gone.get(Blob.compare, t) else break sweep;
      let room = self.bytes + self.journalBytes + self.goneBytes <= self.cap;
      if (room and g.at + LOST_KEPT > now) break sweep;
      forget(self, t);
      self.expired += 1;
    };
  };

  // Transaction `txid` and its descendants in the mempool.
  func subtree(self : State, txid : Blob) : [Entry] {
    let out = List.empty<Entry>();
    let ?root = self.txs.get(Blob.compare, txid) else return [];
    out.add(root);
    var i = 0;
    while (i < out.size()) {
      for (c in childrenOf(self, out.at(i).txid).values()) switch (self.txs.get(Blob.compare, c)) {
        case (?ce) if (not out.any(func(x : Entry) : Bool = x.txid == c)) out.add(ce);
        case null {};
      };
      i += 1;
    };
    out.toArray();
  };

  // Remove `gone` (a lost transaction with its descendants, or the
  // applied one), into the journal. The outpoints they spend stay in the
  // spent-by map, reserved, until the block is applied whole or undone
  // (`applied`).
  func removeAll(self : State, gone : [Entry], fate : Fate) {
    for (e in gone.values()) {
      self.journal.add((e, fate));
      self.journaled.add(Blob.compare, e.txid, e);
      self.journalBytes += e.raw.size();
      takeOut(self, e);
    };
  };

  // ------------------------------------------------------------------
  // Reads.
  // ------------------------------------------------------------------

  public func get(self : State, txid : Blob) : ?Entry = self.txs.get(Blob.compare, txid);

  // The mempool's spender of output `vout` of `txid`, and its input; not
  // a journaled transaction that only reserves it. Of several versions,
  // the first in the ranking (`rankOrder`): one a block holds, then the
  // highest fee rate, then the first seen.
  public func spender(self : State, chain : Chain.State, txid : Blob, vout : Nat) : ?(Blob, Nat) {
    if (vout >= 0x1_0000_0000) return null;
    var best : ?(Member, Nat) = null;
    for ((s, vin) in spendersAt(self, Policy.outpoint(txid, vout.toNat32())).values()) switch (self.txs.get(Blob.compare, s)) {
      case (?e) {
        let m = memberOf(chain, e);
        best := switch best {
          case (?(b, _)) if (rankOrder(m, b) == #less) ?(m, vin) else best;
          case null ?(m, vin);
        };
      };
      case null {};
    };
    do ? { let (m, vin) = best!; (m.txid, vin) };
  };

  // ------------------------------------------------------------------
  // Conflicts (step 2d): a transaction's status, its group, its
  // replacement tree.
  // ------------------------------------------------------------------

  // A version of the store or kept (`gone`).
  func known(self : State, txid : Blob, now : Int) : ?Entry = switch (self.txs.get(Blob.compare, txid)) {
    case (?e) ?e;
    case null do ? { kept(self, txid, now)!.entry };
  };

  func valueOf(e : Entry) : Nat {
    var v = 0;
    for (o in e.outputs.values()) v += o.value.toNat();
    v;
  };

  func versionOf(mine : Entry, e : Entry, state : Esplora.VersionState) : Esplora.Version = {
    txid = e.txid;
    first_seen = e.time;
    fee = e.fee;
    vsize = e.vsize;
    value = valueOf(e);
    relation = relation(mine.outputs, e.outputs);
    state;
  };

  func lossOf(relation : ?Esplora.Relation, loss : Esplora.Loss) : Esplora.ConflictStatus = switch relation {
    case (? #fee_bump) #replaced loss;
    // Not read (its block's bytes left the raw buffer): taken as the
    // worse.
    case (? #double_spend or null) #double_spent loss;
  };

  // How `e`, in the store, fares in its conflict group: null if it is in
  // none (or one over GROUP_WALK), or its group ranked, what the ranking
  // counts, and the version it loses to (the first counted that shares an
  // outpoint with it).
  func standing(self : State, chain : Chain.State, e : Entry) : ?([Member], Map.Map<Blob, ()>, ?Member) {
    if (not hasConflict(self, e)) return null;
    let ?group = groupOf(self, e.txid, e.prevouts, GROUP_WALK) else return null;
    let ranked = group.concat([e]).map<Entry, Member>(func x = memberOf(chain, x)).sort(rankOrder);
    let taken = counted(ranked);
    let by = if (taken.containsKey(Blob.compare, e.txid)) null else ranked.find(
      func(m : Member) : Bool = taken.containsKey(Blob.compare, m.txid) and shareOutpoint(m.prevouts, e.prevouts)
    );
    ?(ranked, taken, by);
  };

  // A transaction's conflicts (Esplora.Conflicts): of one in the store, its
  // group and status, or a descendant's of a version that loses; of one
  // kept after its block, those lost to the same transaction. Null when
  // there's nothing to tell: in no group, no ancestor losing, no history.
  public func conflicts(self : State, chain : Chain.State, txid : Blob, now : Int) : ?Esplora.Conflicts {
    switch (self.txs.get(Blob.compare, txid)) {
      case (?e) liveConflicts(self, chain, e);
      case null switch (kept(self, txid, now)) {
        case (?g) ?goneConflicts(self, chain, g, now);
        case null do ? {
          let (d, height) = logged(self, chain, txid)!;
          loggedConflicts(d, height);
        };
      };
    };
  };

  // A logged double-spend's conflicts (step 2d.1): lost to the
  // transaction that double-spent it, at the block that holds that one
  // (`height`), with that one's version where the mempool had it.
  func loggedConflicts(d : DoubleSpent, height : Nat) : Esplora.Conflicts = {
    status = #double_spent { by = d.by; height = ?height; via = null };
    core_would_refuse = d.core_refuses;
    replaces = d.replaces;
    replaced_by = d.replaced_by;
    versions = switch (d.winner) {
      case (?w) [{ txid = d.by; first_seen = w.first_seen; fee = w.fee; vsize = w.vsize; value = w.value; relation = #double_spend; state = #confirmed { height } }];
      case null [];
    };
  };

  func liveConflicts(self : State, chain : Chain.State, e : Entry) : ?Esplora.Conflicts {
    let st = standing(self, chain, e);
    let versions = List.empty<Esplora.Version>();
    var status : Esplora.ConflictStatus = #pending;
    switch st {
      case (?(ranked, taken, by)) {
        for (m in ranked.values()) if (m.txid != e.txid) switch (self.txs.get(Blob.compare, m.txid)) {
          case (?x) versions.add(versionOf(e, x, switch (chain.indexedTxLocation(m.txid)) { case (?l) #confirmed { height = l.height }; case null if (taken.containsKey(Blob.compare, m.txid)) #pending else #outranked }));
          case null {};
        };
        switch by {
          case (?w) switch (self.txs.get(Blob.compare, w.txid)) {
            case (?we) status := lossOf(?relation(e.outputs, we.outputs), { by = w.txid; height = do ? { chain.indexedTxLocation(w.txid)!.height }; via = null });
            case null {};
          };
          case null {};
        };
      };
      case null {};
    };
    // Counted in its own group, it still loses with an ancestor that
    // loses in its.
    if (status == #pending) label up for (a in (switch (storeAncestors(self, e.txid, MAX_ANCESTORS)) { case (?l) l; case null [] }).values()) {
      let ?ae = self.txs.get(Blob.compare, a) else continue up;
      switch (standing(self, chain, ae)) {
        case (?(_, _, ?w)) switch (self.txs.get(Blob.compare, w.txid)) {
          case (?we) {
            status := lossOf(?relation(ae.outputs, we.outputs), { by = w.txid; height = do ? { chain.indexedTxLocation(w.txid)!.height }; via = ?a });
            break up;
          };
          case null {};
        };
        case _ {};
      };
    };
    switch (chain.indexedTxLocation(e.txid)) {
      case (?l) status := #confirmed { height = l.height };
      case null {};
    };
    let replacedBy = self.replacedBy.get(Blob.compare, e.txid);
    let inGroup = switch st { case (?_) true; case null false };
    if (not inGroup and status == #pending and e.replaces.size() == 0 and replacedBy == null and not e.coreRefuses) return null;
    ?{
      status;
      core_would_refuse = e.coreRefuses;
      replaces = e.replaces;
      replaced_by = replacedBy;
      versions = versions.toArray();
    };
  };

  // A kept mined version is confirmed while a block whose txids are
  // complete holds it; after an undo of that block, it is pending again
  // (it comes back through an upload).
  func heldState(chain : Chain.State, txid : Blob) : { #confirmed : { height : Nat }; #pending } = switch (chain.indexedTxLocation(txid)) {
    case (?l) #confirmed { height = l.height };
    case null #pending;
  };

  func goneConflicts(self : State, chain : Chain.State, g : Gone, now : Int) : Esplora.Conflicts {
    let e = g.entry;
    // The versions lost to `w`, not their descendants.
    func lostTo(w : Blob, except : Blob) : [Esplora.Version] {
      let out = List.empty<Esplora.Version>();
      for (t in listed(self.lostTo, w).values()) if (t != except) switch (kept(self, t, now)) {
        case (?x) switch (x.fate) {
          case (#lost { via = null }) out.add(versionOf(e, x.entry, #lost));
          case _ {};
        };
        case null {};
      };
      out.toArray();
    };
    let (status, versions) = switch (g.fate) {
      case (#mined _) (heldState(chain, e.txid), lostTo(e.txid, e.txid));
      case (#lost l) {
        // The winner: kept, or back in the store (its block undone, it
        // came again).
        let winner = switch (kept(self, l.by, now)) {
          case (?w) switch (w.fate) {
            case (#mined _) [versionOf(e, w.entry, heldState(chain, l.by))];
            case (#lost _) [];
          };
          case null switch (self.txs.get(Blob.compare, l.by)) {
            case (?we) [versionOf(e, we, heldState(chain, l.by))];
            case null [];
          };
        };
        (lossOf(l.relation, { by = l.by; height = ?l.height; via = l.via }), if (l.via == null) winner.concat(lostTo(l.by, e.txid)) else []);
      };
    };
    {
      status;
      core_would_refuse = e.coreRefuses;
      replaces = e.replaces;
      replaced_by = self.replacedBy.get(Blob.compare, e.txid);
      versions;
    };
  };

  // Whether a block whose txids are complete holds `txid` (a kept #mined
  // record whose block was undone doesn't count).
  func mined(chain : Chain.State, txid : Blob) : Bool = chain.indexedTxLocation(txid) != null;

  // A transaction's replacement tree (Esplora.Rbf), as mempool.space's:
  // from the latest version that replaced it, through `replacedBy`, each
  // version with those it replaced that are still known.
  public func rbf(self : State, chain : Chain.State, txid : Blob, now : Int) : Esplora.Rbf {
    let ?e = known(self, txid, now) else return { tree = null; replaces = [] };
    var root = e;
    var steps = 0;
    label climb while (steps < GROUP_WALK) {
      let ?r = self.replacedBy.get(Blob.compare, root.txid) else break climb;
      let ?re = known(self, r, now) else break climb;
      root := re;
      steps += 1;
    };
    if (root.txid == txid and e.replaces.size() == 0) return { tree = null; replaces = [] };
    var budget = GROUP_WALK;
    func node(x : Entry, by : ?Entry) : Esplora.RbfNode {
      let below = List.empty<Esplora.RbfNode>();
      for (r in x.replaces.values()) if (budget > 0) switch (known(self, r, now)) {
        case (?re) { budget -= 1; below.add(node(re, ?x)) };
        case null {};
      };
      {
        txid = x.txid;
        fee = x.fee;
        weight = x.weight;
        value = valueOf(x);
        time = x.time;
        admitted = x.admitted;
        rbf = x.rbf;
        mined = mined(chain, x.txid);
        double_spend = switch by { case (?b) relation(x.outputs, b.outputs) == #double_spend; case null false };
        core_would_refuse = x.coreRefuses;
        replaces = below.toArray();
      };
    };
    { tree = ?node(root, null); replaces = e.replaces };
  };

  // The latest replacements, newest first, each once, still known.
  public func replacements(self : State, now : Int) : [Esplora.Replacement] {
    let out = List.empty<Esplora.Replacement>();
    var i = self.replacements.size();
    while (i > 0 and out.size() < REPLACEMENTS) {
      i -= 1;
      let t = self.replacements.at(i);
      if (not out.any(func(r : Esplora.Replacement) : Bool = r.txid == t)) switch (known(self, t, now)) {
        case (?e) out.add({
          txid = t;
          replaces = e.replaces;
          double_spend = e.replaces.any(func(r : Blob) : Bool = switch (known(self, r, now)) { case (?re) relation(re.outputs, e.outputs) == #double_spend; case null false });
          core_would_refuse = e.coreRefuses;
          first_seen = e.time;
          fee = e.fee;
          vsize = e.vsize;
        });
        case null {};
      };
    };
    out.toArray();
  };

  // A transaction's links: its parents and children in the mempool, and
  // its descendants, counted up to MAX_DESCENDANTS + 1.
  public func family(self : State, txid : Blob) : ?{ parents : [Blob]; children : [Blob]; descendants : Nat } {
    let ?e = self.txs.get(Blob.compare, txid) else return null;
    ?{
      parents = parentsOf(self, e);
      children = childrenOf(self, txid);
      descendants = descendantsIn(self, txid, MAX_DESCENDANTS).size();
    };
  };

  // A mempool transaction as `mempool_entry` (main.mo) answers it: when it
  // was first seen, its fee and sizes, its links, and whether a block
  // whose txids are complete holds it, with the same witness or not
  // (`witnessOf`; null while the block's wtxids aren't complete).
  public type Info = {
    txid : Blob;
    wtxid : Blob;
    first_seen : Int; // nanoseconds
    fee : Nat;
    vsize : Nat;
    weight : Nat;
    size : Nat;
    parents : [Blob];
    children : [Blob];
    status : { #pending; #confirmed : { height : Nat; same_witness : ?Bool } };
    // Step 2d: its conflicts, if it has any (`conflicts`).
    conflicts : ?Esplora.Conflicts;
  };

  public func info(self : State, chain : Chain.State, raw : RawBlocks.State, txid : Blob) : ?Info {
    let ?e = self.txs.get(Blob.compare, txid) else return null;
    let status = switch (witnessOf(self, chain, raw, txid)) {
      case (? #confirmed c) #confirmed { height = c.height; same_witness = c.same };
      case _ #pending;
    };
    ?{
      txid;
      wtxid = e.wtxid;
      first_seen = e.time;
      fee = e.fee;
      vsize = e.vsize;
      weight = e.weight;
      size = e.raw.size();
      parents = parentsOf(self, e);
      children = childrenOf(self, txid);
      status;
      conflicts = liveConflicts(self, chain, e);
    };
  };

  // Whether a confirmed transaction's witness is the one the block holds:
  // #pending if it isn't confirmed (in a block whose txids are complete),
  // #confirmed with whether the block's wtxid is ours, or null while the
  // block's wtxids aren't complete.
  public func witnessOf(self : State, chain : Chain.State, raw : RawBlocks.State, txid : Blob) : ?{ #pending; #confirmed : { height : Nat; same : ?Bool } } {
    let ?e = self.txs.get(Blob.compare, txid) else return null;
    let ?l = chain.indexedTxLocation(txid) else return ? #pending;
    let ?b = chain.canonicalAt(l.height) else return ? #pending;
    ? #confirmed {
      height = l.height;
      same = switch (raw.wtxidAt(b.hash, l.position)) {
        case (?w) ?(w == e.wtxid);
        case null null;
      };
    };
  };

  // The outputs `e`'s inputs spend, as they were when it was admitted.
  func prevoutsOf(e : Entry) : [Types.TxOut] = e.spent.map<BitcoinTx.Output, Types.TxOut>(func o = { value = o.value.toNat(); script = o.script });

  // The routes' view (Esplora.Pool): the mempool's transactions that no
  // block whose txids are complete holds, and the kept ones (`gone`).
  // Each entry's prevouts are kept with it, so the set isn't read.
  public func pool(self : State, chain : Chain.State, _set : ?BlockEngine.Engine, now : Int) : Esplora.Pool {
    let pending = func(txid : Blob) : ?Entry {
      let ?e = self.txs.get(Blob.compare, txid) else return null;
      if (chain.indexedTxLocation(txid) != null) null else ?e;
    };
    {
      raw = func(txid : Blob) : ?Blob = switch (pending(txid)) {
        case (?e) ?e.raw;
        case null null;
      };
      tx = func(txid : Blob) : ?Esplora.PoolTx {
        let ?e = pending(txid) else return null;
        let #ok tx = BitcoinTx.parse(e.raw) else return null;
        ?{ tx; prevouts = prevoutsOf(e).map<Types.TxOut, ?Types.TxOut>(func o = ?o); fee = e.fee };
      };
      outputs = func(txid : Blob) : ?Nat = switch (pending(txid)) {
        case (?e) ?e.outputs.size();
        case null null;
      };
      spender = func(txid : Blob, vout : Nat) : ?(Blob, Nat) = spender(self, chain, txid, vout);
      txids = func() : ?[Blob] {
        if (self.txs.size() > LIST_LIMIT) return null;
        let out = List.empty<Blob>();
        for (t in self.txs.keys()) if (chain.indexedTxLocation(t) == null) out.add(t);
        ?out.toArray();
      };
      recent = func() : [Esplora.PoolRecent] {
        let out = List.empty<Esplora.PoolRecent>();
        var i = self.recent.size();
        while (i > 0 and out.size() < RECENT) {
          i -= 1;
          // A transaction admitted again (after an undo) is there twice.
          let t = self.recent.at(i);
          switch (if (out.any(func(r : Esplora.PoolRecent) : Bool = r.txid == t)) null else pending(t)) {
            case (?e) {
              var value = 0;
              for (o in e.outputs.values()) value += o.value.toNat();
              out.add({ txid = e.txid; fee = e.fee; vsize = e.vsize; value; first_seen = e.time });
            };
            case null {};
          };
        };
        out.toArray();
      };
      entry = func(txid : Blob) : ?Esplora.PoolEntry = do ? {
        let e = pending(txid)!;
        { raw = e.raw; fee = e.fee; first_seen = e.time; vsize = e.vsize; prevouts = prevoutsOf(e) };
      };
      gone = func(txid : Blob) : ?Esplora.PoolEntry = switch (kept(self, txid, now)) {
        case (?g) switch (g.fate) {
          case (#lost _) {
            let e = g.entry;
            ?{ raw = e.raw; fee = e.fee; first_seen = e.time; vsize = e.vsize; prevouts = prevoutsOf(e) };
          };
          case (#mined _) null;
        };
        // Past LOST_KEPT, or after an upgrade: a double-spend the log keeps.
        case null do ? {
          let (d, _) = logged(self, chain, txid)!;
          { raw = d.raw; fee = d.fee; first_seen = d.first_seen; vsize = d.vsize; prevouts = d.prevouts };
        };
      };
      conflicts = func(txid : Blob) : ?Esplora.Conflicts = conflicts(self, chain, txid, now);
      rbf = func(txid : Blob) : Esplora.Rbf = rbf(self, chain, txid, now);
      replacements = func() : [Esplora.Replacement] = replacements(self, now);
      doubleSpends = func(lastSeen : ?Blob) : ?[Esplora.DoubleSpend] = doubleSpends(self, chain, lastSeen);
    };
  };

  // The double-spends the log keeps, newest first (step 2d.1): a page of
  // DOUBLE_SPENDS_PAGE, from the newest or after `lastSeen`; null if the
  // log doesn't keep `lastSeen`. Every record, each with what it is now
  // (so that a page reads DOUBLE_SPENDS_PAGE records at most): confirmed
  // if a block holds it, double-spent while a block holds its winner (at
  // that block's height), else pending.
  public func doubleSpends(self : State, chain : Chain.State, lastSeen : ?Blob) : ?[Esplora.DoubleSpend] {
    let log = self.log;
    let from = switch lastSeen {
      case null log.order.reverseEntries();
      case (?t) {
        let ?d = log.txs.get(Blob.compare, t) else return null;
        if (d.n == 0) return ?[];
        log.order.reverseEntriesFrom(Nat.compare, d.n - 1 : Nat);
      };
    };
    let out = List.empty<Esplora.DoubleSpend>();
    label page for ((_, t) in from) {
      if (out.size() >= DOUBLE_SPENDS_PAGE) break page;
      let ?d = log.txs.get(Blob.compare, t) else continue page;
      let block_height = do ? { chain.indexedTxLocation(d.by)!.height };
      let status = if (mined(chain, t)) #confirmed else if (block_height != null) #double_spent else #pending;
      out.add({ txid = t; by = d.by; block_height; status; first_seen = d.first_seen; fee = d.fee; vsize = d.vsize; value = d.value });
    };
    ?out.toArray();
  };

  // The txids from `start` (or the first), in txid order, at most `max`,
  // and where the next page starts.
  public func txids(self : State, start : ?Blob, max : Nat) : { txids : [Blob]; next : ?Blob } {
    let out = List.empty<Blob>();
    let iter = switch start {
      case (?s) self.txs.entriesFrom(Blob.compare, s);
      case null self.txs.entries();
    };
    for ((t, _) in iter) {
      if (out.size() == max) return { txids = out.toArray(); next = ?t };
      out.add(t);
    };
    { txids = out.toArray(); next = null };
  };

};
