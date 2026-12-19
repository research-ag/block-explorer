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
// the cluster limits); its conflicts (step 2d): none with
// a transaction a block holds or an earlier one of the batch, and a place
// in its conflict group's cap; the global cap. The scripts run under
// FLAGS.
//
// One exception to each transaction standing on its own: a parent that
// pays less than the min relay fee, if the transaction right after it in
// the batch spends it and the two together pay the fee (Core's package of
// one parent and one child). Both come in or neither does, also when the
// child's signature fails (`Ok.waits`, `filter`, `admit`).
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
//
// The per-transaction record (step 2f, TxRecords.mo): each transaction
// the raw upload applies gets its time pending and history from its entry,
// which its spends just put into the journal (`recordTx`). An undo of a
// block applied whole copies its records back (`displaced`): its
// transactions wait as `Returning` for the re-entry (main.mo, through
// `filter` and `admit` as an upload), or for a block of the new branch.
// The mempool's children of one wait with it, and are evicted if it
// doesn't come back (`orphaned`).
//
// The double-spends of confirmed transactions (step 2d.2): what an undone
// block's transactions spent is noted as the undo puts it back (`Undone`,
// `unspent`), so one the new branch double-spends goes into the log
// (`strike`) with the confirmations it had, whether or not it came back
// into the mempool.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Order "mo:core/Order";
import Queue "mo:core/Queue";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Check "mo:bitcoin-primitives/Check";
import Interpreter "mo:bitcoin-primitives/Interpreter";

import Types "mo:esplora/Types";

import BlockEngine "BlockEngine";
import Chain "Chain";
import Checks "Checks";
import Esplora "Esplora";
import HashIndex "HashIndex";
import HeaderValue "HeaderValue";
import OutputSet "OutputSet";
import Policy "Policy";
import RawBlocks "RawBlocks";
import TxRecords "TxRecords";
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

  // Why a parent below it, or the child to pay for it, isn't taken
  // (`checkOne`, `filter`, `admit`).
  public let NEEDS_CHILD = "min relay fee not met: the child that pays for it must come right after it";
  public let WITHOUT_CHILD = "min relay fee not met: the child that pays for it, right after it, didn't come in";
  public let PAIR_UNDERPAYS = "min relay fee not met: with its parent, right before it, that it must pay for";
  public let CHILD_OF_EVICTED = "bad-txns-inputs-missingorspent: its other parent makes way for the one it pays for";
  // Core's: a dust output must be spent by whatever spends its transaction.
  public let LEAVES_DUST = "missing-ephemeral-spends: it spends its parent but not the parent's dust output";

  // The global cap: the transactions' bytes, as uploaded (decided
  // 2026-12-10: 100 MB), until the controllers set another (main.mo's
  // `set_mempool_cap`, State.cap). Full, an upload evicts the lowest
  // package fee rates, each with its descendants, if all of them rank
  // below it (`roomFor`); otherwise it is rejected ("mempool full").
  public let CAP_BYTES : Nat = 100_000_000;
  // `roomFor` looks at most this many of the lowest ranked: past them an
  // upload is rejected (MEMPOOL_FULL). Their descendants' walk is bounded
  // by GROUP_WALK each.
  public let ROOM_WALK : Nat = 200;
  // `orphaned` stops its evictions at about this many, and the chain
  // goes on with the rest (`reentryPending`): a parent was confirmed, so no
  // limit bounds its children (a batch of mints has thousands), and a trap
  // at a block's end would stop the chain for good.
  public let ORPHAN_WALK : Nat = 1_000;

  // The ranking's fee rates (step 2e): a package's fee over its vsize,
  // times RATE_SCALE (sat/vB to six places). The reads answer sat/kvB
  // (`perKvb`).
  public let RATE_SCALE : Nat = 1_000_000;

  // Projected blocks (`project`): the weight a block's transactions may
  // take (Bitcoin Core's template: 4,000,000 WU less 4,000 for the
  // coinbase), a package's weight being 4 times its vsize (the sigops'
  // where larger), as Core's TestPackage counts it. A block closes once a
  // package doesn't fit and it's within 4,000 WU of full, or after
  // MAX_FAILURES packages in a row didn't fit. Ours, to bound a read: a
  // block also closes after MAX_MISSES packages in all didn't fit, however
  // full (Core tries on).
  public let TEMPLATE_WEIGHT : Nat = 3_996_000;
  public let MAX_FAILURES : Nat = 1_000;
  public let MAX_MISSES : Nat = 2_000;
  public let PROJECTED : Nat = 3;

  // `/fee-estimates`' targets (decided 2026-12-10: Esplora's keys): 1 to 3
  // from the projected blocks, the others where that many blocks of
  // BLOCK_VSIZE end in the ranking (`estimates`).
  public let TARGETS : [Nat] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 144, 504, 1008];
  public let BLOCK_VSIZE : Nat = 1_000_000;

  // `/mempool`'s fee histogram: electrs's bins, each at least this much
  // vsize (VSIZE_BIN_WIDTH).
  public let HISTOGRAM_BIN : Nat = 50_000;

  // An address's `/txs/mempool`: the newest this many, as electrs
  // (MAX_MEMPOOL_TXS).
  public let SCRIPT_TXS : Nat = 50;

  // The address index holds a scripthash's transactions as an array of
  // txids (`#few`) up to this many, in a map by admission's number
  // (`#many`) past it, and goes back to an array once the map holds
  // FEW_BACK (so a set that hovers at the edge isn't rebuilt each time).
  public let FEW : Nat = 8;
  public let FEW_BACK : Nat = 4;

  // The view leaves out the transactions of blocks whose txids are
  // complete and that the raw upload hasn't applied: read from those
  // blocks' txids while there are at most this many, else looked up one
  // by one (`heldOf`).
  public let HELD_BLOCKS : Nat = 2;

  // The walks of the ranking that a read may take within a band (the
  // entry carries its vsize and fee, so no entry is read; measured in
  // bench/mempool-view.bench.mo, Appendix A, "Calibration, step 2e"); a
  // band can hold the whole mempool (100 MB, about 400,000 transactions
  // at the smallest), so each is bounded:
  //   - "in front" (`inFront`) sums the bands above a transaction's, and
  //     walks its own band above it: at most IN_FRONT_WALK entries
  //     (State's `frontWalk`; past them, not answered);
  //   - the estimates (`estimatesOf`) skip the bands by their sums and
  //     walk those where a target ends: ESTIMATE_WALK entries in all
  //     (past them, a target gets its band's lowest rate).
  public let IN_FRONT_WALK : Nat = 20_000;
  public let ESTIMATE_WALK : Nat = 10_000;

  // The typed query's budget: the view's reads ask its `stop` every this
  // many steps (a transaction what a block holds, a pick or a skip of the
  // projection, an entry walked), and stop where it says so (`viewer`).
  public let STOP_EVERY : Nat = 16;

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

  // The most inputs whose coins `inspect` looks up for a transaction that
  // comes alone: past them it passes the transaction on its first
  // INSPECT_INPUTS, and the update checks the rest (`sampled`). A lookup
  // costs about 0.27M on mainnet, so a transaction of over about 550
  // inputs couldn't pass `inspect`'s 200M otherwise (spec, Appendix A,
  // "Calibration, a large transaction").
  public let INSPECT_INPUTS : Nat = 100;

  // The verifications of one verifier call (Check.cost: a multisig unit
  // counts its keys): 3.9B instructions in the verifier.
  public let MAX_VERIFICATIONS : Nat = 2_500;

  // Where the update stops its filter, and the callback its admission:
  // the rest of the batch is rejected (OVER_UPDATE). The batch's estimate
  // (`sizeError`) counts the filter's instructions too. ADMIT_LIMIT is
  // admission's own, counted from its start (`admitStop`): without a
  // verifier call (main.mo's signature checks off, or no checks) it runs
  // in the update's message, after the filter and the scripts, which take
  // some 5B for a legacy transaction of 100 kB alone
  // (bench/mempool-admit.bench.mo).
  public let FILTER_LIMIT : Nat = 900_000_000;
  public let ADMIT_LIMIT : Nat = 1_800_000_000;

  // The stop `admit` takes: past ADMIT_LIMIT of admission's own
  // instructions, counted from this call, made where admission starts.
  // `counter`: the message's instruction counter (performanceCounter(0)).
  public func admitStop(counter : () -> Nat64) : () -> Bool {
    let from = counter();
    func() = counter() - from > ADMIT_LIMIT.toNat64();
  };

  // Core's cluster limits (v31.0 on, in place of its limits of 25
  // ancestors and 25 descendants): the transactions linked to one another,
  // directly or through others, at most 64 (DEFAULT_CLUSTER_LIMIT) and of
  // at most 101,000 virtual bytes (DEFAULT_CLUSTER_SIZE_LIMIT_KVB), which
  // Core checks as weight (`clusterCheck`). What counts is what Core's
  // mempool would hold: not the versions that lose.
  public let CLUSTER_LIMIT : Nat = 64;
  public let CLUSTER_WEIGHT : Nat = 404_000;
  // So no transaction has more ancestors, with itself: each of them would
  // be in its cluster.
  public let MAX_ANCESTORS : Nat = CLUSTER_LIMIT;

  // The most descendants a transaction has in the store, every version of
  // them, also those that lose: what a walk of GROUP_WALK reaches, so that
  // an eviction takes them all. Over it, the versions that lose go, the
  // lowest rates first (`surplusOf`).
  public let FAMILY_LIMIT : Nat = GROUP_WALK;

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
    // Step 2e: its place in the ranking, kept up to date as the store
    // changes (`settle`).
    view : View;
    // Step 2e: the scripts it pays or spends from (the address index),
    // each by its scripthash, with what it does to it.
    scripts : [(Blob, Touch)];
    // Step 2f: the history its record carried back after an undo of its
    // block (`Returning`), merged into its next record.
    carried : TxRecords.History;
  };

  // A transaction's place in the ranking (step 2e, "The mempool view"):
  //   - `fee`, `vsize`: its package, itself with its ancestors in the
  //     store;
  //   - `own`: its conflict group's ranking counts it (true in no group);
  //   - `counted`: `own` for it and each of its ancestors ("Transactions
  //     not counted, and their descendants, are shown but don't count");
  //   - `key`: where the ranking has it.
  public type View = { var own : Bool; var fee : Nat; var vsize : Nat; var counted : Bool; var key : ?Key };

  // A ranking entry's value: the txid, its own vsize and fee, so that a
  // walk of the ranking reads no entry.
  public type Ranked = (Blob, Nat, Nat);

  // A ranking key: counted (1) or not (0), the package's rate (times
  // RATE_SCALE), and the admission's number. In key order the uncounted
  // come first, then the lowest rates; among equal rates the last
  // admitted comes first, so that the ranking, read from its highest key,
  // takes the first seen first.
  public type Key = (Nat, Nat, Nat);

  // What a transaction does to a script: the outputs it pays to it and
  // their sum, the outputs of it it spends and their sum.
  public type Touch = { funded : Nat; fundedSum : Nat; spent : Nat; spentSum : Nat };

  // The transactions in the store that touch a scripthash: FEW at most as
  // their txids, in no order (`newestOf` sorts them); more by their
  // admission's number. Here (wasm64) a map takes 488 bytes and 40 an
  // entry, a #few 56 and 8 a txid, and most scripthashes have one
  // transaction.
  public type ScriptTxs = {
    #few : [Blob];
    #many : Map.Map<Nat, Blob>;
  };

  func newView(e : { fee : Nat; vsize : Nat }) : View = { var own = true; var fee = e.fee; var vsize = e.vsize; var counted = false; var key = null };

  // What became of a transaction the raw upload's block took out: applied
  // (#removed, its block's height), or lost to the transaction that spent
  // its outpoint.
  public type Fate = { #removed : Nat; #lost : Lost };

  // A lost version: the transaction it lost to, that one's block, how that
  // one relates to it (null if its outputs couldn't be read), and the
  // ancestor that lost when this is its descendant.
  public type Lost = { by : Blob; height : Nat; relation : ?Esplora.Relation; via : ?Blob };

  // Step 2f: a transaction of a block applied whole that an undo displaced,
  // back from its record: its block (whose bytes the raw buffer keeps),
  // its position and height; its first-seen time (ns) and history, from
  // its record (the reorg's time and none where the block has no record);
  // when its block was undone (it waits LOST_KEPT for its next record).
  public type Returning = {
    txid : Blob;
    hash : Blob;
    pos : Nat;
    height : Nat;
    time : Int;
    history : TxRecords.History;
    at : Int;
  };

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

  // Step 2d.2: a block that held a transaction and was undone (a reorg),
  // and the confirmations the transaction had then: its block and those
  // above it, as far as they were applied.
  public type Confirmed = { hash : Blob; height : Nat; confirmations : Nat };

  // Those of the log's transactions that a block had confirmed before they
  // were double-spent, by txid, and in the log's order (`DoubleSpent.n`),
  // to list them alone: stable beside the log (main.mo's `reorgedSpends`),
  // as a field added to its records would need a migration. `enlog` and
  // `unlog` keep the two in step. With them, the highest block undone
  // since one was last applied whole, which confirmations are counted
  // from: an upgrade amid a reorg's undos must not lower it.
  public type Reorged = { txs : Map.Map<Blob, Confirmed>; order : Map.Map<Nat, Blob>; var top : ?Nat };

  public func newReorged() : Reorged = { txs = Map.empty(); order = Map.empty(); var top = null };

  // Its heap, estimated, for the log's ceiling.
  public let REORGED_BYTES : Nat = 200;

  // Step 2d.2: a transaction of an undone block: the block and its height;
  // its bytes (the raw buffer may drop the block's before the note goes);
  // its inputs' outpoints (Policy.outpoint) and the outputs they spend, in
  // input order; and, once the undo is done with the block, the first-seen
  // time of its record (`displaced`) and the confirmations it had (0 till
  // then).
  public type Undone = {
    hash : Blob;
    height : Nat;
    raw : Blob;
    prevouts : [Blob];
    spent : [Types.TxOut];
    var time : Int;
    var confirmations : Nat;
  };

  // The block being undone: its txids, and the outputs put back so far for
  // the transaction at `pos`, the last input's first.
  public type Undoing = { hash : Blob; height : Nat; txids : [Blob]; var pos : Nat; spent : List.List<Types.TxOut> };

  // The double-spends a page of the list holds (`doubleSpends`).
  public let DOUBLE_SPENDS_PAGE : Nat = 25;

  public type State = {
    // The double-spends kept (step 2d.1), which outlive this state, and
    // their ceiling (LOG_CAP_BYTES; tests set a smaller one). The ceiling
    // lives here, not in the log, so that a new value in the code applies
    // at the next upgrade.
    log : Log;
    reorged : Reorged;
    var logCap : Nat;
    // The store (and the indexes looked up by key below) are hash indexes
    // (HashIndex.mo): a lookup touches one to four pages where mo:core's
    // Map touched 14–26, and most of the mempool's lookups miss.
    txs : HashIndex.HashIndex<Entry>;
    // Each outpoint's spenders: the store's, and the journal's, whose
    // outpoints stay reserved until the block in progress is applied
    // whole or undone. And by txid, the outputs `spentBy` holds, in
    // outpoint key order: a hash index has no range to read a
    // transaction's children from.
    spentBy : HashIndex.HashIndex<[(Blob, Nat)]>;
    spentOuts : HashIndex.HashIndex<OutputSet.OutputSet>;
    recent : List.List<Blob>;
    var bytes : Nat;
    var vsize : Nat;
    var fees : Nat;
    var cap : Nat; // CAP_BYTES, or main.mo's `set_mempool_cap`; tests set a smaller one
    var template : Nat; // TEMPLATE_WEIGHT (`project`); tests set a smaller one
    var blockVsize : Nat; // BLOCK_VSIZE (`estimatesOf`); tests set a smaller one
    var frontWalk : Nat; // IN_FRONT_WALK (`inFront`); tests set a smaller one
    var roomWalk : Nat; // ROOM_WALK (`roomFor`); tests set a smaller one
    var orphanWalk : Nat; // ORPHAN_WALK (`orphaned`); tests set a smaller one
    var estimateWalk : Nat; // ESTIMATE_WALK (`estimatesOf`); tests set a smaller one
    var maxMisses : Nat; // MAX_MISSES (`project`); tests set a smaller one
    var stopEvery : Nat; // STOP_EVERY (`viewer`); tests set a smaller one
    var admitted : Nat;
    var rejected : Nat;
    var removed : Nat; // applied by the raw upload
    var dropped : Nat; // lost: conflicting with an applied transaction, or its descendant
    var evicted : Nat; // by the per-group cap, or their parent gone (`orphaned`), with their descendants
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
    gone : HashIndex.HashIndex<Gone>;
    goneOrder : Map.Map<Nat, Blob>;
    lostTo : HashIndex.HashIndex<[Blob]>;
    var goneBytes : Nat;
    var goneN : Nat;
    // Who replaced whom (`Entry.replaces`, reversed), each entry while
    // the replaced version is in the store, the journal or kept; and the
    // latest replacements, oldest first.
    replacedBy : HashIndex.HashIndex<Blob>;
    replacements : List.List<Blob>;
    // The journal's transactions by txid: the limits count them as in the
    // mempool, since an undo puts them back (`linked`).
    journaled : HashIndex.HashIndex<Entry>;
    // The page indexes (`page`), each key to its txid: by first-seen time,
    // by fee rate (`rateOf`) and by vsize, ties in admission order. 2e's
    // package rates can re-key the fee-rate index: a transaction's key is
    // then its package's rate, taken out and put back as that changes.
    // Step 2f: first seen by `time`, not by admission: one an undo
    // displaced comes back with its record's time, before newer ones.
    byTime : Map.Map<(Int, Nat), Blob>;
    byRate : Map.Map<(Nat, Nat), Blob>;
    bySize : Map.Map<(Nat, Nat), Blob>;
    // The summary's bands (BANDS): each one's count and vsize.
    bandCount : [var Nat];
    bandVsize : [var Nat];
    // Admissions per minute, a ring of INCOMING_MINUTES slots: each the
    // minute's number (time / MINUTE), its admissions and their vsize.
    incoming : [var (Int, Nat, Nat)];
    var seq : Nat; // the next admission's number
    // Step 2e, the ranking: every transaction of the store by its `Key`
    // (`View`); the counted ones' count, vsize and fees, and their vsize
    // and count per band (BANDS) of their package's rate.
    ranking : Map.Map<Key, Ranked>;
    var countedN : Nat;
    var countedVsize : Nat;
    var countedFees : Nat;
    rankCount : [var Nat];
    rankVsize : [var Nat];
    // What `settle` brings up to date: transactions whose ancestry
    // changed (with their descendants), and outpoints whose spenders
    // changed (their conflict groups).
    dirty : Map.Map<Blob, ()>;
    regroup : Map.Map<Blob, ()>;
    // A block's spends leave their marks for `settle` at the block's end
    // and at the end of each step (`applied`). True: `settle` after every
    // spend, as before; the tests and benches set it, to compare.
    var settleEachInput : Bool;
    // Evicted by the global cap, with their descendants (`roomFor`), and
    // those of the admission in progress (`admit`'s verdicts).
    var trimmed : Nat;
    trimmedNow : Map.Map<Blob, ()>;
    // The address index: each scripthash's transactions.
    byScript : HashIndex.HashIndex<ScriptTxs>;
    // Step 2f: the per-transaction records (main.mo's, stable), written as
    // the raw upload applies each transaction (`recordTx`). For the
    // transaction at `lastF`: the versions it beat (its outpoints'
    // spenders that lost to it, not their descendants), whether any was a
    // double-spend, and what it took out (each lost version, a descendant
    // too: one that spends a later input of it was beaten as well). The
    // block whose first-seen time was read last.
    records : TxRecords.State;
    beaten : List.List<Blob>;
    var beatDouble : Bool;
    takenOut : Map.Map<Blob, ()>;
    var seen : ?(Blob, Nat);
    // Step 2f: the transactions displaced by an undo of a block applied
    // whole (`Returning`), by txid, until their next record or LOST_KEPT;
    // those the re-entry hasn't tried yet, by height and position; how
    // many were admitted again. Those the block in progress took
    // (`recordTx`), each with whether the re-entry hadn't tried it: back
    // if that block is undone.
    returning : Map.Map<Blob, Returning>;
    untried : Map.Map<(Nat, Blob), ()>;
    var reentered : Nat;
    consumed : List.List<(Returning, Bool)>;
    // The transactions of undone blocks, coinbases too, that the store's
    // transactions spent from when the block was undone: until one is
    // back, in the store or in a block applied whole, or nothing spends
    // from it any more (`orphaned`). And whether ORPHAN_WALK stopped
    // `orphaned`, which the re-entry then calls again.
    awaited : Map.Map<Blob, ()>;
    var orphansLeft : Bool;
    // Step 2d.2: the transactions of undone blocks (`Undone`), by txid, and
    // by the outpoints they spent, until a block applied whole holds them
    // again, or the first block's end past LOST_KEPT (`expireUndone`); the
    // undone blocks' txids, oldest first, for that; and the block being
    // undone.
    undone : HashIndex.HashIndex<Undone>;
    undoneSpends : HashIndex.HashIndex<[Blob]>;
    undoneBlocks : Queue.Queue<{ hash : Blob; at : Int; txids : [Blob] }>;
    var undoing : ?Undoing;
    // Of those, what the block in progress double-spent (each with what it
    // lost to) and what it holds itself.
    struck : Map.Map<Blob, Lost>;
    remined : List.List<Blob>;
  };

  // A mempool with a log and records of its own (tests, benches).
  public func new() : State = keeping(newLog(), newReorged(), TxRecords.new());

  // The hash indexes' seed until `reseed`: the canister calls it with one
  // from `raw_rand` at every start, so that keys can't be chosen to pile
  // into one run of a table. Tests keep this one.
  public let SEED : Nat64 = 0x6D65_6D70_6F6F_6C31;

  // The hash indexes hashed again with `seed` (each key read once).
  public func reseed(self : State, seed : Nat64) {
    self.txs.reseed(seed);
    self.spentBy.reseed(seed);
    self.spentOuts.reseed(seed);
    self.gone.reseed(seed);
    self.lostTo.reseed(seed);
    self.replacedBy.reseed(seed);
    self.journaled.reseed(seed);
    self.byScript.reseed(seed);
    self.undone.reseed(seed);
    self.undoneSpends.reseed(seed);
  };

  // A mempool that keeps its double-spends in `log` (and `reorged`) and
  // writes the per-transaction records into `records`: main.mo's, which an
  // upgrade keeps.
  public func keeping(log : Log, reorged : Reorged, records : TxRecords.State) : State = {
    log;
    reorged;
    var logCap = LOG_CAP_BYTES;
    txs = HashIndex.empty(SEED);
    spentBy = HashIndex.empty(SEED);
    spentOuts = HashIndex.empty(SEED);
    recent = List.empty();
    var bytes = 0;
    var vsize = 0;
    var fees = 0;
    var cap = CAP_BYTES;
    var template = TEMPLATE_WEIGHT;
    var blockVsize = BLOCK_VSIZE;
    var frontWalk = IN_FRONT_WALK;
    var roomWalk = ROOM_WALK;
    var orphanWalk = ORPHAN_WALK;
    var estimateWalk = ESTIMATE_WALK;
    var maxMisses = MAX_MISSES;
    var stopEvery = STOP_EVERY;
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
    gone = HashIndex.empty(SEED);
    goneOrder = Map.empty();
    lostTo = HashIndex.empty(SEED);
    var goneBytes = 0;
    var goneN = 0;
    replacedBy = HashIndex.empty(SEED);
    replacements = List.empty();
    journaled = HashIndex.empty(SEED);
    byTime = Map.empty();
    byRate = Map.empty();
    bySize = Map.empty();
    bandCount = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    bandVsize = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    incoming = Array.repeat<(Int, Nat, Nat)>((-1, 0, 0), INCOMING_MINUTES).toVarArray();
    var seq = 0;
    ranking = Map.empty();
    var countedN = 0;
    var countedVsize = 0;
    var countedFees = 0;
    rankCount = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    rankVsize = Array.repeat<Nat>(0, BANDS.size()).toVarArray();
    dirty = Map.empty();
    regroup = Map.empty();
    var settleEachInput = false;
    var trimmed = 0;
    trimmedNow = Map.empty();
    byScript = HashIndex.empty(SEED);
    records;
    beaten = List.empty();
    var beatDouble = false;
    takenOut = Map.empty();
    var seen = null;
    returning = Map.empty();
    untried = Map.empty();
    var reentered = 0;
    consumed = List.empty();
    awaited = Map.empty();
    var orphansLeft = false;
    undone = HashIndex.empty(SEED);
    undoneSpends = HashIndex.empty(SEED);
    undoneBlocks = Queue.empty();
    var undoing = null;
    struck = Map.empty();
    remined = List.empty();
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
    // Step 2d: evicted by the per-group cap, or because an undo took an
    // input of theirs for good (`orphaned`); lost versions (and the mined
    // ones they lost to) kept now, and their bytes; those dropped since.
    evicted : Nat;
    gone : Nat;
    gone_bytes : Nat;
    expired : Nat;
    // Step 2e: evicted by the global cap, with their descendants.
    trimmed : Nat;
    // Step 2d.1: the double-spends kept, their heap (estimated), and
    // those the ceiling dropped.
    double_spends : Nat;
    double_spends_bytes : Nat;
    double_spends_dropped : Nat;
    // Step 2d.2: those of them that a block had confirmed before.
    double_spends_reorged : Nat;
    // Step 2f: the transactions an undo displaced that wait for their next
    // record, those the re-entry hasn't tried yet, and those re-entered
    // since the last upgrade.
    returning : Nat;
    returning_untried : Nat;
    reentered : Nat;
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
    trimmed = self.trimmed;
    double_spends = self.log.txs.size();
    double_spends_bytes = self.log.bytes;
    double_spends_dropped = self.log.dropped;
    double_spends_reorged = self.reorged.txs.size();
    returning = self.returning.size();
    returning_untried = self.untried.size();
    reentered = self.reentered;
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
        self.txs.get(txid)!.time;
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
        if (i >= offset) switch (self.txs.get(txid)) {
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
    // In-mempool or in-batch parents and ancestors, and its descendants
    // already in the mempool (a parent back after an undo).
    parents : [Blob];
    ancestors : [Blob];
    below : [Blob];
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
    // Step 2e: what the global cap evicts for it, each with its
    // descendants (`roomFor`), all ranked below it.
    room : [Blob];
    // The versions that lose and go, each with its descendants, so that
    // its ancestors keep within FAMILY_LIMIT (`surplusOf`).
    surplus : [Blob];
    // The versions its conflict group's cap evicts for it (`conflictCheck`).
    evicts : [Blob];
    // Its package: its fee and vsize with its ancestors'.
    package : (Nat, Nat);
    // It pays less than the min relay fee: it passed for the transaction
    // right after it in the batch, its child, to pay for both. It comes in
    // with that one or not at all, and that one makes the room for both
    // under the global cap (its own `room` is empty).
    waits : Bool;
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

  // The batch so far: its transactions that passed, by txid, and the
  // outpoints they spend. `ups` keeps the mempool's ancestors once looked
  // up, so that many children of one transaction don't each walk them
  // again (`admit` clears it when they change); `clusters` keeps the
  // clusters, so that a chain in one batch is walked once, not by each of
  // its links (`clusterAt`, `accepted`).
  type Batch = {
    passed : Map.Map<Blob, Ok>;
    // The outpoints the batch's transactions that passed spend: each to
    // its spender.
    spends : Map.Map<Blob, Blob>;
    // Their places in the batch, from 0: the admission numbers they'll
    // get, after `seq`.
    order : Map.Map<Blob, Nat>;
    var bytes : Nat;
    ups : Map.Map<Blob, ?[Blob]>;
    // The ancestors that the batch's earlier transactions, parents back
    // after an undo, gave the mempool's transactions below them, which the
    // mempool's links don't show while they're only in the batch.
    inherited : Map.Map<Blob, [Blob]>;
    // The batch's transactions that passed, by the parent (in the mempool
    // or the batch) whose output they spend: the batch's links, which the
    // spent-by map doesn't have.
    kids : Map.Map<Blob, [Blob]>;
    // What the global cap would evict for the batch's earlier
    // transactions (`roomFor`), descendants included, and their bytes, with
    // those of `leaving`.
    victims : Map.Map<Blob, ()>;
    var freed : Nat;
    // Whether `settle` will have a transaction win its conflict group
    // once the batch so far is in (`batchOwn`), once asked; and whether
    // the batch so far changed any group or package of the store's: a
    // transaction of it conflicts with one of the store's, or a parent
    // back after an undo gave descendants ancestors.
    own : Map.Map<Blob, Bool>;
    var touched : Bool;
    // Whether the ranking counts a transaction then (`countsIn`), once
    // asked; the cluster of one it counts, once walked, and how many were.
    counts : HashIndex.HashIndex<Bool>;
    clusters : HashIndex.HashIndex<Cluster>;
    var walked : Nat;
    // Admission's: the batch's transactions admitted so far, which a later
    // one of it doesn't evict (`roomFor`), as the filter's plan doesn't.
    admitted : Map.Map<Blob, ()>;
    // What a parent of the batch back after an undo evicts when it's
    // admitted (`Ok.doomed`), with its descendants, each to that parent:
    // for the batch's later ones it's gone, from the ranking, the conflict
    // groups, the families and the bytes (`freed`).
    leaving : Map.Map<Blob, Blob>;
    // Admission's: the one checked is a child whose room the look at it
    // found, with its parent in now (`roomFor`).
    var found : Bool;
  };

  // A cluster as Core's mempool would hold it, the transactions the ranking
  // counts that are linked: how many, their weight for the limit
  // (`limitWeight`), and how many descendants they have in the store and the
  // batch together, every version (at most; FAMILY_LIMIT + 1 for more).
  // `into`: the one it became part of, a transaction having joined them.
  type Cluster = { id : Nat; var size : Nat; var weight : Nat; var down : Nat; var into : ?Cluster };

  func emptyBatch(seed : Nat64) : Batch = batchAfter(seed, Map.empty());

  // An empty batch, the transactions of `admitted` in the store already: the
  // map itself, not a copy (only `admit` writes it).
  func batchAfter(seed : Nat64, admitted : Map.Map<Blob, ()>) : Batch = {
    passed = Map.empty();
    spends = Map.empty();
    order = Map.empty();
    var bytes = 0;
    ups = Map.empty();
    inherited = Map.empty();
    kids = Map.empty();
    victims = Map.empty();
    var freed = 0;
    own = Map.empty();
    var touched = false;
    counts = HashIndex.empty(seed);
    clusters = HashIndex.empty(seed);
    var walked = 0;
    admitted;
    leaving = Map.empty();
    var found = false;
  };

  func listed(m : Map.Map<Blob, [Blob]>, k : Blob) : [Blob] = switch (m.get(Blob.compare, k)) {
    case (?l) l;
    case null [];
  };

  func listedIn(m : HashIndex.HashIndex<[Blob]>, k : Blob) : [Blob] = switch (m.get(k)) {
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
  // below it, for the batch's later transactions (`ancestorsOf`).
  func credit(batch : Batch, txid : Blob, ok : Ok) {
    if (ok.below.size() == 0) return;
    let up = [txid].concat(ok.ancestors);
    for (c in ok.below.values()) batch.inherited.add(Blob.compare, c, union(listed(batch.inherited, c), up));
  };

  // The coin an input spends: its output, and its height and whether it
  // is a coinbase's (the next block's height for a mempool coin). A mempool
  // coin's `parent`, and whether that one pays no fee (`free`).
  type Coin = { output : BitcoinTx.Output; height : Nat; coinbase : Bool; parent : ?Blob; free : Bool };

  // Without `full`, a coin of the set isn't looked at for being a
  // coinbase's (a header read).
  func coinOf(self : State, b : Base, batch : Batch, txid : Blob, vout : Nat32, full : Bool) : ?Coin {
    let v = vout.toNat();
    switch (batch.passed.get(Blob.compare, txid)) {
      case (?ok) return if (v < ok.tx.outputs.size()) ?{ output = ok.tx.outputs[v]; height = b.next; coinbase = false; parent = ?txid; free = ok.fee == 0 } else null;
      case null {};
    };
    switch (self.txs.get(txid)) {
      case (?e) return if (v < e.outputs.size()) ?{ output = e.outputs[v]; height = b.next; coinbase = false; parent = ?txid; free = e.fee == 0 } else null;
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
    ?{ output = { value = c.amount.toNat64(); script = c.script }; height; coinbase = f == first; parent = null; free = false };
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

  func isLinked(self : State, t : Blob) : Bool = switch (linked(self, t)) { case (?_) true; case null false };

  func storeAncestors(self : State, txid : Blob, limit : Nat) : ?[Blob] {
    let found = List.empty<Blob>();
    let seen = HashIndex.empty<()>(self.txs.seed);
    var at = linked(self, txid);
    var i = 0;
    label walk loop {
      switch at {
        case (?e) for (p in e.prevTxids.values()) {
          if (not seen.containsKey(p) and isLinked(self, p)) {
            seen.add(p, ());
            found.add(p);
            if (found.size() > limit) return null;
          };
        };
        case null {};
      };
      if (i >= found.size()) break walk;
      at := linked(self, found.at(i));
      i += 1;
    };
    ?found.toArray();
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
      if (self.txs.containsKey(p) and out.find(func(x : Blob) : Bool = x == p) == null) out.add(p);
    };
    out.toArray();
  };

  // The mempool's transactions that spend an output of `txid`, whether
  // or not `txid` is in the mempool (not the journal's, whose outpoints
  // are only reserved). `spentOuts` lists its spent outputs, so this reads
  // only those, however many outputs it has.
  func childrenOf(self : State, txid : Blob) : [Blob] {
    let out = List.empty<Blob>();
    for (l in spentOf(self, txid)) {
      for ((c, _) in l.values()) {
        if (self.txs.containsKey(c) and out.find(func(x : Blob) : Bool = x == c) == null) out.add(c);
      };
    };
    out.toArray();
  };

  // The mempool's descendants of `txid`, whether or not `txid` is in the
  // mempool, up to `limit` + 1.
  func descendantsIn(self : State, txid : Blob, limit : Nat) : [Blob] = walkDown(self, txid, limit, func c = self.txs.containsKey(c), func _ = []);

  // A transaction the limits count as in the mempool: the store's, or the
  // journal's, which an undo of the block in progress puts back. While a
  // block is in progress, a family stays within the limits with what it
  // removed or dropped; applied whole, it releases them.
  func linked(self : State, t : Blob) : ?Entry = switch (self.txs.get(t)) {
    case (?e) ?e;
    case null self.journaled.get(t);
  };

  // The descendants of `txid` the limits count, up to `limit` + 1: the
  // mempool's and the journal's, and with `batch`, the batch's
  // transactions that passed (`kids`), without what goes for them
  // (`leaving`).
  func linkedDescendants(self : State, batch : ?Batch, txid : Blob, limit : Nat) : [Blob] = linkedBelow(self, batch, [txid], limit);

  func linkedBelow(self : State, batch : ?Batch, from : [Blob], limit : Nat) : [Blob] {
    let counts = func(c : Blob) : Bool = self.txs.containsKey(c) or self.journaled.containsKey(c);
    let ?bt = batch else return walkDownAll(self, from, limit, counts, func _ = []);
    if (bt.leaving.size() == 0) return walkDownAll(self, from, limit, counts, func t = listed(bt.kids, t));
    let stays = func(c : Blob) : Bool = not bt.leaving.containsKey(Blob.compare, c);
    walkDownAll(self, from, limit, func c = stays c and counts c, func t = listed(bt.kids, t).filter(stays));
  };

  // The descendants of `txid`, up to `limit` + 1: the spenders of its
  // outputs in the spent-by map that `counts`, read as they come, so that
  // many children end the walk at the limit; and its `more` children.
  func walkDown(self : State, txid : Blob, limit : Nat, counts : Blob -> Bool, more : Blob -> [Blob]) : [Blob] = walkDownAll(self, [txid], limit, counts, more);

  // `walkDown` from each of `from`: those of it that descend from others
  // of it are among them.
  func walkDownAll(self : State, from : [Blob], limit : Nat, counts : Blob -> Bool, more : Blob -> [Blob]) : [Blob] {
    let out = List.empty<Blob>();
    let queue = List.fromArray<Blob>(from);
    // Those queued, and whether they're in `out` yet (one of `from` is
    // once it's reached from another).
    let seen = HashIndex.empty<Bool>(self.txs.seed);
    for (t in from.values()) seen.add(t, false);
    func reach(c : Blob) {
      switch (seen.get(c)) {
        case (?true) return;
        case (?false) {};
        case null queue.add(c);
      };
      seen.add(c, true);
      out.add(c);
    };
    var i = 0;
    while (i < queue.size()) {
      let t = queue.at(i);
      for (l in spentOf(self, t)) for ((c, _) in l.values()) if (counts(c)) {
        reach(c);
        if (out.size() > limit) return out.toArray();
      };
      for (c in more(t).values()) {
        reach(c);
        if (out.size() > limit) return out.toArray();
      };
      i += 1;
    };
    out.toArray();
  };

  // The update's estimated cost of transaction `tx` spending `spent`.
  public func costOf(tx : BitcoinTx.Tx, spent : [BitcoinTx.Output]) : Nat {
    var c = COST_TX + COST_BYTE * tx.size + COST_OUTPUT * tx.outputs.size() + Checks.COST_TX_BYTE * tx.size;
    for (k in tx.inputs.keys()) c += COST_INPUT + Checks.estimate(tx, k, spent[k].script);
    c;
  };

  // A transaction's neighbours in the batch, as far as the min relay fee
  // goes: the one right before it, if that one waits for this one to pay
  // for it (`Ok.waits`); the one right after it, if it's one to look at.
  type Beside = { parent : ?Ok; next : () -> ?BitcoinTx.Tx };

  // Whether `p`, the mempool's or the batch's, has a dust output that isn't
  // among `prevouts`.
  func leavesDust(self : State, batch : Batch, p : Blob, prevouts : [Blob]) : Bool {
    let outputs = switch (batch.passed.get(Blob.compare, p), self.txs.get(p)) {
      case (?ok, _) ok.tx.outputs;
      case (null, ?e) e.outputs;
      case (null, null) [];
    };
    for (v in outputs.keys()) {
      let o = outputs[v];
      if (Policy.isDust(o.value.toNat(), o.script) and not isIn(prevouts, Policy.outpoint(p, v.toNat32()))) return true;
    };
    false;
  };

  // One transaction's checks against the mempool and the batch so far.
  // Without `full` (inspect), the two that read headers are left to the
  // update: a coinbase's maturity and BIP68. `stop()` ends the update's
  // checks at FILTER_LIMIT.
  func checkOne(self : State, b : Base, batch : Batch, raw : Blob, tx : BitcoinTx.Tx, txid : Blob, beside : Beside, full : Bool, stop : () -> Bool) : Outcome {
    let (prevouts, dust) = switch (checkFront(self, b, batch, tx, txid)) {
      case (#pass p) p;
      case (#fail o) return o;
    };
    let spent = List.empty<BitcoinTx.Output>();
    let coins = List.empty<(Nat, Nat)>();
    let parents = List.empty<Blob>();
    let conflicts = List.empty<Blob>();
    var inSum = 0;
    for (k in tx.inputs.keys()) {
      let input = tx.inputs[k];
      if (stop()) return #rejected OVER_UPDATE;
      let key = prevouts[k];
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
        case (?p) if (parents.find(func(x : Blob) : Bool = x == p) == null) {
          parents.add(p);
          // One with a dust output pays no fee.
          if (c.free and leavesDust(self, batch, p, prevouts)) return #rejected LEAVES_DUST;
        };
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
    // Core's PreCheckEphemeralTx: no one is to mine it without its child.
    if (dust and fee > 0) return #rejected "dust";
    // The min relay fee: its own, or with the parent it pays for (then its
    // own too, since that one's is below), or the next one's to pay.
    let waits = switch (beside.parent) {
      case (?p) if (p.fee + fee < Policy.feeAt(MIN_RELAY_FEE, p.vsize + vsize)) return #rejected PAIR_UNDERPAYS else false;
      case null fee < Policy.feeAt(MIN_RELAY_FEE, vsize);
    };
    if waits switch (beside.next()) {
      case (?child) if (not child.inputs.any(func(i : BitcoinTx.Input) : Bool = i.prevTxid == txid)) return #rejected NEEDS_CHILD;
      case null return #rejected NEEDS_CHILD;
    };
    if (full and not Policy.sequenceLocks(tx, coins.toArray(), b.next, b.mtp)) return #rejected "non-BIP68-final";
    let new = { txid; size = raw.size(); weight = tx.weight; fee; vsize; prevouts; parents = parents.toArray(); conflicts = conflicts.toArray(); waits };
    switch (placeOf(self, b.chain, batch, new)) {
      case (#ok place) #ok {
        place with
        tx;
        spent = spentArr;
        fee;
        sigops;
        vsize;
        parents = new.parents;
        cost = costOf(tx, spentArr);
        conflicts = new.conflicts;
        prevouts;
        waits;
      };
      case (#err e) #rejected e;
    };
  };

  // A transaction that isn't in the store, as the checks against the
  // mempool's others need it (`Ok`, `Entry`).
  type Newcomer = { txid : Blob; size : Nat; weight : Nat; fee : Nat; vsize : Nat; prevouts : [Blob]; parents : [Blob]; conflicts : [Blob]; waits : Bool };

  // Its place among the mempool's transactions and the batch so far (`Ok`'s
  // fields), or why it has none: Core's cluster limits, its conflict
  // group's cap, its family and the global cap.
  type Place = { ancestors : [Blob]; below : [Blob]; doomed : [Blob]; evicts : [Blob]; room : [Blob]; surplus : [Blob]; package : (Nat, Nat) };

  func placeOf(self : State, chain : Chain.State, sofar : Batch, n : Newcomer) : Result.Result<Place, Text> {
    let (ancestors, below) = switch (limits(self, sofar, n.txid, n.parents)) {
      case (#ok l) l;
      case (#err e) return #err e;
    };
    // What can't be mined with a parent back after an undo goes before it's
    // in (`insert`): the rest is checked without it. `limits`, whose walk
    // finds it, counts it still.
    let doomed = if (below.size() == 0) [] else switch (familyCheck(self, sofar, n.txid, n.prevouts, ancestors, below)) {
      case (#ok d) d;
      case (#err e) return #err e;
    };
    let batch = if (doomed.size() == 0) sofar else without(self, sofar, n.txid, doomed);
    let stay = if (doomed.size() == 0) below else below.filter(func(t : Blob) : Bool = not batch.leaving.containsKey(Blob.compare, t));
    // Its ancestors all count, as those of nearly every newcomer do: none
    // of them conflicts with another. One that the block in progress applied
    // is in the journal only: the long way then.
    let counted = below.size() == 0 and (self.journaled.size() == 0 or not ancestors.any(func(a : Blob) : Bool = self.journaled.containsKey(a))) and n.parents.all(func(p : Blob) : Bool = countsIn(self, batch, p));
    let down = if (counted and n.conflicts.size() == 0) switch (joinCheck(self, batch, n)) {
      case (#ok k) k;
      case (#err e) return #err e;
    } else switch (clusterCheck(self, batch, n, ancestors, stay)) {
      case (?e) return #err e;
      case null FAMILY_LIMIT + 1; // not known
    };
    // Its package (step 2e), by which its conflict group ranks it.
    let package = packageOf(self, batch, n, ancestors);
    let (pkgFee, pkgVsize) = package;
    let evicts = switch (conflictCheck(self, chain, batch, n.txid, n.prevouts, n.conflicts, pkgFee, pkgVsize)) {
      case (#ok e) e;
      case (#err e) return #err e;
    };
    if counted {
      if (n.conflicts.any(func(c : Blob) : Bool = isIn(ancestors, c))) return #err SPENDS_CONFLICTING;
    } else if (below.size() == 0) switch (familyCheck(self, batch, n.txid, n.prevouts, ancestors, below)) {
      case (#ok _) {};
      case (#err e) return #err e;
    };
    // An evicted version takes its descendants: one of them would be an
    // ancestor (the store's ancestors are closed upward).
    if (evicts.any(func(e : Blob) : Bool = isIn(ancestors, e))) return #err EVICTS_ANCESTOR;
    let surplus = if (down <= FAMILY_LIMIT) [] else switch (surplusOf(self, chain, batch, n, pkgFee, pkgVsize, ancestors, stay)) {
      case (?r) r;
      case null return #err FAMILY_FULL;
    };
    // The global cap, last: it plans what the batch evicts. The child of one
    // that waits for it makes the room for both, by the rank of the two.
    let freed = batch.freed;
    let room = if (n.waits) [] else switch (roomCheck(self, chain, batch, n, pkgFee, pkgVsize, ancestors, stay)) {
      case (#ok r) r;
      case (#err e) return #err e;
    };
    if (doomed.size() > 0) sofar.freed += batch.freed - freed;
    #ok { ancestors; below; doomed; evicts; room; surplus; package };
  };

  // `batch` without `doomed`, which goes for `txid`, and its descendants, for
  // `txid`'s own checks: who counts and who wins a group is asked again. What
  // the global cap evicts (`victims`) is the batch's still.
  func without(self : State, batch : Batch, txid : Blob, doomed : [Blob]) : Batch {
    let b : Batch = {
      batch with
      var bytes = batch.bytes;
      var freed = batch.freed;
      own = Map.empty<Blob, Bool>();
      var touched = true;
      counts = HashIndex.empty<Bool>(self.txs.seed);
      clusters = HashIndex.empty<Cluster>(self.txs.seed);
      var walked = 0;
      leaving = batch.leaving.clone();
      var found = batch.found;
    };
    markLeaving(self, b, txid, doomed);
    b;
  };

  // `doomed` goes for `txid`, with its descendants.
  func markLeaving(self : State, batch : Batch, txid : Blob, doomed : [Blob]) {
    for (t in doomed.values()) for (l in [t].concat(linkedDescendants(self, ?batch, t, GROUP_WALK)).values()) {
      if (not batch.leaving.containsKey(Blob.compare, l)) {
        batch.leaving.add(Blob.compare, l, txid);
        batch.freed += bytesLeft(self, batch, l);
      };
    };
  };

  // A transaction's checks that read no coin: not in the mempool, the
  // batch or a block; Core's CheckTransaction and IsStandardTx; final.
  // #pass with its inputs' outpoints, built once: the duplicate check's,
  // and the keys of the batch's and the store's spends; and whether it has
  // a dust output.
  func checkFront(self : State, b : Base, batch : Batch, tx : BitcoinTx.Tx, txid : Blob) : { #pass : ([Blob], Bool); #fail : Outcome } {
    if (self.txs.containsKey(txid)) return #fail(#known);
    if (batch.passed.containsKey(Blob.compare, txid)) return #fail(#rejected "duplicate in the batch");
    if (b.chain.txIndexOf(txid) != null) return #fail(#rejected "txn-already-known: in a block");
    let prevouts = Policy.outpoints(tx);
    switch (Policy.checkTxWith(tx, prevouts)) { case (?e) return #fail(#rejected e); case null {} };
    let dust = switch (Policy.standardTx(tx)) { case (#ok d) d; case (#err e) return #fail(#rejected e) };
    if (not Policy.final(tx, b.next, b.mtp)) return #fail(#rejected "non-final");
    #pass(prevouts, dust);
  };

  // ------------------------------------------------------------------
  // The global cap (step 2e): eviction, lowest package fee rates first.
  // ------------------------------------------------------------------

  public let MEMPOOL_FULL = "mempool full";
  public let ROOM_TAKES_ANCESTOR = "mempool full: the room an earlier transaction of the batch needs evicts one of its ancestors";
  public let TRIMMED_IN_BATCH = "mempool full: evicted for a later transaction of the batch that ranks above it";

  // A package: fee and vsize, with `ancestors` that are in the store or
  // the batch (not the journal's: an ancestor the block in progress
  // applied is confirmed).
  func packageWith(self : State, batch : Batch, ancestors : [Blob], fee : Nat, vsize : Nat) : (Nat, Nat) {
    var f = fee;
    var v = vsize;
    for (a in ancestors.values()) switch (self.txs.get(a)) {
      case (?e) { f += e.fee; v += e.vsize };
      case null switch (batch.passed.get(Blob.compare, a)) {
        case (?ok) { f += ok.fee; v += ok.vsize };
        case null {};
      };
    };
    (f, v);
  };

  // A newcomer's package: with one parent, that one's with it, which the
  // store or the batch has (unless a parent of the batch back after an undo
  // may have changed it); else its ancestors are summed.
  func packageOf(self : State, batch : Batch, n : Newcomer, ancestors : [Blob]) : (Nat, Nat) {
    if (n.parents.size() == 1 and batch.inherited.size() == 0) switch (batch.passed.get(Blob.compare, n.parents[0])) {
      case (?ok) return (ok.package.0 + n.fee, ok.package.1 + n.vsize);
      case null switch (self.txs.get(n.parents[0])) {
        case (?e) return (e.view.fee + n.fee, e.view.vsize + n.vsize);
        case null {};
      };
    };
    packageWith(self, batch, ancestors, n.fee, n.vsize);
  };

  // A package's rate, the ranking's (times RATE_SCALE).
  public func rateKey(fee : Nat, vsize : Nat) : Nat = if (vsize == 0) 0 else fee * RATE_SCALE / vsize;

  // A ranking rate in sat/kvB, as the reads answer it.
  public func perKvb(rate : Nat) : Nat = rate * 1000 / RATE_SCALE;

  // The ranking's order (`Key`): uncounted first, then by rate, then the
  // last admitted first.
  public func compareKey(a : Key, b : Key) : Order.Order {
    if (a.0 != b.0) return Nat.compare(a.0, b.0);
    if (a.1 != b.1) return Nat.compare(a.1, b.1);
    Nat.compare(b.2, a.2);
  };

  // Where a transaction that isn't in the store yet would rank, as
  // `settle` ranks it once it's in: counted if it and each of its
  // ancestors wins its conflict group (`counted`, by package), with the
  // batch so far (`countsIn`).
  func newcomerKey(self : State, batch : Batch, n : Newcomer, fee : Nat, vsize : Nat) : Key {
    let seq = batchSeq(self, batch, n.txid);
    var c = n.parents.all(func(p : Blob) : Bool = countsIn(self, batch, p));
    if (c and n.conflicts.size() > 0) {
      let me : Member = { txid = n.txid; fee; vsize; seq; prevouts = n.prevouts; held = false };
      let group = switch (groupWithBatch(self, batch, n.txid, n.prevouts, GROUP_WALK)) { case (?g) g; case null [] };
      c := counted(group.concat([me]).sort(rankOrder)).containsKey(Blob.compare, n.txid);
    };
    (if c 1 else 0, rateKey(fee, vsize), seq);
  };

  // The admission number a transaction not in the store yet will get: a
  // version back from the kept ones keeps its own; else `seq` and on,
  // by its place in the batch (the one being checked is next).
  func batchSeq(self : State, batch : Batch, txid : Blob) : Nat = switch (self.gone.get(txid)) {
    case (?g) g.entry.seq;
    case null self.seq + (switch (batch.order.get(Blob.compare, txid)) { case (?n) n; case null batch.passed.size() });
  };

  // `groupOf` with the batch's transactions that passed, each member as
  // `settle` will rank it once they're in (`passedMember`, `storedMember`):
  // two of the batch never share an outpoint (CONFLICT_IN_BATCH), but a
  // version in the store can link them. Without what goes by then
  // (`leaving`). Members, null past `limit`.
  func groupWithBatch(self : State, batch : Batch, txid : Blob, prevouts : [Blob], limit : Nat) : ?[Member] {
    let seen = Map.empty<Blob, ()>();
    let scanned = Map.empty<Blob, ()>();
    let out = List.empty<Member>();
    let queue = List.fromArray<Blob>(prevouts);
    var i = 0;
    while (i < queue.size()) {
      let k = queue.at(i);
      i += 1;
      if (not scanned.containsKey(Blob.compare, k)) {
        scanned.add(Blob.compare, k, ());
        for ((s, _) in spendersAt(self, k).values()) {
          if (s != txid and not seen.containsKey(Blob.compare, s) and not batch.leaving.containsKey(Blob.compare, s)) switch (self.txs.get(s)) {
            case (?e) {
              seen.add(Blob.compare, s, ());
              out.add(storedMember(self, batch, e));
              if (out.size() > limit) return null;
              for (p in e.prevouts.values()) queue.add(p);
            };
            case null {};
          };
        };
        switch (batch.spends.get(Blob.compare, k)) {
          case (?s) if (s != txid and not seen.containsKey(Blob.compare, s) and not batch.leaving.containsKey(Blob.compare, s)) switch (batch.passed.get(Blob.compare, s)) {
            case (?ok) {
              seen.add(Blob.compare, s, ());
              out.add(passedMember(self, batch, s, ok));
              if (out.size() > limit) return null;
              for (p in ok.prevouts.values()) queue.add(p);
            };
            case null {};
          };
          case _ {};
        };
      };
    };
    ?out.toArray();
  };

  // A transaction of the batch as `settle` will rank it once it's in: by
  // its package, with the ancestors the batch's parents back after an
  // undo gave it since it passed (`ancestorsOf`).
  func passedMember(self : State, batch : Batch, t : Blob, ok : Ok) : Member {
    let ancestors = switch (ancestorsOf(self, batch, t)) { case (?a) a; case null ok.ancestors };
    let (f, v) = packageWith(self, batch, ancestors, ok.fee, ok.vsize);
    { txid = t; fee = f; vsize = v; seq = batchSeq(self, batch, t); prevouts = ok.prevouts; held = false };
  };

  // One of the store's as `settle` will rank it once the batch is in:
  // its stored package, or, where a parent of the batch back after an
  // undo is its ancestor now (`inherited`), its package with it.
  func storedMember(self : State, batch : Batch, e : Entry) : Member {
    if (listed(batch.inherited, e.txid).size() == 0) return memberNow(e);
    let ?ancestors = ancestorsOf(self, batch, e.txid) else return memberNow(e);
    let (f, v) = packageWith(self, batch, ancestors, e.fee, e.vsize);
    { memberNow(e) with fee = f; vsize = v };
  };

  // Where one of the store's will rank once the batch is in (`place`).
  func keyWith(self : State, batch : Batch, e : Entry) : Key {
    let m = storedMember(self, batch, e);
    (if (countsIn(self, batch, e.txid)) 1 else 0, rateKey(m.fee, m.vsize), e.seq);
  };

  // Whether `settle` will have `t`, the store's or the batch's, win its
  // conflict group (`own`) once the batch so far is in: ranked with the
  // batch's (`groupWithBatch`), each member by its package then. The
  // store's own, while the batch hasn't touched a group or a package of
  // the store's; one without conflicts (the journal's too) wins.
  func batchOwn(self : State, batch : Batch, t : Blob) : Bool {
    let prevouts = switch (self.txs.get(t)) {
      case (?e) if (not batch.touched) return e.view.own else e.prevouts;
      case null switch (batch.passed.get(Blob.compare, t)) {
        case (?ok) if (ok.conflicts.size() == 0) return true else ok.prevouts;
        case null return true;
      };
    };
    switch (batch.own.get(Blob.compare, t)) { case (?o) return o; case null {} };
    let me = switch (self.txs.get(t), batch.passed.get(Blob.compare, t)) {
      case (?e, _) storedMember(self, batch, e);
      case (null, ?ok) passedMember(self, batch, t, ok);
      case (null, null) return true;
    };
    let o = switch (groupWithBatch(self, batch, t, prevouts, GROUP_WALK)) {
      case (?g) g.size() == 0 or counted(g.concat([me]).sort(rankOrder)).containsKey(Blob.compare, t);
      case null true;
    };
    batch.own.add(Blob.compare, t, o);
    o;
  };

  // Whether the ranking will count `t`, the store's or the batch's, once
  // the batch so far is in: it's still there (`leaving`), and it and each
  // of its ancestors wins its group.
  // The store's own answer, while the batch hasn't touched a group or a
  // package of the store's.
  func countsIn(self : State, batch : Batch, t : Blob) : Bool {
    if (not batch.touched) switch (self.txs.get(t)) { case (?e) return e.view.counted; case null {} };
    switch (batch.counts.get(t)) { case (?k) return k; case null {} };
    let k = not batch.leaving.containsKey(Blob.compare, t) and batchOwn(self, batch, t) and parentsWith(self, batch, t).all(func(p : Blob) : Bool = countsIn(self, batch, p));
    batch.counts.add(t, k);
    k;
  };

  // Room under the global cap for `n`, whose package is (`fee`, `vsize`):
  // none needed if it fits with the batch so far; else what `roomFor` evicts, which the batch then counts as
  // freed; else MEMPOOL_FULL. Its ancestors and the descendants it has
  // already (a parent back after an undo) aren't evicted for it.
  func roomCheck(self : State, chain : Chain.State, batch : Batch, n : Newcomer, fee : Nat, vsize : Nat, ancestors : [Blob], below : [Blob]) : Result.Result<[Blob], Text> {
    if (ancestors.any(func(a : Blob) : Bool = batch.victims.containsKey(Blob.compare, a))) return #err ROOM_TAKES_ANCESTOR;
    let used = self.bytes + self.journalBytes + batch.bytes + n.size;
    if (used <= self.cap + batch.freed) return #ok([]);
    let key = newcomerKey(self, batch, n, fee, vsize);
    switch (roomFor(self, chain, ?batch, batch.victims, used - self.cap - batch.freed : Nat, key, ancestors.concat(below))) {
      case (?(roots, freed, covered)) {
        for (t in covered.values()) batch.victims.add(Blob.compare, t, ());
        batch.freed += freed;
        #ok roots;
      };
      case null #err MEMPOOL_FULL;
    };
  };

  // The store's transactions to evict for `needed` bytes, from the
  // lowest key: each with its descendants, if all of them rank below
  // `key` and none is in `protect` or `taken` (already evicted for the
  // batch). The roots, the bytes freed, and every transaction they take.
  // Null if those below `key` (of the ROOM_WALK lowest; the batch's
  // admissions so far, which the filter didn't see, not counted) don't free
  // enough. So a parent with a child that pays for it (CPFP) goes only as
  // low as the child ranks. Uncounted versions rank lowest: they go first.
  // They rank below `key` as the store has them now, and with the batch in
  // (`keyWith`): what goes is below either way, so that a child that finds
  // room in the look at it (`admit`) has it once its parent is in. What
  // ranks lower only then, as what waits for a parent back after an undo
  // may, isn't taken: a pair can be refused that would have found room.
  // The parent may move that below what the look found, too: for such a
  // child (`Batch.found`) the walk goes on past ROOM_WALK until it's there.
  // Kept: one a block whose txids are complete holds, which keeps its
  // inputs until the block is applied (CONFLICT_IN_BLOCK); and one with a
  // descendant in the journal (an undo puts it back) or in the batch (it
  // isn't ranked yet), so that the filter plans what admission does; what
  // goes for the batch anyway (`Batch.leaving`), counted as freed; and,
  // in admission, the batch's transactions admitted so far, with what
  // they descend from, which the filter's plan can't evict either.
  func roomFor(self : State, chain : Chain.State, batch : ?Batch, taken : Map.Map<Blob, ()>, needed : Nat, key : Key, protect : [Blob]) : ?([Blob], Nat, [Blob]) {
    let admitted = switch batch { case (?bt) bt.admitted; case null Map.empty<Blob, ()>() };
    let leaving = switch batch { case (?bt) bt.leaving; case null Map.empty<Blob, Blob>() };
    let found = switch batch { case (?bt) bt.found; case null false };
    let roots = List.empty<Blob>();
    let covered = Map.empty<Blob, ()>();
    var freed = 0;
    var looked = 0;
    label scan for ((k, (t, _, _)) in self.ranking.entries()) {
      if (compareKey(k, key) != #less or (looked >= self.roomWalk and not found)) break scan;
      if (admitted.containsKey(Blob.compare, t) or leaving.containsKey(Blob.compare, t)) continue scan;
      looked += 1;
      if (covered.containsKey(Blob.compare, t) or taken.containsKey(Blob.compare, t) or isIn(protect, t)) continue scan;
      let sub = [t].concat(linkedDescendants(self, batch, t, GROUP_WALK));
      var bytes = 0;
      for (d in sub.values()) switch (self.txs.get(d)) {
        case (?de) {
          if (isIn(protect, d) or taken.containsKey(Blob.compare, d) or admitted.containsKey(Blob.compare, d) or chain.indexedTxLocation(d) != null) continue scan;
          switch (de.view.key) {
            case (?dk) if (compareKey(dk, key) != #less) continue scan;
            case null {};
          };
          if (not covered.containsKey(Blob.compare, d)) bytes += de.raw.size();
        };
        case null continue scan;
      };
      // Nor with the batch in, by which it may count, or rank higher.
      switch batch {
        case (?bt) if (bt.touched and sub.any(func(d : Blob) : Bool = switch (self.txs.get(d)) { case (?de) compareKey(keyWith(self, bt, de), key) != #less; case null true })) continue scan;
        case _ {};
      };
      roots.add(t);
      for (d in sub.values()) covered.add(Blob.compare, d, ());
      freed += bytes;
      if (freed >= needed) return ?(roots.toArray(), freed, covered.keys().toArray());
    };
    null;
  };

  // Over the cap after an undo put back what a block's spends took: the
  // lowest ranked go, each with its descendants.
  func trimToCap(self : State, chain : Chain.State) {
    let used = self.bytes + self.journalBytes;
    if (used <= self.cap) return;
    switch (roomFor(self, chain, null, Map.empty(), used - self.cap : Nat, (2, 0, 0), [])) {
      case (?(roots, _, _)) for (r in roots.values()) if (self.txs.containsKey(r)) ignore evict(self, r, null, true);
      case null {};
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
  public let EVICTED_IN_BATCH = "txn-mempool-conflict: the cap of its conflict group or of its family evicted it for a later transaction of the batch";

  // An outpoint key's txid and output index (`Policy.outpoint`: the txid,
  // then the index in 4 bytes, little-endian).
  func splitOutpoint(key : Blob) : (Blob, Nat32) {
    if (key.size() != 36) Runtime.trap("not an outpoint key");
    let txid = Array.tabulate<Nat8>(32, func i = key[i]).toBlob();
    var vout : Nat32 = 0;
    var i = 4;
    while (i > 0) {
      i -= 1;
      vout := (vout << 8) | key[32 + i].toNat().toNat32();
    };
    (txid, vout);
  };

  // The spenders of each spent output of `txid`, in outpoint key order,
  // each looked up as the walk comes to it: a walk that stops at a limit
  // reads no more of a transaction with many. Nothing may change the
  // mempool while it runs.
  func spentOf(self : State, txid : Blob) : Iter.Iter<[(Blob, Nat)]> = switch (self.spentOuts.get(txid)) {
    case (?s) s.values().map(func(v : Nat32) : [(Blob, Nat)] = spendersAt(self, Policy.outpoint(txid, v)));
    case null Iter.empty();
  };

  // The spenders of outpoint `key`: the store's and the journal's.
  func spendersAt(self : State, key : Blob) : [(Blob, Nat)] = switch (self.spentBy.get(key)) {
    case (?l) l;
    case null [];
  };

  // `key`'s output into (it has no spender yet) or out of (it has none
  // left) its transaction's spent outputs (OutputSet.mo).
  func markSpent(self : State, key : Blob, spent : Bool) {
    let (txid, vout) = splitOutpoint(key);
    let ?s = self.spentOuts.get(txid) else {
      if (spent) self.spentOuts.add(txid, OutputSet.singleton(vout));
      return;
    };
    if (spent) s.add(vout) else {
      s.delete(vout);
      if (s.isEmpty()) self.spentOuts.remove(txid);
    };
  };

  // The store's spenders of outpoint `key` (not the journal's).
  func liveSpenders(self : State, key : Blob) : [Blob] {
    let l = spendersAt(self, key);
    if (l.size() == 0) return [];
    let out = List.empty<Blob>();
    for ((s, _) in l.values()) if (self.txs.containsKey(s)) out.add(s);
    out.toArray();
  };

  // Whether `e` conflicts with another transaction in the store.
  func hasConflict(self : State, e : Entry) : Bool = e.prevouts.any(
    func(k : Blob) : Bool = liveSpenders(self, k).any(func(s : Blob) : Bool = s != e.txid)
  );

  // The conflict group of a transaction spending `prevouts` (`txid`, which
  // isn't in it): the store's transactions linked to it by shared
  // outpoints, directly or through each other. Null past `limit`.
  func groupOf(self : State, txid : Blob, prevouts : [Blob], limit : Nat) : ?[Entry] = groupWithout(self, Map.empty(), txid, prevouts, limit);

  // `groupOf`, with the keys of `leaving` out of the store.
  func groupWithout(self : State, leaving : Map.Map<Blob, Blob>, txid : Blob, prevouts : [Blob], limit : Nat) : ?[Entry] {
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
          if (s != txid and not seen.containsKey(Blob.compare, s) and not leaving.containsKey(Blob.compare, s)) switch (self.txs.get(s)) {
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
  // complete holds it), its package's fee and vsize (step 2e; 2d ranked by
  // its own), its admission's number.
  type Member = { txid : Blob; fee : Nat; vsize : Nat; seq : Nat; prevouts : [Blob]; held : Bool };

  func memberOf(chain : Chain.State, e : Entry) : Member = {
    memberNow(e) with held = chain.indexedTxLocation(e.txid) != null
  };

  // A version as the stored ranking (`settle`) has it: the txid index
  // isn't read there; the view leaves out what a block holds when it's
  // read (`heldOf`).
  func memberNow(e : Entry) : Member = {
    txid = e.txid;
    fee = e.view.fee;
    vsize = e.view.vsize;
    seq = e.seq;
    prevouts = e.prevouts;
    held = false;
  };

  // The ranking: what a block holds first, then the higher package fee
  // rate, then the first seen.
  func rankOrder(a : Member, b : Member) : Order.Order {
    if (a.held != b.held) return if (a.held) #less else #greater;
    let l = a.fee * b.vsize;
    let r = b.fee * a.vsize;
    if (l != r) return if (l > r) #less else #greater;
    Nat.compare(a.seq, b.seq);
  };

  // The versions the ranking counts, in rank order: the first, then the
  // next that conflicts with none taken, and so on ("What counts in the
  // ranking"; 2d's rate was each one's own, 2e's is its package's).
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
  // its ancestor (`EVICTS_ANCESTOR`, checked with the limits). The group is
  // the store's, without what goes for the batch so far (`leaving`), by the
  // packages with the batch in (`storedMember`); not the batch's own, which
  // may evict what links them to it.
  func conflictCheck(self : State, chain : Chain.State, batch : Batch, txid : Blob, prevouts : [Blob], conflicts : [Blob], fee : Nat, vsize : Nat) : Result.Result<[Blob], Text> {
    if (conflicts.size() == 0) return #ok([]);
    for (c in conflicts.values()) if (chain.txIndexOf(c) != null) return #err CONFLICT_IN_BLOCK;
    let ?group = groupWithout(self, batch.leaving, txid, prevouts, GROUP_WALK) else return #err GROUP_TOO_LARGE;
    pastLimit(chain, group.map<Entry, Member>(func e = storedMember(self, batch, e)), { txid; fee; vsize; seq = seqFor(self, txid); prevouts; held = false });
  };

  // Which of `group` rank past GROUP_LIMIT once `me` is in it too, the last
  // at the end, or GROUP_FULL if `me` does.
  func pastLimit(chain : Chain.State, group : [Member], me : Member) : Result.Result<[Blob], Text> {
    if (group.size() + 1 <= GROUP_LIMIT) return #ok([]);
    let ranked = group.map<Member, Member>(func m = { m with held = chain.indexedTxLocation(m.txid) != null }).concat([me]).sort(rankOrder);
    var ahead = 0;
    while (ahead < ranked.size() and ranked[ahead].txid != me.txid) ahead += 1;
    if (ahead >= GROUP_LIMIT) return #err GROUP_FULL;
    #ok(ranked.sliceToArray(GROUP_LIMIT, ranked.size()).map<Member, Blob>(func m = m.txid));
  };

  // The admission number of `txid`: a kept version that comes again keeps
  // its own, so that it stays in its first-seen place (`byTime`).
  func seqFor(self : State, txid : Blob) : Nat = switch (self.gone.get(txid)) {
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

  // Core's reason for a transaction over its cluster limits.
  public let CLUSTER_COUNT = "too-large-cluster: over 64 transactions linked in the mempool";
  public let CLUSTER_SIZE = "too-large-cluster: over 101,000 virtual bytes linked in the mempool";
  // Ours: no version that loses could make room.
  public let FAMILY_FULL = "txn-mempool-conflict: an ancestor has 100 descendants, with the versions that lose";

  // The ancestors of `txid`, spending outputs of `parents`, and its
  // descendants already in the mempool or the batch (a parent back after
  // an undo has its children again), or the reason they're too many. Each
  // counts once, whether it's reached through the mempool, the journal
  // (`linked`) or the batch's earlier transactions (`kids`, `credit`).
  func limits(self : State, batch : Batch, txid : Blob, parents : [Blob]) : Result.Result<([Blob], [Blob]), Text> {
    var ancestors : [Blob] = [];
    if (parents.size() == 1) {
      let ?up = ancestorsOf(self, batch, parents[0]) else return #err CLUSTER_COUNT;
      ancestors := parents.concat(up);
      if (ancestors.size() + 1 > MAX_ANCESTORS) return #err CLUSTER_COUNT;
    } else if (parents.size() > 1) {
      let all = List.empty<Blob>();
      let seen = HashIndex.empty<()>(self.txs.seed);
      for (p in parents.values()) {
        let ?up = ancestorsOf(self, batch, p) else return #err CLUSTER_COUNT;
        if (seen.insert(p, ())) all.add(p);
        for (a in up.values()) if (seen.insert(a, ())) all.add(a);
        if (all.size() + 1 > MAX_ANCESTORS) return #err CLUSTER_COUNT;
      };
      ancestors := all.toArray();
    };
    let below = linkedDescendants(self, ?batch, txid, FAMILY_LIMIT);
    if (below.size() > FAMILY_LIMIT) return #err FAMILY_FULL;
    // Its descendants gain it and its ancestors: each one's count, itself
    // included, stays within the limit.
    for (c in below.values()) {
      let ?up = ancestorsOf(self, batch, c) else return #err CLUSTER_COUNT;
      let all = union(up, [txid].concat(ancestors));
      if (all.size() + 1 > MAX_ANCESTORS) return #err CLUSTER_COUNT;
    };
    #ok((ancestors, below));
  };

  // The parents of `t`, the store's or the batch's, that are in the store
  // or the batch, and its children there, as often as they spend it. Not
  // the journal's: what the block in progress applied is confirmed, and
  // what it dropped is out.
  func parentsWith(self : State, batch : Batch, t : Blob) : [Blob] = switch (batch.passed.get(Blob.compare, t)) {
    case (?ok) ok.parents;
    case null switch (self.txs.get(t)) {
      case (?e) e.prevTxids.filter(func(p : Blob) : Bool = self.txs.containsKey(p) or batch.passed.containsKey(Blob.compare, p));
      case null [];
    };
  };

  // Whether `t` has a parent the limits count, in the batch or not
  // (`linked`): then one of its ancestors is above it.
  func hasParent(self : State, batch : Batch, t : Blob) : Bool = switch (batch.passed.get(Blob.compare, t)) {
    case (?ok) ok.parents.size() > 0;
    case null switch (linked(self, t)) {
      case (?e) e.prevTxids.any(func(p : Blob) : Bool = isLinked(self, p) or batch.passed.containsKey(Blob.compare, p));
      case null false;
    };
  };

  func childrenWith(self : State, batch : Batch, t : Blob) : [Blob] = childrenOf(self, t).concat(listed(batch.kids, t));

  // A transaction's weight as Core's cluster limit counts it, with the
  // sigops (GetSigOpsAdjustedWeight), from its weight and its virtual size
  // (`Policy.sigopVsize`, which rounds up: at most 3 over).
  func limitWeight(weight : Nat, vsize : Nat) : Nat = if ((weight + 3) / 4 == vsize) weight else 4 * vsize;

  func weightIn(self : State, batch : Batch, t : Blob) : Nat = switch (self.txs.get(t)) {
    case (?e) limitWeight(e.weight, e.vsize);
    case null switch (batch.passed.get(Blob.compare, t)) {
      case (?ok) limitWeight(ok.tx.weight, ok.vsize);
      case null 0;
    };
  };

  // The cluster of `t`, which the ranking counts, walked once (a walk stops
  // past CLUSTER_LIMIT: nothing joins such a cluster).
  func clusterAt(self : State, batch : Batch, t : Blob) : Cluster {
    switch (batch.clusters.get(t)) {
      case (?c) return whole(c);
      case null {};
    };
    let members = List.empty<Blob>();
    let seen = HashIndex.empty<()>(self.txs.seed);
    var weight = 0;
    func reach(x : Blob) = if (not seen.containsKey(x) and countsIn(self, batch, x)) {
      seen.add(x, ());
      members.add(x);
      weight += weightIn(self, batch, x);
    };
    reach(t);
    var i = 0;
    while (i < members.size() and members.size() <= CLUSTER_LIMIT) {
      let x = members.at(i);
      for (p in parentsWith(self, batch, x).values()) reach(p);
      for (c in childrenWith(self, batch, x).values()) reach(c);
      i += 1;
    };
    let size = members.size();
    let down = if (size > CLUSTER_LIMIT) FAMILY_LIMIT + 1 else linkedBelow(self, ?batch, members.toArray(), FAMILY_LIMIT).size();
    let c : Cluster = { id = batch.walked; var size; var weight; var down; var into = null };
    batch.walked += 1;
    for (x in members.values()) batch.clusters.add(x, c);
    c;
  };

  func whole(c : Cluster) : Cluster = switch (c.into) { case (?d) whole(d); case null c };

  // The clusters of `parents`, which the ranking counts, each once.
  func clustersOf(self : State, batch : Batch, parents : [Blob]) : [Cluster] {
    if (parents.size() == 1) return [clusterAt(self, batch, parents[0])];
    let out = List.empty<Cluster>();
    for (p in parents.values()) {
      let c = clusterAt(self, batch, p);
      if (not out.any(func(x : Cluster) : Bool = x.id == c.id)) out.add(c);
    };
    out.toArray();
  };

  // Core's cluster limits for `n` that replaces nothing, every ancestor
  // counted, no descendant there: it joins its parents' clusters. The most
  // descendants one of its ancestors then has (FAMILY_LIMIT + 1 or more: not
  // known), or the reason the cluster is too large.
  func joinCheck(self : State, batch : Batch, n : Newcomer) : Result.Result<Nat, Text> {
    var size = 1;
    var weight = limitWeight(n.weight, n.vsize);
    var down = 1;
    for (c in clustersOf(self, batch, n.parents).values()) {
      size += c.size;
      weight += c.weight;
      down += c.down;
    };
    if (size > CLUSTER_LIMIT) return #err CLUSTER_COUNT;
    if (weight > CLUSTER_WEIGHT) return #err CLUSTER_SIZE;
    #ok down;
  };

  // `txid` passed the filter, or was admitted: its parents' clusters are one
  // with it. After one that replaces, that has descendants there, or that
  // the ranking doesn't count, they're walked again.
  func accepted(self : State, batch : Batch, txid : Blob, ok : Ok) {
    let joins = ok.conflicts.size() == 0 and ok.below.size() == 0 and ok.parents.all(func(p : Blob) : Bool = batch.clusters.containsKey(p) and countsIn(self, batch, p));
    if (not joins) {
      batch.clusters.clear();
      batch.counts.clear();
      return;
    };
    if (ok.parents.size() == 0) return;
    let cs = clustersOf(self, batch, ok.parents);
    let c = cs[0];
    c.size += 1;
    c.weight += limitWeight(ok.tx.weight, ok.vsize);
    c.down += 1;
    for (i in Nat.range(1, cs.size())) {
      c.size += cs[i].size;
      c.weight += cs[i].weight;
      c.down += cs[i].down;
      cs[i].into := ?c;
    };
    batch.clusters.add(txid, c);
  };

  // Core's cluster limits: the cluster `n` would be in, with itself, or the
  // reason it's too large. The mempool holds what Core's would not, every
  // version of a conflict. So the cluster is counted as Core's mempool
  // would have it with `n` in: its ancestors, and of the transactions
  // linked to them, to its descendants or to each other, those the ranking
  // counts (`countsIn`), without what it replaces, or an ancestor of it
  // does, and their descendants. A fee bump so takes the place of the
  // version it replaces, whatever its rank.
  func clusterCheck(self : State, batch : Batch, n : Newcomer, ancestors : [Blob], below : [Blob]) : ?Text {
    if (ancestors.size() == 0 and below.size() == 0) return null;
    // What `n` and its ancestors replace: a version that doesn't count has
    // no descendant that does.
    let out = HashIndex.empty<()>(self.txs.seed);
    func leave(t : Blob) {
      if (out.containsKey(t) or not countsIn(self, batch, t)) return;
      out.add(t, ());
      for (d in linkedDescendants(self, ?batch, t, FAMILY_LIMIT).values()) out.add(d, ());
    };
    for (c in n.conflicts.values()) leave(c);
    for (a in ancestors.values()) if (not batchOwn(self, batch, a)) {
      for (k in keysOf(self, batch, a).values()) {
        for (s in liveSpenders(self, k).values()) if (s != a) leave(s);
        switch (batch.spends.get(Blob.compare, k)) { case (?s) if (s != a) leave(s); case null {} };
      };
    };
    // The walk: `n`'s ancestors, whether they count or not, and its
    // descendants; from each, up and down.
    let seen = HashIndex.empty<()>(self.txs.seed);
    let queue = List.empty<Blob>();
    var weight = limitWeight(n.weight, n.vsize);
    func take(t : Blob) {
      seen.add(t, ());
      queue.add(t);
      weight += weightIn(self, batch, t);
    };
    func reach(t : Blob) = if (not seen.containsKey(t) and not out.containsKey(t) and countsIn(self, batch, t)) take(t);
    for (a in ancestors.values()) if (self.txs.containsKey(a) or batch.passed.containsKey(Blob.compare, a)) take(a);
    for (d in below.values()) if (self.txs.containsKey(d) or batch.passed.containsKey(Blob.compare, d)) reach(d);
    var i = 0;
    while (i < queue.size()) {
      if (queue.size() + 1 > CLUSTER_LIMIT) return ?CLUSTER_COUNT;
      if (weight > CLUSTER_WEIGHT) return ?CLUSTER_SIZE;
      let t = queue.at(i);
      for (p in parentsWith(self, batch, t).values()) reach(p);
      for (c in childrenWith(self, batch, t).values()) reach(c);
      i += 1;
    };
    null;
  };

  // What goes so that no ancestor of `n` has more than FAMILY_LIMIT
  // descendants in the store, every version counted: of the versions that
  // lose with `n` in (those it replaces too), the lowest package rates
  // first, each with its descendants. Null if they don't free enough: none
  // that a block holds, or that `n` descends from or has below it, and, if
  // `n` loses itself, none above it. Nothing, nearly always: one walk from
  // all its ancestors tells. Past that, each of them counts for itself.
  func surplusOf(self : State, chain : Chain.State, batch : Batch, n : Newcomer, fee : Nat, vsize : Nat, ancestors : [Blob], below : [Blob]) : ?[Blob] {
    if (ancestors.size() == 0) return ?[];
    let all = linkedBelow(self, ?batch, ancestors, FAMILY_LIMIT);
    if (all.size() + below.size() + 1 <= FAMILY_LIMIT) return ?[];
    // What the batch adds to a family of 100 comes on top of it: what goes
    // for it is still there.
    let most = 4 * FAMILY_LIMIT;
    let key = newcomerKey(self, batch, n, fee, vsize);
    let wins = key.0 == 1;
    let roots = List.empty<Blob>();
    let gone = HashIndex.empty<()>(self.txs.seed);
    // An ancestor's descendants are those of the topmost one above it too.
    for (top in ancestors.values()) if (not hasParent(self, batch, top)) {
      let under = linkedDescendants(self, ?batch, top, most);
      if (under.size() > most) return null;
      let down = union(under, below);
      func left() : Nat {
        var k = 1;
        for (d in down.values()) if (not gone.containsKey(d)) k += 1;
        k;
      };
      if (left() > FAMILY_LIMIT) {
        let losers = List.empty<(Key, Blob)>();
        for (d in down.values()) switch (self.txs.get(d)) {
          case (?e) if (not batchOwn(self, batch, d) or (wins and isIn(n.conflicts, d))) {
            let k = (0, rateKey(e.view.fee, e.view.vsize), e.seq);
            if (wins or compareKey(k, key) == #less) losers.add((k, d));
          };
          case null {};
        };
        losers.sortInPlace(func(a, b) = compareKey(a.0, b.0));
        label drop for ((_, r) in losers.values()) {
          if (left() <= FAMILY_LIMIT) break drop;
          if (gone.containsKey(r)) continue drop;
          let sub = [r].concat(linkedDescendants(self, null, r, FAMILY_LIMIT));
          if (sub.any(func(d : Blob) : Bool = isIn(ancestors, d) or isIn(below, d) or chain.indexedTxLocation(d) != null)) continue drop;
          roots.add(r);
          for (d in sub.values()) gone.add(d, ());
        };
        if (left() > FAMILY_LIMIT) return null;
      };
    };
    ?roots.toArray();
  };

  // Why the update stopped its filter, or the callback its admission.
  public let OVER_UPDATE = "over the instructions the update can spend on a batch: send a smaller batch";

  // The batch's transactions, each checked against the mempool and the
  // transactions before it that passed, in order. `full` and `stop`: see
  // `checkOne`. A parent that waits for the one right after it to pay for
  // it (`Ok.waits`) passes with that one or not at all.
  public func filter(self : State, b : Base, d : Sha256.Digest, raws : [Blob], full : Bool, stop : () -> Bool) : [Item] {
    let batch = emptyBatch(self.txs.seed);
    let items = List.empty<Item>();
    for (i in raws.keys()) {
      let raw = raws[i];
      let parent = if (i == 0) null else waiting(items.at(i - 1 : Nat));
      let next = func() : ?BitcoinTx.Tx = if (i + 1 >= raws.size()) null else switch (BitcoinTx.parse(raws[i + 1])) {
        case (#ok t) ?t;
        case (#err _) null;
      };
      let item = filterOne(self, b, d, batch, raw, { parent; next }, full, stop);
      switch (parent, item.outcome) {
        case (null, _) {};
        case (_, #ok _) {};
        case (?p, why) {
          let before = items.at(i - 1 : Nat);
          withdraw(self, batch, before.raw, before.txid, p);
          items.put(i - 1 : Nat, { before with outcome = #rejected(if (why == #rejected OVER_UPDATE) OVER_UPDATE else WITHOUT_CHILD) });
        };
      };
      items.add(item);
    };
    items.toArray();
  };

  // What an item that waits for the one after it passed with.
  func waiting(it : Item) : ?Ok = switch (it.outcome) {
    case (#ok ok) if (ok.waits) ?ok else null;
    case _ null;
  };

  // `filter`'s, of one transaction, which joins the batch if it passes.
  func filterOne(self : State, b : Base, d : Sha256.Digest, batch : Batch, raw : Blob, beside : Beside, full : Bool, stop : () -> Bool) : Item {
    if (stop()) return { raw; txid = ""; outcome = #rejected OVER_UPDATE };
    let tx = switch (BitcoinTx.parse(raw)) {
      case (#ok t) t;
      case (#err e) return { raw; txid = ""; outcome = #rejected("TX decode failed: " # e) };
    };
    let txid = BitcoinTx.txid(d, raw, tx);
    let outcome = checkOne(self, b, batch, raw, tx, txid, beside, full, stop);
    switch outcome { case (#ok ok) join(self, batch, raw, txid, ok); case _ {} };
    { raw; txid; outcome };
  };

  // `txid` passed: it's one of the batch, for the batch's later ones.
  func join(self : State, batch : Batch, raw : Blob, txid : Blob, ok : Ok) {
    markLeaving(self, batch, txid, ok.doomed);
    batch.order.add(Blob.compare, txid, batch.passed.size());
    batch.passed.add(Blob.compare, txid, ok);
    for (k in ok.prevouts.values()) batch.spends.add(Blob.compare, k, txid);
    // One that conflicts with a stored version joins its group
    // (`groupWithBatch`), and a parent back after an undo gives
    // its descendants ancestors (`credit`): who wins a group may
    // change, so what's memoized (`batchOwn`) is asked again. One
    // that does neither changes no group and no package.
    if (ok.conflicts.size() > 0 or ok.below.size() > 0) {
      batch.own.clear();
      batch.touched := true;
    };
    accepted(self, batch, txid, ok);
    credit(batch, txid, ok);
    for (p in ok.parents.values()) batch.kids.add(Blob.compare, p, union(listed(batch.kids, p), [txid]));
    batch.bytes += raw.size();
  };

  // What `t`, one of `batch.leaving`, leaves free: not what's counted for the
  // global cap's eviction already (`victims`), nor one of the batch's.
  func bytesLeft(self : State, batch : Batch, t : Blob) : Nat = if (batch.victims.containsKey(Blob.compare, t)) 0 else switch (linked(self, t)) {
    case (?e) e.raw.size();
    case null 0;
  };

  // `txid`, the last that passed, out of the batch again: the child it
  // waited for didn't pass. It planned no eviction (`Ok.waits`); what's
  // memoized is asked again.
  func withdraw(self : State, batch : Batch, raw : Blob, txid : Blob, ok : Ok) {
    batch.order.remove(Blob.compare, txid);
    batch.passed.remove(Blob.compare, txid);
    for (k in ok.prevouts.values()) batch.spends.remove(Blob.compare, k);
    for (p in ok.parents.values()) batch.kids.add(Blob.compare, p, listed(batch.kids, p).filter(func(t : Blob) : Bool = t != txid));
    // What it gave those below it, its ancestors too, which another of the
    // batch may have given them as well.
    if (ok.below.size() > 0) {
      batch.inherited.clear();
      for ((t, o) in batch.passed.entries()) credit(batch, t, o);
    };
    if (ok.doomed.size() > 0) for ((t, by) in batch.leaving.entries().toArray().values()) if (by == txid) {
      batch.leaving.remove(Blob.compare, t);
      batch.freed -= bytesLeft(self, batch, t);
    };
    batch.bytes -= raw.size();
    batch.own.clear();
    batch.counts.clear();
    batch.clusters.clear();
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

  // Step 2f, the re-entry's batch: the longest prefix of `items` before
  // the first the filter stopped at (OVER_UPDATE), whose estimate with
  // `spent` (the filter's) fits BATCH_LIMIT, the first whatever it costs.
  // One that waits for the next (`Ok.waits`) counts as one with it.
  public func affordable(items : [Item], spent : Nat) : [Item] {
    var cost = spent;
    var n = 0;
    label scan while (n < items.size()) {
      switch (items[n].outcome) {
        case (#rejected r) if (r == OVER_UPDATE) break scan;
        case (#ok ok) {
          let paid = n > 0 and waiting(items[n - 1 : Nat]) != null;
          if (n > (if paid 1 else 0) and cost + ok.cost > BATCH_LIMIT) {
            if paid n -= 1;
            break scan;
          };
          cost += ok.cost;
        };
        case (#known) {};
      };
      n += 1;
    };
    Array.tabulate<Item>(n, func i = items[i]);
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
  // message traps, a refusal just the same. A transaction of more than
  // INSPECT_INPUTS inputs that comes alone is sampled instead (`sampled`).
  public func inspect(self : State, b : Base, d : Sha256.Digest, raws : [Blob]) : Bool {
    if (raws.size() == 1 and declaredInputs(raws[0]) > INSPECT_INPUTS) return sampled(self, b, d, raws[0]);
    let items = filter(self, b, d, raws, false, func() = false);
    for (it in items.values()) switch (it.outcome) {
      case (#rejected _) return false;
      case _ {};
    };
    if (sizeError(items, 0) != null) return false;
    let (_, fresh) = batchCost(items);
    fresh > 0;
  };

  // The input count a raw transaction declares, read without parsing it:
  // after the version, or after a segwit marker and flag. 0 if it can't
  // be read (the parse rejects such a transaction).
  func declaredInputs(raw : Blob) : Nat {
    let #ok(n, taken) = BitcoinTx.readCompactSize(raw, 4) else return 0;
    if (n > 0) return n;
    let #ok(m, _) = BitcoinTx.readCompactSize(raw, 4 + taken + 1) else return 0;
    m;
  };

  // `inspect` on a transaction that comes alone with more than
  // INSPECT_INPUTS inputs: the checks that read no coin (`checkFront`), and
  // that its first INSPECT_INPUTS inputs' coins are there (in the set or
  // the mempool, as `coinOf` finds them). The others' coins, and the checks
  // that need every coin (the fee, the inputs' standardness and sigops,
  // conflicts, the family, the cap), are the update's (decided
  // 2026-12-11: `inspect` verifies no signature, so its spam filter isn't
  // tight anyway).
  func sampled(self : State, b : Base, d : Sha256.Digest, raw : Blob) : Bool {
    let #ok tx = BitcoinTx.parse(raw) else return false;
    let txid = BitcoinTx.txid(d, raw, tx);
    let batch = emptyBatch(self.txs.seed);
    switch (checkFront(self, b, batch, tx, txid)) {
      case (#pass _) {};
      case (#fail _) return false;
    };
    for (k in Nat.range(0, Nat.min(INSPECT_INPUTS, tx.inputs.size()))) {
      let input = tx.inputs[k];
      let ?_ = coinOf(self, b, batch, input.prevTxid, input.prevVout, false) else return false;
    };
    true;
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

  // What becomes of an upload's checks (`collect`), by main.mo's switch
  // `set_signature_checks`: `on`, they go to the verifier in `groups`, one
  // call each, and none is taken without one; off, no call, and each
  // check is taken to pass (`trusted`, a verdict per check, in order). The
  // verdicts `admit` takes are `trusted`, then the calls' answers.
  public func verification(checks : [Check.Check], on : Bool) : { groups : [[Check.Check]]; trusted : [Bool] } {
    if on ({ groups = groups(checks); trusted = [] }) else ({ groups = []; trusted = Array.repeat(true, checks.size()) });
  };

  // What may have changed for a transaction that passed the filter while
  // the set stayed the same: another upload admitted it, or versions it
  // conflicts with (its group's cap), or evicted its parents; the txid
  // upload indexed a block that holds it or a version; the cap; the
  // cluster limits.
  func recheck(self : State, b : Base, batch : Batch, raw : Blob, txid : Blob, ok : Ok) : Outcome {
    if (self.txs.containsKey(txid)) return #known;
    if (b.chain.txIndexOf(txid) != null) return #rejected "txn-already-known: in a block";
    for (p in ok.parents.values()) if (not self.txs.containsKey(p) and not batch.passed.containsKey(Blob.compare, p)) return #rejected "bad-txns-inputs-missingorspent";
    let conflicts = List.empty<Blob>();
    for (k in ok.prevouts.values()) for (s in liveSpenders(self, k).values()) if (not isIn(conflicts.toArray(), s)) conflicts.add(s);
    let new = { txid; size = raw.size(); weight = ok.tx.weight; fee = ok.fee; vsize = ok.vsize; prevouts = ok.prevouts; parents = ok.parents; conflicts = conflicts.toArray(); waits = ok.waits };
    switch (placeOf(self, b.chain, batch, new)) {
      case (#ok { ancestors; below; doomed; evicts; room; surplus; package }) #ok { ok with ancestors; below; conflicts = new.conflicts; doomed; evicts; room; surplus; package };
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
  // and so is a child of a rejected one, whose input is then missing. A
  // parent that waits for the one after it to pay for it (`Ok.waits`) is
  // admitted only if that one passes everything too, looked at first with
  // the parent as one of the batch: what the parent's admission changes
  // wouldn't come back. What it takes the place of goes once both are in
  // (`trimWaited`).
  //
  // `before` is the filter's base, `b` the callback's. While the set
  // stayed the same (`version`), its coins did, and so did the mempool's
  // transactions, which only the raw upload removes: only what other
  // uploads admitted since is checked again (`recheck`), on the heap.
  // Otherwise each transaction gets the filter's checks again.
  // The mempool's ancestors looked up once (`memo`, cleared when an insert
  // changes them). `stop()`: the rest are rejected.
  public func admit(self : State, before : Base, b : Base, d : Sha256.Digest, items : [Item], col : Collected, verdicts : [Bool], now : Int, stop : () -> Bool) : [Verdict] {
    let same = before.version == b.version and before.next == b.next;
    let memo = emptyBatch(self.txs.seed);
    // The kept versions past LOST_KEPT go first: one that comes again is
    // a new transaction then.
    expire(self, now);
    settle(self);
    self.trimmedNow.clear();
    var evictedAny = false;
    func rejected(i : Nat, r : Text) : Verdict {
      self.rejected += 1;
      { txid = items[i].txid; outcome = #rejected r };
    };
    // Why transaction `i` fails its checks, if it does.
    func failure(i : Nat) : ?Text {
      switch (col.failed[i]) { case (?w) return ?w; case null {} };
      let ?(from, to) = col.ranges[i] else return ?"no checks collected";
      var k = from;
      while (k < to) {
        if (not verdicts[k]) return ?"mandatory-script-verify-flag-failed (a signature check failed)";
        k += 1;
      };
      null;
    };
    // The one before, just admitted, if it waits for this one; and those
    // that went again without theirs.
    var parent : ?(Blob, Ok) = null;
    let alone = Map.empty<Blob, ()>();
    // Why the next isn't taken, found when the one before it was looked at.
    var refusal : ?Text = null;
    // Checked again, against the mempool as it is now and `batch`.
    func again(i : Nat, batch : Batch, ok : Ok, beside : Beside) : Outcome {
      let it = items[i];
      if (same) recheck(self, b, batch, it.raw, it.txid, ok) else checkOne(self, b, batch, it.raw, ok.tx, it.txid, beside, true, func() = false);
    };
    // Why transaction `i`, the child that is to pay for the one before it,
    // which passes with `p`, wouldn't come in after that one.
    func childFails(i : Nat, p : Ok) : ?Text {
      let #ok ok = items[i].outcome else return ?"bad-txns-inputs-missingorspent";
      let trial = batchAfter(self.txs.seed, memo.admitted);
      join(self, trial, items[i - 1 : Nat].raw, items[i - 1 : Nat].txid, p);
      let c = switch (again(i, trial, ok, { parent = ?p; next = func() = null })) {
        case (#ok c) c;
        case (#rejected r) return ?r;
        case (#known) return ?"bad-txns-inputs-missingorspent";
      };
      if (c.ancestors.any(func(a : Blob) : Bool = isIn(p.evicts, a) or isIn(p.doomed, a) or isIn(p.surplus, a))) return ?CHILD_OF_EVICTED;
      // Its conflict group was the store's. The parent may be of it too, with
      // the versions that one conflicts with.
      if (c.conflicts.size() == 0 or p.conflicts.size() == 0) return null;
      let txid = items[i].txid;
      let ?group = groupWithBatch(self, trial, txid, c.prevouts, GROUP_WALK) else return ?GROUP_TOO_LARGE;
      switch (pastLimit(b.chain, group, { txid; fee = c.package.0; vsize = c.package.1; seq = batchSeq(self, trial, txid); prevouts = c.prevouts; held = false })) {
        case (#ok past) if (past.any(func(t : Blob) : Bool = isIn(c.ancestors, t))) ?EVICTS_ANCESTOR else null;
        case (#err e) ?e;
      };
    };
    func one(i : Nat, before : ?Ok) : Verdict {
      let it = items[i];
      let ok = switch (it.outcome) {
        // Known when the filter ran; gone since, a block mined or
        // dropped it.
        case (#known) return if (self.txs.containsKey(it.txid)) ({ txid = it.txid; outcome = #known }) else rejected(i, if (b.chain.txIndexOf(it.txid) != null) "txn-already-known: in a block" else "bad-txns-inputs-missingorspent");
        case (#rejected r) return rejected(i, r);
        case (#ok ok) ok;
      };
      switch refusal { case (?w) { refusal := null; return rejected(i, w) }; case null {} };
      // Not between a parent and the child that pays for it.
      if (before == null and stop()) return rejected(i, OVER_UPDATE);
      switch (failure i) { case (?w) return rejected(i, w); case null {} };
      if (ok.waits and (i + 1 >= items.size() or failure(i + 1) != null)) return rejected(i, WITHOUT_CHILD);
      let next = func() : ?BitcoinTx.Tx = if (i + 1 >= items.size()) null else switch (items[i + 1].outcome) {
        case (#ok child) ?child.tx;
        case _ null;
      };
      memo.found := switch before { case (?_) true; case null false };
      switch (again(i, memo, ok, { parent = before; next })) {
        case (#known) ({ txid = it.txid; outcome = #known });
        case (#rejected r) rejected(i, r);
        case (#ok now_) {
          if (now_.waits) {
            refusal := childFails(i + 1, now_);
            if (refusal != null) return rejected(i, WITHOUT_CHILD);
          };
          let evicted = insert(self, b.chain, d, it.raw, it.txid, now_, now);
          memo.admitted.add(Blob.compare, it.txid, ());
          // What the global cap evicted for it is out of the store
          // now: the next transaction's room is planned afresh.
          memo.victims.clear();
          memo.freed := 0;
          // A returning parent gives its descendants new ancestors;
          // what a cap evicted leaves the families looked up.
          if (evicted) evictedAny := true;
          if (evicted or now_.below.size() > 0) memo.ups.clear();
          if evicted memo.clusters.clear() else accepted(self, memo, it.txid, now_);
          if (now_.waits) parent := ?(it.txid, now_);
          { txid = it.txid; outcome = #admitted };
        };
      };
    };
    let out = Array.tabulate<Verdict>(
      items.size(),
      func i {
        let before = parent;
        parent := null;
        let v = one(i, do ? { before!.1 });
        switch (before, v.outcome) {
          // Not expected (`childFails`): the parent goes again. It took
          // nothing's place yet, and what descends from it (back after an
          // undo) waits for it, as before.
          case (?(p, _), #rejected _) {
            switch (self.txs.get(p)) {
              case (?e) { dropEntry(self, e); self.evicted += 1 };
              case null {};
            };
            settle(self);
            memo.admitted.remove(Blob.compare, p);
            memo.ups.clear();
            memo.clusters.clear();
            alone.add(Blob.compare, p, ());
            evictedAny := true;
          };
          // Both are in: what the parent takes the place of goes now.
          case (?(p, ok), _) if (trimWaited(self, p, ok)) {
            memo.ups.clear();
            memo.clusters.clear();
            evictedAny := true;
          };
          case _ {};
        };
        // The kept versions go for what's left of the cap then, not between
        // a parent and the child that makes the room for both.
        if (parent == null) expire(self, now);
        v;
      },
    );
    // One a cap evicted for a later one of the batch isn't there, nor one
    // without the child that was to pay for it: not admitted (counted as
    // admitted, then evicted).
    if (not evictedAny) return out;
    out.map<Verdict, Verdict>(func v = switch (v.outcome) {
      case (#admitted or #known) if (self.txs.containsKey(v.txid)) v else ({
        txid = v.txid;
        outcome = #rejected(if (alone.containsKey(Blob.compare, v.txid)) WITHOUT_CHILD else if (self.trimmedNow.containsKey(Blob.compare, v.txid)) TRIMMED_IN_BATCH else EVICTED_IN_BATCH);
      });
      case _ v;
    });
  };

  // Admit `txid`. With conflicts (`ok.conflicts`): the counted versions it
  // conflicts with are what Core would evict, and it replaces them if the
  // ranking counts it in their place; whether Core would have refused it
  // is kept as a label. Then its group keeps the GROUP_LIMIT that rank
  // first, the rest evicted with their descendants. Whether any was
  // evicted. One that waits for its child (`Ok.waits`) leaves that, and its
  // family's cap, to `trimWaited`, once the child is in. Not what can never
  // be mined with it (`Ok.doomed`, of a parent back after an undo): that
  // may outrank it, and the child would be checked as one that doesn't
  // count. The look at the child took it for gone (`Batch.leaving`).
  func insert(self : State, chain : Chain.State, d : Sha256.Digest, raw : Blob, txid : Blob, ok : Ok, now : Int) : Bool {
    let prevouts = ok.prevouts;
    let seq = seqFor(self, txid);
    // What the global cap evicts for it goes first, each with its
    // descendants (`roomFor`: all ranked below it).
    var dropped = false;
    for (r in ok.room.values()) {
      if (self.txs.containsKey(r) and evict(self, r, ?txid, true)) dropped := true;
    };
    // Then its descendants that can never be mined with it, with theirs
    // (`familyCheck`).
    for (t in ok.doomed.values()) {
      if ((self.txs.containsKey(t) or self.journaled.containsKey(t)) and evict(self, t, ?txid, false)) dropped := true;
    };
    settle(self);
    // Ranked by its package (step 2e): it and its ancestors in the store.
    let me : Member = { txid; fee = ok.package.0; vsize = ok.package.1; seq; prevouts; held = false };
    let conflicts = if (dropped) ok.conflicts.filter(func(c : Blob) : Bool = self.txs.containsKey(c)) else ok.conflicts;
    var group : [Member] = [];
    var replaces : [Blob] = [];
    var refuses = false;
    if (conflicts.size() > 0) {
      // A group over GROUP_WALK was rejected (`conflictCheck`).
      let entries = switch (groupOf(self, txid, prevouts, GROUP_WALK)) { case (?g) g; case null [] };
      group := entries.map<Entry, Member>(func e = memberOf(chain, e)).sort(rankOrder);
      let before = counted(group);
      let displaced = List.empty<Entry>();
      for (c in conflicts.values()) if (before.containsKey(Blob.compare, c)) switch (self.txs.get(c)) {
        case (?e) displaced.add(e);
        case null {};
      };
      // Their descendants that count, each once, which Core evicts with
      // them: at most FAMILY_LIMIT of each.
      var belowFees = 0;
      let counts = func(c : Blob) : Bool = switch (self.txs.get(c)) { case (?e) e.view.counted; case null false };
      let below = walkDownAll(self, displaced.toArray().map<Entry, Blob>(func e = e.txid), FAMILY_LIMIT * displaced.size(), counts, func _ = []);
      for (t in below.values()) if (not displaced.any(func(x : Entry) : Bool = x.txid == t)) switch (self.txs.get(t)) { case (?e) belowFees += e.fee; case null {} };
      refuses := coreRefuses(ok.fee, ok.vsize, displaced.toArray().map<Entry, (Nat, Nat)>(func e = (e.fee, e.vsize)), belowFees);
      let after = counted(group.concat([me]).sort(rankOrder));
      if (after.containsKey(Blob.compare, txid)) replaces := displaced.toArray().map<Entry, Blob>(func e = e.txid);
    };
    // A kept version that comes again keeps when it was first seen, its
    // admission's number (`seqFor`), and its history: what it replaced
    // and what replaced it, when it came.
    let (seen, history, kept) = switch (self.gone.get(txid)) {
      case (?g) {
        let by = self.replacedBy.get(txid);
        forget(self, txid);
        switch by { case (?b) self.replacedBy.add(txid, b); case null {} };
        (g.entry.time, g.entry.replaces, g.entry.carried);
      };
      case null (now, [], TxRecords.NO_HISTORY);
    };
    // Step 2f: one an undo displaced takes its record's first-seen time
    // and history back: we saw it before its block was, whatever the
    // store held of it since.
    let (time, carried) = switch (returningOf(self, txid, now)) {
      case (?r) {
        unreturn(self, r);
        self.reentered += 1;
        (r.time, TxRecords.merge(kept, r.history));
      };
      case null (seen, kept);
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
      view = newView(ok);
      scripts = scriptsOf(d, ok.tx.outputs, ok.spent);
      carried;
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
      for (r in replaces.values()) self.replacedBy.add(r, txid);
      self.replacements.add(txid);
      if (self.replacements.size() > 2 * REPLACEMENTS) trim(self.replacements, REPLACEMENTS);
    };
    if (not ok.waits) {
      // The per-group cap: those past GROUP_LIMIT go, with their
      // descendants (not this one: it ranks within it, and none of them is
      // its ancestor, `conflictCheck`).
      if (group.size() + 1 > GROUP_LIMIT and capGroup(self, group.concat([me]).sort(rankOrder), ?txid)) dropped := true;
      // And its family's: the versions that lose and no longer fit.
      if (dropSurplus(self, txid, ok)) dropped := true;
    };
    settle(self);
    dropped;
  };

  func dropSurplus(self : State, txid : Blob, ok : Ok) : Bool {
    var evicted = false;
    for (r in ok.surplus.values()) if (self.txs.containsKey(r) and evict(self, r, ?txid, false)) evicted := true;
    evicted;
  };

  // What goes for `txid`, admitted with `ok`, now that the child it waited
  // for is in too. Of its group, those its check found past the limit, the
  // last first, as many as are over now: the child may have taken some. Not
  // ranked again: in the store, it changes the packages of what descends
  // from it, and the child may descend from one that would go then. Whether
  // any was evicted.
  func trimWaited(self : State, txid : Blob, ok : Ok) : Bool {
    var evicted = false;
    if (ok.evicts.size() > 0) switch (groupOf(self, txid, ok.prevouts, GROUP_WALK)) {
      case (?group) {
        var size = group.size() + 1;
        for (t in ok.evicts.reverse().values()) if (size > GROUP_LIMIT and self.txs.containsKey(t) and evict(self, t, ?txid, false)) {
          evicted := true;
          size -= 1;
        };
      };
      case null {};
    };
    if (dropSurplus(self, txid, ok)) evicted := true;
    settle(self);
    evicted;
  };

  // A group, `ranked`, keeps the GROUP_LIMIT that rank first; the rest
  // still in the store are evicted with their descendants, not `keep`.
  // Whether any was.
  func capGroup(self : State, ranked : [Member], keep : ?Blob) : Bool {
    var evicted = false;
    var i = GROUP_LIMIT;
    while (i < ranked.size()) {
      let t = ranked[i].txid;
      if (?t != keep and self.txs.containsKey(t) and evict(self, t, keep, false)) evicted := true;
      i += 1;
    };
    evicted;
  };

  // `root` evicted for good with its descendants: the store's, and the
  // journal's, which an undo would otherwise put back without their
  // parent. Not if `keep` is among them (`conflictCheck` and `roomFor`
  // rule that out). Counted as evicted (a group's cap, `orphaned`), or
  // with `cap`, as trimmed by the global cap.
  func evict(self : State, root : Blob, keep : ?Blob, cap : Bool) : Bool {
    let below = walkDown(self, root, GROUP_WALK, func c = self.txs.containsKey(c) or self.journaled.containsKey(c), func _ = []);
    switch keep { case (?k) if (isIn(below, k)) return false; case null {} };
    for (t in [root].concat(below).values()) {
      switch (self.txs.get(t)) {
        case (?e) dropEntry(self, e);
        case null switch (self.journaled.get(t)) {
          case (?e) unjournal(self, e);
          case null {};
        };
      };
      if (cap) {
        self.trimmed += 1;
        self.trimmedNow.add(Blob.compare, t, ());
      } else self.evicted += 1;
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
    self.journaled.remove(e.txid);
    self.journalBytes -= Nat.min(e.raw.size(), self.journalBytes);
    for (k in e.prevouts.values()) removeSpender(self, k, e.txid);
    self.replacedBy.remove(e.txid);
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
    self.spentBy.add(key, l.concat([(txid, vin)]));
    if (l.size() == 0) markSpent(self, key, true);
  };

  func removeSpender(self : State, key : Blob, txid : Blob) {
    let l = spendersAt(self, key);
    let rest = l.filter(func((s, _) : (Blob, Nat)) : Bool = s != txid);
    if (rest.size() == l.size()) return;
    if (rest.size() == 0) {
      self.spentBy.remove(key);
      markSpent(self, key, false);
    } else self.spentBy.add(key, rest);
  };

  // `e` out of the store for good, its outpoints released (the group's
  // cap).
  func dropEntry(self : State, e : Entry) {
    for (k in e.prevouts.values()) removeSpender(self, k, e.txid);
    takeOut(self, e);
    self.replacedBy.remove(e.txid);
  };

  // `e` out of the store and its counts, its outpoints left as they are.
  // Its children's packages and its group's ranking change (`settle`).
  func takeOut(self : State, e : Entry) {
    self.txs.remove(e.txid);
    self.bytes -= Nat.min(e.raw.size(), self.bytes);
    self.vsize -= Nat.min(e.vsize, self.vsize);
    self.fees -= Nat.min(e.fee, self.fees);
    unindex(self, e);
    unplace(self, e);
    for (k in e.prevouts.values()) self.regroup.add(Blob.compare, k, ());
    for (c in childrenOf(self, e.txid).values()) self.dirty.add(Blob.compare, c, ());
    for ((h, _) in e.scripts.values()) switch (self.byScript.get(h)) {
      case (? #few ts) {
        let n = ts.size();
        let i = indexIn(ts, e.txid);
        if (i < n) {
          if (n == 1) self.byScript.remove(h) else self.byScript.add(h, #few(Array.tabulate<Blob>(n - 1 : Nat, func j = if (j < i) ts[j] else ts[j + 1])));
        };
      };
      case (? #many m) {
        m.remove(Nat.compare, e.seq);
        if (m.size() <= FEW_BACK) {
          if (m.size() == 0) self.byScript.remove(h) else self.byScript.add(h, #few(m.values().toArray()));
        };
      };
      case null {};
    };
  };

  // `e` into the store. Its place in the ranking, and its descendants' (a
  // parent back after an undo), are `settle`'s.
  func add(self : State, e : Entry) {
    self.txs.add(e.txid, e);
    for (k in e.prevouts.keys()) addSpender(self, e.prevouts[k], e.txid, k);
    self.bytes += e.raw.size();
    self.vsize += e.vsize;
    self.fees += e.fee;
    let rate = rateOf(e.fee, e.vsize);
    self.byTime.add(compareTime, (e.time, e.seq), e.txid);
    self.byRate.add(comparePair, (rate, e.seq), e.txid);
    self.bySize.add(comparePair, (e.vsize, e.seq), e.txid);
    let b = bandOf(rate);
    self.bandCount[b] += 1;
    self.bandVsize[b] += e.vsize;
    unplace(self, e);
    e.view.own := true;
    e.view.fee := e.fee;
    e.view.vsize := e.vsize;
    e.view.counted := false;
    self.dirty.add(Blob.compare, e.txid, ());
    for (k in e.prevouts.values()) self.regroup.add(Blob.compare, k, ());
    for ((h, _) in e.scripts.values()) switch (self.byScript.get(h)) {
      case null self.byScript.add(h, #few([e.txid]));
      case (? #few ts) if (indexIn(ts, e.txid) == ts.size()) {
        let n = ts.size();
        if (n < FEW) self.byScript.add(h, #few(Array.tabulate<Blob>(n + 1, func i = if (i < n) ts[i] else e.txid))) else {
          // Past FEW: into a map, each under its admission's number.
          let m = Map.empty<Nat, Blob>();
          for (t in ts.values()) switch (self.txs.get(t)) {
            case (?x) m.add(Nat.compare, x.seq, t);
            case null {};
          };
          m.add(Nat.compare, e.seq, e.txid);
          self.byScript.add(h, #many m);
        };
      };
      case (? #many m) m.add(Nat.compare, e.seq, e.txid);
    };
  };

  // Where `txid` is in `ts`; `ts.size()` if it isn't.
  func indexIn(ts : [Blob], txid : Blob) : Nat {
    var i = 0;
    while (i < ts.size() and ts[i] != txid) i += 1;
    i;
  };

  // ------------------------------------------------------------------
  // The ranking (step 2e, "The mempool view"), kept as the store changes.
  // ------------------------------------------------------------------

  // `e` out of the ranking.
  func unplace(self : State, e : Entry) {
    switch (e.view.key) {
      case (?k) {
        self.ranking.remove(compareKey, k);
        if (k.0 == 1) tally(self, e, k.1, false);
        e.view.key := null;
      };
      case null {};
    };
  };

  // `e`, in the store, at its key (`View`).
  func place(self : State, e : Entry) {
    let k : Key = (if (e.view.counted) 1 else 0, rateKey(e.view.fee, e.view.vsize), e.seq);
    switch (e.view.key) { case (?old) if (old == k) return; case null {} };
    unplace(self, e);
    self.ranking.add(compareKey, k, (e.txid, e.vsize, e.fee));
    if (k.0 == 1) tally(self, e, k.1, true);
    e.view.key := ?k;
  };

  // A counted transaction in (`add`) or out of the counted totals and the
  // bands of its package's rate.
  func tally(self : State, e : Entry, rate : Nat, add : Bool) {
    let b = bandOf(perKvb(rate));
    if (add) {
      self.countedN += 1;
      self.countedVsize += e.vsize;
      self.countedFees += e.fee;
      self.rankCount[b] += 1;
      self.rankVsize[b] += e.vsize;
    } else {
      self.countedN -= Nat.min(1, self.countedN);
      self.countedVsize -= Nat.min(e.vsize, self.countedVsize);
      self.countedFees -= Nat.min(e.fee, self.countedFees);
      self.rankCount[b] -= Nat.min(1, self.rankCount[b]);
      self.rankVsize[b] -= Nat.min(e.vsize, self.rankVsize[b]);
    };
  };

  // The store's ancestors of `e`, not the journal's (an ancestor the block
  // in progress applied is confirmed), up to GROUP_WALK.
  // Each prevTxid is looked up in the store first: a confirmed input
  // costs one lookup, and only what's found is kept in a set, so the walk
  // is linear in the inputs (some 2,400 at most, a cluster's 101,000
  // virtual bytes). `spent`, asked for each input read: where it
  // says so, the walk stops there (the view's reads, Mempool.viewer;
  // admission never stops).
  func ancestorEntries(self : State, e : Entry, spent : () -> Bool) : [Entry] {
    let found = List.empty<Entry>();
    let seen = Map.empty<Blob, ()>();
    let queue = List.empty<Entry>();
    queue.add(e);
    var i = 0;
    while (i < queue.size() and found.size() < GROUP_WALK) {
      for (p in queue.at(i).prevTxids.values()) if (spent()) return found.toArray() else switch (self.txs.get(p)) {
        case (?pe) if (not seen.containsKey(Blob.compare, p)) {
          seen.add(Blob.compare, p, ());
          found.add(pe);
          queue.add(pe);
        };
        case null {};
      };
      i += 1;
    };
    found.toArray();
  };

  // `t`, in the store, and its descendants there, into `into`, whose txids
  // `known` holds: those it has already, it has with their descendants.
  func subtreeInto(self : State, into : List.List<Entry>, known : HashIndex.HashIndex<()>, t : Blob) {
    var i = into.size();
    func reach(c : Blob) = if (not known.containsKey(c)) switch (self.txs.get(c)) {
      case (?e) { known.add(c, ()); into.add(e) };
      case null {};
    };
    reach(t);
    while (i < into.size()) {
      for (c in childrenOf(self, into.at(i).txid).values()) reach(c);
      i += 1;
    };
  };

  // The parents of `e` in the store, each once.
  func storeParents(self : State, e : Entry) : [Entry] {
    let out = List.empty<Entry>();
    for (p in e.prevTxids.values()) switch (self.txs.get(p)) {
      case (?pe) if (not out.any(func(x : Entry) : Bool = x.txid == p)) out.add(pe);
      case null {};
    };
    out.toArray();
  };

  // The ranking brought up to date after the store changed:
  //   - the transactions whose ancestry changed (`dirty`), with their
  //     descendants, get their packages again;
  //   - the conflict groups of those of them with conflicts, and of the
  //     outpoints whose spenders changed (`regroup`), are ranked again by
  //     package rate (`counted`), which sets each version's `own`; one
  //     whose `own` changed, with its descendants, is brought up to date
  //     too;
  //   - each of them is `counted` if it is `own` and its parents are
  //     `counted`, and takes its key.
  // A package doesn't depend on any group's ranking, only on the store's
  // links, so one pass does.
  func settle(self : State) {
    if (self.dirty.size() == 0 and self.regroup.size() == 0) return;
    let refresh = List.empty<Entry>();
    let known = HashIndex.empty<()>(self.txs.seed);
    for (t in self.dirty.keys()) subtreeInto(self, refresh, known, t);
    self.dirty.clear();
    let ups = HashIndex.empty<[Entry]>(self.txs.seed);
    func parents(e : Entry) : [Entry] = switch (ups.get(e.txid)) {
      case (?a) a;
      case null {
        let a = storeParents(self, e);
        ups.add(e.txid, a);
        a;
      };
    };
    // A package is the one parent's with it, so a chain costs a step a
    // link; with more parents, whose ancestors may be shared, they're
    // walked. One not in `refresh` has its package.
    let packed = HashIndex.empty<()>(self.txs.seed);
    func pack(e : Entry) {
      if (not known.containsKey(e.txid) or not packed.insert(e.txid, ())) return;
      var f = e.fee;
      var v = e.vsize;
      let ps = parents(e);
      if (ps.size() == 1) {
        pack(ps[0]);
        f += ps[0].view.fee;
        v += ps[0].view.vsize;
      } else if (ps.size() > 1) for (a in ancestorEntries(self, e, func() = false).values()) {
        f += a.fee;
        v += a.vsize;
      };
      e.view.fee := f;
      e.view.vsize := v;
    };
    for (e in refresh.values()) pack(e);
    let seeds = List.empty<Blob>();
    for (k in self.regroup.keys()) for (s in liveSpenders(self, k).values()) seeds.add(s);
    self.regroup.clear();
    for (e in refresh.values()) if (not e.view.own or hasConflict(self, e)) seeds.add(e.txid);
    let ranked = HashIndex.empty<()>(self.txs.seed);
    for (s in seeds.values()) if (not ranked.containsKey(s)) switch (self.txs.get(s)) {
      case (?e) {
        let members = if (not hasConflict(self, e)) [e] else switch (groupOf(self, s, e.prevouts, GROUP_WALK)) {
          case (?g) g.concat([e]);
          case null [e];
        };
        let taken = if (members.size() < 2) null else ?counted(members.map<Entry, Member>(memberNow).sort(rankOrder));
        for (m in members.values()) {
          ranked.add(m.txid, ());
          let own = switch taken { case (?tk) tk.containsKey(Blob.compare, m.txid); case null true };
          if (m.view.own != own) {
            m.view.own := own;
            subtreeInto(self, refresh, known, m.txid);
          };
        };
      };
      case null {};
    };
    let placed = HashIndex.empty<()>(self.txs.seed);
    func count(e : Entry) : Bool {
      if (known.containsKey(e.txid) and placed.insert(e.txid, ())) {
        e.view.counted := e.view.own and parents(e).all(count);
        place(self, e);
      };
      e.view.counted;
    };
    for (e in refresh.values()) ignore count(e);
  };

  // The scripts a transaction pays (`outputs`) or spends from (`spent`),
  // each once by its scripthash, with what it does to it: the address
  // index. Not an OP_RETURN output's, nor one over 10,000 bytes, which
  // can never be spent (the set keeps no address record for them).
  func scriptsOf(d : Sha256.Digest, outputs : [BitcoinTx.Output], spent : [BitcoinTx.Output]) : [(Blob, Touch)] {
    let seen = Map.empty<Blob, Touch>();
    func touch(script : Blob, value : Nat, paid : Bool) {
      if (script.size() > 10_000 or (script.size() > 0 and script[0] == 0x6a)) return;
      let t = switch (seen.get(Blob.compare, script)) {
        case (?t) t;
        case null ({ funded = 0; fundedSum = 0; spent = 0; spentSum = 0 });
      };
      seen.add(Blob.compare, script, bump(t, value, paid));
    };
    for (o in outputs.values()) touch(o.script, o.value.toNat(), true);
    for (o in spent.values()) touch(o.script, o.value.toNat(), false);
    let out = List.empty<(Blob, Touch)>();
    for ((s, t) in seen.entries()) {
      d.reset();
      d.writeBlob(s);
      out.add((d.sum(), t));
    };
    out.toArray();
  };

  func bump(t : Touch, value : Nat, paid : Bool) : Touch = if (paid) ({
    t with funded = t.funded + 1;
    fundedSum = t.fundedSum + value;
  }) else ({ t with spent = t.spent + 1; spentSum = t.spentSum + value });

  // `add`'s page indexes and band, `e` taken out of them.
  func unindex(self : State, e : Entry) {
    let rate = rateOf(e.fee, e.vsize);
    self.byTime.remove(compareTime, (e.time, e.seq));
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

  func compareTime(a : (Int, Nat), b : (Int, Nat)) : Order.Order = switch (Int.compare(a.0, b.0)) {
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
  // descendants; and so does one that an undone block had confirmed,
  // whether or not it's in the mempool (step 2d.2, `strike`).
  //
  // Step 2f: each transaction applied gets its record (`recordTx`). The
  // records of the block in progress, undone, are dropped; a block applied
  // whole, undone, copies its records back (`displaced`). Where a returning
  // transaction may have been settled without coming back, its children go
  // (`orphaned`): at the end of an undo and of a block applied whole, and
  // in the re-entry (`reentryBatch`, `reentryTried`).
  //
  // The ranking (`settle`): a spend only takes transactions out, and
  // leaves its marks; nothing reads the views till the block's end
  // (`#finish`) or the step's (`#rest`), where `settle` runs once for
  // every spend since. A chain the block confirms link by link is so
  // ranked again once, not once a link. The step's end is where its
  // message ends, so the reads between two steps of a block see the
  // views of what's left, as after every spend. `#tx` reads no view, nor
  // does a spend (a transaction taken out leaves the ranking at the key
  // it has there, `unplace`); an undo settles in `restore`.
  public func applied(self : State, chain : Chain.State, raw : RawBlocks.State, a : BlockEngine.Apply, now : Int) {
    switch a {
      case (#spend(f, txid, vout)) spent(self, chain, raw, f, txid, vout);
      case (#rest) settle(self);
      case (#tx t) recordTx(self, chain, raw, t, now);
      case (#unspend u) unspent(self, chain, raw, u);
      case (#undone u) switch (u.inProgress) {
        case (?first) {
          TxRecords.truncate(self.records, first);
          // What its records took from the returning ones, back.
          for ((r, untried) in self.consumed.values()) if (not self.returning.containsKey(Blob.compare, r.txid)) {
            self.returning.add(Blob.compare, r.txid, r);
            if untried self.untried.add(compareUntried, untriedKey(r), ());
          };
          self.consumed.clear();
          orphaned(self, chain);
        };
        case null {
          displaced(self, chain, raw, u.hash, u.height, u.txCount, now);
          orphaned(self, chain);
        };
      };
      case (#finish) {
        settle(self);
        for ((e, fate) in self.journal.values()) {
          if (not self.txs.containsKey(e.txid)) release(self, e);
          switch fate {
            case (#lost l) {
              remember(self, e, #lost l, now);
              if (l.via == null) {
                if (l.relation != ? #fee_bump) keep(self, e, l, now);
                self.struck.remove(Blob.compare, e.txid);
              };
            };
            case (#removed _) {};
          };
        };
        for ((t, l) in self.struck.entries()) {
          if (l.relation != ? #fee_bump) keepUndone(self, t, l, now);
          // Its kept version, if any, is of before the reorg: mined, or
          // lost to another.
          switch (self.gone.get(t)) {
            case (?g) remember(self, g.entry, #lost l, now);
            case null {};
          };
        };
        self.struck.clear();
        for (t in self.remined.values()) forgetUndone(self, t);
        self.remined.clear();
        self.reorged.top := null;
        expireUndone(self, now);
        // An applied transaction that replaced or beat any is kept too,
        // for their history.
        // One that isn't is gone for good, and so is its link to what
        // replaced it.
        for ((e, fate) in self.journal.values()) switch fate {
          case (#removed h) if (not self.txs.containsKey(e.txid)) {
            if (e.replaces.size() > 0 or self.lostTo.containsKey(e.txid)) remember(self, e, #mined h, now) else self.replacedBy.remove(e.txid);
          };
          case (#lost _) {};
        };
        self.journal.clear();
        self.journaled.clear();
        self.journalBytes := 0;
        self.lastF := null;
        self.takenOut.clear();
        // Back for good, their outputs the set's: nothing awaits them.
        for ((r, _) in self.consumed.values()) self.awaited.remove(Blob.compare, r.txid);
        self.consumed.clear();
        expire(self, now);
        expireReturning(self, now);
        orphaned(self, chain);
      };
      case (#undo) {
        restore(self, chain);
        self.lastF := null;
        self.takenOut.clear();
        self.struck.clear();
        self.remined.clear();
        // What came back may be over the cap (step 2e).
        trimToCap(self, chain);
        settle(self);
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
      if (not self.txs.containsKey(e.txid)) {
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
    settle(self);
    for (e in back.values()) if (self.txs.containsKey(e.txid) and hasConflict(self, e)) {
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
    if (vout >= 0x1_0000_0000) return;
    let mine = self.lastF == ?f and self.takenOut.size() > 0;
    if (self.txs.size() == 0 and not mine and self.undoneSpends.size() == 0) return;
    let key = Policy.outpoint(prevTxid, vout.toNat32());
    if (self.undoneSpends.size() > 0) strike(self, chain, raw, f, key);
    // Step 2f: a spender of this input that an earlier input of the same
    // transaction took out (as a lost version's descendant) was beaten by
    // it too, for its record.
    if mine for ((s, _) in spendersAt(self, key).values()) if (self.takenOut.containsKey(Blob.compare, s)) {
      self.beaten.add(s);
      switch (self.journaled.get(s)) {
        case (?e) if (do ? { relation(e.outputs, appliedOutputs(self, chain, raw, f)!) } != ? #fee_bump) self.beatDouble := true;
        case null {};
      };
    };
    let spenders = liveSpenders(self, key);
    if (spenders.size() == 0) return;
    spending(self, chain, f);
    let height = switch (chain.txidAtIndex(f)) { case (?(_, h)) h; case null 0 };
    for (s in spenders.values()) switch (self.txs.get(s)) {
      case (?e) {
        if (s == self.lastTxid) {
          removeAll(self, [e], #removed height);
          self.removed += 1;
        } else {
          let rel = do ? { relation(e.outputs, appliedOutputs(self, chain, raw, f)!) };
          self.beaten.add(s);
          if (rel != ? #fee_bump) self.beatDouble := true;
          let gone = subtree(self, s);
          for (g in gone.values()) {
            removeAll(self, [g], #lost { by = self.lastTxid; height; relation = rel; via = if (g.txid == s) null else ?s });
            self.takenOut.add(Blob.compare, g.txid, ());
          };
          self.dropped += gone.size();
        };
      };
      // Taken out by an earlier spender's subtree.
      case null {};
    };
    // The block's end or the step's settles (`applied`).
    if (self.settleEachInput) settle(self);
  };

  // The transaction at F `f` is the one whose spends come now.
  func spending(self : State, chain : Chain.State, f : Nat) {
    if (self.lastF == ?f) return;
    self.lastF := ?f;
    self.lastTxid := switch (chain.txidAtIndex(f)) { case (?(t, _)) t; case null "" };
    self.lastOutputs := null;
    self.beaten.clear();
    self.beatDouble := false;
    self.takenOut.clear();
  };

  // The outputs of the transaction at F `f`, which the raw upload applies:
  // the mempool's copy, or its bytes in the raw buffer.
  func appliedOutputs(self : State, chain : Chain.State, raw : RawBlocks.State, f : Nat) : ?[BitcoinTx.Output] {
    switch (self.lastOutputs) { case (?o) return ?o; case null {} };
    let outs = switch (self.txs.get(self.lastTxid)) {
      case (?w) ?w.outputs;
      case null switch (self.journaled.get(self.lastTxid)) {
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

  // ------------------------------------------------------------------
  // Step 2d.2: the double-spends of transactions a reorg unconfirmed.
  // ------------------------------------------------------------------

  // An undo puts back an output that transaction `pos` of block `hash`
  // spent (BlockEngine's #unspend). Its records hold them all, so this
  // needs neither the set nor the mempool: once a transaction's last is
  // back (the next is another's), it's noted.
  func unspent(self : State, chain : Chain.State, raw : RawBlocks.State, u : { hash : Blob; height : Nat; pos : Nat; amount : Nat; script : Blob }) {
    let c = switch (self.undoing) {
      case (?c) if (c.hash == u.hash) ?c else null;
      case null null;
    };
    let cur = switch c {
      case (?c) c;
      case null {
        // Its last transaction that spends comes first.
        let n : Undoing = { hash = u.hash; height = u.height; txids = chain.blockTxids(u.hash, 0, u.pos + 1); var pos = u.pos; spent = List.empty() };
        self.undoing := ?n;
        n;
      };
    };
    if (cur.pos != u.pos) {
      noteUndone(self, raw, cur);
      cur.pos := u.pos;
    };
    cur.spent.add({ value = u.amount; script = u.script });
  };

  // The transaction at `c.pos` noted (`Undone`), with the outputs it spent
  // and its inputs' outpoints, from the raw buffer. Not where that lost the
  // block (only after two deep reorgs, spec 2d.2, "Not covered"), nor where
  // an upgrade came amid its inputs.
  func noteUndone(self : State, raw : RawBlocks.State, c : Undoing) {
    let spent = c.spent.toArray().reverse();
    c.spent.clear();
    if (spent.size() == 0 or c.pos >= c.txids.size()) return;
    let txid = c.txids[c.pos];
    let ?bytes = raw.txBytes(c.hash, c.pos) else return;
    let ?io = BlockEngine.parseIO(bytes) else return;
    if (io.inputs.size() != spent.size()) return;
    let prevouts = io.inputs.map(func((t, v) : (Blob, Nat)) : Blob = Policy.outpoint(t, v.toNat32()));
    forgetUndone(self, txid);
    self.undone.add(txid, { hash = c.hash; height = c.height; raw = bytes; prevouts; spent; var time = 0 : Int; var confirmations = 0 });
    for (k in prevouts.values()) self.undoneSpends.add(k, listedIn(self.undoneSpends, k).concat([txid]));
  };

  // An undone transaction's note dropped.
  func forgetUndone(self : State, txid : Blob) {
    let ?u = self.undone.take(txid) else return;
    for (k in u.prevouts.values()) {
      let rest = listedIn(self.undoneSpends, k).filter(func(t : Blob) : Bool = t != txid);
      if (rest.size() == 0) self.undoneSpends.remove(k) else self.undoneSpends.add(k, rest);
    };
  };

  // The notes of the oldest undone block, past LOST_KEPT, dropped: one
  // block's a call, as a block's end has only what its message has left.
  // That bounds the heap, not what counts: a note is matched as long as
  // it's there, so a new branch that takes longer to come still has its
  // first block's double-spends logged.
  func expireUndone(self : State, now : Int) {
    let ?b = self.undoneBlocks.peekFront() else return;
    if (b.at + LOST_KEPT > now) return;
    ignore self.undoneBlocks.popFront();
    // Undone again since: its notes are that undo's.
    for (x in self.undoneBlocks.values()) if (x.hash == b.hash) return;
    for (t in b.txids.values()) switch (self.undone.get(t)) {
      // Nor one that a later undo noted again, of another block.
      case (?u) if (u.hash == b.hash) forgetUndone(self, t);
      case null {};
    };
  };

  // The transaction at F `f`, which the raw upload applies, spends outpoint
  // `key`. One of an undone block that spent it is mined again, or
  // double-spent (or bumped) by it for good while its block stands: kept
  // for the block's end, the first that it lost to. A version beaten, for
  // the record of the one that beat it, as one in the mempool is.
  func strike(self : State, chain : Chain.State, raw : RawBlocks.State, f : Nat, key : Blob) {
    let txids = listedIn(self.undoneSpends, key);
    if (txids.size() == 0) return;
    spending(self, chain, f);
    for (t in txids.values()) if (t == self.lastTxid) {
      if (self.remined.last() != ?t) self.remined.add(t);
    } else if (not self.struck.containsKey(Blob.compare, t)) {
      let rel = do ? {
        let u = self.undone.get(t)!;
        let #ok tx = BitcoinTx.parse(u.raw) else null!;
        relation(tx.outputs, appliedOutputs(self, chain, raw, f)!);
      };
      let height = switch (chain.txidAtIndex(f)) { case (?(_, h)) h; case null 0 };
      self.struck.add(Blob.compare, t, { by = self.lastTxid; height; relation = rel; via = null });
      self.beaten.add(t);
      if (rel != ? #fee_bump) self.beatDouble := true;
    };
  };

  // The block a transaction had when a reorg undid it, and its
  // confirmations then: its note's, or the log's once the note is gone.
  func confirmedBefore(self : State, txid : Blob) : ?Confirmed {
    switch (self.undone.get(txid)) {
      case (?u) if (u.confirmations > 0) return ?{ hash = u.hash; height = u.height; confirmations = u.confirmations };
      case null {};
    };
    self.reorged.txs.get(Blob.compare, txid);
  };

  // ------------------------------------------------------------------
  // Step 2f: the per-transaction records, and the re-entry of what an
  // undo displaced.
  // ------------------------------------------------------------------

  // The versions `recordTx` walks, at most, for a transaction's count of
  // earlier versions (TxRecords.MAX_REPLACED caps it).
  let REPLACED_WALK : Nat = 64;

  // The first-seen time (s) of block `hash`, from its header record: the
  // last one read is kept.
  func blockSeenOf(self : State, chain : Chain.State, hash : Blob) : Nat {
    switch (self.seen) {
      case (?(h, s)) if (h == hash) return s;
      case null {};
    };
    let s = switch (chain.byHashInternal(hash)) {
      case (?b) HeaderValue.firstSeenOf(b.value).toNat();
      case null 0;
    };
    self.seen := ?(hash, s);
    s;
  };

  // A version, wherever the mempool has it: the store, the journal, or
  // kept.
  func anyVersion(self : State, txid : Blob) : ?Entry = switch (self.txs.get(txid)) {
    case (?e) ?e;
    case null switch (self.journaled.get(txid)) {
      case (?e) ?e;
      case null switch (self.gone.get(txid)) {
        case (?g) ?g.entry;
        case null null;
      };
    };
  };

  // The earlier versions of a transaction that pays `outputs` (null if
  // unknown): `roots` (what it replaced, what it beat) and what each of
  // those replaced in turn, as far as the mempool has them, up to
  // REPLACED_WALK; how many (capped), and whether one of them paid other
  // scripts or amounts than a fee bump does (`relation`).
  func replacedOf(self : State, outputs : ?[BitcoinTx.Output], roots : [Blob]) : (Nat, Bool) {
    if (roots.size() == 0) return (0, false);
    let seen = Map.empty<Blob, ()>();
    let queue = List.empty<Blob>();
    for (r in roots.values()) if (not seen.containsKey(Blob.compare, r)) {
      seen.add(Blob.compare, r, ());
      queue.add(r);
    };
    var double = false;
    var i = 0;
    while (i < queue.size() and i < REPLACED_WALK) {
      switch (anyVersion(self, queue.at(i))) {
        case (?v) {
          switch outputs {
            case (?o) if (relation(v.outputs, o) == #double_spend) double := true;
            case null {};
          };
          for (r in v.replaces.values()) if (not seen.containsKey(Blob.compare, r)) {
            seen.add(Blob.compare, r, ());
            queue.add(r);
          };
        };
        case null {};
      };
      i += 1;
    };
    (Nat.min(seen.size(), TxRecords.MAX_REPLACED), double);
  };

  // Whether two blocks hold a transaction with different witnesses, by
  // (hash, pos): by their wtxids while the wtxid upload holds both, else
  // by their bytes in the raw buffer (false when it doesn't hold both).
  func witnessDiffers(raw : RawBlocks.State, a : (Blob, Nat), b : (Blob, Nat)) : Bool {
    switch (raw.wtxidAt(a.0, a.1), raw.wtxidAt(b.0, b.1)) {
      case (?x, ?y) x != y;
      case _ switch (raw.txBytes(a.0, a.1), raw.txBytes(b.0, b.1)) {
        case (?x, ?y) x != y;
        case _ false;
      };
    };
  };

  // Whether block `hash` holds transaction `pos` with another witness than
  // `e`'s: by the block's wtxid while the wtxid upload holds it, else by
  // its bytes in the raw buffer.
  func otherWitness(raw : RawBlocks.State, e : Entry, hash : Blob, pos : Nat) : Bool {
    switch (raw.wtxidAt(hash, pos)) {
      case (?w) w != e.wtxid;
      case null switch (raw.txBytes(hash, pos)) {
        case (?b) b != e.raw;
        case null false;
      };
    };
  };

  // The record of the transaction the raw upload applied (`t`), after its
  // spends. Its first-seen time and history: its mempool entry's, which
  // its spends took out into the journal, and the record an undo brought
  // back (`Returning`); where it has neither, not seen. Its flags: the
  // versions it replaced (its entry's, and theirs) and those it beat in the
  // block, whether any of them was a double-spend; whether the block's
  // witness is another than ours; and its replaceability, from the block's
  // bytes. A coinbase is not seen, without flags. Before the Region's
  // first coinbase, nothing (TxRecords.write).
  func recordTx(self : State, chain : Chain.State, raw : RawBlocks.State, t : { f : Nat; pos : Nat; hash : Blob; height : Nat; rbf : Bool }, now : Int) {
    let records = self.records;
    if (t.pos == 0) return TxRecords.write(records, t.f, 0, t.height, TxRecords.notSeen(false));
    if (records.first == null) return;
    let mine = self.lastF == ?t.f;
    let entry = if (mine) self.journaled.get(self.lastTxid) else null;
    let back : ?Returning = if (self.returning.size() == 0) null else do ? {
      let txid = if mine self.lastTxid else chain.txidAtIndex(t.f)!.0;
      returningOf(self, txid, now)!;
    };
    // Taken from the returning ones while its block is in progress: back
    // if that block is undone (`applied`'s #undone).
    switch back {
      case (?r) {
        self.consumed.add((r, self.untried.containsKey(compareUntried, untriedKey(r))));
        unreturn(self, r);
      };
      case null {};
    };
    let beaten = if mine self.beaten.toArray() else [];
    let beatDouble = mine and self.beatDouble;
    let (time, h) : (?Int, TxRecords.History) = switch entry {
      case (?e) {
        let (n, double) = replacedOf(self, ?e.outputs, e.replaces.concat(beaten));
        let h = TxRecords.merge(e.carried, { replaced = n; double_spend = double or beatDouble; other_witness = otherWitness(raw, e, t.hash, t.pos) });
        // One admitted again after the reorg's header, before the undo
        // brought its record back: the record's time.
        switch back {
          case (?r) (?r.time, TxRecords.merge(h, r.history));
          case null (?e.time, h);
        };
      };
      case null {
        let (n, _) = replacedOf(self, null, beaten);
        let h = { replaced = n; double_spend = beatDouble; other_witness = false };
        switch back {
          // Mined again without coming back into the mempool: another
          // witness than the block it was displaced from.
          case (?r) (?r.time, TxRecords.merge({ h with other_witness = witnessDiffers(raw, (r.hash, r.pos), (t.hash, t.pos)) }, r.history));
          case null (null, h);
        };
      };
    };
    TxRecords.write(
      records,
      t.f,
      t.pos,
      t.height,
      {
        pending = switch time {
          case (?x) TxRecords.pendingOf(blockSeenOf(self, chain, t.hash), x);
          case null #not_seen;
        };
        replaced = h.replaced;
        double_spend = h.double_spend;
        other_witness = h.other_witness;
        rbf = t.rbf;
      },
    );
  };

  // Where the re-entry's queue has `r`: by height and position, so
  // parents come first.
  func untriedKey(r : Returning) : (Nat, Blob) = (r.height * 1_000_000 + r.pos, r.txid);

  func compareUntried(a : (Nat, Blob), b : (Nat, Blob)) : Order.Order = switch (Nat.compare(a.0, b.0)) {
    case (#equal) Blob.compare(a.1, b.1);
    case o o;
  };

  // `r` out of the returning transactions.
  func unreturn(self : State, r : Returning) {
    self.returning.remove(Blob.compare, r.txid);
    self.untried.remove(compareUntried, untriedKey(r));
  };

  // The F of block `hash`'s coinbase, by its body (a block undone has
  // one, demoted or canonical again); else where the Region's records of
  // the newest block, of `txCount` transactions, begin.
  func firstOf(self : State, chain : Chain.State, hash : Blob, txCount : Nat) : ?Nat {
    switch (chain.firstTxOfHash(hash)) {
      case (?f) return ?f;
      case null {};
    };
    let ?s = self.records.first else return null;
    ?(s.f + self.records.count - Nat.min(txCount, self.records.count));
  };

  // Block `hash` at `height`, applied whole, is undone: its transactions
  // but the coinbase return (`Returning`), each with its record's
  // first-seen time and history (one not seen before the block: the
  // block's first-seen time), or the undo's time and none where the Region
  // doesn't cover the block. Its notes (`Undone`) get that time, and the
  // confirmations it had. Those the store's transactions spend from,
  // the coinbase too, are `awaited`. Then the Region is truncated to the
  // block's first F, and emptied when that is at or below F₀
  // (TxRecords.truncate).
  func displaced(self : State, chain : Chain.State, raw : RawBlocks.State, hash : Blob, height : Nat, txCount : Nat, now : Int) {
    let first = firstOf(self, chain, hash, txCount);
    let txids = chain.blockTxids(hash, 0, txCount);
    switch (self.undoing) {
      case (?c) if (c.hash == hash) noteUndone(self, raw, c);
      case null {};
    };
    self.undoing := null;
    let top = switch (self.reorged.top) {
      case (?t) Nat.max(t, height);
      case null { self.reorged.top := ?height; height };
    };
    self.undoneBlocks.pushBack({ hash; at = now; txids });
    if (self.spentOuts.size() > 0) {
      for (t in txids.values()) if (self.spentOuts.containsKey(t)) self.awaited.add(Blob.compare, t, ());
    };
    if (txCount > 1) {
      let blockSeen = blockSeenOf(self, chain, hash);
      for (pos in txids.keys()) if (pos > 0) {
        let txid = txids[pos];
        let (time, history) = switch (do ? { TxRecords.get(self.records, first! + pos)! }) {
          case (?r) (
            switch (TxRecords.timeOf(blockSeen, r.pending)) {
              case (?x) x;
              case null blockSeen * 1_000_000_000;
            },
            TxRecords.historyOf(r),
          );
          case null (now, TxRecords.NO_HISTORY);
        };
        switch (self.returning.get(Blob.compare, txid)) {
          case (?old) unreturn(self, old);
          case null {};
        };
        let r : Returning = { txid; hash; pos; height; time; history; at = now };
        self.returning.add(Blob.compare, txid, r);
        self.untried.add(compareUntried, untriedKey(r), ());
        switch (self.undone.get(txid)) {
          case (?u) if (u.hash == hash) {
            u.time := time;
            u.confirmations := top - height + 1;
          };
          case null {};
        };
      };
    };
    switch first {
      case (?f) TxRecords.truncate(self.records, f);
      case null {};
    };
  };

  // The children of what an undo displaced (`awaited`). While the parent
  // is out, an input of theirs is in neither the set nor the store. Most
  // parents come back, so the undo itself evicts nothing: a child stays
  // while its parent is
  //   - `untried`: the re-entry hasn't come to it, or is held;
  //   - in a block whose txids the chain has: the re-entry rejects it as
  //     known, and its outputs come back with that block.
  // Otherwise the parent is settled without coming back: rejected (the new
  // branch double-spent it before it was tried; a policy; the mempool
  // full; over the cluster limits, as any parent with more than 63
  // children), never tried (its bytes gone from the ring, LOST_KEPT past),
  // or a coinbase. Its children in the store are evicted then with their
  // descendants, as Core does (MaybeUpdateMempoolForReorg), ORPHAN_WALK to
  // a message; the uploader sends again what the node still has, parents
  // first.
  // Not while the journal holds any (a re-entry held, then let go within a
  // block): a child, or a child's descendant, that the block in progress
  // double-spent is lost to it, for the log, and evicting it would take it
  // out of the journal. The block's end runs this again, as does its undo,
  // which first puts the journal's back into the store.
  func orphaned(self : State, chain : Chain.State) {
    self.orphansLeft := false;
    if (self.awaited.size() == 0 or self.journal.size() > 0) return;
    let before = self.evicted;
    let done = List.empty<Blob>();
    label parents for (p in self.awaited.keys()) {
      let untried = switch (self.returning.get(Blob.compare, p)) {
        case (?r) self.untried.containsKey(compareUntried, untriedKey(r));
        case null false;
      };
      if untried continue parents;
      let back = self.txs.containsKey(p);
      if (not back and chain.txIndexOf(p) == null) {
        let children = List.empty<Blob>();
        label gather for (l in spentOf(self, p)) for ((c, _) in l.values()) {
          if (children.size() >= self.orphanWalk) {
            self.orphansLeft := true;
            break gather;
          };
          if (self.txs.containsKey(c)) children.add(c);
        };
        // One may have gone already: it spends two outputs, or descends
        // from another.
        label going for (c in children.values()) if (self.txs.containsKey(c)) {
          if (self.evicted - before >= self.orphanWalk) {
            self.orphansLeft := true;
            break going;
          };
          ignore evict(self, c, null, false);
        };
        if (self.orphansLeft) break parents;
      };
      if (back or not self.spentOuts.containsKey(p)) done.add(p);
    };
    for (p in done.values()) self.awaited.remove(Blob.compare, p);
    if (self.evicted > before) settle(self);
  };

  // Transaction `txid`'s returning entry, unless past LOST_KEPT (the
  // sweep, `expireReturning`, waits for a block's #finish).
  func returningOf(self : State, txid : Blob, now : Int) : ?Returning = do ? {
    let r = self.returning.get(Blob.compare, txid)!;
    if (r.at + LOST_KEPT <= now) null! else r;
  };

  // The returning transactions past LOST_KEPT, dropped.
  func expireReturning(self : State, now : Int) {
    if (self.returning.size() == 0) return;
    let old = List.empty<Returning>();
    for (r in self.returning.values()) if (r.at + LOST_KEPT <= now) old.add(r);
    for (r in old.values()) unreturn(self, r);
  };

  // The re-entry (main.mo): the next returning transactions it hasn't
  // tried, parents first, at most `max` of them and `maxBytes` of bytes
  // (at least one): each txid with its bytes from the raw buffer. One
  // whose bytes the ring dropped isn't tried: it waits for its next record
  // only. Nor is one past LOST_KEPT (`now`). The children of those go
  // (`orphaned`).
  public func reentryBatch(self : State, chain : Chain.State, raw : RawBlocks.State, max : Nat, maxBytes : Nat, now : Int) : [(Blob, Blob)] {
    let out = List.empty<(Blob, Blob)>();
    let dropped = List.empty<(Nat, Blob)>();
    var bytes = 0;
    label pick for ((k, _) in self.untried.entries()) {
      if (out.size() >= max) break pick;
      let ?r = returningOf(self, k.1, now) else {
        dropped.add(k);
        continue pick;
      };
      switch (raw.txBytes(r.hash, r.pos)) {
        case (?b) {
          if (out.size() > 0 and bytes + b.size() > maxBytes) break pick;
          bytes += b.size();
          out.add((r.txid, b));
        };
        case null dropped.add(k);
      };
    };
    for (k in dropped.values()) self.untried.remove(compareUntried, k);
    if (dropped.size() > 0 or self.orphansLeft) orphaned(self, chain);
    out.toArray();
  };

  // The re-entry tried `txids`: admitted, known, or rejected. The children
  // of the rejected go (`orphaned`).
  public func reentryTried(self : State, chain : Chain.State, txids : [Blob]) {
    for (t in txids.values()) switch (self.returning.get(Blob.compare, t)) {
      case (?r) self.untried.remove(compareUntried, untriedKey(r));
      case null {};
    };
    orphaned(self, chain);
  };

  // Whether the re-entry has transactions to try, or children of some that
  // didn't come back to evict still.
  public func reentryPending(self : State) : Bool = self.untried.size() > 0 or self.orphansLeft;

  // `e` kept after its block, for LOST_KEPT: lost, or mined.
  func remember(self : State, e : Entry, fate : { #mined : Nat; #lost : Lost }, now : Int) {
    if (self.gone.containsKey(e.txid)) {
      let by = self.replacedBy.get(e.txid);
      forget(self, e.txid);
      switch by { case (?b) self.replacedBy.add(e.txid, b); case null {} };
    };
    self.gone.add(e.txid, { entry = e; fate; at = now; n = self.goneN });
    self.goneOrder.add(Nat.compare, self.goneN, e.txid);
    self.goneN += 1;
    self.goneBytes += e.raw.size();
    switch fate {
      case (#lost l) self.lostTo.add(l.by, listedIn(self.lostTo, l.by).concat([e.txid]));
      case (#mined _) {};
    };
  };

  // What the log's record `d` of `txid` counts for in its ceiling.
  func loggedBytes(self : State, txid : Blob, d : DoubleSpent) : Nat = recordBytes(d) + (if (self.reorged.txs.containsKey(Blob.compare, txid)) REORGED_BYTES else 0);

  // A record out of the log.
  func unlog(self : State, txid : Blob) {
    let log = self.log;
    let ?d = log.txs.get(Blob.compare, txid) else return;
    log.bytes -= Nat.min(loggedBytes(self, txid, d), log.bytes);
    log.txs.remove(Blob.compare, txid);
    log.order.remove(Nat.compare, d.n);
    self.reorged.txs.remove(Blob.compare, txid);
    self.reorged.order.remove(Nat.compare, d.n);
  };

  // `e`, lost to `l.by`, which double-spent it, into the log.
  func keep(self : State, e : Entry, l : Lost, now : Int) = enlog(
    self,
    e.txid,
    {
      raw = e.raw;
      prevouts = prevoutsOf(e);
      fee = e.fee;
      vsize = e.vsize;
      value = valueOf(e);
      first_seen = e.time;
      core_refuses = e.coreRefuses;
      replaces = e.replaces;
      replaced_by = self.replacedBy.get(e.txid);
      by = l.by;
      height = l.height;
      at = now;
      winner = winnerOf(self, l.by);
      n = 0;
    },
  );

  // Step 2d.2: a transaction of an undone block that isn't in the mempool
  // (the re-entry didn't bring it back), lost to `l.by`, which double-spent
  // it, into the log: from its note, and its history where the mempool
  // keeps it (mined, or lost before).
  func keepUndone(self : State, txid : Blob, l : Lost, now : Int) {
    let ?u = self.undone.get(txid) else return;
    let #ok tx = BitcoinTx.parse(u.raw) else return;
    var value = 0;
    for (o in tx.outputs.values()) value += o.value.toNat();
    var paid = 0;
    for (o in u.spent.values()) paid += o.value;
    let before = do ? { self.gone.get(txid)!.entry };
    enlog(
      self,
      txid,
      {
        raw = u.raw;
        prevouts = u.spent;
        fee = if (paid > value) paid - value else 0;
        vsize = Policy.sigopVsize(tx.weight, Policy.sigopCost(tx, u.spent.map<Types.TxOut, Blob>(func o = o.script)));
        value;
        first_seen = u.time;
        core_refuses = switch before { case (?e) e.coreRefuses; case null false };
        replaces = switch before { case (?e) e.replaces; case null [] };
        replaced_by = self.replacedBy.get(txid);
        by = l.by;
        height = l.height;
        at = now;
        winner = winnerOf(self, l.by);
        n = 0;
      },
    );
  };

  // The winner's figures, where the mempool had it (journaled, removed by
  // this block).
  func winnerOf(self : State, txid : Blob) : ?{ first_seen : Int; fee : Nat; vsize : Nat; value : Nat } = do ? {
    let w = self.journaled.get(txid)!;
    { first_seen = w.time; fee = w.fee; vsize = w.vsize; value = valueOf(w) };
  };

  // `new`, the record of `txid`, into the log, with the confirmations it
  // had if a reorg undid its block (`Reorged`). One the log holds (it came
  // again and lost again) keeps its place (`n`), so that a page's cursor
  // stays where it was. Past the ceiling, the oldest records go, never
  // this one.
  func enlog(self : State, txid : Blob, new : DoubleSpent) {
    let log = self.log;
    let n = switch (log.txs.get(Blob.compare, txid)) {
      case (?old) old.n;
      case null { log.n += 1; log.n - 1 : Nat };
    };
    let confirmed = confirmedBefore(self, txid);
    unlog(self, txid);
    let d : DoubleSpent = { new with n };
    log.txs.add(Blob.compare, txid, d);
    log.order.add(Nat.compare, n, txid);
    switch confirmed {
      case (?c) {
        self.reorged.txs.add(Blob.compare, txid, c);
        self.reorged.order.add(Nat.compare, n, txid);
      };
      case null {};
    };
    log.bytes += loggedBytes(self, txid, d);
    if (log.bytes <= self.logCap) return;
    // The oldest first, skipping this one, till what they hold brings the
    // log within the ceiling.
    var over : Nat = log.bytes - self.logCap;
    let oldest = List.empty<Blob>();
    label pick for ((_, t) in log.order.entries()) {
      if (over == 0) break pick;
      if (t != txid) switch (log.txs.get(Blob.compare, t)) {
        case (?r) {
          oldest.add(t);
          over -= Nat.min(loggedBytes(self, t, r), over);
        };
        case null {};
      };
    };
    for (t in oldest.values()) {
      unlog(self, t);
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
  func kept(self : State, txid : Blob, now : Int) : ?Gone = switch (self.gone.get(txid)) {
    case (?g) if (g.at + LOST_KEPT > now) ?g else null;
    case null null;
  };

  // A kept version dropped.
  func forget(self : State, txid : Blob) {
    let ?g = self.gone.get(txid) else return;
    self.gone.remove(txid);
    self.replacedBy.remove(txid);
    self.goneOrder.remove(Nat.compare, g.n);
    self.goneBytes -= Nat.min(g.entry.raw.size(), self.goneBytes);
    switch (g.fate) {
      case (#lost l) {
        let rest = listedIn(self.lostTo, l.by).filter(func(t : Blob) : Bool = t != txid);
        if (rest.size() == 0) self.lostTo.remove(l.by) else self.lostTo.add(l.by, rest);
      };
      case (#mined _) {};
    };
  };

  // The kept versions past LOST_KEPT dropped, and the oldest while they're
  // over what the cap leaves them.
  func expire(self : State, now : Int) {
    label sweep loop {
      let ?(_, t) = self.goneOrder.minEntry() else break sweep;
      let ?g = self.gone.get(t) else break sweep;
      let room = self.bytes + self.journalBytes + self.goneBytes <= self.cap;
      if (room and g.at + LOST_KEPT > now) break sweep;
      forget(self, t);
      self.expired += 1;
    };
  };

  // Transaction `txid` and its descendants in the mempool.
  func subtree(self : State, txid : Blob) : [Entry] {
    let out = List.empty<Entry>();
    let ?root = self.txs.get(txid) else return [];
    out.add(root);
    var i = 0;
    while (i < out.size()) {
      for (c in childrenOf(self, out.at(i).txid).values()) switch (self.txs.get(c)) {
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
      self.journaled.add(e.txid, e);
      self.journalBytes += e.raw.size();
      takeOut(self, e);
    };
  };

  // ------------------------------------------------------------------
  // Reads.
  // ------------------------------------------------------------------

  public func get(self : State, txid : Blob) : ?Entry = self.txs.get(txid);

  // Transaction `txid` as the raw upload's `#mempool` entry takes it
  // (RawBlocks.Held): its bytes, its wtxid, its weight and its counts of
  // inputs and outputs.
  public func held(self : State, txid : Blob) : ?RawBlocks.Held = switch (self.txs.get(txid)) {
    case (?e) ?{ wtxid = e.wtxid; raw = e.raw; weight = e.weight; inputs = e.prevouts.size(); outputs = e.outputs.size() };
    case null null;
  };

  // The mempool's spender of output `vout` of `txid`, and its input; not
  // a journaled transaction that only reserves it. Of several versions,
  // the first in the ranking (`rankOrder`): one a block holds, then the
  // highest fee rate, then the first seen.
  public func spender(self : State, chain : Chain.State, txid : Blob, vout : Nat) : ?(Blob, Nat) {
    if (vout >= 0x1_0000_0000) return null;
    var best : ?(Member, Nat) = null;
    for ((s, vin) in spendersAt(self, Policy.outpoint(txid, vout.toNat32())).values()) switch (self.txs.get(s)) {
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
  // The mempool view (step 2e): projected blocks and fee advice, a
  // transaction's place, `/mempool`, an address's transactions. Read from
  // the ranking (`settle`), leaving out what a block holds (`heldOf`).
  // ------------------------------------------------------------------

  // What the view leaves out: the store's transactions a block whose
  // txids are complete holds, which stay until the raw upload applies
  // them (`held`), and the versions that conflict with them, or with the
  // one it's applying, with their descendants (`out`). Read from the txids of the blocks between the
  // newest applied and the txid upload's tip while there are at most
  // HELD_BLOCKS; otherwise (the catch-up, a reorg) each transaction the
  // view reads is looked up in the txid index (`lookup`), and its
  // conflicts aren't left out, nor its descendants re-keyed (`kids`):
  // they keep their stored rate, which counts what the blocks hold, so
  // they may be projected later than they will be mined (as the
  // estimates there don't take off what the blocks hold). Only the
  // blocks' txids are read, not their inputs: a version that conflicts
  // with a transaction of theirs the mempool never had stays in the
  // view until the raw upload applies the block. With the held
  // transactions' descendants in the store (`kids`), which the
  // projection starts at the rate of what's left.
  type Held = { lookup : Bool; held : Map.Map<Blob, ()>; out : Map.Map<Blob, ()>; kids : [Blob] };

  func heldOf(self : State, chain : Chain.State, raw : RawBlocks.State, spent : () -> Bool) : Held {
    let held = Map.empty<Blob, ()>();
    let out = Map.empty<Blob, ()>();
    let lookup = { lookup = true; held; out; kids = [] : [Blob] };
    let ?(hash, applied) = raw.newest else return lookup;
    let next = chain.bodiesNextHeight;
    if (next <= applied + 1) return { lookup = false; held; out; kids = [] };
    if (next > applied + 1 + HELD_BLOCKS) return lookup;
    switch (chain.canonicalAt(applied)) {
      case (?b) if (b.hash != hash) return lookup;
      case null return lookup;
    };
    var h = applied + 1;
    while (h < next) {
      let ?b = chain.canonicalAt(h) else return lookup;
      let ?n = chain.txCountOf(b) else return lookup;
      for (t in chain.blockTxidsOf(b, 0, n).values()) {
        if (spent()) return lookup;
        if (self.txs.containsKey(t)) held.add(Blob.compare, t, ());
      };
      h += 1;
    };
    let kids = Map.empty<Blob, ()>();
    // The other versions of `e`, which a block holds. False once stopped.
    func beats(e : Entry) : Bool {
      for (k in e.prevouts.values()) for (s in liveSpenders(self, k).values()) {
        if (spent()) return false;
        if (s != e.txid and not held.containsKey(Blob.compare, s) and not out.containsKey(Blob.compare, s)) {
          out.add(Blob.compare, s, ());
          for (d in descendantsIn(self, s, GROUP_WALK).values()) if (not held.containsKey(Blob.compare, d)) out.add(Blob.compare, d, ());
        };
      };
      true;
    };
    // The transaction the raw upload is applying left the store at its
    // first input; the versions it beats by a later one are still there.
    switch (self.journaled.get(self.lastTxid)) {
      case (?e) if (not beats(e)) return lookup;
      case null {};
    };
    for (t in held.keys()) switch (self.txs.get(t)) {
      case (?e) {
        if (not beats(e)) return lookup;
        for (c in descendantsIn(self, t, GROUP_WALK).values()) if (not held.containsKey(Blob.compare, c)) kids.add(Blob.compare, c, ());
      };
      case null {};
    };
    { lookup = false; held; out; kids = kids.keys().toArray() };
  };

  func isOut(chain : Chain.State, h : Held, t : Blob) : Bool = h.held.containsKey(Blob.compare, t) or h.out.containsKey(Blob.compare, t) or (h.lookup and chain.indexedTxLocation(t) != null);

  // Left out as listed (`held`, `out`), not looked up: what the bands'
  // sums take off (`aheadOf`).
  func isListed(h : Held, t : Blob) : Bool = h.held.containsKey(Blob.compare, t) or h.out.containsKey(Blob.compare, t);

  func isHeld(chain : Chain.State, h : Held, t : Blob) : Bool = h.held.containsKey(Blob.compare, t) or (h.lookup and chain.indexedTxLocation(t) != null);

  // The projected blocks (`project`), and the block each transaction they
  // take is in (1 for the next).
  public type Projection = { blocks : [Esplora.ProjectedBlock]; at : HashIndex.HashIndex<Nat> };

  // A package (`project`): its fee and vsize, how many members, the
  // members (the transaction first), and its roots: the members whose
  // parents in the store are all taken.
  type Package = { fee : Nat; vsize : Nat; size : Nat; members : Members; roots : [Blob] };
  type Members = ?(Entry, Members);

  type Open = {
    var weight : Nat;
    var vsize : Nat;
    var count : Nat;
    var fees : Nat;
    var min : ?Nat;
    var max : Nat;
    var dropped : ?Nat;
    var failures : Nat;
    var misses : Nat;
  };

  func opened() : Open = {
    var weight = 0;
    var vsize = 0;
    var count = 0;
    var fees = 0;
    var min = null;
    var max = 0;
    var dropped = null;
    var failures = 0;
    var misses = 0;
  };

  // The next `n` blocks a miner's template would take ("Projected
  // blocks"), as Bitcoin Core's BlockAssembler fills one: packages in
  // ranking order, each a transaction with its ancestors that no block
  // took yet, by weight (4 times the vsize), up to `self.template`. A
  // package that doesn't fit waits for the next block, and smaller ones
  // after it fill the gap. Once a block took part of a transaction's
  // ancestors, its package is what's left: it moves to its rate now
  // (`modified`, as Core's mapModifiedTx), at once where that may have
  // risen, else once it's next (a key above its package's rate is put
  // right when it's popped, or the transaction parked below its parent
  // till that one is). A block closes after
  // MAX_FAILURES packages in a row didn't fit while it's within 4,000 WU
  // of full (Core's rule), or once nothing is left to try; what waited
  // goes on in the next. Only counted transactions, and not what `held`
  // leaves out. The sigop limit isn't applied.
  func project(self : State, chain : Chain.State, h : Held, n : Nat, spent : () -> Bool) : Projection {
    let at = HashIndex.empty<Nat>(self.txs.seed);
    let blocks = List.empty<Esplora.ProjectedBlock>();
    let modified = Map.empty<Key, Blob>();
    let modKey = HashIndex.empty<Key>(self.txs.seed);
    let deferred = List.empty<(Key, Blob)>();
    let pkgs = HashIndex.empty<Package>(self.txs.seed);
    // Parked (`parentOf`): each with the parent it's below, and each
    // parent with what's parked below it (some since moved).
    let parked = HashIndex.empty<Blob>(self.txs.seed);
    let under = HashIndex.empty<List.List<Blob>>(self.txs.seed);
    let main = self.ranking.reverseEntries().map<(Key, Ranked), (Key, Blob)>(func((k, (t, _, _))) = (k, t));
    var next = main.next();
    var cur = opened();
    func close() {
      blocks.add({
        vsize = cur.vsize;
        count = cur.count;
        fees = cur.fees;
        min_rate = switch (cur.min) { case (?m) perKvb(m); case null 0 };
        max_rate = perKvb(cur.max);
        full = deferred.size() > 0;
        dropped = do ? { perKvb(cur.dropped!) };
      });
      cur := opened();
      // What waited goes on, at its package's rate now: the block may
      // have taken some of its ancestors after it was tried.
      label waited for ((k, t) in deferred.values()) if (spent()) break waited else if (not at.containsKey(t)) switch (self.txs.get(t)) {
        case (?e) {
          let p = remaining(e);
          let r = rateKey(p.fee, p.vsize);
          let k2 = if (r == k.1) k else (1, r, e.seq);
          modified.add(compareKey, k2, t);
          modKey.add(t, k2);
        };
        case null {};
      };
      deferred.clear();
    };
    func taken(t : Blob) : Bool = at.containsKey(t) or isHeld(chain, h, t);
    // Waiting for the next block (`deferred`): in `modKey` at a key that
    // isn't in `modified` (one moved is in both).
    func waiting(t : Blob) : Bool = switch (modKey.get(t)) {
      case (?mk) not modified.containsKey(compareKey, mk);
      case null false;
    };
    func one(e : Entry) : Package = { fee = e.fee; vsize = e.vsize; size = 1; members = ?(e, null); roots = [e.txid] };
    // A package now: the transaction with its ancestors no block took
    // yet. What's taken holds its ancestors, so an ancestor not taken is
    // reached through such ones only. Kept for each transaction it's
    // computed for (`pkgs`): it holds while none of its roots is taken,
    // as a member taken would have one of them as an ancestor. With one
    // parent not taken, it's the parent's and the transaction: a chain's
    // links cost a lookup each, not a walk to what's taken. As
    // `ancestorEntries`, `spent` is asked for each input read.
    func remaining(e : Entry) : Package {
      if (e.view.vsize == e.vsize) return one(e);
      switch (pkgs.get(e.txid)) {
        case (?p) if (p.roots.all(func(r : Blob) : Bool = not at.containsKey(r))) return p;
        case null {};
      };
      // Its parents in the store not taken.
      let up = List.empty<Entry>();
      for (p in e.prevTxids.values()) if (spent()) return one(e) else switch (self.txs.get(p)) {
        case (?pe) if (not up.any(func(x : Entry) : Bool = x.txid == p) and not taken(p)) up.add(pe);
        case null {};
      };
      let p = switch (up.size()) {
        case 0 one(e);
        case 1 {
          let q = remaining(up.at(0));
          { fee = q.fee + e.fee; vsize = q.vsize + e.vsize; size = q.size + 1; members = ?(e, q.members); roots = q.roots };
        };
        case _ walked(e, null).0;
      };
      pkgs.add(e.txid, p);
      p;
    };
    // The package of `e` walked: its ancestors not taken, breadth first,
    // up to GROUP_WALK, each input looked up in the store first (as
    // `ancestorEntries`); and whether `top` is one of the taken it
    // reaches (it's a descendant of `top`).
    func walked(e : Entry, top : ?Blob) : (Package, Bool) {
      let found = List.empty<Entry>();
      let roots = List.empty<Blob>();
      var members : Members = ?(e, null);
      var f = e.fee;
      var v = e.vsize;
      var below = false;
      var x = e;
      var i = 0;
      label walk loop {
        var root = true;
        for (p in x.prevTxids.values()) if (spent()) break walk else switch (self.txs.get(p)) {
          case (?pe) if (taken(p)) {
            if (?p == top) below := true;
          } else {
            root := false;
            if (not found.any(func(y : Entry) : Bool = y.txid == p)) {
              found.add(pe);
              members := ?(pe, members);
              f += pe.fee;
              v += pe.vsize;
            };
          };
          case null {};
        };
        if (root) roots.add(x.txid);
        if (i >= found.size() or found.size() >= GROUP_WALK) break walk;
        x := found.at(i);
        i += 1;
      };
      // Cut at GROUP_WALK: those not walked count as roots.
      while (i < found.size()) {
        roots.add(found.at(i).txid);
        i += 1;
      };
      ({ fee = f; vsize = v; size = found.size() + 1; members; roots = roots.toArray() }, below);
    };
    func rekey(t : Blob, k : Key) {
      switch (modKey.get(t)) {
        case (?old) modified.remove(compareKey, old);
        case null {};
      };
      modified.add(compareKey, k, t);
      modKey.add(t, k);
      parked.remove(t);
      back(t, ?k.1);
    };
    // Parked: popped while its one parent not taken, admitted before it,
    // keys at least its own rate (that parent's own rate, where it's
    // parked too). Its package is that parent's with it, its rate at most
    // the higher of the two: no higher than that parent's key, and below
    // it on a tie. So it can't be next before that parent is taken,
    // waits, or keys lower, and comes back then (`back`), at its rate
    // now. A chain whose links pay less and less so costs each link a
    // park, not a walk to what's taken at each take of one above it.
    func parentOf(e : Entry) : ?Entry {
      var one : ?Entry = null;
      for (p in e.prevTxids.values()) if (spent()) return null else switch (self.txs.get(p)) {
        case (?pe) if (not taken(p)) switch one {
          case null one := ?pe;
          case (?x) if (x.txid != p) return null;
        };
        case null {};
      };
      one;
    };
    // What a child parks below: its key, or its own rate if it's parked;
    // none where it waits for the next block, is left out or isn't
    // counted.
    func bound(p : Entry) : ?Nat {
      if (parked.containsKey(p.txid)) return ?rateKey(p.fee, p.vsize);
      if (isOut(chain, h, p.txid)) return null;
      switch (modKey.get(p.txid)) {
        case (?mk) if (modified.containsKey(compareKey, mk)) ?mk.1 else null;
        case null switch (p.view.key) {
          case (?pk) if (pk.0 == 1) ?pk.1 else null;
          case null null;
        };
      };
    };
    func park(e : Entry, p : Blob) {
      parked.add(e.txid, p);
      switch (under.get(p)) {
        case (?l) l.add(e.txid);
        case null under.add(p, List.singleton<Blob>(e.txid));
      };
      // What's parked below it parks below its own rate now.
      back(e.txid, ?rateKey(e.fee, e.vsize));
    };
    // What's parked below `p`, once `p` keys at `k` (null: it's taken,
    // or waits for the next block): what's above `k` comes back.
    func back(p : Blob, k : ?Nat) {
      let ?l = under.take(p) else return;
      let keep = List.empty<Blob>();
      label kids for (c in l.values()) {
        if (spent()) break kids;
        if (parked.get(c) == ?p and not at.containsKey(c)) switch (self.txs.get(c)) {
          case (?ce) switch k {
            case (?r) if (rateKey(ce.fee, ce.vsize) <= r) keep.add(c) else unpark(ce);
            case _ unpark(ce);
          };
          case null {};
        };
      };
      if (keep.size() > 0) under.add(p, keep);
    };
    func unpark(ce : Entry) {
      parked.remove(ce.txid);
      let q = remaining(ce);
      rekey(ce.txid, (1, rateKey(q.fee, q.vsize), ce.seq));
    };
    // What a block holds is taken already: its counted descendants start
    // at the rate of what's left (not in lookup mode, which can't list
    // what's held). Moved, their stored keys are skipped (`modKey`).
    label kids for (c in h.kids.values()) {
      if (spent()) break kids;
      if (not modKey.containsKey(c) and not isOut(chain, h, c)) switch (self.txs.get(c)) {
        case (?ce) switch (ce.view.key) {
          case (?ck) if (ck.0 == 1) {
            let p = remaining(ce);
            let r = rateKey(p.fee, p.vsize);
            if (r != ck.1) rekey(c, (1, r, ce.seq));
          };
          case null {};
        };
        case null {};
      };
    };
    label fill while (blocks.size() < n) {
      // The ranking's next: counted, not taken, not left out, not moved.
      label skip loop {
        if (spent()) break fill;
        switch next {
          case (?(k, t)) {
            if (k.0 == 0) {
              next := null;
              break skip;
            };
            if (at.containsKey(t) or modKey.containsKey(t) or parked.containsKey(t) or isOut(chain, h, t)) next := main.next() else break skip;
          };
          case null break skip;
        };
      };
      let (k, t) = switch (next, modified.maxEntry()) {
        case (null, null) {
          // Nothing left to try: the block closes, and what waited goes on
          // in the next.
          if (cur.count == 0 and deferred.size() == 0) break fill;
          close();
          continue fill;
        };
        case (?x, null) { next := main.next(); x };
        case (?(nk, nt), ?(mk, mt)) if (compareKey(nk, mk) == #greater) { next := main.next(); (nk, nt) } else {
          modified.remove(compareKey, mk);
          (mk, mt);
        };
        case (null, ?(mk, mt)) {
          modified.remove(compareKey, mk);
          (mk, mt);
        };
      };
      // Popped from `modified`: not there any more, unless it waits again.
      modKey.remove(t);
      if (at.containsKey(t) or isOut(chain, h, t)) continue fill;
      let ?e = self.txs.get(t) else continue fill;
      if (e.view.vsize != e.vsize) switch (parentOf(e)) {
        case (?p) switch (bound(p)) {
          case (?b) if (p.seq < e.seq and rateKey(e.fee, e.vsize) <= b) {
            park(e, p.txid);
            continue fill;
          };
          case _ {};
        };
        case null {};
      };
      let pkg = remaining(e);
      let r = rateKey(pkg.fee, pkg.vsize);
      // Its package changed since it was keyed: in again at its rate now.
      if (r != k.1) {
        rekey(t, (1, r, e.seq));
        continue fill;
      };
      if (cur.weight + 4 * pkg.vsize > self.template) {
        cur.dropped := ?(switch (cur.dropped) { case (?d) Nat.max(d, r); case null r });
        cur.failures += 1;
        cur.misses += 1;
        deferred.add((k, t));
        modKey.add(t, k);
        back(t, null);
        if ((cur.failures > MAX_FAILURES and cur.weight + 4_000 > self.template) or cur.misses >= self.maxMisses) close();
        continue fill;
      };
      var m = pkg.members;
      label take loop switch m {
        case (?(x, rest)) {
          at.add(x.txid, blocks.size() + 1);
          cur.count += 1;
          cur.vsize += x.vsize;
          cur.fees += x.fee;
          m := rest;
        };
        case null break take;
      };
      cur.weight += 4 * pkg.vsize;
      m := pkg.members;
      label parents loop switch m {
        case (?(x, rest)) {
          back(x.txid, null);
          m := rest;
        };
        case null break parents;
      };
      cur.min := ?(switch (cur.min) { case (?m) Nat.min(m, r); case null r });
      cur.max := Nat.max(cur.max, r);
      cur.failures := 0;
      // Their descendants' packages lose them. Those of `t`'s lose all of
      // it, whose rate was the highest: theirs can only fall, so they
      // stay where they are and are put right once popped (a long chain's
      // links, which would otherwise be keyed again at each take). Not
      // quite, as a key is the rate rounded down: one keyed at `t`'s rate
      // may have had a higher rate than `t`'s package (`t` went first, as
      // admitted first), and its rate may rise past that key now; it then
      // goes after others keyed alike that it would have gone before
      // (the spec, "Projected blocks"). The others', below the package's other members only, lose part of it,
      // and theirs may rise: keyed again at what's left now (one waiting
      // for the next block is, when it's tried again). They're walked
      // down from those members, up to GROUP_WALK for each, the walk
      // ending at one below `t` (`walked`) and at what isn't counted (nor
      // is anything below it).
      if (pkg.size > 1) {
        let seen = HashIndex.empty<()>(self.txs.seed);
        let queue = List.empty<Blob>();
        m := pkg.members;
        label members loop switch m {
          case (?(x, rest)) {
            if (x.txid != t) for (c in childrenOf(self, x.txid).values()) queue.add(c);
            m := rest;
          };
          case null break members;
        };
        var i = 0;
        label kin while (i < queue.size() and seen.size() < GROUP_WALK * pkg.size) {
          let c = queue.at(i);
          i += 1;
          if (spent()) break kin;
          if (not seen.containsKey(c) and not at.containsKey(c)) {
            seen.add(c, ());
            switch (self.txs.get(c)) {
              case (?ce) if (ce.view.counted) {
                let (p, below) = walked(ce, ?t);
                if (not below) {
                  pkgs.add(c, p);
                  if (not isOut(chain, h, c) and not waiting(c)) rekey(c, (1, rateKey(p.fee, p.vsize), ce.seq));
                  for (g in childrenOf(self, c).values()) queue.add(g);
                };
              };
              case null {};
            };
          };
        };
      };
    };
    { blocks = blocks.toArray(); at };
  };

  // What the view leaves out (`Held`'s `held` and `out`) that the
  // ranking counts, by key, the lowest first, and from each on, the vsize
  // of it and those above it: what "in front" takes off its sums.
  type Ahead = { keys : [Key]; suffix : [Nat] };

  func aheadOf(self : State, h : Held) : Ahead {
    let l = List.empty<(Key, Nat)>();
    for (m in [h.held, h.out].values()) for (t in m.keys()) switch (self.txs.get(t)) {
      case (?x) switch (x.view.key) {
        case (?xk) if (xk.0 == 1) l.add((xk, x.vsize));
        case null {};
      };
      case null {};
    };
    let sorted = l.toArray().sort(func(a : (Key, Nat), b : (Key, Nat)) : Order.Order = compareKey(a.0, b.0));
    let suffix = Array.repeat<Nat>(0, sorted.size() + 1).toVarArray<Nat>();
    var i = sorted.size();
    while (i > 0) {
      i -= 1;
      suffix[i] := suffix[i + 1] + sorted[i].1;
    };
    { keys = sorted.map<(Key, Nat), Key>(func x = x.0); suffix = Array.tabulate<Nat>(suffix.size(), func i = suffix[i]) };
  };

  // The vsize of what's left out that ranks above `k`.
  func aheadAbove(a : Ahead, k : Key) : Nat {
    var lo = 0;
    var hi = a.keys.size();
    while (lo < hi) {
      let mid = (lo + hi) / 2;
      if (compareKey(a.keys[mid], k) == #greater) hi := mid else lo := mid + 1;
    };
    a.suffix[lo];
  };

  // The vsize of what's counted ahead of `e` in the ranking (null if it
  // isn't counted): the bands above its rate's, and those of its band
  // above it (a walk of `frontWalk` entries at most; past them, null);
  // what a block holds left out (`aheadAbove`). Null too while more than
  // HELD_BLOCKS blocks wait to be applied (`lookup`): the bands' sums
  // can't leave out what those hold, and looking up each transaction
  // ahead costs too much.
  func inFront(self : State, chain : Chain.State, h : Held, a : Ahead, e : Entry, spent : () -> Bool) : ?Nat {
    let ?k = e.view.key else return null;
    if (k.0 == 0 or h.lookup or isOut(chain, h, e.txid)) return null;
    let band = bandOf(perKvb(k.1));
    var sum = 0;
    var b = band + 1;
    while (b < BANDS.size()) {
      sum += self.rankVsize[b];
      b += 1;
    };
    let upper = if (band + 1 < BANDS.size()) ?BANDS[band + 1] else null;
    var walked = 0;
    label scan for ((k2, (_, v, _)) in self.ranking.entriesFrom(compareKey, k)) {
      if (k2 == k) continue scan;
      switch upper { case (?u) if (perKvb(k2.1) >= u) break scan; case null {} };
      if (walked >= self.frontWalk or spent()) return null;
      walked += 1;
      sum += v;
    };
    ?(sum - Nat.min(aheadAbove(a, k), sum));
  };

  // A mempool transaction's place (Esplora.TxView).
  func viewOf(self : State, chain : Chain.State, h : Held, a : Ahead, proj : () -> Projection, txid : Blob, spent : () -> Bool) : ?Esplora.TxView {
    let ?e = self.txs.get(txid) else return null;
    let counted = e.view.counted and not isOut(chain, h, txid);
    ?{
      package_fee = e.view.fee;
      package_vsize = e.view.vsize;
      counted;
      in_front = if (counted) inFront(self, chain, h, a, e, spent) else null;
      projected = if (counted) proj().at.get(txid) else null;
    };
  };

  // `/fee-estimates` (decided 2026-12-10): for each of TARGETS, the
  // package rate (sat/kvB) that gets into that many blocks. The first
  // PROJECTED from the projected blocks: a full block's lowest rate. The
  // others where that many blocks of BLOCK_VSIZE end in the ranking. Past
  // what the mempool holds, MIN_RELAY_FEE; never above a nearer target's.
  // A snapshot, not a forecast: what arrives meanwhile isn't foreseen.
  // The depth is read from the bands' sums (less what a block holds,
  // `aheadAbove`; while more than two blocks wait, what they hold isn't
  // taken off), a band walked only where a target ends in it, and no
  // more than ESTIMATE_WALK entries in all: past them, a target gets its
  // band's lowest rate.
  func estimatesOf(self : State, h : Held, a : Ahead, proj : Projection, spent : () -> Bool) : [Esplora.Estimate] {
    let out = List.empty<Esplora.Estimate>();
    var prev : ?Nat = null;
    // What's counted (and not left out) above the bands not entered yet
    // (those below `b`); in the band walked, above the walk.
    var depth = 0;
    var b = BANDS.size();
    var walk : ?Iter.Iter<(Key, Ranked)> = null;
    var bandStart = 0; // `depth` where the walked band starts
    var walked = 0;
    var last = 0;
    // A band's counted vsize, less what a block holds.
    func inBand(x : Nat) : Nat {
      let above = if (x + 1 < BANDS.size()) aheadAbove(a, floorKey(x + 1)) else 0;
      let held = aheadAbove(a, floorKey(x)) - above : Nat;
      self.rankVsize[x] - Nat.min(held, self.rankVsize[x]);
    };
    // The rate where `want` ends, or null past the mempool's depth.
    func rateAt(want : Nat) : ?Nat {
      if (depth >= want) return ?last;
      loop {
        switch walk {
          case (?it) {
            let ended = switch (it.next()) {
              case (?(k, (t, v, _))) {
                if (spent()) return null;
                if (k.0 == 0 or (b > 0 and perKvb(k.1) < BANDS[b])) true else if (walked >= self.estimateWalk) {
                  // Past the walk: what's left of the band at once, at
                  // its lowest rate.
                  depth := bandStart + inBand(b);
                  walk := null;
                  last := BANDS[b];
                  if (depth >= want) return ?last;
                  false;
                } else {
                  walked += 1;
                  if (not isListed(h, t)) {
                    depth += v;
                    last := perKvb(k.1);
                    if (depth >= want) return ?last;
                  };
                  false;
                };
              };
              case null true;
            };
            if (ended) {
              depth := bandStart + inBand(b);
              walk := null;
            };
          };
          case null {
            if (b == 0) return null;
            b -= 1;
            let v = inBand(b);
            if (depth + v < want) depth += v else {
              bandStart := depth;
              walk := ?self.ranking.reverseEntriesFrom(compareKey, if (b + 1 < BANDS.size()) floorKey(b + 1) else (2, 0, 0));
            };
          };
        };
      };
    };
    for (n in TARGETS.values()) {
      let r = if (n <= PROJECTED) {
        if (n <= proj.blocks.size() and proj.blocks[n - 1].full) proj.blocks[n - 1].min_rate else MIN_RELAY_FEE;
      } else switch (rateAt(n * self.blockVsize)) {
        case (?x) x;
        case null MIN_RELAY_FEE;
      };
      let floored = Nat.max(r, MIN_RELAY_FEE);
      let rate = switch prev { case (?p) Nat.min(floored, p); case null floored };
      out.add({ target = n; rate });
      prev := ?rate;
    };
    out.toArray();
  };

  // The greatest key below band `x` (counted, at a lower rate): what
  // `aheadAbove` and a reverse walk start from. Band 0 takes every rate
  // below band 1's.
  func floorKey(x : Nat) : Key {
    if (x == 0) return (0, 0, 0);
    let lo = (BANDS[x] * RATE_SCALE + 999) / 1000;
    (1, lo - 1 : Nat, 0);
  };

  // `/mempool`: the counted transactions, what a block holds left out,
  // and electrs's fee histogram over them by package rate, the highest
  // first: each bin from the rate where it ends, at least HISTOGRAM_BIN
  // vsize, a rate's transactions in one bin.
  func infoOf(self : State, chain : Chain.State, h : Held, spent : () -> Bool) : Esplora.MempoolInfo {
    var count = 0;
    var vsize = 0;
    var fees = 0;
    let hist = List.empty<(Nat, Nat)>();
    var bin = 0;
    var last = 0;
    label walk for ((k, (t, v, f)) in self.ranking.reverseEntries()) {
      if (k.0 == 0 or spent()) break walk;
      if (isOut(chain, h, t)) continue walk;
      let r = perKvb(k.1);
      if (bin > HISTOGRAM_BIN and last != r) {
        hist.add((last, bin));
        bin := 0;
      };
      last := r;
      bin += v;
      count += 1;
      vsize += v;
      fees += f;
    };
    if (bin > 0) hist.add((last, bin));
    { count; vsize; fees; histogram = hist.toArray() };
  };

  // The view's reads, each computing what it needs once: what a block
  // holds (`heldOf`, with `aheadOf`), the projection and the estimates.
  // `stopped`: a read stopped where the viewer's `stop` said so; what it
  // and every read after it answer is then incomplete, and not to be
  // answered (the typed query's budget).
  public type Viewer = {
    held : () -> Held;
    projection : () -> Projection;
    info : () -> Esplora.MempoolInfo;
    estimates : () -> [Esplora.Estimate];
    view : Blob -> ?Esplora.TxView;
    script : Blob -> Esplora.ScriptMempool;
    scriptOutputs : (Blob, ?Partial) -> ?Esplora.ScriptOutputs;
    stopped : () -> Bool;
  };

  // `stop`: asked every STOP_EVERY steps of a read (State's `stopEvery`);
  // once it says so, the reads stop (`stopped`).
  public func viewer(self : State, chain : Chain.State, raw : RawBlocks.State, stop : () -> Bool) : Viewer {
    var stopped = false;
    var steps = 0;
    func spent() : Bool {
      if (stopped) return true;
      steps += 1;
      if (steps % self.stopEvery == 0 and stop()) stopped := true;
      stopped;
    };
    var h : ?(Held, Ahead) = null;
    var p : ?Projection = null;
    func both() : (Held, Ahead) = switch h {
      case (?x) x;
      case null {
        let x = heldOf(self, chain, raw, spent);
        let y = (x, aheadOf(self, x));
        h := ?y;
        y;
      };
    };
    func held() : Held = both().0;
    func projection() : Projection = switch p {
      case (?x) x;
      case null {
        let x = project(self, chain, held(), PROJECTED, spent);
        p := ?x;
        x;
      };
    };
    var es : ?[Esplora.Estimate] = null;
    func estimates() : [Esplora.Estimate] = switch es {
      case (?x) x;
      case null {
        let x = estimatesOf(self, held(), both().1, projection(), spent);
        es := ?x;
        x;
      };
    };
    {
      held;
      projection;
      info = func() : Esplora.MempoolInfo = infoOf(self, chain, held(), spent);
      estimates;
      view = func(txid : Blob) : ?Esplora.TxView = viewOf(self, chain, held(), both().1, projection, txid, spent);
      script = func(hash : Blob) : Esplora.ScriptMempool = scriptIn(self, chain, held(), hash, spent);
      scriptOutputs = func(hash : Blob, partial : ?Partial) : ?Esplora.ScriptOutputs = outputsIn(self, chain, held, partial, hash, spent);
      stopped = func() : Bool = stopped;
    };
  };

  // A scripthash's counted transactions (what a block holds left out):
  // what they pay it and spend of it, how many, and the newest
  // SCRIPT_TXS, newest first.
  func scriptIn(self : State, chain : Chain.State, h : Held, hash : Blob, spent : () -> Bool) : Esplora.ScriptMempool = switch (self.byScript.get(hash)) {
    case (?s) scriptOf(chain, h, hash, newestOf(self, s, null), spent);
    case null scriptOf(chain, h, hash, Iter.empty<Entry>(), spent);
  };

  // `scriptIn`'s answer from `entries`, newest first.
  func scriptOf(chain : Chain.State, h : Held, hash : Blob, entries : Iter.Iter<Entry>, spent : () -> Bool) : Esplora.ScriptMempool {
    var funded_count = 0;
    var funded_sum = 0;
    var spent_count = 0;
    var spent_sum = 0;
    var tx_count = 0;
    let txids = List.empty<Blob>();
    label walk for (e in entries) {
      if (spent()) break walk;
      if (e.view.counted and not isOut(chain, h, e.txid)) {
        tx_count += 1;
        if (txids.size() < SCRIPT_TXS) txids.add(e.txid);
        for ((sh, x) in e.scripts.values()) if (sh == hash) {
          funded_count += x.funded;
          funded_sum += x.fundedSum;
          spent_count += x.spent;
          spent_sum += x.spentSum;
        };
      };
    };
    { funded_count; funded_sum; spent_count; spent_sum; tx_count; txids = txids.toArray() };
  };

  // The entries of a scripthash's set `s`, newest first (by admission's
  // number, as the map has them); with `upTo`, those admitted at or
  // before it.
  func newestOf(self : State, s : ScriptTxs, upTo : ?Nat) : Iter.Iter<Entry> {
    func entry((_, t) : (Nat, Blob)) : ?Entry = self.txs.get(t);
    switch (s, upTo) {
      case (#many m, null) m.reverseEntries().filterMap(entry);
      case (#many m, ?n) m.reverseEntriesFrom(Nat.compare, n).filterMap(entry);
      case (#few ts, null) newestFirst(ts.filterMap<Blob, Entry>(func t = self.txs.get(t))).values();
      case (#few ts, ?n) newestFirst(ts.filterMap<Blob, Entry>(func t = switch (self.txs.get(t)) { case (?e) if (e.seq <= n) ?e else null; case null null })).values();
    };
  };

  func newestFirst(es : [Entry]) : [Entry] = es.sort(func(a : Entry, b : Entry) : Order.Order = Nat.compare(b.seq, a.seq));

  // The mempool's transaction the raw upload paused in, if any: its entry
  // (the journal's, since its first input), its F, and how many of its
  // outputs the set has.
  type Partial = { entry : Entry; f : Nat; outputs : Nat };

  func partialOf(self : State, chain : Chain.State, set : ?BlockEngine.Engine) : ?Partial = do ? {
    let b = set!.state.block!;
    let c = b.cursor!;
    let f = b.firstTx + b.applied;
    { entry = self.journaled.get(chain.txidAtIndex(f)!.0)!; f; outputs = c.output };
  };

  // What the mempool does to a script's unspent outputs
  // (Esplora.ScriptOutputs), for `/address/:address/utxo`; null if none of
  // its transactions pays it or spends from it. By the counted
  // transactions, as `scriptIn`, and by those a block holds: the set hasn't
  // applied them, so it still has what they spend, and not yet what they
  // pay. In the chain already, they count whatever the ranking says. The
  // one applied in part (`partial`) counts with what's left of it.
  func outputsIn(self : State, chain : Chain.State, held : () -> Held, partial : ?Partial, hash : Blob, spent : () -> Bool) : ?Esplora.ScriptOutputs {
    let s : ScriptTxs = switch (self.byScript.get(hash)) {
      case (?s) s;
      case null {
        let ?p = partial else return null;
        if (not p.entry.scripts.any(func((sh, _) : (Blob, Touch)) : Bool = sh == hash)) return null;
        #few([]);
      };
    };
    ?outputsOf(self, chain, held, partial, hash, s, spent);
  };

  // `outputsIn`'s answer from the set `s`.
  func outputsOf(self : State, chain : Chain.State, held : () -> Held, partial : ?Partial, hash : Blob, s : ScriptTxs, spent : () -> Bool) : Esplora.ScriptOutputs {
    let h = held();
    func isPartial(t : Blob) : Bool = switch partial { case (?p) p.entry.txid == t; case null false };
    func live(e : Entry) : Bool = isHeld(chain, h, e.txid) or (e.view.counted and not h.out.containsKey(Blob.compare, e.txid));
    // A live spender of the output, and its input: one a block holds (the
    // one applied in part too) before a counted one. While more than two
    // blocks wait to be applied (`lookup`), a held version and a counted
    // one can both be live.
    func spender(txid : Blob, vout : Nat) : ?(Blob, Nat) {
      if (spent() or vout >= 0x1_0000_0000) return null;
      var found : ?(Blob, Nat) = null;
      for ((s, vin) in spendersAt(self, Policy.outpoint(txid, vout.toNat32())).values()) {
        let (alive, mined) = switch (self.txs.get(s)) {
          case (?e) (live(e), isHeld(chain, h, s));
          case null (isPartial(s), true);
        };
        if (alive) {
          if mined return ?(s, vin);
          if (found == null) found := ?(s, vin);
        };
      };
      found;
    };
    // The script, once an output that pays it was found by its hash: the
    // others are compared with it.
    var script : ?Blob = null;
    func pays(o : BitcoinTx.Output) : Bool = switch script {
      case (?s) o.script == s;
      case null {
        let found = Sha256.fromBlob(#sha256, o.script) == hash;
        if found script := ?o.script;
        found;
      };
    };
    func unspent(after : ?(Blob, Nat), max : Nat) : ?[Esplora.PoolOutput] {
      // The cursor: its transaction, its vout, and its F if a block holds
      // it.
      let from : ?(Entry, Nat, ?Nat) = switch after {
        case null null;
        case (?(t, vout)) {
          let (e, f) : (Entry, ?Nat) = switch (self.txs.get(t), partial) {
            case (?e, _) (e, if (isHeld(chain, h, t)) do ? { chain.indexedTxLocation(t)!.index } else null);
            case (null, ?p) if (p.entry.txid == t) (p.entry, ?p.f) else return null;
            case (null, null) return null;
          };
          if (vout >= e.outputs.size() or not pays(e.outputs[vout])) return null;
          ?(e, vout, f);
        };
      };
      let out = List.empty<Esplora.PoolOutput>();
      // `e`'s outputs from `first` up, below the cursor's if it's the
      // cursor's.
      func list(e : Entry, first : Nat) {
        if (not e.scripts.any(func((sh, x) : (Blob, Touch)) : Bool = sh == hash and x.funded > 0)) return;
        var v = switch from { case (?(c, vout, _)) if (c.txid == e.txid) vout else e.outputs.size(); case null e.outputs.size() };
        while (v > first and out.size() < max) {
          v -= 1;
          let o = e.outputs[v];
          if (pays(o) and spender(e.txid, v) == null) out.add({ txid = e.txid; vout = v; value = o.value.toNat() });
        };
      };
      // The unconfirmed ones, unless the cursor is past them.
      let pending = switch from {
        case null newestOf(self, s, null);
        case (?(e, _, null)) newestOf(self, s, ?e.seq);
        case (?(_, _, ?_)) Iter.empty<Entry>();
      };
      label entries for (e in pending) {
        if (out.size() >= max or spent()) break entries;
        if (live(e) and not isHeld(chain, h, e.txid)) list(e, 0);
      };
      // Then a block's, by F, as the set will have them; last the one
      // applied in part, whose first outputs the set has.
      if (out.size() < max and (h.lookup or h.held.size() > 0)) {
        let mined = List.empty<(Nat, Entry)>();
        let txids = switch s { case (#few ts) ts.values(); case (#many m) m.values() };
        label entries for (t in txids) if (spent()) break entries else if (isHeld(chain, h, t)) switch (self.txs.get(t), chain.indexedTxLocation(t)) {
          case (?e, ?l) mined.add((l.index, e));
          case _ {};
        };
        let last = switch from { case (?(_, _, f)) f; case null null };
        for ((f, e) in mined.toArray().sort(func(a : (Nat, Entry), b : (Nat, Entry)) : Order.Order = Nat.compare(b.0, a.0)).values()) {
          if (switch last { case (?x) f <= x; case null true }) list(e, 0);
        };
      };
      switch partial {
        case (?p) list(p.entry, p.outputs);
        case null {};
      };
      ?out.toArray();
    };
    { unspent; spender };
  };

  // For tests: the address index against a walk of the store. Each
  // scripthash an entry touches holds exactly the entries that touch it,
  // FEW at most as `#few`, more than FEW_BACK as `#many` (each under its
  // admission's number), and answers as the store's entries that touch it
  // would: `scriptIn` as they do newest first, and `outputsIn`'s unspent
  // outputs, all of them and from each of those on, as they do in a map
  // by their numbers (the index before `#few`). Null if so, else what
  // differs.
  public func checkScripts(self : State, chain : Chain.State, raw : RawBlocks.State) : ?Text {
    let touching = Map.empty<Blob, List.List<Entry>>();
    let numbers = Map.empty<Nat, ()>();
    for (e in self.txs.values()) {
      if (numbers.containsKey(Nat.compare, e.seq)) return ?"two entries with one admission number";
      numbers.add(Nat.compare, e.seq, ());
      for ((sh, _) in e.scripts.values()) switch (touching.get(Blob.compare, sh)) {
        case (?l) l.add(e);
        case null touching.add(Blob.compare, sh, List.singleton<Entry>(e));
      };
    };
    if (self.byScript.size() != touching.size()) return ?("an index of " # self.byScript.size().toText() # " scripthashes, " # touching.size().toText() # " touched");
    for ((sh, s) in self.byScript.entries()) {
      let ?l = touching.get(Blob.compare, sh) else return ?"a scripthash that no entry touches";
      let txids = switch s {
        case (#few ts) {
          if (ts.size() == 0 or ts.size() > FEW) return ?("a #few of " # ts.size().toText());
          ts;
        };
        case (#many m) {
          if (m.size() <= FEW_BACK) return ?("a #many of " # m.size().toText());
          for ((n, t) in m.entries()) switch (self.txs.get(t)) {
            case (?e) if (e.seq != n) return ?"an entry under another admission number";
            case null return ?"a txid not in the store";
          };
          m.values().toArray();
        };
      };
      if (txids.size() != l.size()) return ?(txids.size().toText() # " txids where " # l.size().toText() # " entries touch it");
      for (e in l.values()) if (not txids.any(func(t : Blob) : Bool = t == e.txid)) return ?"an entry that touches it missing";
    };
    let never = func() : Bool = false;
    let held = heldOf(self, chain, raw, never);
    let h = func() : Held = held;
    let ALL = 1_000_000_000;
    for ((sh, l) in touching.entries()) {
      if (scriptIn(self, chain, held, sh, never) != scriptOf(chain, held, sh, newestFirst(l.toArray()).values(), never)) return ?"an answer that differs from the store's";
      let byNumber = Map.empty<Nat, Blob>();
      for (e in l.values()) byNumber.add(Nat.compare, e.seq, e.txid);
      let ?got = outputsIn(self, chain, h, null, sh, never) else return ?"no outputs for a scripthash the store touches";
      let want = outputsOf(self, chain, h, null, sh, #many byNumber, never);
      let all = want.unspent(null, ALL);
      if (got.unspent(null, ALL) != all) return ?"unspent outputs that differ from the store's";
      for (o in (switch all { case (?os) os; case null [] }).values()) {
        let after = ?(o.txid, o.vout);
        if (got.unspent(after, 2) != want.unspent(after, 2)) return ?"unspent outputs after one that differ from the store's";
      };
    };
    null;
  };

  // ------------------------------------------------------------------
  // Conflicts (step 2d): a transaction's status, its group, its
  // replacement tree.
  // ------------------------------------------------------------------

  // A version of the store or kept (`gone`).
  func known(self : State, txid : Blob, now : Int) : ?Entry = switch (self.txs.get(txid)) {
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
    switch (self.txs.get(txid)) {
      case (?e) liveConflicts(self, chain, e);
      case null switch (kept(self, txid, now)) {
        case (?g) ?goneConflicts(self, chain, g, now);
        case null do ? {
          let (d, height) = logged(self, chain, txid)!;
          loggedConflicts(self, txid, d, height);
        };
      };
    };
  };

  // A logged double-spend's conflicts (step 2d.1): lost to the
  // transaction that double-spent it, at the block that holds that one
  // (`height`), with that one's version where the mempool had it.
  func loggedConflicts(self : State, txid : Blob, d : DoubleSpent, height : Nat) : Esplora.Conflicts = {
    status = #double_spent { by = d.by; height = ?height; via = null };
    core_would_refuse = d.core_refuses;
    was_confirmed = confirmedBefore(self, txid);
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
        for (m in ranked.values()) if (m.txid != e.txid) switch (self.txs.get(m.txid)) {
          case (?x) versions.add(versionOf(e, x, switch (chain.indexedTxLocation(m.txid)) { case (?l) #confirmed { height = l.height }; case null if (taken.containsKey(Blob.compare, m.txid)) #pending else #outranked }));
          case null {};
        };
        switch by {
          case (?w) switch (self.txs.get(w.txid)) {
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
      let ?ae = self.txs.get(a) else continue up;
      switch (standing(self, chain, ae)) {
        case (?(_, _, ?w)) switch (self.txs.get(w.txid)) {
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
    let replacedBy = self.replacedBy.get(e.txid);
    let inGroup = switch st { case (?_) true; case null false };
    if (not inGroup and status == #pending and e.replaces.size() == 0 and replacedBy == null and not e.coreRefuses) return null;
    ?{
      status;
      core_would_refuse = e.coreRefuses;
      was_confirmed = confirmedBefore(self, e.txid);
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
      for (t in listedIn(self.lostTo, w).values()) if (t != except) switch (kept(self, t, now)) {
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
          case null switch (self.txs.get(l.by)) {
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
      was_confirmed = confirmedBefore(self, e.txid);
      replaces = e.replaces;
      replaced_by = self.replacedBy.get(e.txid);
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
      let ?r = self.replacedBy.get(root.txid) else break climb;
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
  // its descendants, every version, counted up to FAMILY_LIMIT + 1.
  public func family(self : State, txid : Blob) : ?{ parents : [Blob]; children : [Blob]; descendants : Nat } {
    let ?e = self.txs.get(txid) else return null;
    ?{
      parents = parentsOf(self, e);
      children = childrenOf(self, txid);
      descendants = descendantsIn(self, txid, FAMILY_LIMIT).size();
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
    // Step 2e: its place in the ranking (Esplora.TxView); null where the
    // read stopped (`stop`, as the viewer's).
    view : ?Esplora.TxView;
  };

  public func info(self : State, chain : Chain.State, raw : RawBlocks.State, txid : Blob, stop : () -> Bool) : ?Info {
    let ?e = self.txs.get(txid) else return null;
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
      view = do ? {
        let v = viewer(self, chain, raw, stop);
        let x = v.view(txid)!;
        if (v.stopped()) null!;
        x;
      };
    };
  };

  // Whether a confirmed transaction's witness is the one the block holds:
  // #pending if it isn't confirmed (in a block whose txids are complete),
  // #confirmed with whether the block's wtxid is ours, or null while the
  // block's wtxids aren't complete.
  public func witnessOf(self : State, chain : Chain.State, raw : RawBlocks.State, txid : Blob) : ?{ #pending; #confirmed : { height : Nat; same : ?Bool } } {
    let ?e = self.txs.get(txid) else return null;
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
  // Each entry's prevouts are kept with it, so the set isn't read. The
  // mempool view (step 2e) is computed when first read, once.
  // `stop`: the viewer's (the typed query's budget, or the routes').
  public func pool(self : State, chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, now : Int, stop : () -> Bool) : Esplora.Pool {
    let pending = func(txid : Blob) : ?Entry {
      let ?e = self.txs.get(txid) else return null;
      if (chain.indexedTxLocation(txid) != null) null else ?e;
    };
    let v = viewer(self, chain, raw, stop);
    {
      info = v.info;
      blocks = func() : [Esplora.ProjectedBlock] = v.projection().blocks;
      estimates = v.estimates;
      view = v.view;
      script = v.script;
      scriptOutputs = func(hash : Blob) : ?Esplora.ScriptOutputs = v.scriptOutputs(hash, partialOf(self, chain, set));
      stopped = v.stopped;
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
        // In txid order, as the store's B-tree gave them.
        ?out.toArray().sort(Blob.compare);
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
        case (?{ entry = e; fate = #lost _ }) ?{ raw = e.raw; fee = e.fee; first_seen = e.time; vsize = e.vsize; prevouts = prevoutsOf(e) };
        // A double-spend the log keeps: past LOST_KEPT, after an upgrade,
        // or one that an undone block had confirmed (step 2d.2; kept as
        // mined till then, perhaps).
        case _ do ? {
          let (d, _) = logged(self, chain, txid)!;
          { raw = d.raw; fee = d.fee; first_seen = d.first_seen; vsize = d.vsize; prevouts = d.prevouts };
        };
      };
      conflicts = func(txid : Blob) : ?Esplora.Conflicts = conflicts(self, chain, txid, now);
      rbf = func(txid : Blob) : Esplora.Rbf = rbf(self, chain, txid, now);
      replacements = func() : [Esplora.Replacement] = replacements(self, now);
      doubleSpends = func(lastSeen : ?Blob, reorged : Bool) : ?[Esplora.DoubleSpend] = doubleSpends(self, chain, lastSeen, reorged);
      record = func(f : Nat) : ?TxRecords.Record = TxRecords.get(self.records, f);
      recordsFrom = func() : ?Nat = do ? { self.records.first!.height };
    };
  };

  // The double-spends the log keeps, newest first (step 2d.1): a page of
  // DOUBLE_SPENDS_PAGE, from the newest or after `lastSeen`; null if the
  // list doesn't hold `lastSeen`. With `reorged`, only those a block had
  // confirmed before (step 2d.2). Every record, each with what it is now
  // (so that a page reads DOUBLE_SPENDS_PAGE records at most): confirmed
  // if a block holds it, double-spent while a block holds its winner (at
  // that block's height), else pending.
  public func doubleSpends(self : State, chain : Chain.State, lastSeen : ?Blob, reorged : Bool) : ?[Esplora.DoubleSpend] {
    let log = self.log;
    let order = if reorged self.reorged.order else log.order;
    let from = switch lastSeen {
      case null order.reverseEntries();
      case (?t) {
        let ?d = log.txs.get(Blob.compare, t) else return null;
        if (reorged and not self.reorged.txs.containsKey(Blob.compare, t)) return null;
        if (d.n == 0) return ?[];
        order.reverseEntriesFrom(Nat.compare, d.n - 1 : Nat);
      };
    };
    let out = List.empty<Esplora.DoubleSpend>();
    label page for ((_, t) in from) {
      if (out.size() >= DOUBLE_SPENDS_PAGE) break page;
      let ?d = log.txs.get(Blob.compare, t) else continue page;
      let block_height = do ? { chain.indexedTxLocation(d.by)!.height };
      let status = if (mined(chain, t)) #confirmed else if (block_height != null) #double_spent else #pending;
      out.add({ txid = t; by = d.by; block_height; status; first_seen = d.first_seen; fee = d.fee; vsize = d.vsize; value = d.value; was_confirmed = self.reorged.txs.get(Blob.compare, t) });
    };
    ?out.toArray();
  };

  // The txids from the cursor `start` (a previous page's `next`; null or
  // anything else: from the first), at most `max`, and the cursor where
  // the next page starts. In first-seen order (`byTime`): the store is a
  // hash index, without an order to page by, and first-seen order stays
  // put as transactions come and go. The cursor is the next one's key,
  // its time and number, 8 bytes each, big-endian.
  public func txids(self : State, start : ?Blob, max : Nat) : { txids : [Blob]; next : ?Blob } {
    let out = List.empty<Blob>();
    let iter = switch (do ? { timeCursor(start!)! }) {
      case (?k) self.byTime.entriesFrom(compareTime, k);
      case null self.byTime.entries();
    };
    for ((k, t) in iter) {
      if (out.size() == max) return { txids = out.toArray(); next = ?cursorOf(k) };
      out.add(t);
    };
    { txids = out.toArray(); next = null };
  };

  func cursorOf((time, n) : (Int, Nat)) : Blob {
    let b = VarArray.repeat<Nat8>(0, 16);
    var t = Int.abs(time);
    var s = n;
    var i = 8;
    while (i > 0) {
      i -= 1;
      b[i] := (t % 256).toNat8();
      b[8 + i] := (s % 256).toNat8();
      t /= 256;
      s /= 256;
    };
    b.toBlob();
  };

  func timeCursor(c : Blob) : ?(Int, Nat) {
    if (c.size() != 16) return null;
    var t = 0;
    var s = 0;
    var i = 0;
    while (i < 8) {
      t := t * 256 + c[i].toNat();
      s := s * 256 + c[8 + i].toNat();
      i += 1;
    };
    ?(t, s);
  };

};
