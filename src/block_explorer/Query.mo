// The typed query (main.mo's `get`): Stage 1's data as Candid records,
// for the frontend, beside the Esplora JSON routes (Esplora.mo), which
// stay the public API. One query call answers everything a view needs:
// its request names the parts the caller wants, each a field (null: not
// wanted), and the reply holds those parts only, read from one state in
// one message. So a view costs one round trip, and its parts can't come
// from replicas at different heights, as separate queries can.
//
// This module builds the parts that read the UTXO set, its undo log and
// the raw blocks; main.mo adds the header chain's (BlockInfo, forks,
// status). They read what the routes read, through Esplora's helpers
// (readySet, spendingOf, spentOf, rawTx, blockOf), and answer with raw
// bytes, scripts and amounts: no hex, no addresses, no script names, no
// JSON. The browser derives those. Every hash (txid, block hash) is in
// internal byte order; reversed, it is the hash as displayed.
//
// What a part can't answer, it says, as an `Error` with the reason:
//   - Prevouts (each input's spent amount and script, and so the fee) for
//     the transactions of the undo log's window that the deletion index
//     covers, as `/tx/:txid`; else `prevouts_missing` says why (an older
//     block, the index not covering it yet, the set not readable or not
//     there yet). A coinbase spends nothing: no prevouts, no fee.
//   - A transaction's bytes while the raw buffer holds them (the newest
//     512 MiB of blocks, about 280 at today's sizes), and every
//     canonical coinbase's; else
//     `body` is the error. A block's page then lists its txids only.
//   - Whether each output is spent, while the set can be read and holds
//     what the transaction did; else `spent_missing` says why. Not who
//     spent it: the set doesn't keep that.
//   - A script's UTXOs: its unspent outputs as the set holds them, not its
//     history; with the mempool (step 2e), each one's spender there, and
//     the outputs the mempool pays the script that it doesn't spend
//     (`ScriptUtxos.mempool`), as `/address/:address/utxo` has them.
//   - The mempool (step 2c, through Esplora.Pool): a transaction it holds
//     that no block whose txids are complete holds, with `mempool` set
//     (when it was first seen, its vsize) and no block; an output's
//     spender in the mempool, where the set has the output unspent
//     (`spender`); the last admitted (`recent`). Step 2e: a mempool
//     transaction's place (its package, whether the ranking counts it,
//     the vsize ahead of it, its projected block), a script's mempool
//     (`ScriptUtxos.mempool`), and the projected blocks with the fee
//     estimates (`mempoolBlocks`). Step 2d.1's log: a page of the
//     double-spends it keeps (`doubleSpends`).
//
// The budget. A query's reply is at most 3 MiB, and it may take 5B
// instructions; past either it traps, and the caller gets nothing. So
// the parts that vary (transactions, UTXOs) take from one Budget: reply
// bytes (REPLY_BYTES) and instructions (INSTRUCTIONS, by the call's
// performance counter), and a read is started only when its estimate fits
// what is left (the COST_ estimates, from bench/query.bench.mo with room
// for the mainnet set's page reads). What doesn't fit is left out and
// said: a block's page stops early (`next`), a transaction's prevouts or
// spent flags are left out with #too_large. Without the JSON and the
// addresses a transaction costs about a third of what `/tx/:txid` costs
// (Appendix A of docs/utxo-set-spec.md, "Calibration, the typed query").

import Array "mo:core/Array";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";

import Sha256 "mo:sha2/Sha256";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Types "mo:esplora/Types";

import BlockEngine "BlockEngine";
import Chain "Chain";
import Esplora "Esplora";
import HeaderValue "HeaderValue";
import RawBlocks "RawBlocks";
import TxRecords "TxRecords";
import UtxoKey "UtxoKey";
import UtxoSet "UtxoSet";

module {

  // ------------------------------------------------------------------
  // Candid types.
  // ------------------------------------------------------------------

  // Why a part, or a piece of one, isn't answered. #not_found: no such
  // thing, or not kept; #unavailable: not now (the set is loading, halted
  // or in transition, or hasn't applied the block yet), ask again later;
  // #too_large: over what this query's reply or instructions had left
  // (the text says whether a query of its own would do); #invalid: a
  // malformed argument; #internal: what the canister holds contradicts
  // itself, a bug.
  public type Error = {
    #not_found : Text;
    #unavailable : Text;
    #too_large : Text;
    #invalid : Text;
    #internal : Text;
  };

  // A block: the tip, a canonical height, or any stored block's hash.
  public type BlockId = { #tip; #height : Nat; #hash : Blob };

  public type Outpoint = { txid : Blob; vout : Nat32 };

  // A block's fees (mempool.space's `extras`): the total in satoshis, and
  // the fee rates of its transactions but the coinbase by Core's
  // getblockstats rule, in milli-sat/vB: the minimum, the 10th, 25th,
  // 50th (the median), 75th and 90th percentile by weight, the maximum.
  // Rounded down to a milli-sat/vB; to a whole sat/vB, as Core's own, in
  // the blocks applied before 2026-12-15's rule (BlockEngine.feeRate).
  public type Fees = { total : Nat; rates : [Nat] };

  // A block as a list shows it. `tx_count` once its txids are indexed;
  // `size` and `weight` once its raw transactions are stored (canonical
  // blocks above the raw upload's start height); `fees` for the blocks
  // the set applied from `rates_from` on (sync).
  public type BlockSummary = {
    height : Nat;
    hash : Blob;
    time : Nat32;
    tx_count : ?Nat;
    size : ?Nat;
    weight : ?Nat;
    fees : ?Fees;
  };

  // Where a transaction is: a block and its position in it.
  public type TxBlock = { hash : Blob; height : Nat; time : Nat32; position : Nat };

  public type TxOut = { value : Nat64; script : Blob };

  // An input: its outpoint, sequence, scriptSig and witness, and the
  // output it spent (`prevout`; null for a coinbase, and where
  // `prevouts_missing` says why).
  public type Input = {
    prev_txid : Blob;
    prev_vout : Nat32;
    sequence : Nat32;
    script_sig : Blob;
    witness : [Blob];
    prevout : ?TxOut;
  };

  // An output, whether it is spent (null where `spent_missing` says why),
  // and, where the set has it unspent, its spender in the mempool. An
  // unspendable output is unspent, as Esplora has it.
  public type Output = { value : Nat64; script : Blob; spent : ?Bool; spender : ?Spender };

  // An output's spender in the mempool: the transaction and its input,
  // and `height`, the block holding it where a block whose txids are
  // complete does (the set hasn't applied its raw transactions yet; as
  // `/tx/:txid/outspend/:vout`'s status). Null height: unconfirmed.
  public type Spender = { txid : Blob; vin : Nat; height : ?Nat };

  // A transaction's fields, from its bytes. `size` is the full
  // serialization's; vsize is `weight` / 4, rounded up.
  public type TxBody = {
    version : Nat32;
    locktime : Nat32;
    size : Nat;
    weight : Nat;
    inputs : [Input];
    outputs : [Output];
  };

  // A transaction: where it is (`block`, its canonical block, and `index`,
  // its serial number over the canonical chain's transactions; `forks`,
  // the fork blocks whose bodies hold it; `mempool`, set for a mempool
  // transaction no block whose txids are complete holds, unconfirmed), its
  // body, and its fee (null for a coinbase, and where `prevouts_missing`
  // says why).
  public type Tx = {
    txid : Blob;
    block : ?TxBlock;
    index : ?Nat;
    forks : [TxBlock];
    body : { #ok : TxBody; #err : Error };
    fee : ?Nat;
    prevouts_missing : ?Error;
    spent_missing : ?Error;
    mempool : ?Unconfirmed;
    // Step 2d: its conflicts (Mempool.conflicts), for a transaction asked
    // for by txid: its status, the other versions of its conflict group,
    // what it replaced and what replaced it. Null when there's nothing to
    // tell, or where the budget ends.
    conflicts : ?Esplora.Conflicts;
    // Step 2f: a confirmed transaction's record (`TxRecord`), where the
    // raw upload applied it: #not_found before the records start (the
    // text names the first block with records), #unavailable while the
    // set can't say. Null for one not in the best chain's indexed blocks,
    // where its body isn't answered, or without the mempool.
    record : ?{ #ok : TxRecord; #err : Error };
  };

  // A confirmed transaction's record (step 2f, TxRecords): how long it was
  // pending before its block (seconds: our first-seen time of the block
  // minus the transaction's, 0 when seen only after the block's header;
  // #longer: over about 194 days; #not_seen: not seen before the block,
  // as the coinbase), and its history: the earlier versions it replaced
  // (capped at 15), whether it replaced or beat a double-spend, whether it
  // was mined with another witness than we first saw, and whether it
  // signaled replaceability (BIP125).
  public type TxRecord = TxRecords.Record;

  // A mempool transaction's record (step 2c): when the mempool first saw
  // it (nanoseconds since the epoch), and its vsize as the mempool's
  // policy counts it (the sigops' vsize where that is larger).
  // Step 2e: its place in the ranking (null for a lost version).
  public type Unconfirmed = { first_seen : Int; vsize : Nat; view : ?Esplora.TxView };

  // The projected blocks (step 2e, at most Mempool.PROJECTED, the next
  // first) and the fee estimates (`/fee-estimates`'), rates in sat/kvB.
  public type MempoolBlocks = { blocks : [Esplora.ProjectedBlock]; estimates : [Esplora.Estimate] };

  public func mempoolBlocks(r : Reads) : ?MempoolBlocks = do ? {
    let pool = r.pool!;
    let blocks = pool.blocks();
    let estimates = pool.estimates();
    if (pool.stopped()) null!;
    { blocks; estimates };
  };

  // A page of the double-spends the log keeps (step 2d.1), as
  // `/api/mempool/double-spends`: Mempool.DOUBLE_SPENDS_PAGE of them,
  // newest first, from the newest or after `after` (a txid of the list,
  // internal byte order), each with what it is now; with `reorged`, only
  // those a block had confirmed before (step 2d.2). An `after` the list
  // doesn't hold is #not_found. Null without a mempool.
  public func doubleSpends(r : Reads, after : ?Blob, reorged : Bool) : ?{ #ok : [Esplora.DoubleSpend]; #err : Error } = do ? {
    switch (r.pool!.doubleSpends(after, reorged)) {
      case (?page) #ok page;
      case null #err(#not_found("Not a double-spend the explorer keeps"));
    };
  };

  // The mempool's part (step 2c): how many transactions it holds, and the
  // last it admitted that no block whose txids are complete holds, newest
  // first (at most 10, as `/mempool/recent`): their fee, vsize, what their
  // outputs pay, and when first seen.
  public type Mempool = { count : Nat; recent : [Recent] };
  public type Recent = Esplora.PoolRecent;

  // A page of a block's transactions from `start`, in block order: as
  // many as were asked for and fit the budget, at least one; `next`, where
  // the next page starts (null: the block's last is in this one).
  public type TxPage = { start : Nat; txs : [Tx]; next : ?Nat };

  // A UTXO of the set, and its spender in the mempool (null: none, or the
  // mempool not read: its script's `mempool` is null), as an output's
  // (`Output.spender`).
  public type Utxo = { txid : Blob; vout : Nat32; value : Nat64; height : Nat; spender : ?Spender };

  // An output that a transaction of the mempool pays, and none of them
  // spends: unconfirmed (null `height`), or in a block whose txids are
  // complete and whose transactions the set hasn't applied yet (`height`,
  // as a Spender's).
  public type MempoolUtxo = { txid : Blob; vout : Nat32; value : Nat64; height : ?Nat };

  // A script's unspent outputs: their count and sum, and a page of them,
  // newest first, `next` the cursor for the page after (null: the last).
  // `height`: the newest block the set applied; `in_progress`: the block
  // it is applying, of which it holds the transactions before its cursor.
  // `mempool` (step 2e): the script's mempool (`ScriptMempool`), and each
  // UTXO's spender there; null where the budget ran out while they were
  // read, or without a mempool.
  public type ScriptUtxos = {
    count : Nat;
    balance : Nat;
    utxos : [Utxo];
    next : ?Outpoint;
    height : Nat;
    in_progress : ?Nat;
    mempool : ?ScriptMempool;
  };

  // A script's mempool. What the mempool's counted transactions pay it and
  // spend of it, as `/address/:address`'s mempool_stats, and the newest of
  // them (at most Mempool.SCRIPT_TXS), newest first. And the outputs they
  // pay it that none of them spends, newest first, as
  // `/address/:address/utxo` lists them before the set's (Mempool.outputsIn:
  // with those a block holds that the set hasn't applied yet): at most
  // MEMPOOL_UTXOS, `more` if there are others.
  public type ScriptMempool = {
    funded_count : Nat;
    funded_sum : Nat;
    spent_count : Nat;
    spent_sum : Nat;
    tx_count : Nat;
    txids : [Blob];
    utxos : [MempoolUtxo];
    more : Bool;
  };

  // ------------------------------------------------------------------
  // Limits and estimates.
  // ------------------------------------------------------------------

  // Reply bytes the transactions and UTXOs may take, of the 3 MiB: the
  // rest is for the other parts (the chain's fork list, the status) and
  // Candid's framing. Counted by upper bounds (`bodyBytes`).
  public let REPLY_BYTES : Nat = 2_621_440; // 2.5 MiB

  // Instructions: a query may take 5B. No read starts whose estimate would
  // take the call past this.
  public let INSTRUCTIONS : Nat64 = 4_000_000_000;

  // The estimates: bench/query.bench.mo's numbers (Appendix A of
  // docs/utxo-set-spec.md, "Calibration, the typed query"), with room for
  // the mainnet set's page reads, about 80K a page a message reads first:
  //   - a transaction's lookups (its txid, its block, its record in the raw
  //     buffer): measured about 60K in a page, 0.5M alone with the query's
  //     own (the set's readiness, the block's spending);
  //   - a byte of it, parsed and encoded: about 170 (a witness's);
  //   - an input's prevout (its txid's F, its Removed record, a search of
  //     the deletion index, a script): 85K to 103K on the dearest path,
  //     and on mainnet two or three pages of its own (the txid map and
  //     the address map are read at random);
  //   - an output's spent flag (a lookup in a UTXO map): about 10K, and a
  //     transaction's outputs are neighbors in the map, so they share
  //     pages; and, for an unspent one, a lookup in the mempool's spends,
  //     on the heap;
  //   - a spender found in the mempool: its txid's block, in the txid
  //     index (stable memory, as an input's txid), and its bytes.
  public let COST_TX : Nat = 500_000;
  public let COST_BYTE : Nat = 400;
  public let COST_INPUT : Nat = 400_000;
  public let COST_OUTPUT : Nat = 50_000;
  public let COST_SPENDER : Nat = 300_000;
  public let SPENDER_BYTES : Nat = 64;

  // A prevout's bytes in the reply, besides its script.
  public let PREVOUT_BYTES : Nat = 16;

  // The most transactions a page holds; the most blocks a list holds; the
  // most UTXOs a page of a script's holds (and the default); the most
  // txids a query may ask for; the most of the mempool's outputs a
  // script's mempool lists.
  public let PAGE_LIMIT : Nat = 1_000;
  public let BLOCKS_LIMIT : Nat = 100;
  public let UTXO_LIMIT : Nat = 1_000;
  public let TXS_LIMIT : Nat = 100;
  public let MEMPOOL_UTXOS : Nat = 50;

  // A MempoolUtxo's bytes in the reply.
  public let MEMPOOL_UTXO_BYTES : Nat = 64;

  // What a query may still spend: reply bytes, and instructions up to
  // `limit` by `counter` (main.mo: the call's performance counter; tests:
  // their own).
  public class Budget(bytes : Nat, limit : Nat64, counter : () -> Nat64) {
    var left = bytes;
    public func bytesLeft() : Nat = left;
    public func instructionsLeft() : Nat {
      let c = counter();
      if (c >= limit) 0 else (limit - c).toNat();
    };
    public func take(n : Nat) { left := if (n > left) 0 else left - n : Nat };
    public func fits(n : Nat, instructions : Nat) : Bool = n <= left and instructions <= instructionsLeft();
  };

  // A reply's bytes for a transaction of `size` bytes, an upper bound: its
  // bytes, Candid's framing of each input (at least 41 bytes, so a
  // quarter covers its 4 to 10) and output (at least 9 bytes), and the
  // record around it.
  public func bodyBytes(size : Nat) : Nat = size + size / 4 + 256;

  // ------------------------------------------------------------------
  // The reads of one query.
  // ------------------------------------------------------------------

  // What the parts of one query read with (`pool`: the mempool, if the
  // part reads it), and found once: whether the set can be read, and the
  // spending (Esplora.Spending) of the last block whose prevouts were
  // read.
  public class Reads(chain_ : Chain.State, raw_ : RawBlocks.State, set_ : ?BlockEngine.Engine, budget_ : Budget, pool_ : ?Esplora.Pool) {
    public let chain = chain_;
    public let raw = raw_;
    public let set = set_;
    public let budget = budget_;
    public let pool = pool_;

    var readyCache : ?{ #ok : BlockEngine.Engine; #err : Esplora.Failure } = null;
    public func ready() : { #ok : BlockEngine.Engine; #err : Esplora.Failure } {
      switch readyCache {
        case (?r) r;
        case null {
          let r = Esplora.readySet(chain, raw, set);
          readyCache := ?r;
          r;
        };
      };
    };

    var spendingCache : ?(Blob, Esplora.Spending) = null;
    // The spending of canonical block `b`, found with transaction `pos`'s
    // check (applied); a later transaction is checked by its own. Only a
    // spending found is kept: a failure may be `pos`'s alone (in the block
    // in progress, not applied yet at `pos` but before it), and finding one
    // again is cheap.
    public func spending(b : Chain.StoredBlock, pos : Nat) : { #ok : Esplora.Spending; #err : Esplora.Failure } {
      switch spendingCache {
        case (?(h, sp)) if (h == b.hash) return #ok sp;
        case null {};
      };
      let s = Esplora.spendingOf(chain, raw, set, b, pos, "Prevouts");
      switch s {
        case (#ok sp) spendingCache := ?(b.hash, sp);
        case (#err _) {};
      };
      s;
    };
  };

  // ------------------------------------------------------------------
  // Blocks.
  // ------------------------------------------------------------------

  // The stored block `id` names, if there is one.
  public func blockAt(chain : Chain.State, id : BlockId) : ?Chain.StoredBlock = switch id {
    case (#tip) ?chain.tipBlock();
    case (#height h) chain.canonicalAt(h);
    case (#hash h) if (h.size() == 32) chain.byHashInternal(h) else null;
  };

  // Block `b` as a list shows it: what `/block/:hash` shows, but the fee
  // rates as the record has them (Esplora.exactBlockOf).
  public func summaryOf(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, b : Chain.StoredBlock) : BlockSummary {
    let x = Esplora.exactBlockOf(chain, raw, set, b);
    {
      height = x.height;
      hash = x.id;
      time = x.timestamp;
      tx_count = x.txCount;
      size = x.size;
      weight = x.weight;
      fees = do ? { let f = x.fees!; { total = f.totalFees; rates = f.feeRange } };
    };
  };

  // The canonical blocks from `from` (the tip if null or above it) down,
  // `count` of them (at most BLOCKS_LIMIT; fewer near genesis), newest
  // first.
  public func blocks(chain : Chain.State, raw : RawBlocks.State, set : ?BlockEngine.Engine, from : ?Nat, count : Nat) : [BlockSummary] {
    let tip = chain.tipHeight();
    let top = switch from { case (?h) Nat.min(h, tip); case null tip };
    let n = Nat.min(Nat.min(count, BLOCKS_LIMIT), top + 1);
    let out = List.empty<BlockSummary>();
    var i = 0;
    while (i < n) {
      switch (chain.canonicalAt(top - i : Nat)) {
        case (?b) out.add(summaryOf(chain, raw, set, b));
        case null {};
      };
      i += 1;
    };
    out.toArray();
  };

  // ------------------------------------------------------------------
  // Transactions.
  // ------------------------------------------------------------------

  func txBlockOf(b : Chain.StoredBlock, position : Nat) : TxBlock = {
    hash = b.hash;
    height = b.height;
    time = HeaderValue.timeOf(b.value);
    position;
  };

  // Why a read over the budget isn't made: `need` of what has `left`, and
  // whether a query of its own would do (`alone`).
  func over(what : Text, need : Nat, unit : Text, left : Nat, alone : Bool) : Error = #too_large(
    what # " not read: " # need.toText() # " " # unit # ", over the " # left.toText() # " this query had left" # (if alone "; ask for it in a query of its own" else ", and over what one query can take")
  );

  // Transaction `pos` of canonical block `b`, `txid`, at F `f` (its index),
  // with what the budget allows. With `must`, it is answered whatever the
  // budget, with what fits; without it, it is answered only if all of it
  // fits (a page's later transactions), else null.
  func detail(r : Reads, b : Chain.StoredBlock, pos : Nat, txid : Blob, f : ?Nat, forks : [TxBlock], must : Bool) : ?Tx {
    let budget = r.budget;
    let block = ?txBlockOf(b, pos);
    func fail(e : Error) : ?Tx = ?{
      txid;
      block;
      index = f;
      forks;
      body = #err e;
      fee = null;
      prevouts_missing = null;
      spent_missing = null;
      mempool = null;
      conflicts = null;
      record = null;
    };

    // The bytes: their size first, where the raw buffer says it (a
    // coinbase from the stored coinbases is checked once read).
    func bodyFits(size : Nat) : ?Error {
      let bytes_ = bodyBytes(size);
      let cost = COST_TX + COST_BYTE * size;
      if (budget.fits(bytes_, cost)) return null;
      let alone = bytes_ <= REPLY_BYTES and cost <= INSTRUCTIONS.toNat();
      ?(if (bytes_ > budget.bytesLeft()) over("Transaction", bytes_, "bytes", budget.bytesLeft(), alone) else over("Transaction", cost, "instructions", budget.instructionsLeft(), alone));
    };
    switch (r.raw.sizeOf(b.hash, ?pos)) {
      case (?size) switch (bodyFits(size)) {
        case (?e) return if must fail(e) else null;
        case null {};
      };
      case null {};
    };
    let bytes_ = switch (Esplora.rawTx(r.chain, r.raw, b, pos)) {
      case (#ok t) t;
      case (#err why) return fail(#not_found why);
    };
    switch (bodyFits(bytes_.size())) {
      case (?e) return if must fail(e) else null;
      case null {};
    };
    let tx = switch (BitcoinTx.parse(bytes_)) {
      case (#ok t) t;
      case (#err e) return fail(#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " not parsed: " # e));
    };
    let nIn = tx.inputs.size();
    let nOut = tx.outputs.size();
    let prevoutCost = if (pos == 0) 0 else nIn * COST_INPUT;
    let flagCost = nOut * COST_OUTPUT;
    // A page's later transaction comes whole or not at all, its prevouts'
    // scripts counted as P2TR's (34 bytes) here; where the budget runs out
    // after all (longer scripts, instructions the reads took), it is null
    // below. Its body's bytes, taken, stay taken: the page is the query's
    // last part, and it ends there.
    if (not must and not budget.fits(bodyBytes(tx.size) + (if (pos == 0) 0 else nIn * (PREVOUT_BYTES + 34)), prevoutCost + flagCost)) return null;
    budget.take(bodyBytes(tx.size));

    // The prevouts and the fee.
    var prevouts : ?[TxOut] = null;
    var fee : ?Nat = null;
    let prevoutsMissing : ?Error = if (pos == 0) null else switch (r.spending(b, pos)) {
      case (#err e) ?e;
      case (#ok sp) {
        // Each prevout's fixed bytes first, then its script's.
        let fixed = nIn * PREVOUT_BYTES;
        if (not Esplora.appliedAt(r.raw, sp.en, b.height, pos)) ?Esplora.notAppliedAt(r.raw, b.height) else if (prevoutCost > budget.instructionsLeft()) {
          if (not must) return null;
          ?over("Prevouts", nIn, "inputs", budget.instructionsLeft() / COST_INPUT, prevoutCost + COST_TX <= INSTRUCTIONS.toNat());
        } else if (fixed > budget.bytesLeft()) {
          if (not must) return null;
          ?over("Prevouts", fixed, "bytes", budget.bytesLeft(), bodyBytes(tx.size) + fixed <= REPLY_BYTES);
        } else switch (Esplora.spentOf(r.chain, b, pos, tx, sp, 2 * (budget.bytesLeft() - fixed : Nat))) {
          case (#ok(spent, x)) {
            var n = 0;
            for (o in spent.values()) n += PREVOUT_BYTES + o.script.size();
            budget.take(n);
            prevouts := ?spent.map<{ amount : Nat; script : Blob }, TxOut>(func(o) = { value = o.amount.toNat64(); script = o.script });
            fee := ?x;
            null;
          };
          case (#over _) {
            if (not must) return null;
            ?#too_large("Prevouts not read: their scripts are over the bytes this query had left; ask for the transaction in a query of its own");
          };
          case (#err e) ?e;
        };
      };
    };

    // Each output's spent flag, and where it is unspent its spender in the
    // mempool.
    var flags : ?[Bool] = null;
    var spenders : ?[?Spender] = null;
    let spentMissing : ?Error = switch (r.ready()) {
      case (#err e) ?e;
      case (#ok en) {
        if (not Esplora.appliedAt(r.raw, en, b.height, pos)) ?Esplora.notAppliedAt(r.raw, b.height) else if (flagCost > budget.instructionsLeft()) {
          if (not must) return null;
          ?over("Spent flags", nOut, "outputs", budget.instructionsLeft() / COST_OUTPUT, flagCost + COST_TX <= INSTRUCTIONS.toNat());
        } else switch f {
          case null ?#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " isn't in the txid index");
          case (?f) {
            let fl = tx.outputs.mapEntries<BitcoinTx.Output, Bool>(
              func(o, v) = switch (Esplora.outspendOf(en, f, v, o.script)) {
                case (#unspent) false;
                case (#spent _) true;
              }
            );
            switch (spendersOf(r, txid, func(v) = not fl[v], nOut)) {
              case (?s) { flags := ?fl; spenders := ?s; null };
              case null {
                if (not must) return null;
                ?SPENDERS_OVER;
              };
            };
          };
        };
      };
    };

    ?{
      txid;
      block;
      index = f;
      forks;
      body = #ok(bodyOf(tx, do ? { prevouts!.map<TxOut, ?TxOut>(func o = ?o) }, flags, spenders));
      fee;
      prevouts_missing = prevoutsMissing;
      spent_missing = spentMissing;
      mempool = null;
      conflicts = null;
      record = recordOf(r, b, pos, f);
    };
  };

  // What a record takes of the reply, at most.
  public let RECORD_BYTES : Nat = 24;

  // Step 2f: the record of transaction `pos` of canonical block `b`, at F
  // `f`, once the set has applied it. Null without the mempool, or where
  // the budget ends.
  func recordOf(r : Reads, b : Chain.StoredBlock, pos : Nat, f : ?Nat) : ?{ #ok : TxRecord; #err : Error } {
    let ?pool = r.pool else return null;
    if (not r.budget.fits(RECORD_BYTES, 0)) return null;
    r.budget.take(RECORD_BYTES);
    ?(
      switch (r.ready()) {
        case (#err e) #err e;
        case (#ok en) if (not Esplora.appliedAt(r.raw, en, b.height, pos)) #err(Esplora.notAppliedAt(r.raw, b.height)) else switch f {
          case null #err(#internal("transaction " # pos.toText() # " of block " # b.height.toText() # " isn't in the txid index"));
          case (?f) switch (pool.record(f)) {
            case (?x) #ok x;
            case null #err(#not_found(switch (pool.recordsFrom()) {
              case (?h) "No record: the records start at block " # h.toText();
              case null "No record: none kept yet";
            }));
          };
        };
      }
    );
  };

  // A transaction's body: its fields, each input's prevout and each
  // output's spent flag and spender, where read.
  func bodyOf(tx : BitcoinTx.Tx, prevouts : ?[?TxOut], flags : ?[Bool], spenders : ?[?Spender]) : TxBody {
    let inputs = tx.inputs.mapEntries<BitcoinTx.Input, Input>(
      func(i, k) = {
        prev_txid = i.prevTxid;
        prev_vout = i.prevVout;
        sequence = i.sequence;
        script_sig = i.scriptSig;
        witness = tx.witnesses[k];
        prevout = do ? { prevouts![k]! };
      }
    );
    let outputs = tx.outputs.mapEntries<BitcoinTx.Output, Output>(
      func(o, v) = {
        value = o.value;
        script = o.script;
        spent = do ? { flags![v] };
        spender = do ? { spenders![v]! };
      }
    );
    {
      version = tx.version;
      locktime = tx.locktime;
      size = tx.size;
      weight = tx.weight;
      inputs;
      outputs;
    };
  };

  // Why the spenders in the mempool weren't read.
  let SPENDERS_OVER : Error = #too_large("Spent flags not read: the outputs' spenders in the mempool are over what this query had left; ask for the transaction in a query of its own");

  // The spenders in the mempool of transaction `txid`'s outputs that are
  // `unspent` in the set: a lookup in the mempool's spends each, and for a
  // spender found, its block in the txid index (COST_SPENDER) and its
  // bytes (SPENDER_BYTES). Null where the budget ends; none without a
  // mempool.
  func spendersOf(r : Reads, txid : Blob, unspent : Nat -> Bool, nOut : Nat) : ?[?Spender] {
    let ?pool = r.pool else return ?Array.tabulate<?Spender>(nOut, func(_) = null);
    let out = List.empty<?Spender>();
    for (v in Nat.range(0, nOut)) {
      out.add(
        if (not unspent(v)) null else switch (pool.spender(txid, v)) {
          case null null;
          case (?(s, vin)) {
            if (not r.budget.fits(SPENDER_BYTES, COST_SPENDER)) return null;
            r.budget.take(SPENDER_BYTES);
            ?{ txid = s; vin; height = do ? { r.chain.indexedTxLocation(s)!.height } };
          };
        }
      );
    };
    ?out.toArray();
  };

  // A mempool transaction no block whose txids are complete holds (step
  // 2c), or a version lost to a mined one and kept for a while (step 2d,
  // `mempool` set too: the mempool's record of it), with what the budget
  // allows: its body, each input's prevout (as it was when admitted), its
  // fee, and, for one in the mempool, its outputs' spenders there (none of
  // them is spent in the set). Null if the mempool has neither.
  //
  // Its place (`view`) is left out: `placed` reads it, after every
  // transaction a query asks for (`txs`), so that one's place doesn't
  // spend the budget another's body needs. With whether to read it.
  func unconfirmed(r : Reads, txid : Blob, forks : [TxBlock]) : ?(Tx, Bool) {
    let ?pool = r.pool else return null;
    let (e, lost) = switch (pool.entry(txid), pool.gone(txid)) {
      case (?e, _) (e, false);
      case (null, ?g) (g, true);
      case (null, null) return null;
    };
    let budget = r.budget;
    let mempool : ?Unconfirmed = ?{
      first_seen = e.first_seen;
      vsize = e.vsize;
      view = null;
    };
    // No place for one whose body didn't fit.
    func fail(err : Error) : ?(Tx, Bool) = ?({
      txid;
      block = null;
      index = null;
      forks;
      body = #err err;
      fee = ?e.fee;
      prevouts_missing = null;
      spent_missing = null;
      mempool;
      conflicts = null;
      record = null;
    }, false);
    let size = e.raw.size();
    let bytes_ = bodyBytes(size);
    let cost = COST_TX + COST_BYTE * size;
    if (not budget.fits(bytes_, cost)) {
      let alone = bytes_ <= REPLY_BYTES and cost <= INSTRUCTIONS.toNat();
      return fail(if (bytes_ > budget.bytesLeft()) over("Transaction", bytes_, "bytes", budget.bytesLeft(), alone) else over("Transaction", cost, "instructions", budget.instructionsLeft(), alone));
    };
    let tx = switch (BitcoinTx.parse(e.raw)) {
      case (#ok t) t;
      case (#err err) return fail(#internal("mempool transaction not parsed: " # err));
    };
    budget.take(bytes_);
    let nIn = tx.inputs.size();
    let nOut = tx.outputs.size();

    // The prevouts, kept with the entry.
    var prevouts : ?[?TxOut] = null;
    let prevoutCost = nIn * COST_INPUT;
    let fixed = nIn * PREVOUT_BYTES;
    let prevoutsMissing : ?Error = if (prevoutCost > budget.instructionsLeft()) {
      ?over("Prevouts", nIn, "inputs", budget.instructionsLeft() / COST_INPUT, prevoutCost + COST_TX <= INSTRUCTIONS.toNat());
    } else if (fixed > budget.bytesLeft()) {
      ?over("Prevouts", fixed, "bytes", budget.bytesLeft(), bytes_ + fixed <= REPLY_BYTES);
    } else {
      var n = 0;
      for (p in e.prevouts.values()) n += PREVOUT_BYTES + p.script.size();
      if (n > budget.bytesLeft()) {
        ?#too_large("Prevouts not read: their scripts are over the bytes this query had left; ask for the transaction in a query of its own");
      } else {
        budget.take(n);
        prevouts := ?e.prevouts.map<Types.TxOut, ?TxOut>(func o = ?{ value = o.value.toNat64(); script = o.script });
        null;
      };
    };

    // Its outputs: unspent in the set, maybe spent in the mempool. A lost
    // version's outputs exist nowhere: their flags are left out.
    var flags : ?[Bool] = null;
    var spenders : ?[?Spender] = null;
    let spentMissing : ?Error = if (lost) {
      ?#not_found("A version lost to a mined transaction: its outputs were never created");
    } else if (nOut * COST_OUTPUT > budget.instructionsLeft()) {
      ?over("Spent flags", nOut, "outputs", budget.instructionsLeft() / COST_OUTPUT, nOut * COST_OUTPUT + COST_TX <= INSTRUCTIONS.toNat());
    } else switch (spendersOf(r, txid, func(_) = true, nOut)) {
      case (?s) {
        flags := ?Array.tabulate<Bool>(nOut, func(_) = false);
        spenders := ?s;
        null;
      };
      case null ?SPENDERS_OVER;
    };
    ?({
      txid;
      block = null;
      index = null;
      forks;
      body = #ok(bodyOf(tx, prevouts, flags, spenders));
      fee = ?e.fee;
      prevouts_missing = prevoutsMissing;
      spent_missing = spentMissing;
      mempool;
      conflicts = null;
      record = null;
    }, not lost);
  };

  // A transaction read, its place not yet (`placed`): with whether to
  // read it.
  public type Unplaced = (Tx, Bool);

  // A mempool transaction's place, where `unconfirmed` said to read it,
  // unless the budget ran out while it was read (Mempool.viewer's `stop`).
  public func placed(r : Reads, (t, place) : Unplaced) : Tx {
    if (not place) return t;
    let ?pool = r.pool else return t;
    let ?m = t.mempool else return t;
    let view = do ? {
      let v = pool.view(t.txid)!;
      if (pool.stopped()) null!;
      v;
    };
    { t with mempool = ?{ m with view } };
  };

  // A transaction's conflicts (step 2d), where the budget fits them: a
  // fixed cost for the group's walk and ranking, and the bytes of what
  // it answers.
  public let COST_CONFLICTS : Nat = 5_000_000;
  public let CONFLICT_BYTES : Nat = 200;
  public let VERSION_BYTES : Nat = 100;

  func withConflicts(r : Reads, t : Tx) : Tx {
    let ?pool = r.pool else return t;
    if (not r.budget.fits(CONFLICT_BYTES, COST_CONFLICTS)) return t;
    let ?c = pool.conflicts(t.txid) else return t;
    let n = CONFLICT_BYTES + VERSION_BYTES * c.versions.size() + 32 * c.replaces.size();
    if (n > r.budget.bytesLeft()) return t;
    r.budget.take(n);
    { t with conflicts = ?c };
  };

  // The transaction `txid` (internal byte order): where it is, and, in
  // the best chain's indexed blocks or else in the mempool, its detail
  // with what the budget allows.
  public func tx(r : Reads, txid : Blob) : Tx = placed(r, txOf(r, txid));

  // `tx`, its place not read yet (`placed`): with whether to read it.
  func txOf(r : Reads, txid : Blob) : Unplaced {
    func none(e : Error, forks : [TxBlock]) : (Tx, Bool) = ({
      txid;
      block = null;
      index = null;
      forks;
      body = #err e;
      fee = null;
      prevouts_missing = null;
      spent_missing = null;
      mempool = null;
      conflicts = null;
      record = null;
    }, false);
    if (txid.size() != 32) return none(#invalid("a txid is 32 bytes, " # txid.size().toText() # " given"), []);
    let forks = r.chain.txLocations(txid).forks.map<Chain.TxForkLoc, TxBlock>(
      func(x) = {
        hash = x.hash;
        height = x.height;
        time = switch (r.chain.byHashInternal(x.hash)) { case (?b) HeaderValue.timeOf(b.value); case null 0 };
        position = x.position;
      }
    );
    let ?l = r.chain.indexedTxLocation(txid) else {
      switch (unconfirmed(r, txid, forks)) {
        case (?(t, place)) return (withConflicts(r, t), place);
        case null {};
      };
      let orPool = switch (r.pool) { case (?_) ", nor in the mempool"; case null "" };
      return none(#not_found("Transaction not in the best chain's indexed blocks" # orPool # (if (forks.size() > 0) " (fork blocks hold it; their transactions' bytes aren't kept)" else "")), forks);
    };
    let ?b = r.chain.canonicalAt(l.height) else return none(#not_found("Transaction not found"), forks);
    switch (detail(r, b, l.position, txid, ?l.index, forks, true)) {
      case (?t) (withConflicts(r, t), false);
      case null none(#internal("a transaction that must be answered wasn't"), forks);
    };
  };

  // The transactions `txids`, each as `tx` answers it, in the order asked;
  // more than TXS_LIMIT, or one that isn't 32 bytes, is #invalid (so no
  // answer echoes a txid the budget didn't count). Their places are read
  // after all of them (`placed`).
  public func txs(r : Reads, txids : [Blob]) : { #ok : [Tx]; #err : Error } = switch (txsUnplaced(r, txids)) {
    case (#ok read) #ok(read.map<Unplaced, Tx>(func(x) = placed(r, x)));
    case (#err e) #err e;
  };

  // `txs`, their places not read yet: main.mo's `get` reads them after
  // every other part asked for.
  public func txsUnplaced(r : Reads, txids : [Blob]) : { #ok : [Unplaced]; #err : Error } {
    if (txids.size() > TXS_LIMIT) return #err(#invalid("at most " # TXS_LIMIT.toText() # " txids a query, " # txids.size().toText() # " given"));
    for (k in txids.keys()) if (txids[k].size() != 32) return #err(#invalid("txid " # k.toText() # ": a txid is 32 bytes, " # txids[k].size().toText() # " given"));
    #ok(txids.map<Blob, Unplaced>(func(t) = txOf(r, t)));
  };

  // A page of canonical block `b`'s transactions from `start`: `max` of
  // them (at most PAGE_LIMIT), fewer where the budget ends (`next`), at
  // least one. Errors as `/block/:hash/txs`: a block whose txids aren't
  // indexed, a fork block; a start past the last. A `max` of 0 is
  // #invalid: its page would hold nothing, and its `next` be its start.
  public func page(r : Reads, b : Chain.StoredBlock, start : Nat, max : Nat) : { #ok : TxPage; #err : Error } {
    if (max == 0) return #err(#invalid("max is 0: a page holds at least one transaction"));
    let ?n = r.chain.txCountOf(b) else return #err(#not_found("Block transactions not indexed"));
    if (not Chain.isOnCanonical(b)) return #err(#not_found("Block transactions are served for the best chain's blocks only"));
    if (start >= n) return #err(#invalid("start index out of range: the block has " # n.toText() # (if (n == 1) " transaction" else " transactions")));
    let count = Nat.min(Nat.min(max, PAGE_LIMIT), n - start : Nat);
    let txids = r.chain.blockTxidsOf(b, start, count);
    let out = List.empty<Tx>();
    label items for (i in txids.keys()) {
      let f = do ? { r.chain.txIndexOf(txids[i])!.0 };
      switch (detail(r, b, start + i, txids[i], f, [], i == 0)) {
        case (?t) out.add(t);
        case null break items;
      };
    };
    let end = start + out.size();
    #ok { start; txs = out.toArray(); next = if (end < n) ?end else null };
  };

  // ------------------------------------------------------------------
  // A script's UTXOs.
  // ------------------------------------------------------------------

  // `script`'s unspent outputs: their count and sum, and a page of `max`
  // (at most UTXO_LIMIT), newest first, after the UTXO `after` (the last
  // of the page before), as `/address/:address/utxo` pages them; then its
  // mempool (`withMempool`).
  public func utxos(r : Reads, sha : Sha256.Digest, script : Blob, after : ?Outpoint, max : Nat) : { #ok : ScriptUtxos; #err : Error } = switch (utxosOnly(r, sha, script, after, max)) {
    case (#ok u) #ok(withMempool(r, sha, script, u));
    case (#err e) #err e;
  };

  // `u`, a page of `script`'s UTXOs, with its mempool: the script's
  // counted transactions (Mempool.scriptIn); the first MEMPOOL_UTXOS of
  // the outputs they pay it that none of them spends (Mempool.outputsIn),
  // each with the height of the block that holds it, if one does (a lookup
  // in the txid index, as a spender's: COST_SPENDER); and each UTXO's
  // spender, the live one that `/utxo` leaves the UTXO out for
  // (Mempool.outputsIn's `spender`: a block's, else a counted one; a
  // transaction's outputs name the ranking's first, `spendersOf`). As it
  // was, its mempool null, without a mempool or where the budget ran out
  // while it was read (Mempool.viewer's `stop`, or the reply's bytes).
  public func withMempool(r : Reads, sha : Sha256.Digest, script : Blob, u : ScriptUtxos) : ScriptUtxos {
    let ?pool = r.pool else return u;
    let budget = r.budget;
    sha.reset();
    sha.writeBlob(script);
    let hash = sha.sum();
    let m = pool.script(hash);
    let outputs = pool.scriptOutputs(hash);
    func heightOf(txid : Blob) : ?Nat = do ? { r.chain.indexedTxLocation(txid)!.height };
    // One more than are listed, to know whether there are others.
    let listed : [Esplora.PoolOutput] = switch (do ? { outputs!.unspent(null, MEMPOOL_UTXOS + 1)! }) {
      case (?l) l;
      case null [];
    };
    let shown = Nat.min(listed.size(), MEMPOOL_UTXOS);
    let mine = List.empty<MempoolUtxo>();
    // A transaction's outputs are neighbors in the list: its block is
    // looked up once.
    var last : ?(Blob, ?Nat) = null;
    for (i in Nat.range(0, shown)) {
      let o = listed[i];
      if (not budget.fits(MEMPOOL_UTXO_BYTES, COST_SPENDER)) return u;
      budget.take(MEMPOOL_UTXO_BYTES);
      let height = switch last {
        case (?(t, h)) if (t == o.txid) h else heightOf(o.txid);
        case null heightOf(o.txid);
      };
      last := ?(o.txid, height);
      mine.add({ txid = o.txid; vout = o.vout.toNat32(); value = o.value.toNat64(); height });
    };
    let page = List.empty<Utxo>();
    for (x in u.utxos.values()) {
      let spender : ?Spender = switch (do ? { outputs!.spender(x.txid, x.vout.toNat())! }) {
        case null null;
        case (?(s, vin)) {
          if (not budget.fits(SPENDER_BYTES, COST_SPENDER)) return u;
          budget.take(SPENDER_BYTES);
          ?{ txid = s; vin; height = heightOf(s) };
        };
      };
      page.add({ x with spender });
    };
    if (pool.stopped()) return u;
    {
      u with utxos = page.toArray();
      mempool = ?{ m with utxos = mine.toArray(); more = listed.size() > MEMPOOL_UTXOS };
    };
  };

  // `utxos`, its mempool not read yet (null): main.mo's `get` reads it
  // after every other part asked for.
  public func utxosOnly(r : Reads, sha : Sha256.Digest, script : Blob, after : ?Outpoint, max : Nat) : { #ok : ScriptUtxos; #err : Error } {
    let en = switch (r.ready()) {
      case (#ok en) en;
      case (#err e) return #err e;
    };
    let limit = Nat.min(max, UTXO_LIMIT);
    let rec = en.state.set.addressOf(sha, script);
    let gone = #invalid("the cursor is not an unspent output of this script (spent since the page before?): start over");
    let key : ?Blob = switch after {
      case null null;
      case (?o) {
        let ?(f, _) = r.chain.txIndexOf(o.txid) else return #err gone;
        if (o.vout > UtxoKey.MAX_VOUT7) return #err gone;
        ?UtxoSet.keyOf(f, o.vout.toNat());
      };
    };
    // One more than the page, to know whether another follows.
    let listed : [UtxoSet.Listed] = switch (rec, key) {
      case (null, null) [];
      case (null, ?_) return #err gone;
      case (?x, _) switch (en.state.set.listNewest(x, key, limit + 1)) {
        case (?l) l;
        case null return #err gone;
      };
    };
    let shown = Nat.min(limit, listed.size());
    let out = List.empty<Utxo>();
    var i = 0;
    while (i < shown) {
      let u = listed[i];
      let (txid, height) = switch (r.chain.txidAtIndex(u.f)) {
        case (?x) x;
        case null return #err(#internal("no txid at index " # u.f.toText()));
      };
      out.add({ txid; vout = u.vout.toNat32(); value = u.amount.toNat64(); height; spender = null });
      i += 1;
    };
    r.budget.take(64 * shown);
    let page = out.toArray();
    let (count, balance) = switch rec { case (?x) (x.count, x.balance); case null (0, 0) };
    #ok {
      count;
      balance;
      utxos = page;
      next = if (listed.size() > limit and shown > 0) ?{ txid = page[shown - 1].txid; vout = page[shown - 1].vout } else null;
      height = switch (r.raw.newest) { case (?(_, h)) h; case null 0 };
      in_progress = do ? { en.state.block!.height };
      mempool = null;
    };
  };

};
