// The mempool, first-seen (step 2c in docs/utxo-set-spec.md, "Block
// uploads and the mempool").
//
// The upload: `push_mempool` (main.mo) takes a batch of raw transactions,
// parents first, or a single one. Three passes share one filter
// (`filter`), so that the update repeats the checks of its `inspect`:
//   - `inspect` rejects a batch when any transaction fails it, and verifies
//     a sample of its signatures in Motoko (`inspect` below): a rejected
//     message costs nothing, and gives no reason;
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
// the ancestor and descendant limits); first seen: no input already spent
// in the mempool or earlier in the batch; the global cap. The scripts run
// under FLAGS.
//
// The store: each transaction with its outputs, available to its children,
// and a spent-by map, outpoint -> (txid, vin), with one spender per
// outpoint: the first seen wins (2d replaces this with conflict groups). A
// global cap on the transactions' bytes rejects uploads when full (2e
// replaces it with eviction). It lives on the heap, `transient` in
// main.mo: an upgrade drops it, and the uploader sends the node's whole
// mempool again at its start.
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
//     spends (`applied`, BlockEngine.Engine.onApply). The mempool's
//     spender of it is the transaction itself, which is removed, or a
//     conflicting one, which is dropped with its descendants. Until the
//     block is applied whole, they are kept in a journal and their
//     outpoints stay reserved; if the block is undone, they come back.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Iter "mo:core/Iter";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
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

  // A batch's estimated cost in the update (`costOf`), as a raw chunk's:
  // over it, `inspect` rejects the batch, unless it holds one transaction
  // (spec, "A transaction over it alone": DTS).
  public let BATCH_LIMIT : Nat = 1_800_000_000;

  // The most transactions in a batch.
  public let MAX_BATCH : Nat = 1_000;

  // The verifications of one verifier call (Check.cost: a multisig unit
  // counts its keys): 3.9B instructions in the verifier.
  public let MAX_VERIFICATIONS : Nat = 2_500;

  // The signature checks `inspect` verifies, at most, by their worst case.
  public let SAMPLE : Nat = 3;

  // What `inspect` leaves unspent of its 200M instructions, and a Motoko
  // signature check's instructions: about 52M (step 2a).
  public let INSPECT_LIMIT : Nat = 190_000_000;
  public let COST_VERIFY : Nat = 55_000_000;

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
  };

  public type State = {
    txs : Map.Map<Blob, Entry>;
    spentBy : Map.Map<Blob, (Blob, Nat)>;
    recent : List.List<Blob>;
    var bytes : Nat;
    var vsize : Nat;
    var fees : Nat;
    var cap : Nat; // CAP_BYTES; tests set a smaller one
    var admitted : Nat;
    var rejected : Nat;
    var removed : Nat; // applied by the raw upload
    var dropped : Nat; // conflicting with an applied transaction, or its descendant
    var calls : Nat; // verifier calls in flight
    // The txid of the transaction the block engine applies (`spent`), by
    // its F, for the block in progress only.
    var lastF : ?Nat;
    var lastTxid : Blob;
    // What the block in progress removed (true) and dropped (false), put
    // back if it's undone (`applied`), and their bytes, which count
    // against the cap until the block is applied whole.
    journal : List.List<(Entry, Bool)>;
    var journalBytes : Nat;
    // The journal's transactions by txid: the limits count them as in the
    // mempool, since an undo puts them back (`linked`).
    journaled : Map.Map<Blob, Entry>;
  };

  public func new() : State = {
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
    var calls = 0;
    var lastF = null;
    var lastTxid = "";
    journal = List.empty();
    var journalBytes = 0;
    journaled = Map.empty();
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
    label scan for ((key, (c, _)) in self.spentBy.entriesFrom(Blob.compare, Policy.outpoint(txid, 0))) {
      if (not hasPrefix(key, txid)) break scan;
      if (self.txs.containsKey(Blob.compare, c) and out.find(func(x : Blob) : Bool = x == c) == null) out.add(c);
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
      label scan for ((key, (c, _)) in self.spentBy.entriesFrom(Blob.compare, Policy.outpoint(t, 0))) {
        if (not hasPrefix(key, t)) break scan;
        if (counts(c) and seen.find(func(x : Blob) : Bool = x == c) == null) {
          seen.add(c);
          if (seen.size() > limit) return seen.toArray();
          queue.add(c);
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
  // update: a coinbase's maturity and BIP68. `stop()` ends the checks
  // when inspect's instructions run short.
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
    var inSum = 0;
    for (input in tx.inputs.values()) {
      if (stop()) return #rejected(if full OVER_UPDATE else OVER_INSPECT);
      let key = Policy.outpoint(input.prevTxid, input.prevVout);
      if (self.spentBy.containsKey(Blob.compare, key) or batch.spends.containsKey(Blob.compare, key)) return #rejected "txn-mempool-conflict";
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
    // Ancestors: each parent and its ancestors.
    let (ancestors, below, gains) = switch (limits(self, batch, txid, parents.toArray())) {
      case (#ok l) l;
      case (#err e) return #rejected e;
    };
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
    };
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

  // Why inspect stopped its filter: no room left for its sample. Why the
  // update stopped its filter, or the callback its admission.
  public let OVER_INSPECT = "over what inspect can check with its sample: send a smaller batch";
  public let OVER_UPDATE = "over the instructions the update can spend on a batch: send a smaller batch";

  // The batch's transactions, each checked against the mempool and the
  // transactions before it that passed, in order. `full` and `stop`: see
  // `checkOne`.
  public func filter(self : State, b : Base, d : Sha256.Digest, raws : [Blob], full : Bool, stop : () -> Bool) : [Item] {
    let batch = emptyBatch();
    raws.map<Blob, Item>(
      func raw {
        if (stop()) return { raw; txid = ""; outcome = #rejected(if full OVER_UPDATE else OVER_INSPECT) };
        let tx = switch (BitcoinTx.parse(raw)) {
          case (#ok t) t;
          case (#err e) return { raw; txid = ""; outcome = #rejected("TX decode failed: " # e) };
        };
        let txid = BitcoinTx.txid(d, raw, tx);
        let outcome = checkOne(self, b, batch, raw, tx, txid, full, stop);
        switch outcome {
          case (#ok ok) {
            batch.passed.add(Blob.compare, txid, ok);
            for (input in tx.inputs.values()) batch.spends.add(Blob.compare, Policy.outpoint(input.prevTxid, input.prevVout), ());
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
  // least one is new, the batch fits; then a sample of its signatures,
  // verified in Motoko (`sample`). The filter stops, and the batch is
  // rejected, where what is left of inspect's instructions (`counter`)
  // would no longer hold the sample: SAMPLE checks for a batch, one for a
  // single transaction.
  public func inspect(self : State, b : Base, d : Sha256.Digest, raws : [Blob], seed : Nat64, counter : () -> Nat64) : Bool {
    let need = if (raws.size() == 1) 1 else SAMPLE;
    let items = filter(self, b, d, raws, false, func() = counter().toNat() + need * COST_VERIFY > INSPECT_LIMIT);
    for (it in items.values()) switch (it.outcome) {
      case (#rejected _) return false;
      case _ {};
    };
    if (sizeError(items, 0) != null) return false;
    let (_, fresh) = batchCost(items);
    if (fresh == 0) return false;
    sample(items, seed, counter);
  };

  // xorshift64: the sample's positions, from the node's time.
  func xorshift(x : Nat64) : Nat64 {
    var y = if (x == 0) 0x9e37_79b9_7f4a_7c15 : Nat64 else x;
    y ^= y << 13;
    y ^= y >> 7;
    y ^= y << 17;
    y;
  };

  // The sample (see `inspect`): inputs at random across the batch, seeded
  // with `seed`, one at a time, each run in the interpreter, while the
  // worst-case checks taken stay at SAMPLE or below; a single new
  // transaction's inputs in order, its first SAMPLE checks. A failing
  // script or check rejects the batch, and so does a batch whose sample
  // the instructions left (`counter`) can't hold; a single transaction
  // needs one check at least (none if it has none, as an anchor spend).
  // An input whose worst case is over what is left of SAMPLE (a multisig
  // of more keys) is skipped.
  public func sample(items : [Item], seed : Nat64, counter : () -> Nat64) : Bool {
    let oks = List.empty<Ok>();
    for (it in items.values()) switch (it.outcome) {
      case (#ok ok) oks.add(ok);
      case _ {};
    };
    var total = 0;
    for (ok in oks.values()) total += ok.tx.inputs.size();
    if (total == 0) return true;
    var random = seed;
    let single = oks.size() == 1;
    var taken = 0; // worst-case checks verified
    var tries = 0;
    var next = 0; // a single transaction's next input
    let contexts = Map.empty<Nat, Interpreter.Context>();
    while (taken < SAMPLE and tries < 2 * SAMPLE + 2 and (not single or next < total)) {
      tries += 1;
      let at = if (single) { next += 1; next - 1 : Nat } else {
        random := xorshift(random);
        (random % total.toNat64()).toNat();
      };
      // The transaction and its input.
      var j = 0;
      var k = at;
      while (k >= oks.at(j).tx.inputs.size()) { k -= oks.at(j).tx.inputs.size(); j += 1 };
      let ok = oks.at(j);
      let estimate = Checks.estimate(ok.tx, k, ok.spent[k].script);
      if (counter().toNat() + estimate + COST_VERIFY > INSPECT_LIMIT) return single and taken > 0;
      let ctx = switch (contexts.get(Nat.compare, j)) {
        case (?c) c;
        case null {
          let c = Interpreter.context(ok.tx, ok.spent);
          contexts.add(Nat.compare, j, c);
          c;
        };
      };
      let out = List.empty<Check.Check>();
      switch (Interpreter.verifyInput(ctx, k, FLAGS, out)) {
        case (#err _) return false;
        case (#ok) {};
      };
      var worst = 0;
      for (c in out.values()) worst += Check.cost(c);
      if (taken + worst <= SAMPLE) {
        if (counter().toNat() + worst * COST_VERIFY > INSPECT_LIMIT) return single and taken > 0;
        for (c in out.values()) if (not Check.verify(c)) return false;
        taken += worst;
      };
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

  // What may have changed for a transaction that passed the filter while
  // the set stayed the same: another upload admitted it, or a transaction
  // spending one of its outpoints, or not its parents from the batch; the
  // txid upload indexed a block that holds it; the cap; the ancestor and
  // descendant limits.
  func recheck(self : State, b : Base, batch : Batch, raw : Blob, txid : Blob, ok : Ok) : Outcome {
    if (self.txs.containsKey(Blob.compare, txid)) return #known;
    if (b.chain.txIndexOf(txid) != null) return #rejected "txn-already-known: in a block";
    if (self.bytes + self.journalBytes + raw.size() > self.cap) return #rejected "mempool full";
    for (input in ok.tx.inputs.values()) {
      if (self.spentBy.containsKey(Blob.compare, Policy.outpoint(input.prevTxid, input.prevVout))) return #rejected "txn-mempool-conflict";
    };
    for (p in ok.parents.values()) if (not self.txs.containsKey(Blob.compare, p)) return #rejected "bad-txns-inputs-missingorspent";
    switch (limits(self, batch, txid, ok.parents)) {
      case (#ok((ancestors, below, gains))) #ok { ok with ancestors; below; gains };
      case (#err e) #rejected e;
    };
  };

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
    Array.tabulate<Verdict>(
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
                insert(self, d, it.raw, it.txid, now_, now);
                // Its ancestors gain it and its descendants; a returning
                // parent gives its descendants new ancestors.
                for (k in now_.ancestors.keys()) switch (memo.downs.get(Blob.compare, now_.ancestors[k])) {
                  case (?n) memo.downs.add(Blob.compare, now_.ancestors[k], n + now_.gains[k]);
                  case null {};
                };
                if (now_.below.size() > 0) memo.ups.clear();
                { txid = it.txid; outcome = #admitted };
              };
            };
          };
        };
      },
    );
  };

  func insert(self : State, d : Sha256.Digest, raw : Blob, txid : Blob, ok : Ok, now : Int) {
    let e : Entry = {
      txid;
      wtxid = if (ok.tx.segwit) BitcoinTx.wtxid(d, raw) else txid;
      raw;
      outputs = ok.tx.outputs;
      prevouts = ok.tx.inputs.map<BitcoinTx.Input, Blob>(func i = Policy.outpoint(i.prevTxid, i.prevVout));
      prevTxids = ok.tx.inputs.map<BitcoinTx.Input, Blob>(func i = i.prevTxid);
      fee = ok.fee;
      weight = ok.tx.weight;
      vsize = ok.vsize;
      time = now;
    };
    add(self, e);
    self.admitted += 1;
    self.recent.add(txid);
    if (self.recent.size() > 2 * RECENT) {
      let keep = self.recent.toArray().sliceToArray(self.recent.size() - RECENT : Nat, self.recent.size());
      self.recent.clear();
      for (t in keep.values()) self.recent.add(t);
    };
  };

  // `e` into the store.
  func add(self : State, e : Entry) {
    self.txs.add(Blob.compare, e.txid, e);
    for (k in e.prevouts.keys()) self.spentBy.add(Blob.compare, e.prevouts[k], (e.txid, k));
    self.bytes += e.raw.size();
    self.vsize += e.vsize;
    self.fees += e.fee;
  };

  // ------------------------------------------------------------------
  // The sync: the raw upload's spends.
  // ------------------------------------------------------------------

  // What the block engine does (BlockEngine.Engine.onApply). A spend acts
  // at once (`spent`), so that an upload can't take the outpoint while
  // the block is in progress; what it removes and drops goes into the
  // journal, and the outpoints they spend stay reserved for them (an
  // upload spending one is a conflict). The block applied whole, its
  // spends stand: the reservations are released and the journal is
  // cleared. An undo begins: the block in progress, if any, is the first
  // undone, so what its spends removed and dropped comes back.
  public func applied(self : State, chain : Chain.State, a : BlockEngine.Apply) {
    switch a {
      case (#spend(f, txid, vout)) spent(self, chain, f, txid, vout);
      case (#finish) {
        for ((e, _) in self.journal.values()) if (not self.txs.containsKey(Blob.compare, e.txid)) release(self, e);
        self.journal.clear();
        self.journaled.clear();
        self.journalBytes := 0;
        self.lastF := null;
      };
      case (#undo) {
        restore(self);
        self.lastF := null;
      };
    };
  };

  // The journal's transactions back into the store, each unless it's
  // there again. Their outpoints were reserved for them, so none has
  // another spender; one that has (it can't) is released instead.
  func restore(self : State) {
    for ((e, removed) in self.journal.values()) {
      if (not self.txs.containsKey(Blob.compare, e.txid)) {
        if (e.prevouts.all(func(k : Blob) : Bool = reservedFor(self, k, e.txid))) {
          add(self, e);
          if (removed) self.removed -= Nat.min(1, self.removed) else self.dropped -= Nat.min(1, self.dropped);
        } else release(self, e);
      };
    };
    self.journal.clear();
    self.journaled.clear();
    self.journalBytes := 0;
  };

  // Whether outpoint `k` is free or spent by `txid`.
  func reservedFor(self : State, k : Blob, txid : Blob) : Bool = switch (self.spentBy.get(Blob.compare, k)) {
    case (?(s, _)) s == txid;
    case null true;
  };

  // A journaled transaction's reservations, released.
  func release(self : State, e : Entry) {
    for (key in e.prevouts.values()) switch (self.spentBy.get(Blob.compare, key)) {
      case (?(s, _)) if (s == e.txid) self.spentBy.remove(Blob.compare, key);
      case null {};
    };
  };

  // Output `vout` of `prevTxid` is spent by the transaction at F `f`,
  // which the raw upload applies. If the mempool's spender of it is that
  // transaction, it's removed; if another, that one is dropped with its
  // descendants. The applied transaction's txid is looked up once for its
  // inputs, and never across an undo or a block (`applied`).
  func spent(self : State, chain : Chain.State, f : Nat, prevTxid : Blob, vout : Nat) {
    if (self.txs.size() == 0) return;
    let ?(s, _) = spender(self, prevTxid, vout) else return;
    if (self.lastF != ?f) {
      self.lastF := ?f;
      self.lastTxid := switch (chain.txidAtIndex(f)) { case (?(t, _)) t; case null "" };
    };
    if (s == self.lastTxid) {
      switch (self.txs.get(Blob.compare, s)) {
        case (?e) { removeAll(self, [e], true); self.removed += 1 };
        case null {};
      };
    } else {
      let gone = subtree(self, s);
      removeAll(self, gone, false);
      self.dropped += gone.size();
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

  // Remove `gone` (a transaction with its descendants, or one alone, the
  // applied one: `removed`), into the journal. The outpoints they spend
  // stay in the spent-by map, reserved, until the block is applied whole
  // or undone (`applied`).
  func removeAll(self : State, gone : [Entry], removed : Bool) {
    for (e in gone.values()) {
      self.journal.add((e, removed));
      self.journaled.add(Blob.compare, e.txid, e);
      self.journalBytes += e.raw.size();
      self.txs.remove(Blob.compare, e.txid);
      self.bytes -= Nat.min(e.raw.size(), self.bytes);
      self.vsize -= Nat.min(e.vsize, self.vsize);
      self.fees -= Nat.min(e.fee, self.fees);
    };
  };

  // ------------------------------------------------------------------
  // Reads.
  // ------------------------------------------------------------------

  public func get(self : State, txid : Blob) : ?Entry = self.txs.get(Blob.compare, txid);

  // The mempool's spender of output `vout` of `txid`, and its input; not
  // a journaled transaction that only reserves it.
  public func spender(self : State, txid : Blob, vout : Nat) : ?(Blob, Nat) {
    if (vout >= 0x1_0000_0000) return null;
    switch (self.spentBy.get(Blob.compare, Policy.outpoint(txid, vout.toNat32()))) {
      case (?(s, vin)) if (self.txs.containsKey(Blob.compare, s)) ?(s, vin) else null;
      case null null;
    };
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

  // The outputs each input of `e` spends: in the mempool or the set (a
  // parent the raw upload applied since is in the set).
  public func prevoutsOf(self : State, chain : Chain.State, en : BlockEngine.Engine, tx : BitcoinTx.Tx) : [?Types.TxOut] {
    tx.inputs.map<BitcoinTx.Input, ?Types.TxOut>(
      func input {
        let v = input.prevVout.toNat();
        switch (self.txs.get(Blob.compare, input.prevTxid)) {
          case (?p) return if (v < p.outputs.size()) ?{ value = p.outputs[v].value.toNat(); script = p.outputs[v].script } else null;
          case null {};
        };
        let ?(f, _) = chain.txIndexOf(input.prevTxid) else return null;
        switch (en.state.set.get(f, v)) {
          case (?c) ?{ value = c.amount; script = c.script };
          case null null;
        };
      }
    );
  };

  // The routes' view (Esplora.Pool): the mempool's transactions that no
  // block whose txids are complete holds.
  public func pool(self : State, chain : Chain.State, set : ?BlockEngine.Engine) : Esplora.Pool {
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
        let ?en = set else return null;
        let #ok tx = BitcoinTx.parse(e.raw) else return null;
        ?{ tx; prevouts = prevoutsOf(self, chain, en, tx); fee = e.fee };
      };
      outputs = func(txid : Blob) : ?Nat = switch (pending(txid)) {
        case (?e) ?e.outputs.size();
        case null null;
      };
      spender = func(txid : Blob, vout : Nat) : ?(Blob, Nat) = spender(self, txid, vout);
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
              out.add({ txid = e.txid; fee = e.fee; vsize = e.vsize; value });
            };
            case null {};
          };
        };
        out.toArray();
      };
    };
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
