// The block engine of step 1c (docs/utxo-set-spec.md, "Implementation
// stages", 1c.3), and the snapshot loader (1c.4): what applies blocks and
// snapshot chunks to the UTXO set. Step 1e adds the undo log (UndoLog):
// every change applying makes is logged, a block is undone from its log
// (`undoStep`), and long scripts are freed late (`freeStep`).
//
// The raw upload (RawBlocks) drives it. RawBlocks checks each transaction
// against its hashes and writes it to the raw buffer; this module applies
// what's in the buffer, in block order, from a cursor:
//   - the block in progress, its transaction `applied`, and inside a
//     transaction over the call's budget the next input or output;
//   - per transaction: its inputs (each previous txid to its F through the
//     txid trie, then the outpoint spent), then its outputs (added; an
//     unspendable one is counted but not stored);
//   - per block: the fees and each transaction's fee rate, the coinbase's
//     outputs, and at the end the coinbase check.
// A step applies what fits its instruction budget (`budget`, the
// instruction counter in a canister) and stops between two inputs or
// outputs; the next step goes on from there, reading the bytes back from
// the raw buffer (spec "Storing apart from applying": the steps are the
// canister's chain of self-calls, main.mo).
//
// The three checks ("Checks that come free" under Stage 1):
//   1. every spent outpoint is in the set;
//   2. the coinbase pays at most the subsidy plus the fees, at the block's
//      end;
//   3. the txid hash, which RawBlocks makes in the update.
// Applying also finds a transaction whose outputs exceed its inputs; that
// fails like the first two. Since step 1e a failure undoes what the block
// applied and flags it (RawBlocks); `halted` holds why the set halted: a
// reorg below the window or one that displaced the snapshot's block.
//
// The undo log (step 1e): the engine's stable type can't gain a field
// without a migration, which must not rewrite or walk the set, so the log
// is a stable value of its own (UndoLog.State) and `Engine` pairs the two.
// Applying logs each change as it makes it: per input a Removed record,
// then an Address deleted record if its address went; per stored output
// the Probed records of the flags its insert set, then an Added record. A
// deleted record's long script stays allocated until its block's log
// leaves the window. Undo replays the newest log in reverse, one input or
// output at a time (`undoStep`), so the set is exactly as it was right
// after each change when that change is undone.
//
// The deletion index (step 1g, DeletionIndex): each Address deleted record
// is also entered there, by the record's key, so that a query finds the
// script an input of the window spent. A stable value of its own beside the
// log, paired in `Engine` too; a block's entries open with its log, are
// sorted when it completes, and go when it is undone.
//
// The loader: the snapshot's chunks, in index order, each with its merkle
// proof against the pinned root (Snapshot), checked in the update as in
// `inspect`. Each transaction's txid must be the txid trie's at its F, at
// a height no higher than the snapshot's, and (F, vout) must increase
// strictly across the whole load. The raw upload waits until the last
// chunk is in.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

import Script "mo:bitcoin-primitives/Script";
import Tx "mo:bitcoin-primitives/Tx";

import Chain "Chain";
import DeletionIndex "DeletionIndex";
import RawProgress "RawProgress";
import Snapshot "Snapshot";
import UndoLog "UndoLog";
import UtxoSet "UtxoSet";

module {

  // ---------------------------------------------------------------------
  // The step's budget.
  // ---------------------------------------------------------------------

  // A step's budget for applying, by the instruction counter (spec
  // "Storing apart from applying"): 20B since 2026-12-14 (1.8B before, a
  // step a round), so a mainnet block, 12–17B, is applied in one step: a
  // message over several rounds (DTS), while the canister's other updates
  // wait. The worst block consensus allows (about 111K outputs, some
  // 34–45B) takes two or three, each within the message's 40B, with room
  // for what runs past the budget (the last input or output, the block's
  // end, the mempool's settle).
  public let APPLY_LIMIT : Nat = 20_000_000_000;

  // ---------------------------------------------------------------------
  // Types.
  // ---------------------------------------------------------------------

  // A transaction applied in part.
  public type Cursor = { input : Nat; output : Nat; inSum : Nat; outSum : Nat };

  // The block being applied.
  public type Block = {
    hash : Blob;
    height : Nat;
    firstTx : Nat; // F of its coinbase
    txCount : Nat;
    var applied : Nat; // transactions [0, applied) are applied whole
    var cursor : ?Cursor; // transaction `applied`, applied in part
    var fees : Nat;
    var coinbaseOut : Nat; // every output of the coinbase, stored or not
    // Each non-coinbase transaction's fee rate (milli-sat/vB) and weight,
    // two entries a transaction (see `finishBlock`).
    rates : List.List<Nat32>;
  };

  public type State = {
    set : UtxoSet.State;
    pin : Snapshot.Pin;
    var loaded : Nat; // snapshot chunks accepted
    var lastKey : ?(Nat, Nat); // the last (F, vout) loaded
    var loadedCoins : Nat;
    var halted : ?Text; // a reorg below the window (1d: also a failed check)
    var block : ?Block;
    var blocks : Nat; // blocks applied
    var inputs : Nat; // inputs applied (spent), ever
    var outputs : Nat; // outputs applied (stored or not), ever
    // Step 1d's interim rule, until the undo log (1e): the raw upload takes
    // a block only when this many headers are above it. 0: no lag (1e on).
    var lag : Nat;
  };

  // The engine with its undo log (step 1e), the log's deletion index
  // (step 1g) and the raw upload's blocks stored ahead of the block being
  // applied (`ahead`, RawBlocks, in height order; "Storing apart from
  // applying"): four stable values, paired for each call. `ratesFrom`:
  // the lowest height whose record's fee rates follow Core's rule (see
  // `feeRate`), so are served; the blocks begun before the rule have
  // others (main.mo). `onApply`: what the engine does, for the mempool's
  // sync (step 2c, Mempool.applied); see `Apply`.
  public type Engine = {
    state : State;
    log : UndoLog.State;
    index : DeletionIndex.State;
    ratesFrom : Nat;
    onApply : Apply -> ();
    ahead : List.List<RawProgress.Progress>;
  };

  // `#spend(f, txid, vout)`: the transaction at F `f` spends output `vout`
  // of `txid`, as `applyTx` spends it. `#tx`: the transaction at F `f`,
  // position `pos` of block `hash` at `height`, is applied, after its
  // spends; `rbf`, it signals replaceability (BIP125) (step 2f: its
  // record). `#finish`: the block in progress is applied whole
  // (`finishBlock`), so its spends stand. `#undo`: an undo step begins
  // (`undoStep`); the block in progress, if any, is the first to be
  // undone, so its spends so far don't stand. `#undone`: an undo is done
  // with block `hash` at `height`, of `txCount` transactions: the block in
  // progress (`inProgress`, its F), or one applied whole (null), whose
  // transactions re-enter the mempool (step 2f). `#unspend`: before that,
  // for one applied whole, each output its transaction at `pos` spent, as
  // the undo puts it back: the last transaction's last input first.
  // `#rest`: the step of the
  // chain that applies ends (RawBlocks.step, not the engine), and its
  // message with it: a block may be half applied, and the reads come
  // before the next step.
  public type Apply = {
    #spend : (Nat, Blob, Nat);
    #tx : { f : Nat; pos : Nat; hash : Blob; height : Nat; rbf : Bool };
    #finish;
    #undo;
    #unspend : { hash : Blob; height : Nat; pos : Nat; amount : Nat; script : Blob };
    #undone : { hash : Blob; height : Nat; txCount : Nat; inProgress : ?Nat };
    #rest;
  };

  // An `onApply` that does nothing.
  public func noApply(_ : Apply) {};

  public func new(config : UtxoSet.Config, pin : Snapshot.Pin) : State = {
    set = UtxoSet.new(config);
    pin;
    var loaded = 0;
    var lastKey = null;
    var loadedCoins = 0;
    var halted = null;
    var block = null;
    var blocks = 0;
    var inputs = 0;
    var outputs = 0;
    var lag = 0;
  };

  public func loading(self : State) : Bool = self.loaded < self.pin.count;

  public func halt(self : State, why : Text) {
    if (self.halted == null) self.halted := ?why;
  };

  // ---------------------------------------------------------------------
  // Subsidy and fee rates.
  // ---------------------------------------------------------------------

  // Bitcoin's bound on amounts (Core's MAX_MONEY, in CheckTransaction):
  // each output, and a transaction's outputs together, pay at most 21M BTC.
  public let MAX_MONEY : Nat = 2_100_000_000_000_000;

  // The block subsidy at `height`, in satoshis.
  public func subsidy(height : Nat) : Nat {
    let halvings = height / 210_000;
    if (halvings >= 64) 0 else 5_000_000_000 / (2 ** halvings);
  };

  let MAX_RATE : Nat = 0xffff_ffff;

  // The record's fee rates follow Core's `getblockstats`, which is what
  // mempool.space's block API serves (`extras.feeRange` and `medianFee`;
  // checked on 2026-12-08 against blocks 759,892 and 978,500 to 979,201),
  // but in milli-sat/vB, rounded down, where Core has whole sat/vB (its
  // `(txfee * WITNESS_SCALE_FACTOR) / weight`): many blocks' median
  // is below 1 sat/vB. Saturates at 2^32 - 1 (above about 4.29M sat/vB).
  // Rounded down to whole sat/vB, each of the record's seven rates is
  // Core's: rounding down keeps the transactions' order by rate, so the
  // cumulative weight reaches a share at the same whole rate
  // (Esplora.blockOf). The records written before 2026-12-15's rule, and
  // the transactions applied before it of the block in progress at that
  // upgrade, hold whole sat/vB times 1,000.
  public func feeRate(fee : Nat, weight : Nat) : Nat32 = if (weight == 0) 0 else Nat.min(fee * 4_000 / weight, MAX_RATE).toNat32();

  // A transaction's rate and weight, as `percentiles` takes them: sorted as
  // Nat64, by rate, then by weight (Core sorts the same pairs).
  public func pack(rate : Nat32, weight : Nat32) : Nat64 = (rate.toNat64() << 32) | weight.toNat64();

  // The record's seven fee-rate statistics, Core's `minfeerate`,
  // `feerate_percentiles` and `maxfeerate`: the smallest rate; the 10th,
  // 25th, 50th, 75th and 90th percentile by weight, each the rate of the
  // first transaction, sorted by rate, at which the cumulative weight
  // reaches that share of the total (Core's CalculatePercentilesByWeight);
  // and the largest rate. Coinbase excluded; zeros for a block of its
  // coinbase alone. `txs` holds each transaction's rate and weight (`pack`).
  public func percentiles(txs : [Nat64]) : [Nat] {
    let n = txs.size();
    if (n == 0) return [0, 0, 0, 0, 0, 0, 0];
    let sorted = txs.sort(Nat64.compare);
    func rate(x : Nat64) : Nat = (x >> 32).toNat();
    var total = 0;
    for (x in sorted.values()) total += (x & 0xffff_ffff).toNat();
    // The shares as fractions: cumulative >= total * num / den, in integers
    // (Core compares with the double total / 10 etc., which is the same).
    let num = [1, 1, 1, 3, 9];
    let den = [10, 4, 2, 4, 10];
    let at = VarArray.repeat<Nat>(rate(sorted[n - 1 : Nat]), 5);
    var k = 0;
    var cumulative = 0;
    label walk for (x in sorted.values()) {
      cumulative += (x & 0xffff_ffff).toNat();
      while (k < 5 and cumulative * den[k] >= total * num[k]) {
        at[k] := rate(x);
        k += 1;
      };
      if (k == 5) break walk;
    };
    [rate(sorted[0]), at[0], at[1], at[2], at[3], at[4], rate(sorted[n - 1 : Nat])];
  };

  // ---------------------------------------------------------------------
  // A transaction's inputs and outputs.
  // ---------------------------------------------------------------------

  // What applying needs of a transaction, read up to the end of its
  // outputs: so a head of a transaction over 1 MiB has all of it. The bytes
  // were checked against their hashes already, and parsed in the update.
  public type IO = {
    segwit : Bool;
    // An input's sequence is below 0xfffffffe: it signals replaceability
    // (BIP125).
    rbf : Bool;
    inputs : [(Blob, Nat)]; // previous txid (internal order), vout
    outputs : [(Nat, Blob)]; // amount, script
    outputsEnd : Nat;
  };

  func readLE(b : Blob, at : Nat, k : Nat) : Nat {
    var x = 0;
    var i = k;
    while (i > 0) { i -= 1; x := x * 256 + b[at + i].toNat() };
    x;
  };

  func slice(b : Blob, from : Nat, len : Nat) : Blob = Array.tabulate<Nat8>(len, func(i) = b[from + i]).toBlob();

  public func parseIO(raw : Blob) : ?IO {
    let n = raw.size();
    if (n < 6) return null;
    let segwit = raw[4] == 0 and raw[5] == 1;
    var at = if (segwit) 6 else 4;
    func cs() : ?Nat {
      switch (Tx.readCompactSize(raw, at)) {
        case (#ok(v, k)) { at += k; ?v };
        case (#err _) null;
      };
    };
    let ?nIn = cs() else return null;
    if (at + nIn * 41 > n) return null;
    let inputs = VarArray.repeat<(Blob, Nat)>(("", 0), nIn);
    var rbf = false;
    var i = 0;
    while (i < nIn) {
      if (at + 36 > n) return null;
      inputs[i] := (slice(raw, at, 32), readLE(raw, at + 32, 4));
      at += 36;
      let ?sl = cs() else return null;
      at += sl;
      if (at + 4 > n) return null;
      if (readLE(raw, at, 4) < 0xffff_fffe) rbf := true;
      at += 4;
      i += 1;
    };
    let ?nOut = cs() else return null;
    if (at + nOut * 9 > n) return null;
    let outputs = VarArray.repeat<(Nat, Blob)>((0, ""), nOut);
    i := 0;
    while (i < nOut) {
      if (at + 8 > n) return null;
      let amount = readLE(raw, at, 8);
      at += 8;
      let ?len = cs() else return null;
      if (at + len > n) return null;
      outputs[i] := (amount, slice(raw, at, len));
      at += len;
      i += 1;
    };
    ?{ segwit; rbf; inputs = inputs.toArray(); outputs = outputs.toArray(); outputsEnd = at };
  };

  // ---------------------------------------------------------------------
  // Applying.
  // ---------------------------------------------------------------------

  // The block at `height` starts; its transactions come from F `firstTx`.
  // Its log opens with it, and its deletion index. A block in progress is
  // only ever left by completing it or undoing it.
  public func beginBlock(self : Engine, hash : Blob, height : Nat, firstTx : Nat, txCount : Nat) : Block {
    switch (self.state.block) {
      case (?b) {
        if (b.hash == hash) return b;
        Runtime.trap("BlockEngine: block " # height.toText() # " begins while another is in progress");
      };
      case null {};
    };
    let b : Block = {
      hash;
      height;
      firstTx;
      txCount;
      var applied = 0;
      var cursor = null;
      var fees = 0;
      var coinbaseOut = 0;
      rates = List.empty<Nat32>();
    };
    ignore self.log.open(hash, height, txCount);
    self.index.open(hash, height);
    self.state.block := ?b;
    b;
  };

  // Whether the block in progress has changed the set (step 1d: a reorg
  // that displaced it then halted the set; 1e's upgrade requires that no
  // block has). A cursor at input 0 and output 0 is a pause before the first
  // step, which changed nothing.
  public func started(b : Block) : Bool = b.applied > 0 or (
    switch (b.cursor) {
      case (?c) c.input > 0 or c.output > 0;
      case null false;
    }
  );

  // The log of block `b`, the newest.
  func logOf(self : Engine, b : Block) : UndoLog.BlockLog {
    switch (self.log.newest()) {
      case (?l) if (l.hash == b.hash) return l;
      case null {};
    };
    Runtime.trap("BlockEngine: the newest log isn't block " # b.height.toText() # "'s");
  };

  public type Step = { #done; #paused; #failed : Text };

  // Apply transaction `b.applied` of block `b`, from its cursor, while
  // `budget()` allows. `raw` is the transaction, or its head when it's over
  // 1 MiB: everything up to the end of its outputs; `size` its full
  // length. #paused leaves the cursor in it. Every change is logged as it's
  // made; a failure leaves the changes made so far, logged, for the undo.
  public func applyTx(self : Engine, chain : Chain.State, d : Sha256.Digest, b : Block, raw : Blob, size : Nat, budget : () -> Bool) : Step {
    let st = self.state;
    let log = self.log;
    let l = logOf(self, b);
    let ?io = parseIO(raw) else return #failed("transaction " # b.applied.toText() # " doesn't parse");
    let f = b.firstTx + b.applied;
    let isCoinbase = b.applied == 0;
    var c = switch (b.cursor) {
      case (?c) c;
      case null {
        log.beginTx(l, b.applied);
        ({ input = 0; output = 0; inSum = 0; outSum = 0 } : Cursor);
      };
    };
    if (not isCoinbase) {
      while (c.input < io.inputs.size()) {
        if (not budget()) { b.cursor := ?c; return #paused };
        let (txid, vout) = io.inputs[c.input];
        let ?(pf, _) = chain.txIndexOf(txid) else {
          return #failed("transaction " # b.applied.toText() # ", input " # c.input.toText() # ": no such transaction");
        };
        let ?spent = st.set.spendLate(pf, vout) else {
          return #failed("transaction " # b.applied.toText() # ", input " # c.input.toText() # ": the outpoint isn't in the set");
        };
        log.append(l, #removed { key = spent.key; amount = spent.amount; address = spent.addressKey; other = spent.other; prev = spent.prev; next = spent.next; oldest = spent.oldest });
        if (spent.deleted) {
          // Where the record goes in the log, for the deletion index.
          let at = (l.end - l.start).toNat();
          log.append(l, #deleted { key = spent.addressKey; other = spent.other; typ = spent.typ; payload = spent.payload });
          self.index.add(l.hash, l.height, spent.addressKey, spent.other, at);
          switch (UtxoSet.longScript(spent.typ, spent.payload)) {
            case (?(p, n)) l.frees.add(UndoLog.packFree(p, n));
            case null {};
          };
        };
        self.onApply(#spend(f, txid, vout));
        c := { c with input = c.input + 1; inSum = c.inSum + spent.amount };
        st.inputs += 1;
      };
    };
    while (c.output < io.outputs.size()) {
      if (not budget()) { b.cursor := ?c; return #paused };
      let (amount, script) = io.outputs[c.output];
      // Before the set adds it: with every amount bounded, a balance stays
      // far within its 8 bytes, even in a block that fails a check later
      // (the coinbase is checked at its end), so the set stores what it
      // adds and the undo can take it off again.
      if (c.outSum + amount > MAX_MONEY) {
        return #failed("transaction " # b.applied.toText() # ", output " # c.output.toText() # ": the outputs pay more than 21M BTC");
      };
      switch (st.set.add(d, f, c.output, amount, script)) {
        case (#added found) {
          if (found.created) for (q in found.passed.values()) if (not q.probed) log.append(l, #probed { key = q.key; other = q.other });
          log.append(l, #added { key = UtxoSet.keyOf(f, c.output) });
        };
        case (#unspendable) {};
      };
      c := { c with output = c.output + 1; outSum = c.outSum + amount };
      st.outputs += 1;
    };
    if (isCoinbase) {
      b.coinbaseOut := c.outSum;
    } else {
      if (c.inSum < c.outSum) return #failed("transaction " # b.applied.toText() # " pays out more than its inputs");
      let fee = c.inSum - c.outSum : Nat;
      let stripped = if (io.segwit) io.outputsEnd + 2 else size; // less marker and flag, plus the locktime
      let weight = 3 * stripped + size;
      b.fees += fee;
      b.rates.add(feeRate(fee, weight));
      b.rates.add(Nat.min(weight, MAX_RATE).toNat32());
    };
    self.onApply(#tx { f; pos = b.applied; hash = b.hash; height = b.height; rbf = not isCoinbase and io.rbf });
    b.applied += 1;
    b.cursor := null;
    #done;
  };

  // The fee fields of a block applied whole, after the coinbase check.
  public type Fees = { fees : Nat; rates : [Nat] };

  // The block is applied whole: the coinbase check, then the block is
  // complete, its deletion index sorted, and logs beyond the window leave
  // it (their frees are queued for `freeStep`). On #err nothing changes:
  // the caller undoes the block.
  public func finishBlock(self : Engine, b : Block) : Result.Result<Fees, Text> {
    let max = subsidy(b.height) + b.fees;
    if (b.coinbaseOut > max) return #err("the coinbase pays " # b.coinbaseOut.toText() # ", more than the subsidy and fees, " # max.toText());
    self.state.block := null;
    self.state.blocks += 1;
    self.index.seal(b.hash, b.height);
    self.log.trim();
    self.onApply(#finish);
    #ok { fees = b.fees; rates = ratesOf(b) };
  };

  // The record's fee rates of block `b`, applied whole. A block begun
  // before the rates followed Core's rule holds one entry a transaction (a
  // rate by vsize), not a rate and a weight: it gets zeros, and its rates
  // aren't served (main.mo's `ratesFrom`).
  func ratesOf(b : Block) : [Nat] {
    let n = b.txCount - 1 : Nat;
    if (b.rates.size() != 2 * n) return [0, 0, 0, 0, 0, 0, 0];
    percentiles(Array.tabulate<Nat64>(n, func i = pack(b.rates.at(2 * i), b.rates.at(2 * i + 1))));
  };

  // ---------------------------------------------------------------------
  // Undo (step 1e).
  // ---------------------------------------------------------------------

  // The changes of one group of records, undone in reverse.
  func undoRecords(self : Engine, records : [UndoLog.Record]) {
    let set = self.state.set;
    var i = records.size();
    while (i > 0) {
      i -= 1;
      switch (records[i]) {
        case (#added { key }) set.unadd(key);
        case (#removed r) set.unspend(r.key, r.amount, r.address, r.other, r.prev, r.next, r.oldest);
        case (#deleted r) set.recreate(r.other, r.key, r.typ, r.payload);
        case (#probed r) set.unprobe(r.other, r.key);
      };
    };
  };

  public type UndoStep = { #paused; #done : UndoLog.BlockLog };

  // Undo the marked block, the newest log, from its end, while `budget()`
  // allows: one input or output (a group of records) at a time, so a step
  // ends only between two of them. #done once its log is empty: the log is
  // popped with its deletion index, and a block in progress is dropped. The
  // caller clears the mark.
  public func undoStep(self : Engine, budget : () -> Bool) : UndoStep {
    let log = self.log;
    let l = switch (log.newest()) {
      case (?l) l;
      case null Runtime.trap("BlockEngine: an undo without a log");
    };
    if (log.undoing != ?l.hash) Runtime.trap("BlockEngine: the mark isn't on the newest log");
    self.onApply(#undo);
    let whole = switch (self.state.block) { case (?b) b.hash != l.hash; case null true };
    // The transaction of the last record: the end only moves down, so the
    // search goes on from where the last one stopped (not from `begun`
    // each time, which is quadratic in the block's transactions).
    var t = l.begun;
    while (l.end > l.start) {
      // The transaction of the last record, and its records' groups.
      while (t > 1 and l.start + l.txStarts[t - 1 : Nat].toNat64() >= l.end) t -= 1;
      let from = l.start + l.txStarts[t - 1 : Nat].toNat64();
      let groups = List.empty<Nat64>();
      var pos = from;
      var prev : ?Nat8 = null;
      while (pos < l.end) {
        let (kind, n) = log.peek(pos);
        if (UndoLog.startsGroup(kind, prev)) groups.add(pos);
        prev := ?kind;
        pos += n.toNat64();
      };
      if (pos != l.end) Runtime.trap("BlockEngine: a log's records overrun its end");
      var g = groups.size();
      while (g > 0) {
        if (not budget()) return #paused;
        g -= 1;
        let gs = groups.at(g);
        let records = List.empty<UndoLog.Record>();
        var at = gs;
        while (at < l.end) {
          let (r, n) = log.read(at);
          records.add(r);
          at += n.toNat64();
        };
        undoRecords(self, records.toArray());
        l.end := gs;
        log.head := gs;
        if whole switch (records.at(0)) {
          case (#removed r) switch (self.state.set.recordAt(r.other, r.address)) {
            case (?a) self.onApply(#unspend { hash = l.hash; height = l.height; pos = t - 1; amount = r.amount; script = self.state.set.scriptOf(a) });
            case null {}; // never: `unspend` just stored it
          };
          case _ {};
        };
      };
    };
    let popped = log.pop();
    self.index.drop(popped.hash, popped.height);
    var inProgress : ?Nat = null;
    switch (self.state.block) {
      case (?b) if (b.hash == popped.hash) {
        inProgress := ?b.firstTx;
        self.state.block := null;
      };
      case null {};
    };
    log.undone += 1;
    self.onApply(#undone { hash = popped.hash; height = popped.height; txCount = popped.txStarts.size(); inProgress });
    #done(popped);
  };

  // Free pending long scripts of logs that left the window, while
  // `budget()` allows. Whether none is left.
  public func freeStep(self : Engine, budget : () -> Bool) : Bool {
    while (self.log.pendingFrees() > 0) {
      if (not budget()) return false;
      switch (self.log.nextFree()) {
        case (?(p, n)) self.state.set.free(p, n);
        case null {};
      };
    };
    true;
  };

  // ---------------------------------------------------------------------
  // The snapshot loader.
  // ---------------------------------------------------------------------

  public type LoadOk = { next : Nat; count : Nat; coins : Nat; complete : Bool };

  // What `loadChunk` checks before it hashes anything: the load's state,
  // the index, the chunk's size and the proof's length. inspect makes no
  // check of load_chunk (step 1d), so these bound what a stray or
  // out-of-order call costs the canister; past them, a call costs at most
  // the proof's hash, 130 instructions a byte.
  public func precheckChunk(self : State, chain : Chain.State, index : Nat, chunk : Blob, proof : [Blob]) : Result.Result<(), Text> {
    let pin = self.pin;
    if (not loading(self)) return #err("the snapshot is loaded");
    if (self.halted != null) return #err("halted");
    if (index != self.loaded) return #err("expects chunk " # self.loaded.toText() # " of " # pin.count.toText());
    switch (chain.canonicalAt(pin.height)) {
      case (?b) if (b.hash != pin.hash) return #err("the header chain has another block at the snapshot's height");
      case null return #err("the header chain hasn't reached the snapshot's height");
    };
    if (chain.bodiesHeight() <= pin.height) return #err("the txid upload hasn't reached the snapshot's height");
    if (chunk.size() == 0 or chunk.size() > Snapshot.MAX_CHUNK_BYTES) return #err("a chunk is 1 to " # Snapshot.MAX_CHUNK_BYTES.toText() # " bytes");
    let n = Snapshot.proofLength(index, pin.count);
    if (proof.size() != n) return #err("chunk " # index.toText() # "'s proof has " # n.toText() # " hashes, not " # proof.size().toText());
    for (p in proof.values()) if (p.size() != 32) return #err("a proof's hash is 32 bytes");
    #ok;
  };

  // Accept snapshot chunk `index` with its proof: `precheckChunk`, then the
  // proof, before anything is decoded, then each txid and the order. With
  // `full` false it makes every check and changes nothing. Nothing changes
  // unless every check passes. A chunk takes up to Snapshot.LOAD_LIMIT
  // instructions, over several rounds (DTS): the one-time load is an
  // exception to "one round per call" (step 1d).
  public func loadChunk(self : State, chain : Chain.State, d : Sha256.Digest, index : Nat, chunk : Blob, proof : [Blob], full : Bool) : Result.Result<LoadOk, Text> {
    let pin = self.pin;
    switch (precheckChunk(self, chain, index, chunk, proof)) {
      case (#err e) return #err e;
      case (#ok) {};
    };
    if (not Snapshot.verify(d, pin.root, pin.count, index, chunk, proof)) return #err("the proof doesn't verify against the pinned root");
    let groups = switch (Snapshot.decodeChunk(chunk)) {
      case (#ok g) g;
      case (#err e) return #err("chunk " # index.toText() # ": " # e);
    };
    var last = self.lastKey;
    var coins = 0;
    for (g in groups.values()) {
      switch (chain.txidAtIndex(g.f)) {
        case (?(t, h)) {
          if (t != g.txid) return #err("F " # g.f.toText() # ": the txid isn't the txid trie's");
          if (h > pin.height) return #err("F " # g.f.toText() # ": above the snapshot's height");
        };
        case null return #err("F " # g.f.toText() # ": no such index");
      };
      for (c in g.coins.values()) {
        switch last {
          case (?(lf, lv)) if (not (lf < g.f or (lf == g.f and lv < c.vout))) return #err("F " # g.f.toText() # ", vout " # c.vout.toText() # ": not in (F, vout) order");
          case null {};
        };
        if (c.vout > Snapshot.MAX_VOUT) return #err("a vout above 2^24 - 1");
        if (Script.isUnspendable(c.script)) return #err("F " # g.f.toText() # ", vout " # c.vout.toText() # ": an unspendable script");
        last := ?(g.f, c.vout);
        coins += 1;
      };
    };
    let next = index + 1;
    let ok = { next; count = pin.count; coins; complete = next == pin.count };
    if (not full) return #ok(ok);
    for (g in groups.values()) for (c in g.coins.values()) ignore self.set.add(d, g.f, c.vout, c.amount, c.script);
    self.loaded := next;
    self.lastKey := last;
    self.loadedCoins += coins;
    #ok(ok);
  };

  // ---------------------------------------------------------------------
  // Status.
  // ---------------------------------------------------------------------

  public type Status = {
    pin : Snapshot.Pin;
    lag : Nat;
    log : UndoLog.Status;
    loading : ?{ next : Nat; count : Nat };
    loaded_coins : Nat;
    halted : ?Text;
    blocks_applied : Nat;
    inputs_applied : Nat;
    outputs_applied : Nat;
    in_progress : ?{ hash : Blob; height : Nat; applied : Nat; tx_count : Nat; input : ?Nat; output : ?Nat };
    set : UtxoSet.Stats;
  };

  public func status(engine : Engine) : Status {
    let self = engine.state;
    {
    pin = self.pin;
    lag = self.lag;
    log = engine.log.status();
    loading = if (loading(self)) ?{ next = self.loaded; count = self.pin.count } else null;
    loaded_coins = self.loadedCoins;
    halted = self.halted;
    blocks_applied = self.blocks;
    inputs_applied = self.inputs;
    outputs_applied = self.outputs;
    in_progress = switch (self.block) {
      case (?b) ?{
        hash = b.hash;
        height = b.height;
        applied = b.applied;
        tx_count = b.txCount;
        input = switch (b.cursor) { case (?c) ?c.input; case null null };
        output = switch (b.cursor) { case (?c) ?c.output; case null null };
      };
      case null null;
    };
    set = self.set.stats();
    };
  };

};
