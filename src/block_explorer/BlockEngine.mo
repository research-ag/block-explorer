// The block engine of step 1c (docs/utxo-set-spec.md, "Implementation
// stages", 1c.3), and the snapshot loader (1c.4): what applies blocks and
// snapshot chunks to the UTXO set. No undo log yet (step 1e), so a failed
// check halts the set, as step 1d's interim rules say.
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
// A call applies what fits its instruction budget (`budget`, the
// instruction counter in a canister) and stops between two inputs or
// outputs; `continue_raw()` calls do the rest, reading the bytes back from
// the raw buffer.
//
// The three checks ("Checks that come free" under Stage 1):
//   1. every spent outpoint is in the set;
//   2. the coinbase pays at most the subsidy plus the fees, at the block's
//      end;
//   3. the txid hash, which RawBlocks makes in the update.
// Applying also finds a transaction whose outputs exceed its inputs; that
// fails like the first two. A failure halts the set: `halted` holds why.
//
// One cost estimator, `cost`, serves `inspect` and the update alike: a raw
// chunk over APPLY_LIMIT is rejected by both (RawBlocks).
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
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

import Script "mo:bitcoin-primitives/Script";
import Tx "mo:bitcoin-primitives/Tx";

import Chain "Chain";
import Snapshot "Snapshot";
import UtxoSet "UtxoSet";

module {

  // ---------------------------------------------------------------------
  // The cost estimator.
  // ---------------------------------------------------------------------

  // A call's budget for applying, by the instruction counter, and the
  // estimate a raw chunk must fit (spec "One round per call"). The terms:
  // the page touches of an input and an output (UTXO map, address maps,
  // links, allocator), each byte's hashing, decoding and buffering, and
  // each transaction's two digests and parse.
  public let APPLY_LIMIT : Nat = 1_800_000_000;
  public let COST_PER_INPUT : Nat = 1_420_000;
  public let COST_PER_OUTPUT : Nat = 800_000;
  public let COST_PER_BYTE : Nat = 220;
  public let COST_PER_TX : Nat = 35_000;

  // The estimated cost of applying a transaction, or a head, with its
  // inputs, outputs and bytes.
  public func cost(inputs : Nat, outputs : Nat, bytes : Nat) : Nat = inputs * COST_PER_INPUT + outputs * COST_PER_OUTPUT + bytes * COST_PER_BYTE + COST_PER_TX;

  // The cost of bytes alone: a tail or a middle piece, or a transaction
  // over the limit at the end of its chunk.
  public func bytesCost(bytes : Nat) : Nat = bytes * COST_PER_BYTE;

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
    rates : List.List<Nat32>; // each non-coinbase transaction's fee rate, milli-sat/vB
  };

  public type State = {
    set : UtxoSet.State;
    pin : Snapshot.Pin;
    var loaded : Nat; // snapshot chunks accepted
    var lastKey : ?(Nat, Nat); // the last (F, vout) loaded
    var loadedCoins : Nat;
    var halted : ?Text; // a failed check, or a reorg below an applied block
    var block : ?Block;
    var blocks : Nat; // blocks applied
    var inputs : Nat; // inputs applied (spent), ever
    var outputs : Nat; // outputs applied (stored or not), ever
    // Step 1d's interim rule, until the undo log (1e): the raw upload takes
    // a block only when this many headers are above it. 0: no lag (tests).
    var lag : Nat;
  };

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

  // The block subsidy at `height`, in satoshis.
  public func subsidy(height : Nat) : Nat {
    let halvings = height / 210_000;
    if (halvings >= 64) 0 else 5_000_000_000 / (2 ** halvings);
  };

  let MAX_RATE : Nat = 0xffff_ffff;

  // milli-sat/vB, saturating at 2^32 - 1.
  public func feeRate(fee : Nat, vsize : Nat) : Nat32 = Nat.min(fee * 1000 / Nat.max(vsize, 1), MAX_RATE).toNat32();

  // The record's seven fee-rate statistics: min, 10th, 25th, 50th, 75th
  // and 90th percentile, max, by transaction (nearest rank), coinbase
  // excluded. Zeros for a block of its coinbase alone.
  public func percentiles(rates : [Nat32]) : [Nat] {
    let n = rates.size();
    if (n == 0) return [0, 0, 0, 0, 0, 0, 0];
    let sorted = rates.sort(Nat32.compare);
    func at(q : Nat) : Nat {
      let rank = (q * n + 99) / 100; // ceil(q * n / 100)
      sorted[Nat.max(rank, 1) - 1 : Nat].toNat();
    };
    [sorted[0].toNat(), at(10), at(25), at(50), at(75), at(90), sorted[n - 1 : Nat].toNat()];
  };

  // ---------------------------------------------------------------------
  // A transaction's inputs and outputs.
  // ---------------------------------------------------------------------

  // What applying needs of a transaction, read up to the end of its
  // outputs: so a head of a transaction over 1 MiB has all of it. The bytes
  // were checked against their hashes already, and parsed in the update.
  public type IO = {
    segwit : Bool;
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
    var i = 0;
    while (i < nIn) {
      if (at + 36 > n) return null;
      inputs[i] := (slice(raw, at, 32), readLE(raw, at + 32, 4));
      at += 36;
      let ?sl = cs() else return null;
      at += sl + 4;
      if (at > n) return null;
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
    ?{ segwit; inputs = inputs.toArray(); outputs = outputs.toArray(); outputsEnd = at };
  };

  // ---------------------------------------------------------------------
  // Applying.
  // ---------------------------------------------------------------------

  // The block at `height` starts; its transactions come from F `firstTx`.
  public func beginBlock(self : State, hash : Blob, height : Nat, firstTx : Nat, txCount : Nat) : Block {
    switch (self.block) {
      case (?b) if (b.hash == hash) return b;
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
    self.block := ?b;
    b;
  };

  // Whether the block in progress has changed the set: a reorg that
  // displaces it then halts the set (until 1e). A cursor at input 0 and
  // output 0 is a pause before the first step, which changed nothing.
  public func started(b : Block) : Bool = b.applied > 0 or (
    switch (b.cursor) {
      case (?c) c.input > 0 or c.output > 0;
      case null false;
    }
  );

  public type Step = { #done; #paused; #failed : Text };

  // Apply transaction `b.applied` of block `b`, from its cursor, while
  // `budget()` allows. `raw` is the transaction, or its head when it's over
  // 1 MiB: everything up to the end of its outputs; `size` its full
  // length. #paused leaves the cursor in it.
  public func applyTx(self : State, chain : Chain.State, d : Sha256.Digest, b : Block, raw : Blob, size : Nat, budget : () -> Bool) : Step {
    let ?io = parseIO(raw) else return #failed("transaction " # b.applied.toText() # " doesn't parse");
    let f = b.firstTx + b.applied;
    let isCoinbase = b.applied == 0;
    var c = switch (b.cursor) {
      case (?c) c;
      case null ({ input = 0; output = 0; inSum = 0; outSum = 0 } : Cursor);
    };
    if (not isCoinbase) {
      while (c.input < io.inputs.size()) {
        if (not budget()) { b.cursor := ?c; return #paused };
        let (txid, vout) = io.inputs[c.input];
        let ?(pf, _) = chain.txIndexOf(txid) else {
          return #failed("transaction " # b.applied.toText() # ", input " # c.input.toText() # ": no such transaction");
        };
        let ?spent = self.set.spend(pf, vout) else {
          return #failed("transaction " # b.applied.toText() # ", input " # c.input.toText() # ": the outpoint isn't in the set");
        };
        c := { c with input = c.input + 1; inSum = c.inSum + spent.amount };
        self.inputs += 1;
      };
    };
    while (c.output < io.outputs.size()) {
      if (not budget()) { b.cursor := ?c; return #paused };
      let (amount, script) = io.outputs[c.output];
      ignore self.set.add(d, f, c.output, amount, script);
      c := { c with output = c.output + 1; outSum = c.outSum + amount };
      self.outputs += 1;
    };
    if (isCoinbase) {
      b.coinbaseOut := c.outSum;
    } else {
      if (c.inSum < c.outSum) return #failed("transaction " # b.applied.toText() # " pays out more than its inputs");
      let fee = c.inSum - c.outSum : Nat;
      let stripped = if (io.segwit) io.outputsEnd + 2 else size; // less marker and flag, plus the locktime
      let vsize = (3 * stripped + size + 3) / 4;
      b.fees += fee;
      b.rates.add(feeRate(fee, vsize));
    };
    b.applied += 1;
    b.cursor := null;
    #done;
  };

  // The fee fields of a block applied whole, after the coinbase check.
  public type Fees = { fees : Nat; rates : [Nat] };

  public func finishBlock(self : State, b : Block) : Result.Result<Fees, Text> {
    let max = subsidy(b.height) + b.fees;
    if (b.coinbaseOut > max) return #err("the coinbase pays " # b.coinbaseOut.toText() # ", more than the subsidy and fees, " # max.toText());
    self.block := null;
    self.blocks += 1;
    #ok { fees = b.fees; rates = percentiles(b.rates.toArray()) };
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
    loading : ?{ next : Nat; count : Nat };
    loaded_coins : Nat;
    halted : ?Text;
    blocks_applied : Nat;
    inputs_applied : Nat;
    outputs_applied : Nat;
    in_progress : ?{ hash : Blob; height : Nat; applied : Nat; tx_count : Nat; input : ?Nat; output : ?Nat };
    set : UtxoSet.Stats;
  };

  public func status(self : State) : Status = {
    pin = self.pin;
    lag = self.lag;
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
