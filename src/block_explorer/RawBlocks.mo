// Step 1b of docs/utxo-set-spec.md ("Stage 1 in steps"): the wtxid upload
// and the raw upload of "Block uploads", with the raw-transaction buffer
// and the per-block records. The raw upload applies nothing yet: there is
// no UTXO set. It checks each transaction against its hashes, measures it,
// and keeps its bytes in the buffer.
//
// The state lives beside Chain's (its own top-level `let` in main.mo), so
// Chain.State's stable type doesn't change. Nothing here writes Chain.
//
// Blocks are stored strictly in order, from the start height H0 + 1 on.
// "Stored" here is what later steps call "applied": the newest stored block
// is c, the block in progress c + 1. H0 must be at or above segwit
// activation on mainnet (main.mo makes it so): below it an output shaped
// like a witness commitment means nothing, and this module would take it
// for one; and block 91,722, a BIP30 duplicate, has no txid of its own.
//
// The wtxid upload: for each block with a witness commitment, in height
// order and at most AHEAD blocks above c, the block's wtxids in chunks,
// verified against the witness root W as the txid upload's txids are against the
// header's root. The first chunk carries W and the witness reserved value;
// SHA256d(W ‖ reserved) must be the commitment in the stored coinbase. The
// wtxids stay on the heap until the raw upload has stored the block.
//
// The raw upload: the block's transactions in order, each
// checked by equality against the hashes already stored for its position.
// A transaction longer than PIECE bytes comes in fixed pieces, back to
// front (see Entry). One the mempool holds comes as a placeholder,
// `#mempool`: its bytes are the mempool's, once the mempool's wtxid for
// the position's txid is the block's (`Held`, `heldBitmap`).
//
// Checks are split as the spec's "Verification in `inspect`" says. The
// primary check is the one hash `inspect` makes per transaction: the wtxid,
// or the txid for the coinbase and in blocks without a commitment. A
// failure rejects the chunk: #err, and nothing changes. The second checks,
// made by the update alone (the txid, the parse), can fail only for an
// invalid block: the block is then flagged (`invalid`), and the raw upload stands
// before it until a reorg replaces it. No trap: it would roll back the flag.
//
// Reorgs: nothing is undone in this step. When the newest stored block is
// no longer canonical, `sync` drops the records down to the fork point. The
// buffer keeps the displaced blocks' bytes until the ring reaches them.
//
// Step 1c adds the UTXO set (BlockEngine): every entry point has a form
// that takes the engine (`?BlockEngine.Engine` since 1e); the 1b forms
// pass null and behave as before. With an engine, what the raw upload
// stores is applied to the set:
//   - c is the newest applied block: a block is complete, and gets its
//     record with the fee fields, once the engine has applied all of it
//     and the coinbase check has passed;
//   - since "Storing apart from applying" (spec), `pushRawSet` only
//     stores, and `step`, a step of the canister's chain of self-calls
//     (main.mo), applies what's stored, block after block. The block in
//     progress is c + 1, the block being applied; storing may run up to
//     RAW_AHEAD blocks above c, and the blocks stored above c + 1 are the
//     engine's `ahead`, in height order. Past that "expected next" says
//     #waiting #applying;
//   - while the snapshot loads, both uploads wait (#loading);
//   - until 1e, a failed check (a second check here, or one of the
//     engine's) halted the set, and so did a reorg that displaced an
//     applied block or the block in progress once applying had begun.
//
// Step 1d puts the set on mainnet (main.mo):
//   - the upgrade restarts the raw upload at the snapshot's height S
//     (`restartAt`): the records above S are dropped, and the catch-up
//     writes them again, with the fee fields;
//   - until the undo log (1e), the raw upload takes a block only when the
//     engine's `lag` headers are above it (#waiting #depth), so a reorg
//     must be that deep to displace an applied block.
//
// Step 1e adds the undo log (UndoLog; the engine comes as a
// BlockEngine.Engine, the set's state with its log):
//   - the set follows the tip through reorgs: when the newest log, the
//     newest applied block or the block in progress, isn't canonical,
//     `syncSet` sets the mark (`undoing`) on it, and `step` undoes it to
//     its start (#undo), whatever the chain does meanwhile; the undo of
//     an applied block drops its record. Then the rule is evaluated
//     again. Blocks stored but not applied are dropped once they aren't
//     canonical, and with the block below them;
//   - a reorg whose fork point is below the window halts the set: the
//     canonical block at `floor` isn't the floor's;
//   - a failed check undoes what the block applied (the mark) and flags
//     it (#invalidBlock), without halting;
//   - while the mark is set, the wtxid upload waits (#waiting #ahead): the
//     undo moves the newest stored block down to the fork point, and a
//     wtxid upload started above it would block the ones below;
//   - pending frees of logs leaving the window: done by the steps;
//   - a step does undo steps, then frees, then applying.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Region "mo:core/Region";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

import Bitcoin "mo:merkle/Bitcoin";
import Chunks "mo:merkle/Chunks";

import Tx "mo:bitcoin-primitives/Tx";

import BlockEngine "BlockEngine";
import Chain "Chain";
import Coinbases "Coinbases";
import HeaderValue "HeaderValue";
import RawProgress "RawProgress";
import UndoLog "UndoLog";

module {

  // ---------------------------------------------------------------------
  // Constants.
  // ---------------------------------------------------------------------

  // The piece size for transactions longer than one message: 1 MiB, a
  // multiple of 64, so every piece starts on a SHA-256 block boundary.
  public let PIECE : Nat = 1_048_576;

  // How far the wtxid upload may run ahead of the newest stored block.
  public let AHEAD : Nat = 6;

  // With the set, how far storing may run ahead of applying (spec
  // "Storing apart from applying"): the raw upload takes block h only
  // while h <= c + RAW_AHEAD, c the newest applied block. So at most the
  // block being applied and the next one wait in the ring.
  public let RAW_AHEAD : Nat = 2;

  // The raw-transaction buffer: a ring of 512 MiB.
  public let RING_BYTES : Nat64 = 536_870_912;

  // The per-block record (spec "Per-block record"): 122 bytes, little-endian.
  public let RECORD_BYTES : Nat = 122;

  // inspect's budget, and its cost model from step 1a's calibration: 0.42M
  // per message, about 133.5 per byte (hashing and decoding), about 21K per
  // entry (its digest). A chunk over the estimate is rejected, by inspect
  // and the update alike, so the uploader sizes chunks with the same
  // formula (`chunkCost`).
  public let INSPECT_LIMIT : Nat = 190_000_000;
  let COST_BASE : Nat = 420_000;
  let COST_PER_BYTE : Nat = 134;
  let COST_PER_ENTRY : Nat = 21_000;
  // A `#mempool` entry instead: the mempool's lookup (a hash index) and a
  // wtxid compared, no bytes. Measured at 34-39K on Linux PocketIC in
  // mempools of 20,000 and 60,000 (Appendix A of the spec, "Calibration,
  // transactions from the mempool"), whose entries lie close together;
  // mainnet's heap is sparser, so one 64 KiB page charge (80K) more.
  public let COST_PER_HELD : Nat = 120_000;

  // The deepest wtxid tree, as Chain's txid verifier: 2^20 leaves.
  let MAX_DEPTH : Nat = 20;

  let PAGE : Nat64 = 65_536;
  let ZERO32 : Blob = "\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00";

  // ---------------------------------------------------------------------
  // Types.
  // ---------------------------------------------------------------------

  // One entry of a raw chunk (spec "Interleaving"). A transaction of at most
  // PIECE bytes is always #whole, and so is the coinbase. A longer one, of
  // L bytes, is cut into n = ceil(L / PIECE) pieces by L alone: piece k is
  // bytes [k * PIECE, min((k + 1) * PIECE, L)). Piece n - 1 is the #tail,
  // piece 0 the #head, the others #middle pieces. They come back to front:
  //   - the tail, with the SHA-256 midstate before it and L, as a chunk's
  //     last entry; it is checked against the wtxid;
  //   - each middle piece, with the midstate before it, alone in its call;
  //     it must arrive at the midstate already trusted;
  //   - the head, as a chunk's first entry, hashed from the initial value.
  // A midstate is the 8 state words, big-endian: 32 bytes.
  //
  // A transaction the mempool holds may come as `#mempool` instead of
  // #whole: no bytes, the mempool's are stored. Its primary check is that
  // the mempool holds the position's txid with the block's wtxid (in a
  // block without a commitment, a wtxid equal to the txid: no witness); the
  // mempool computed both from those bytes when it admitted them. Never the
  // coinbase, never in pieces.
  public type Entry = {
    #whole : Blob;
    #tail : { bytes : Blob; midstate : Blob; length : Nat };
    #middle : { bytes : Blob; midstate : Blob };
    #head : Blob;
    #mempool;
  };

  // A transaction the mempool holds, by txid, as a `#mempool` entry takes
  // it: its wtxid and bytes, its weight, and its counts of inputs and
  // outputs (the record's totals, without a parse).
  public type Held = { wtxid : Blob; raw : Blob; weight : Nat; inputs : Nat; outputs : Nat };

  // No mempool: every `#mempool` entry is rejected.
  public func noneHeld(_ : Blob) : ?Held = null;

  // A block's wtxids, from the wtxid upload. Dropped once the raw upload
  // has stored the block, or once the block isn't canonical.
  type Wtxids = {
    height : Nat;
    w : Blob; // witness root, internal order
    reserved : Blob; // witness reserved value
    txCount : Nat;
    wtxids : List.List<Blob>; // complete when it has txCount
  };

  // A block's bytes in the ring, a transaction over PIECE between its tail
  // and its head, and a block being stored: see RawProgress.
  type BufEntry = RawProgress.BufEntry;
  type Big = RawProgress.Big;
  public type Progress = RawProgress.Progress;

  public type State = {
    startHeight : Nat; // H0: records start at H0 + 1
    // The newest stored block c (with the set, the newest applied block):
    // hash and height. Null until the header chain reaches H0; the block
    // at H0 is fixed then.
    var newest : ?(Blob, Nat);
    // The block in progress, c + 1 (with the set, the block being
    // applied); the blocks stored above it are the engine's `ahead`.
    var progress : ?Progress;
    var invalid : ?Blob; // a block that failed a second check
    var halted : Bool; // a reorg went below H0
    // The wtxid upload.
    wtxids : Map.Map<Blob, Wtxids>; // by block hash
    verifier : Chunks.Verifier;
    var w2 : ?Blob; // the block whose wtxid upload is under way
    // The raw-transaction buffer.
    ringBytes : Nat64; // RING_BYTES; smaller in tests
    ring : Region.Region;
    var head : Nat64; // absolute position of the next byte
    entries : Map.Map<Blob, BufEntry>; // by block hash
    // The per-block records: record i is height H0 + 1 + i.
    records : Region.Region;
    var recordCount : Nat;
  };

  public func newState(startHeight : Nat) : State = newStateWithRing(startHeight, RING_BYTES);

  // For tests: a ring of `ringBytes`, at least the largest block.
  public func newStateWithRing(startHeight : Nat, ringBytes : Nat64) : State = {
    startHeight;
    var newest = null;
    var progress = null;
    var invalid = null;
    var halted = false;
    wtxids = Map.empty<Blob, Wtxids>();
    verifier = Bitcoin.verifier(MAX_DEPTH);
    var w2 = null;
    ringBytes;
    ring = Region.new();
    var head = 0;
    entries = Map.empty<Blob, BufEntry>();
    records = Region.new();
    var recordCount = 0;
  };

  // Where a wtxid chunk starts: the first chunk carries W and the reserved
  // value, every later one its offset (> 0).
  public type WtxidStart = { #first : { w : Blob; reserved : Blob }; #offset : Nat };

  public type WtxidOk = { height : Nat; offset : Nat; complete : Bool };

  public type RawOk = {
    height : Nat;
    pos : Nat; // the next transaction expected (the count once complete)
    piece : ?Nat; // the next piece of transaction `pos`, if it's split
    complete : Bool; // the block is stored whole (with the set, not yet applied)
  };

  // What the uploaders should send next (spec "What's expected next").
  // #start: the header chain hasn't reached the start height yet.
  public type WtxidsNext = {
    #wtxids : { hash : Blob; offset : Nat };
    #waiting : { reason : { #start; #txids; #coinbase; #ahead } };
    #loading : { chunk : Nat; count : Nat };
    #halted;
  };
  // #undo: a block is being undone; the raw upload waits for it. #waiting
  // #applying: storing is RAW_AHEAD blocks ahead of applying.
  public type RawNext = {
    #raw : { hash : Blob; pos : Nat; piece : ?Nat };
    #undo : { hash : Blob };
    #waiting : { reason : { #start; #txids; #coinbase; #wtxids; #depth; #applying } };
    #invalidBlock : { hash : Blob };
    #loading : { chunk : Nat; count : Nat };
    #halted;
  };
  public type Expected = { wtxids : WtxidsNext; raw : RawNext };

  // `newest`: the newest applied block (without the set, stored); `stored`:
  // the newest block stored whole, at or above it; `in_progress`: the block
  // being stored, if one is begun and not stored whole.
  public type Status = {
    start_height : Nat;
    newest : ?{ hash : Blob; height : Nat };
    stored : ?{ hash : Blob; height : Nat };
    in_progress : ?{ hash : Blob; height : Nat; pos : Nat; piece : ?Nat; tx_count : Nat };
    invalid_block : ?Blob;
    halted : Bool;
    records : Nat;
    ring_position : Nat64;
    buffered_blocks : Nat;
    wtxid_blocks : Nat;
  };

  // A per-block record, decoded.
  public type Record = {
    size : Nat;
    strippedSize : Nat;
    weight : Nat;
    fees : Nat; // zero without the set (until step 1d)
    feeRates : [Nat]; // min, 10th, 25th, 50th, 75th, 90th percentile, max; milli-sat/vB
    w : Blob;
    reserved : Blob;
    outputsTotal : Nat; // cumulative from H0 + 1
    inputsTotal : Nat;
  };

  // ---------------------------------------------------------------------
  // Small helpers.
  // ---------------------------------------------------------------------

  func dsha(d : Sha256.Digest, b : Blob) : Blob {
    d.reset();
    d.writeBlob(b);
    d.sumDouble();
  };

  // The parts, copied into one Blob.
  func join(parts : [Blob]) : Blob {
    var n = 0;
    for (p in parts.values()) n += p.size();
    let out = VarArray.repeat<Nat8>(0, n);
    var j = 0;
    for (p in parts.values()) for (byte in p.values()) { out[j] := byte; j += 1 };
    out.toBlob();
  };

  func slice(b : Blob, from : Nat, len : Nat) : Blob = Array.tabulate<Nat8>(len, func(i) = b[from + i]).toBlob();

  // The midstate as 32 bytes: the 8 state words, big-endian.
  public func midstateOf(d : Sha256.Digest) : Blob {
    Array.tabulate<Nat8>(
      32,
      func(i) = ((d.state[i / 4] >> (24 - 8 * (i % 4) : Nat).toNat32()) & 0xff).toNat().toNat8(),
    ).toBlob();
  };

  func word(b : Blob, at : Nat) : Nat32 {
    (b[at].toNat().toNat32() << 24) | (b[at + 1].toNat().toNat32() << 16) | (b[at + 2].toNat().toNat32() << 8) | b[at + 3].toNat().toNat32();
  };

  // Reset `d` to go on with a message from `midstate`, after `bytesDone`
  // bytes (a multiple of 64). sha2's Digest is a plain record: the state
  // words and the block counter are set directly, as step 1a's
  // calibration does.
  public func resume(d : Sha256.Digest, midstate : Blob, bytesDone : Nat) {
    d.reset();
    var i = 0;
    while (i < 8) { d.state[i] := word(midstate, 4 * i); i += 1 };
    d.buffer.i_block := (bytesDone / 64).toNat64();
  };

  func entryBytes(e : Entry) : Nat = switch e {
    case (#whole b) b.size();
    case (#head b) b.size();
    case (#middle m) m.bytes.size() + 32;
    case (#tail t) t.bytes.size() + 32;
    case (#mempool) 0;
  };

  // The estimated cost of a raw chunk in inspect (see INSPECT_LIMIT).
  public func chunkCost(entries : [Entry]) : Nat {
    var c = COST_BASE;
    for (e in entries.values()) c += switch e {
      case (#mempool) COST_PER_HELD;
      case _ COST_PER_BYTE * entryBytes(e) + COST_PER_ENTRY;
    };
    c;
  };

  func pieceCount(length : Nat) : Nat = (length + PIECE - 1 : Nat) / PIECE;

  // The locktime, completed from the end of `piece` (the piece before the
  // tail, already checked) when the tail held only part of it.
  func withLocktime(locktime : Blob, piece : Blob) : Blob {
    if (locktime.size() >= 4) return locktime;
    let need = 4 - locktime.size() : Nat;
    join([slice(piece, piece.size() - need : Nat, need), locktime]);
  };

  func txidAt(chain : Chain.State, index : Nat) : Blob = switch (chain.txidAtIndex(index)) {
    case (?(t, _)) t;
    case null Runtime.trap("RawBlocks: no txid at index " # index.toText());
  };

  func isCanonical(chain : Chain.State, hash : Blob) : Bool = switch (chain.byHashInternal(hash)) {
    case (?b) b.isCanonical;
    case null false;
  };

  // The witness commitment of the stored coinbase at `height`.
  func commitmentAt(chain : Chain.State, height : Nat) : { #missing; #none; #some : Blob } {
    switch (chain.getCanonicalCoinbase(height)) {
      case null #missing;
      case (?cb) switch (Coinbases.witnessCommitment(cb)) {
        case (?c) #some(c);
        case null #none;
      };
    };
  };

  func wtxidsComplete(w : Wtxids) : Bool = w.wtxids.size() == w.txCount;

  // The wtxid at position `pos` of block `hash` while the wtxid upload
  // holds its complete list (until the block is stored), or null (step 2c:
  // a confirmed mempool transaction's witness against the block's).
  public func wtxidAt(self : State, hash : Blob, pos : Nat) : ?Blob {
    switch (self.wtxids.get(Blob.compare, hash)) {
      case (?w) if (wtxidsComplete(w) and pos < w.txCount) ?w.wtxids.at(pos) else null;
      case null null;
    };
  };

  // The raw_held query's answer: `heldBitmap`, and the instructions it took.
  public type HeldBitmap = { held : Blob; instructions : Nat };

  // Which of block `hash`'s transactions may come as `#mempool` now: a
  // bitmap, bit i (byte i / 8, from the low bit) for position i, set when
  // `held` has the position's txid with the block's wtxid. Null unless the
  // raw upload expects this block (`rawNext`, as `pushRawHeld` checks it:
  // never a fork's, never one stored whole, whether applied yet or not),
  // and while its txids, its coinbase or (with a commitment) its wtxids
  // aren't complete. For the raw uploader, before it makes the block's
  // chunks; the mempool can change before they come, so a chunk can still
  // be rejected.
  public func heldBitmap(self : State, chain : Chain.State, hash : Blob, engine : ?BlockEngine.Engine, held : Blob -> ?Held) : ?Blob {
    syncSet(self, chain, engine);
    switch (rawNext(self, chain, engine)) {
      case (#raw x) if (x.hash != hash) return null;
      case _ return null;
    };
    let b = switch (chain.byHashInternal(hash)) { case (?b) b; case null return null };
    let txCount = switch (chain.txCountAt(b.height)) { case (?n) n; case null return null };
    let wtxids : ?List.List<Blob> = switch (commitmentAt(chain, b.height)) {
      case (#missing) return null;
      case (#none) null;
      case (#some _) switch (self.wtxids.get(Blob.compare, hash)) {
        case (?w) if (wtxidsComplete(w)) ?w.wtxids else return null;
        case null return null;
      };
    };
    let firstTx = HeaderValue.firstTxIndexOf(b.value);
    let bits = VarArray.repeat<Nat8>(0, (txCount + 7) / 8);
    var i = 1;
    while (i < txCount) {
      let txid = txidAt(chain, firstTx + i);
      switch (held(txid)) {
        case (?h) {
          let want = switch wtxids { case (?w) w.at(i); case null txid };
          if (h.wtxid == want and h.raw.size() <= PIECE) bits[i / 8] |= (1 : Nat8) << (i % 8).toNat8();
        };
        case null {};
      };
      i += 1;
    };
    ?bits.toBlob();
  };

  func nextPiece(big : ?Big) : ?Nat = switch big {
    case (?g) ?g.next;
    case null null;
  };

  // ---------------------------------------------------------------------
  // The ring.
  // ---------------------------------------------------------------------

  // Grow the ring's Region to cover ring offsets below `end`.
  func ensureRing(self : State, end : Nat64) {
    let want = (end + PAGE - 1) / PAGE;
    let have = self.ring.size();
    if (want > have and self.ring.grow(want - have) == 0xffff_ffff_ffff_ffff) {
      Runtime.trap("RawBlocks: the ring's Region can't grow");
    };
  };

  // Write `b` at absolute position `at`, wrapping at the ring's end.
  func ringWrite(self : State, at : Nat64, b : Blob) {
    let n = b.size().toNat64();
    if (n == 0) return;
    let off = at % self.ringBytes;
    if (off + n <= self.ringBytes) {
      ensureRing(self, off + n);
      self.ring.storeBlob(off, b);
    } else {
      let first = self.ringBytes - off;
      ensureRing(self, self.ringBytes);
      self.ring.storeBlob(off, slice(b, 0, first.toNat()));
      self.ring.storeBlob(0, slice(b, first.toNat(), (n - first).toNat()));
    };
  };

  func ringRead(self : State, at : Nat64, len : Nat) : Blob {
    let n = len.toNat64();
    let off = at % self.ringBytes;
    if (off + n <= self.ringBytes) return self.ring.loadBlob(off, len);
    let first = self.ringBytes - off;
    join([self.ring.loadBlob(off, first.toNat()), self.ring.loadBlob(0, (n - first).toNat())]);
  };

  // Whether the byte at absolute position `at` is still in the ring.
  func inRing(self : State, at : Nat64) : Bool = at + self.ringBytes >= self.head;

  // Drop the entries of blocks the ring has begun to overwrite.
  func evict(self : State) {
    if (self.head <= self.ringBytes) return;
    let gone = List.empty<Blob>();
    for ((h, e) in self.entries.entries()) if (not inRing(self, e.start)) gone.add(h);
    for (h in gone.values()) self.entries.remove(Blob.compare, h);
  };

  // ---------------------------------------------------------------------
  // The per-block records.
  // ---------------------------------------------------------------------
  //
  // Layout (spec "Per-block record"): size 4, stripped size 4, weight 4,
  // fees 8, fee-rate statistics 28 (zero until step 1d), W 32, reserved
  // value 32, outputs and inputs so far 5 each.

  func writeLE(buf : [var Nat8], at : Nat, n : Nat, k : Nat) {
    var x = n;
    var i = 0;
    while (i < k) { buf[at + i] := (x % 256).toNat8(); x /= 256; i += 1 };
  };

  func readLE(b : Blob, at : Nat, k : Nat) : Nat {
    var x = 0;
    var i = k;
    while (i > 0) { i -= 1; x := x * 256 + b[at + i].toNat() };
    x;
  };

  func encodeRecord(r : Record) : Blob {
    let buf = VarArray.repeat<Nat8>(0, RECORD_BYTES);
    writeLE(buf, 0, r.size, 4);
    writeLE(buf, 4, r.strippedSize, 4);
    writeLE(buf, 8, r.weight, 4);
    writeLE(buf, 12, r.fees, 8);
    for (k in r.feeRates.keys()) writeLE(buf, 20 + 4 * k, r.feeRates[k], 4);
    var i = 0;
    while (i < 32) { buf[48 + i] := r.w[i]; buf[80 + i] := r.reserved[i]; i += 1 };
    writeLE(buf, 112, r.outputsTotal, 5);
    writeLE(buf, 117, r.inputsTotal, 5);
    buf.toBlob();
  };

  func decodeRecord(b : Blob) : Record = {
    size = readLE(b, 0, 4);
    strippedSize = readLE(b, 4, 4);
    weight = readLE(b, 8, 4);
    fees = readLE(b, 12, 8);
    feeRates = Array.tabulate<Nat>(7, func(k) = readLE(b, 20 + 4 * k, 4));
    w = slice(b, 48, 32);
    reserved = slice(b, 80, 32);
    outputsTotal = readLE(b, 112, 5);
    inputsTotal = readLE(b, 117, 5);
  };

  func loadRecord(self : State, i : Nat) : Record = decodeRecord(self.records.loadBlob((i * RECORD_BYTES).toNat64(), RECORD_BYTES));

  func appendRecord(self : State, r : Record) {
    let off = (self.recordCount * RECORD_BYTES).toNat64();
    let want = (off + RECORD_BYTES.toNat64() + PAGE - 1) / PAGE;
    let have = self.records.size();
    if (want > have and self.records.grow(want - have) == 0xffff_ffff_ffff_ffff) {
      Runtime.trap("RawBlocks: the records' Region can't grow");
    };
    self.records.storeBlob(off, encodeRecord(r));
    self.recordCount += 1;
  };

  // The record of the stored block at `height`, if any. After `sync`, the
  // stored blocks are the canonical ones from H0 + 1 to c. None once
  // halted: a reorg below H0 displaced every stored block, and the records
  // are theirs.
  public func recordAt(self : State, height : Nat) : ?Record {
    if (self.halted or height <= self.startHeight) return null;
    let i = height - self.startHeight - 1 : Nat;
    if (i >= self.recordCount) return null;
    ?loadRecord(self, i);
  };

  // ---------------------------------------------------------------------
  // Reorgs.
  // ---------------------------------------------------------------------

  // Bring the state in line with the header chain; every entry point calls
  // it first, queries too (what it changes there is discarded). Fixes the
  // block at H0 once the chain has one. When the newest stored block is no
  // longer canonical, drops the records down to the fork point (below H0 it
  // halts). Drops the block in progress, the invalid flag and the wtxid-upload
  // state of blocks that are no longer canonical or are stored already.
  public func sync(self : State, chain : Chain.State) = syncSet(self, chain, null);

  // As `sync`, with the UTXO set and its undo log (step 1e). A reorg that
  // displaces the snapshot's block, or whose fork point is below the
  // window, halts the set. Otherwise, while the set isn't halted, a reorg
  // drops no applied block here: when the newest log (the newest applied
  // block, or the block in progress) isn't canonical, the mark is set on
  // it, before anything else changes, and `step` undoes it. Blocks stored
  // but not begun are dropped once they aren't canonical. Once the set is
  // halted, the records follow the header chain as in `sync`.
  public func syncSet(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) {
    if (self.halted) return;
    // Whether the records follow the header chain (no set, or a halted
    // one) rather than the undo.
    var walk = true;
    switch (engine) {
      case (?en) {
        let e = en.state;
        let log = en.log;
        // The snapshot is the set at its block: once another block holds
        // that height, the snapshot belongs to another chain, whether it is
        // loaded or not and whether or not a block has been applied on it
        // since. A load stops there too (loadChunk refuses every chunk),
        // and the halt says so; going on takes a new pin. While loading, a
        // header chain short of the height is only waiting.
        if (e.halted == null) {
          switch (chain.canonicalAt(e.pin.height)) {
            case (?b) if (b.hash != e.pin.hash) e.halt("a reorg displaced the snapshot's block");
            case null if (not e.loading()) e.halt("a reorg displaced the snapshot's block");
          };
        };
        // The window's floor (spec "Reorgs deeper than the window"): the
        // set can undo down to it and no further, so once another block
        // holds its height (or none does), the fork point is below the
        // window. The check after every header push (main.mo) is the
        // spec's comparison of the fork point with `floor`.
        if (e.halted == null and not e.loading()) {
          let ok = switch (chain.canonicalAt(log.floor)) {
            case (?b) b.hash == log.floorHash;
            case null false;
          };
          if (not ok) e.halt("a reorg below the window (its floor is " # log.floor.toText() # ")");
        };
        if (e.halted == null) {
          // The mark: set when the newest log first isn't canonical, and
          // kept until its block is undone to its start.
          if (log.undoing == null) switch (log.newest()) {
            case (?l) if (not isCanonical(chain, l.hash)) log.undoing := ?l.hash;
            case null {};
          };
          walk := false;
        };
      };
      case null {};
    };
    let (hash, _) = switch (self.newest) {
      case (?n) n;
      case null {
        switch (chain.canonicalAt(self.startHeight)) {
          case (?b) self.newest := ?(b.hash, b.height);
          case null {};
        };
        return;
      };
    };
    if (walk and not isCanonical(chain, hash)) {
      // Back to the fork point, through the stored headers.
      var cur = hash;
      label walk loop {
        let b = switch (chain.byHashInternal(cur)) {
          case (?b) b;
          case null { self.halted := true; return };
        };
        if (b.isCanonical) {
          if (b.height < self.startHeight) { self.halted := true; return };
          self.newest := ?(b.hash, b.height);
          self.recordCount := b.height - self.startHeight;
          break walk;
        };
        cur := b.prevHash;
      };
    };
    syncUploads(self, chain, engine);
  };

  // For a query that reads the records, after `syncSet`: while the mark is
  // on the newest stored block, its record is left out (spec "In
  // transition"), as the undo will drop it. Without this, a switch back
  // to its branch before the undo is done would show it again. Only the
  // newest log can be marked. A query's changes are discarded.
  public func hideMarked(self : State, engine : ?BlockEngine.Engine) {
    let ?en = engine else return;
    if (self.halted or en.state.halted != null or en.log.undoing == null) return;
    switch (en.log.newest()) {
      case (?l) undone(self, en, l);
      case null {};
    };
  };

  // Drop the block in progress, the blocks stored ahead of it, the invalid
  // flag and the wtxid-upload state of blocks that are no longer canonical
  // or are stored already. A block stored ahead stays only while it builds
  // on the block below it, which stays.
  func syncUploads(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) {
    let c = switch (self.newest) { case (?(_, h)) h; case null return };
    switch (self.progress) {
      case (?p) if (p.height != c + 1 or not isCanonical(chain, p.hash)) self.progress := null;
      case null {};
    };
    switch engine {
      case (?en) if (en.ahead.size() > 0) {
        var keep = 0;
        switch (self.progress) {
          case (?p) {
            var below = p.height;
            label scan for (a in en.ahead.values()) {
              if (a.height != below + 1 or not isCanonical(chain, a.hash)) break scan;
              below := a.height;
              keep += 1;
            };
          };
          case null {};
        };
        en.ahead.truncate(keep);
      };
      case null {};
    };
    switch (self.invalid) {
      case (?h) if (not isCanonical(chain, h)) self.invalid := null;
      case null {};
    };
    let stale = List.empty<Blob>();
    for ((h, w) in self.wtxids.entries()) {
      if (w.height <= c or not isCanonical(chain, h)) stale.add(h);
    };
    for (h in stale.values()) {
      self.wtxids.remove(Blob.compare, h);
      if (self.w2 == ?h) self.w2 := null;
    };
  };

  // ---------------------------------------------------------------------
  // What's expected next. Call after `sync`.
  // ---------------------------------------------------------------------

  func wtxidsNext(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) : WtxidsNext {
    if (self.halted) return #halted;
    switch engine {
      case (?{ state = e; log }) {
        if (e.halted != null) return #halted;
        if (e.loading()) return #loading { chunk = e.loaded; count = e.pin.count };
        // While a block is undone (step 1e), the newest stored block moves
        // down to the fork point: a block above it on the new branch would
        // be ahead of the blocks below it, whose uploads must come first
        // (one upload is under way at a time, `w2`). So the wtxid upload
        // waits for the raw upload, as at AHEAD.
        if (log.undoing != null) return #waiting { reason = #ahead };
      };
      case null {};
    };
    let c = switch (self.newest) { case (?(_, h)) h; case null return #waiting { reason = #start } };
    var h = c + 1;
    while (h <= c + AHEAD) {
      if (h >= chain.bodiesHeight()) return #waiting { reason = #txids };
      let b = switch (chain.canonicalAt(h)) { case (?b) b; case null return #waiting { reason = #txids } };
      switch (commitmentAt(chain, h)) {
        case (#missing) return #waiting { reason = #coinbase };
        case (#none) {};
        case (#some _) switch (self.wtxids.get(Blob.compare, b.hash)) {
          case (?w) if (not wtxidsComplete(w)) return #wtxids { hash = b.hash; offset = w.wtxids.size() };
          case null return #wtxids { hash = b.hash; offset = 0 };
        };
      };
      h += 1;
    };
    #waiting { reason = #ahead };
  };

  func rawNext(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) : RawNext {
    if (self.halted) return #halted;
    switch engine {
      case (?{ state = e; log }) {
        if (e.halted != null) return #halted;
        if (e.loading()) return #loading { chunk = e.loaded; count = e.pin.count };
        switch (log.undoing) { case (?h) return #undo { hash = h }; case null {} };
      };
      case null {};
    };
    switch (self.invalid) { case (?h) return #invalidBlock { hash = h }; case null {} };
    let c = switch (self.newest) { case (?(_, h)) h; case null return #waiting { reason = #start } };
    // The block being stored, or the next one to begin.
    let h = switch (top(self, engine)) {
      case (?p) {
        if (p.pos < p.txCount) return #raw { hash = p.hash; pos = p.pos; piece = nextPiece(p.big) };
        p.height + 1;
      };
      case null c + 1;
    };
    switch engine { case (?_) if (h > c + RAW_AHEAD) return #waiting { reason = #applying }; case null {} };
    if (h >= chain.bodiesHeight()) return #waiting { reason = #txids };
    let b = switch (chain.canonicalAt(h)) { case (?b) b; case null return #waiting { reason = #txids } };
    switch engine {
      case (?{ state = e }) if (chain.tipHeight() < h + e.lag) return #waiting { reason = #depth };
      case null {};
    };
    switch (commitmentAt(chain, h)) {
      case (#missing) #waiting { reason = #coinbase };
      case (#none) #raw { hash = b.hash; pos = 0; piece = null };
      case (#some _) switch (self.wtxids.get(Blob.compare, b.hash)) {
        case (?w) if (wtxidsComplete(w)) #raw { hash = b.hash; pos = 0; piece = null } else #waiting { reason = #wtxids };
        case null #waiting { reason = #wtxids };
      };
    };
  };

  // Step 1d's upgrade: the raw upload starts again above block `hash` at
  // `height`, the snapshot's (S). The records above S are dropped, and with
  // them the block in progress, the invalid flag and the wtxid upload's
  // state; the catch-up uploads those blocks again. The buffer keeps their
  // bytes until the ring reaches them or the block is uploaded again.
  //
  // S must be at or above H0, so that every block above it has a record
  // slot; at or below the newest stored block, whose records below S are
  // kept; and canonical, with that hash. Nothing changes on #err.
  public func restartAt(self : State, chain : Chain.State, height : Nat, hash : Blob) : Result.Result<(), Text> {
    sync(self, chain);
    if (self.halted) return #err("the raw upload is halted");
    if (height < self.startHeight) return #err("the height " # height.toText() # " is below the start height " # self.startHeight.toText());
    let c = switch (self.newest) {
      case (?(_, c)) c;
      case null return #err("the header chain hasn't reached the start height");
    };
    if (height > c) return #err("the raw upload is at " # c.toText() # ", below " # height.toText());
    switch (chain.canonicalAt(height)) {
      case (?b) if (b.hash != hash) return #err("the canonical block at " # height.toText() # " has another hash");
      case null return #err("no canonical block at " # height.toText());
    };
    self.newest := ?(hash, height);
    self.recordCount := height - self.startHeight;
    self.progress := null;
    self.invalid := null;
    self.wtxids.clear();
    self.w2 := null;
    #ok;
  };

  public func expected(self : State, chain : Chain.State) : Expected = expectedSet(self, chain, null);

  public func expectedSet(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) : Expected {
    syncSet(self, chain, engine);
    { wtxids = wtxidsNext(self, chain, engine); raw = rawNext(self, chain, engine) };
  };

  // Whether the engine has transactions of block `p` to apply that are in
  // the buffer already.
  func pending(p : Progress, engine : ?BlockEngine.Engine) : Bool = switch engine {
    case (?{ state = e }) switch (e.block) {
      case (?b) b.hash == p.hash and (b.applied < p.entry.complete or (b.applied == p.txCount and p.txCount > 0));
      case null p.entry.complete > 0;
    };
    case null false;
  };

  // The blocks with bytes stored above the newest applied one, in height
  // order: the block in progress, then those stored ahead of it.
  func storedBlocks(self : State, engine : ?BlockEngine.Engine) : [Progress] {
    let ?p = self.progress else return [];
    switch engine {
      case (?en) [p].concat(en.ahead.toArray());
      case null [p];
    };
  };

  // The newest block with stored bytes above the newest applied one.
  func top(self : State, engine : ?BlockEngine.Engine) : ?Progress {
    let all = storedBlocks(self, engine);
    if (all.size() == 0) null else ?all[all.size() - 1];
  };

  // The newest block stored whole: the newest applied one, or one above it.
  func storedTop(self : State, engine : ?BlockEngine.Engine) : ?(Blob, Nat) {
    var s = self.newest;
    for (p in storedBlocks(self, engine).values()) if (p.pos == p.txCount) s := ?(p.hash, p.height);
    s;
  };

  public func status(self : State, chain : Chain.State) : Status {
    sync(self, chain);
    statusOf(self, null);
  };

  // As `status`, after `syncSet`: with the set, `newest` is the newest
  // applied block, in transition or not.
  public func statusSet(self : State, chain : Chain.State, engine : ?BlockEngine.Engine) : Status {
    syncSet(self, chain, engine);
    statusOf(self, engine);
  };

  func statusOf(self : State, engine : ?BlockEngine.Engine) : Status {
    {
      start_height = self.startHeight;
      newest = switch (self.newest) { case (?(h, n)) ?{ hash = h; height = n }; case null null };
      stored = switch (storedTop(self, engine)) { case (?(h, n)) ?{ hash = h; height = n }; case null null };
      in_progress = switch (top(self, engine)) {
        case (?p) if (p.pos < p.txCount) ?{ hash = p.hash; height = p.height; pos = p.pos; piece = nextPiece(p.big); tx_count = p.txCount } else null;
        case null null;
      };
      invalid_block = self.invalid;
      halted = self.halted;
      records = self.recordCount;
      ring_position = self.head;
      buffered_blocks = self.entries.size();
      wtxid_blocks = self.wtxids.size();
    };
  };

  // ---------------------------------------------------------------------
  // The wtxid upload.
  // ---------------------------------------------------------------------

  // Accept the next wtxid chunk of the block the wtxid upload expects. `proof` is
  // the proof for the leaves after the chunk, as for the txid upload's
  // push_body_chunk: empty exactly for the last chunk. A chunk that fails a
  // check before the verification returns #err and changes nothing. One
  // that the verifier rejects traps when `full` (the verifier keeps no
  // backup, so the trap is what keeps the upload as it was), and returns
  // #err in inspect (`full` false), whose changes are discarded anyway.
  public func pushWtxids(
    self : State,
    chain : Chain.State,
    d : Sha256.Digest,
    hash : Blob,
    start : WtxidStart,
    wtxids : [Blob],
    proof : [Blob],
    full : Bool,
  ) : Result.Result<WtxidOk, Text> = pushWtxidsSet(self, chain, d, hash, start, wtxids, proof, full, null);

  public func pushWtxidsSet(
    self : State,
    chain : Chain.State,
    d : Sha256.Digest,
    hash : Blob,
    start : WtxidStart,
    wtxids : [Blob],
    proof : [Blob],
    full : Bool,
    engine : ?BlockEngine.Engine,
  ) : Result.Result<WtxidOk, Text> {
    syncSet(self, chain, engine);
    if (wtxids.size() == 0) return #err("empty chunk");
    let (expHash, offset) = switch (wtxidsNext(self, chain, engine)) {
      case (#wtxids x) (x.hash, x.offset);
      case (#waiting { reason }) return #err("the wtxid upload is waiting: " # debug_show reason);
      case (#loading _) return #err("the snapshot is loading");
      case (#halted) return #err("halted");
    };
    if (hash != expHash) return #err("the wtxid upload expects another block");
    let b = switch (chain.byHashInternal(hash)) { case (?b) b; case null return #err("unknown block") };
    let txCount = switch (chain.txCountAt(b.height)) { case (?n) n; case null return #err("txids not complete") };
    if (offset + wtxids.size() > txCount) return #err("more wtxids than the block has transactions (" # txCount.toText() # ")");
    let last = offset + wtxids.size() == txCount;
    if (last != (proof.size() == 0)) return #err("the proof must be empty exactly for the last chunk");
    let entry : Wtxids = switch (start, self.wtxids.get(Blob.compare, hash)) {
      case (#offset o, ?w) {
        if (o != offset) return #err("offset " # o.toText() # ", expected " # offset.toText());
        w;
      };
      case (#first f, null) {
        if (f.w.size() != 32 or f.reserved.size() != 32) return #err("W and the reserved value are 32 bytes each");
        let commitment = switch (commitmentAt(chain, b.height)) {
          case (#some c) c;
          case _ return #err("the block has no witness commitment");
        };
        d.reset();
        d.writeBlob(f.w);
        d.writeBlob(f.reserved);
        if (d.sumDouble() != commitment) return #err("SHA256d(W ‖ reserved) isn't the coinbase's commitment");
        if (wtxids[0] != ZERO32) return #err("the first wtxid, the coinbase's, must be zero");
        self.verifier.reset(f.w);
        let w : Wtxids = { height = b.height; w = f.w; reserved = f.reserved; txCount; wtxids = List.empty<Blob>() };
        self.wtxids.add(Blob.compare, hash, w);
        self.w2 := ?hash;
        w;
      };
      case (#first _, ?_) return #err("the first chunk is in already: send offset " # offset.toText());
      case (#offset _, null) return #err("the first chunk carries W and the reserved value");
    };
    if (self.w2 != ?hash) return #err("no wtxid upload under way for this block");
    if (not self.verifier.advance(wtxids, proof)) {
      let why = "push_wtxids: chunk rejected: " # debug_show self.verifier.rejection();
      if (full) Runtime.trap(why) else return #err(why);
    };
    for (t in wtxids.values()) entry.wtxids.add(t);
    if (last) self.w2 := null;
    #ok({ height = b.height; offset = entry.wtxids.size(); complete = last });
  };

  // ---------------------------------------------------------------------
  // The raw upload.
  // ---------------------------------------------------------------------

  // The next block to store, with nothing of it uploaded yet. Its buffer
  // entry starts at the ring's head, with the header and the transaction
  // count.
  func begin(self : State, chain : Chain.State, b : Chain.StoredBlock) : Result.Result<Progress, Text> {
    let txCount = switch (chain.txCountAt(b.height)) { case (?n) n; case null return #err("txids not complete") };
    let (committed, w, reserved) = switch (commitmentAt(chain, b.height)) {
      case (#missing) return #err("the coinbase isn't stored yet");
      case (#none) (false, ZERO32, ZERO32);
      case (#some _) switch (self.wtxids.get(Blob.compare, b.hash)) {
        case (?x) if (wtxidsComplete(x)) (true, x.w, x.reserved) else return #err("wtxids not complete");
        case null return #err("wtxids not complete");
      };
    };
    let offsets = VarArray.repeat<Nat32>(0, txCount + 1);
    offsets[0] := (80 + Tx.compactSizeBytes(txCount).size()).toNat32();
    #ok {
      hash = b.hash;
      height = b.height;
      firstTx = HeaderValue.firstTxIndexOf(b.value);
      txCount;
      committed;
      w;
      reserved;
      entry = { start = self.head; offsets; var complete = 0 };
      var pos = 0;
      var big = null;
      var size = 0;
      var stripped = 0;
      var inputs = 0;
      var outputs = 0;
    };
  };

  // `begin` for block `hash`, with the header and the transaction count
  // that start its buffer entry.
  func beginAt(self : State, chain : Chain.State, hash : Blob) : Result.Result<(Progress, ?Blob), Text> {
    let b = switch (chain.byHashInternal(hash)) { case (?b) b; case null return #err("unknown block") };
    switch (begin(self, chain, b)) {
      case (#ok p) #ok(p, ?join([Chain.rawHeaderOf(b), Tx.compactSizeBytes(p.txCount)]));
      case (#err e) #err(e);
    };
  };

  // Whether the coinbase's bytes outside its stripped form are exactly the
  // marker and flag `00 01` and the witness `01 20 ‖ reserved` (spec: the
  // coinbase's witness is checked byte for byte), given where its outputs
  // end.
  func coinbaseWitnessOk(raw : Blob, outputsEnd : Nat, reserved : Blob) : Bool {
    if (raw.size() != outputsEnd + 34 + 4) return false;
    if (raw[4] != 0x00 or raw[5] != 0x01) return false;
    if (raw[outputsEnd] != 0x01 or raw[outputsEnd + 1] != 0x20) return false;
    var i = 0;
    while (i < 32) { if (raw[outputsEnd + 2 + i] != reserved[i]) return false; i += 1 };
    true;
  };

  // The txid of a transaction whose serialization without witness is the
  // given ranges of `raw`, then `locktime` if given.
  func strippedTxid(d : Sha256.Digest, raw : Blob, ranges : [(Nat, Nat)], locktime : ?Blob) : Blob {
    d.reset();
    for ((s, e) in ranges.values()) d.writeAccessor(func(i) = raw[i], s, e - s : Nat);
    switch (locktime) { case (?l) d.writeBlob(l); case null {} };
    d.sumDouble();
  };

  // Accept the next raw chunk of the block the raw upload expects, from
  // transaction `pos` (see Entry for the forms and their order). `full` is
  // false in inspect: the primary checks only, no parse, no write.
  //
  // Nothing changes until every entry has passed its primary check; a chunk
  // that fails one returns #err. A failed second check (`full` only) flags
  // the block as invalid, changes nothing else, and returns #err.
  public func pushRaw(
    self : State,
    chain : Chain.State,
    d : Sha256.Digest,
    hash : Blob,
    pos : Nat,
    entries : [Entry],
    full : Bool,
  ) : Result.Result<RawOk, Text> = pushRawHeld(self, chain, d, hash, pos, entries, full, null, noneHeld);

  // As `pushRaw`, with the UTXO set of `engine`: the chunk is stored, and
  // applied later by `step` (see the module's comment).
  public func pushRawSet(
    self : State,
    chain : Chain.State,
    d : Sha256.Digest,
    hash : Blob,
    pos : Nat,
    entries : [Entry],
    full : Bool,
    engine : ?BlockEngine.Engine,
  ) : Result.Result<RawOk, Text> = pushRawHeld(self, chain, d, hash, pos, entries, full, engine, noneHeld);

  // As `pushRawSet`, with `held`, the mempool's transactions by txid, for
  // `#mempool` entries.
  public func pushRawHeld(
    self : State,
    chain : Chain.State,
    d : Sha256.Digest,
    hash : Blob,
    pos : Nat,
    entries : [Entry],
    full : Bool,
    engine : ?BlockEngine.Engine,
    held : Blob -> ?Held,
  ) : Result.Result<RawOk, Text> {
    syncSet(self, chain, engine);
    if (entries.size() == 0) return #err("empty chunk");
    let cost = chunkCost(entries);
    if (cost > INSPECT_LIMIT) return #err("the chunk's estimated cost " # cost.toText() # " is over " # INSPECT_LIMIT.toText());
    switch (rawNext(self, chain, engine)) {
      case (#raw x) if (x.hash != hash) return #err("the raw upload expects another block");
      case (#undo _) return #err("a block is being undone");
      case (#waiting { reason }) return #err("the raw upload is waiting: " # debug_show reason);
      case (#invalidBlock _) return #err("the raw upload stands before a block that failed a check");
      case (#loading _) return #err("the snapshot is loading");
      case (#halted) return #err("halted");
    };
    // The block being stored, or (`prefix`: its header and transaction
    // count) the next one, begun.
    let (p, prefix) : (Progress, ?Blob) = switch (top(self, engine)) {
      case (?p) if (p.pos < p.txCount) (p, null) else switch (beginAt(self, chain, hash)) {
        case (#ok x) x;
        case (#err e) return #err(e);
      };
      case null switch (beginAt(self, chain, hash)) {
        case (#ok x) x;
        case (#err e) return #err(e);
      };
    };
    let fresh = prefix != null;
    if (pos != p.pos) return #err("pos " # pos.toText() # ", expected " # p.pos.toText());

    let wtxidList : List.List<Blob> = if (p.committed) switch (self.wtxids.get(Blob.compare, hash)) {
      case (?w) w.wtxids;
      case null return #err("wtxids missing");
    } else List.empty<Blob>();

    // The local state, written back once every entry has passed.
    var i = p.pos;
    var big = p.big;
    var head = if (fresh) p.entry.start + p.entry.offsets[0].toNat64() else self.head;
    var size = p.size;
    var stripped = p.stripped;
    var inputs = p.inputs;
    var outputs = p.outputs;
    let writes = List.empty<(Nat64, Blob)>();
    let ends = List.empty<(Nat, Nat64)>(); // (i + 1, where transaction i ends)
    var invalidWhy : ?Text = null;

    // A second check (`full` only): a failure means an invalid block.
    func second(ok : Bool, why : Text) { if (not ok and invalidWhy == null) invalidWhy := ?why };

    let last = entries.size() - 1 : Nat;
    var k = 0;
    while (k < entries.size() and invalidWhy == null) {
      if (i >= p.txCount) return #err("more entries than the block has transactions");
      switch (entries[k], big) {
        // A middle piece or the head of the split transaction i.
        case (#middle m, ?g) {
          if (entries.size() != 1) return #err("a middle piece comes alone");
          if (g.next == 0) return #err("expected the head, not a middle piece");
          if (m.bytes.size() != PIECE or m.midstate.size() != 32) return #err("a middle piece is " # PIECE.toText() # " bytes, with a 32-byte midstate");
          resume(d, m.midstate, g.next * PIECE);
          d.writeBlob(m.bytes);
          if (midstateOf(d) != g.trusted) return #err("middle piece " # g.next.toText() # " doesn't arrive at the trusted midstate");
          writes.add((g.slot + (g.next * PIECE).toNat64(), m.bytes));
          big := ?{ g with next = g.next - 1 : Nat; trusted = m.midstate; locktime = withLocktime(g.locktime, m.bytes) };
        };
        case (#head h, ?g) {
          if (k != 0) return #err("a head is a chunk's first entry");
          if (g.next != 0) return #err("expected piece " # g.next.toText() # ", not the head");
          if (h.size() != PIECE) return #err("a head is " # PIECE.toText() # " bytes");
          d.reset();
          d.writeBlob(h);
          if (midstateOf(d) != g.trusted) return #err("the head doesn't arrive at the trusted midstate");
          writes.add((g.slot, h));
          if (full) switch (Tx.scanHead(h)) {
            case (#ok s) {
              // A transaction over PIECE bytes has a witness, and all its
              // inputs and outputs in the head: its stripped size is at
              // most 1,000,000 bytes, by the weight limit.
              second(s.segwit, "transaction " # i.toText() # " is over " # PIECE.toText() # " bytes without a witness");
              if (s.segwit) second(strippedTxid(d, h, [(0, 4), (6, s.outputsEnd)], ?withLocktime(g.locktime, h)) == txidAt(chain, p.firstTx + i), "the txid of transaction " # i.toText() # " doesn't match");
              size += g.length;
              stripped += s.outputsEnd + 2;
              inputs += s.inputs;
              outputs += s.outputs;
            };
            case (#err why) second(false, "transaction " # i.toText() # " doesn't parse: " # why);
          };
          big := null;
          i += 1;
        };
        case (_, ?g) return #err("transaction " # i.toText() # " expects piece " # g.next.toText());
        case (#middle _, null) return #err("no transaction is split at " # i.toText());
        case (#head _, null) return #err("no transaction is split at " # i.toText());

        // The start of transaction i: whole, or the tail of a split one.
        case (#whole raw, null) {
          if (raw.size() > PIECE) return #err("a transaction over " # PIECE.toText() # " bytes comes in pieces");
          let isCoinbase = i == 0;
          if (isCoinbase and p.committed) {
            // The txid, and the witness byte for byte: its wtxid counts as
            // zero in the witness tree.
            let s = switch (Tx.scanHead(raw)) { case (#ok s) s; case (#err why) return #err("the coinbase doesn't parse: " # why) };
            if (not s.segwit or not coinbaseWitnessOk(raw, s.outputsEnd, p.reserved)) return #err("the coinbase's witness must be the reserved value alone");
            if (strippedTxid(d, raw, Tx.strippedRanges(true, s.outputsEnd, raw.size()), null) != txidAt(chain, p.firstTx)) return #err("the coinbase's txid doesn't match");
          } else if (p.committed) {
            if (dsha(d, raw) != wtxidList.at(i)) return #err("the wtxid of transaction " # i.toText() # " doesn't match");
          } else {
            // No commitment: no witness, so the txid is the hash.
            if (dsha(d, raw) != txidAt(chain, p.firstTx + i)) return #err("the txid of transaction " # i.toText() # " doesn't match");
          };
          if (full) switch (Tx.parse(raw)) {
            case (#ok t) {
              if (p.committed and not isCoinbase) second(Tx.txid(d, raw, t) == txidAt(chain, p.firstTx + i), "the txid of transaction " # i.toText() # " doesn't match");
              if (not p.committed) second(not t.segwit, "a witness in a block without a witness commitment");
              second(isCoinbase == Tx.isCoinbase(t), "transaction " # i.toText() # (if isCoinbase " isn't" else " is") # " a coinbase");
              size += t.size;
              stripped += t.strippedSize;
              if (not isCoinbase) inputs += t.inputs.size();
              outputs += t.outputs.size();
            };
            case (#err why) second(false, "transaction " # i.toText() # " doesn't parse: " # why);
          };
          writes.add((head, raw));
          head += raw.size().toNat64();
          ends.add((i + 1, head));
          i += 1;
        };
        case (#mempool, null) {
          if (i == 0) return #err("the coinbase comes whole");
          let txid = txidAt(chain, p.firstTx + i);
          let h = switch (held(txid)) {
            case (?h) h;
            case null return #err("the mempool doesn't hold transaction " # i.toText());
          };
          // The mempool hashed these bytes when it admitted them: its wtxid
          // is theirs, and its key their txid. So a whole transaction's
          // second checks hold: the txid, no witness without a commitment
          // (the wtxid is the txid), and not a coinbase (Policy.checkTx
          // refuses one).
          if (h.wtxid != (if (p.committed) wtxidList.at(i) else txid)) return #err("the mempool holds transaction " # i.toText() # " with another witness");
          if (h.raw.size() > PIECE) return #err("a transaction over " # PIECE.toText() # " bytes comes in pieces");
          if (full) {
            size += h.raw.size();
            stripped += (h.weight - h.raw.size() : Nat) / 3;
            inputs += h.inputs;
            outputs += h.outputs;
          };
          writes.add((head, h.raw));
          head += h.raw.size().toNat64();
          ends.add((i + 1, head));
          i += 1;
        };
        case (#tail t, null) {
          if (k != last) return #err("a tail is a chunk's last entry");
          if (i == 0) return #err("the coinbase comes whole");
          if (not p.committed) return #err("a transaction over " # PIECE.toText() # " bytes in a block without a witness commitment");
          if (t.length <= PIECE or t.length > Tx.MAX_SIZE) return #err("a tail's length must be over " # PIECE.toText() # " bytes");
          let n = pieceCount(t.length);
          let tailStart = (n - 1 : Nat) * PIECE;
          if (t.bytes.size() != (t.length - tailStart : Nat) or t.midstate.size() != 32) {
            return #err("the tail is bytes " # tailStart.toText() # " to " # t.length.toText() # ", with a 32-byte midstate");
          };
          resume(d, t.midstate, tailStart);
          d.writeBlob(t.bytes);
          if (d.sumDouble() != wtxidList.at(i)) return #err("the tail doesn't hash to the wtxid of transaction " # i.toText());
          writes.add((head + tailStart.toNat64(), t.bytes));
          big := ?{
            length = t.length;
            next = n - 2 : Nat;
            trusted = t.midstate;
            locktime = slice(t.bytes, t.bytes.size() - Nat.min(4, t.bytes.size()) : Nat, Nat.min(4, t.bytes.size()));
            slot = head;
          };
          head += t.length.toNat64();
          ends.add((i + 1, head));
        };
      };
      k += 1;
    };

    switch (invalidWhy) {
      case (?why) {
        self.invalid := ?hash;
        // The block is dropped, if begun (it is the newest with stored
        // bytes). What the engine applied of it is undone from its log:
        // the mark. A block the engine hasn't begun has nothing to undo,
        // and the blocks below it are still applied.
        if (prefix == null) dropFrom(self, engine, hash);
        switch engine {
          case (?en) switch (en.log.newest()) {
            case (?l) if (l.hash == hash) en.log.undoing := ?hash;
            case null {};
          };
          case null {};
        };
        return #err("block " # p.height.toText() # " failed a check: " # why);
      };
      case null {};
    };
    let ok = { height = p.height; pos = i; piece = nextPiece(big); complete = i == p.txCount };
    if (not full) return #ok(ok);

    // Every entry passed: write back. A block begun is the block in
    // progress, or with the set one stored ahead of it.
    switch (prefix) {
      case (?b) {
        switch (self.progress, engine) {
          case (null, _) self.progress := ?p;
          case (?_, ?en) en.ahead.add(p);
          case (?_, null) Runtime.trap("RawBlocks: a block begins above the block in progress");
        };
        self.entries.add(Blob.compare, hash, p.entry);
        ringWrite(self, p.entry.start, b);
      };
      case null {};
    };
    for ((at, b) in writes.values()) ringWrite(self, at, b);
    for ((j, end) in ends.values()) p.entry.offsets[j] := (end - p.entry.start).toNat32();
    self.head := head;
    p.pos := i;
    p.big := big;
    p.size := size;
    p.stripped := stripped;
    p.inputs := inputs;
    p.outputs := outputs;
    p.entry.complete := i;
    // With the set, `step` applies it; without, it is complete once stored.
    switch engine { case (?_) {}; case null if (i == p.txCount) complete(self, p, null) };
    evict(self);
    #ok(ok);
  };

  // Drop block `hash`, the newest with stored bytes: the block in progress
  // with every block stored ahead of it, or a block stored ahead with those
  // above it.
  func dropFrom(self : State, engine : ?BlockEngine.Engine, hash : Blob) {
    switch (self.progress) {
      case (?p) if (p.hash == hash) {
        self.progress := null;
        switch engine { case (?en) en.ahead.clear(); case null {} };
        return;
      };
      case null return;
    };
    let ?en = engine else return;
    switch (en.ahead.findIndex(func(a : Progress) : Bool = a.hash == hash)) {
      case (?k) en.ahead.truncate(k);
      case null {};
    };
  };

  // The blocks stored ahead move down: the lowest becomes the block in
  // progress, once the one below it is applied.
  func promote(self : State, en : BlockEngine.Engine) {
    if (en.ahead.size() == 0) return;
    switch (self.progress) { case (?_) return; case null {} };
    let all = en.ahead.toArray();
    self.progress := ?all[0];
    en.ahead.clear();
    for (k in all.keys()) if (k > 0) en.ahead.add(all[k]);
  };

  // Apply the stored transactions of block `p`, the block in progress, that
  // the engine hasn't, while `budget()` allows; complete the block when all
  // are applied (the lowest block stored ahead becomes the block in
  // progress), then do the frees its completion queued, while `budget()`
  // allows.
  //
  // A failed check flags the block and sets the mark on it, so that what
  // it applied is undone (step 1e); the blocks stored above it are
  // dropped, as they build on it. The reason is returned. Null when the
  // block is applied, `budget()` paused it, or it waits for its bytes.
  func applyPending(self : State, chain : Chain.State, d : Sha256.Digest, en : BlockEngine.Engine, p : Progress, budget : () -> Bool) : ?Text {
    if (en.state.halted != null) return null;
    func fail(why : Text) : ?Text {
      self.invalid := ?p.hash;
      self.progress := null;
      en.ahead.clear();
      en.log.undoing := ?p.hash;
      ?("block " # p.height.toText() # " failed a check: " # why);
    };
    let b = en.beginBlock(p.hash, p.height, p.firstTx, p.txCount);
    while (b.applied < p.entry.complete) {
      let i = b.applied;
      let at = p.entry.start + p.entry.offsets[i].toNat64();
      let size = (p.entry.offsets[i + 1] - p.entry.offsets[i]).toNat();
      // Up to the end of the outputs, which a head holds.
      let bytes = ringRead(self, at, Nat.min(size, PIECE));
      switch (en.applyTx(chain, d, b, bytes, size, budget)) {
        case (#done) {};
        case (#paused) return null;
        case (#failed why) return fail(why);
      };
    };
    if (b.applied == p.txCount) {
      switch (en.finishBlock(b)) {
        case (#ok fees) {
          complete(self, p, ?fees);
          promote(self, en);
          ignore en.freeStep(budget);
        };
        case (#err why) return fail(why);
      };
    };
    null;
  };

  // The marked block's log was undone to its start (BlockEngine.undoStep):
  // an applied block's record is dropped, and the newest applied block is
  // the one below it, whose hash the log knows; a block in progress is
  // dropped, with the blocks stored ahead of it.
  func undone(self : State, en : BlockEngine.Engine, l : UndoLog.BlockLog) {
    switch (self.newest) {
      case (?(h, height)) if (h == l.hash and height == l.height) {
        let below = height - 1 : Nat;
        let hash = switch (en.log.hashAt(below)) {
          case (?x) x;
          case null Runtime.trap("RawBlocks: no hash below an undone block");
        };
        self.newest := ?(hash, below);
        self.recordCount := below - self.startHeight;
      };
      case _ {};
    };
    switch (self.progress) {
      case (?p) if (p.hash == l.hash) {
        self.progress := null;
        en.ahead.clear();
      };
      case null {};
    };
  };

  // Whether the chain has work (spec "Work is pending"): undo steps,
  // pending frees, or stored transactions the engine hasn't applied. None
  // while the set loads its snapshot or once it is halted. After `syncSet`.
  func hasWork(self : State, en : BlockEngine.Engine) : Bool {
    if (self.halted or en.state.halted != null or en.state.loading()) return false;
    if (en.log.undoing != null or en.log.pendingFrees() > 0) return true;
    switch (self.progress) {
      case (?p) pending(p, ?en);
      case null false;
    };
  };

  public func workPending(self : State, chain : Chain.State, en : BlockEngine.Engine) : Bool {
    syncSet(self, chain, ?en);
    hasWork(self, en);
  };

  // A step of the chain that applies what's stored (spec "Applying by one
  // chain of self-calls"): while `budget()` allows, the first of these
  // that applies, again and again: undo steps of the marked block, and of
  // each block the rule then marks; pending frees; the stored transactions
  // the engine hasn't applied, block after block. Each asks `budget()`
  // before each input, output or free, so a step ends only between two.
  // A failed check flags the block and sets the mark (`applyPending`), and
  // the step returns its reason; nobody else hears of it.
  public func step(self : State, chain : Chain.State, d : Sha256.Digest, en : BlockEngine.Engine, budget : () -> Bool) : ?Text {
    syncSet(self, chain, ?en);
    var failed : ?Text = null;
    label work while (failed == null and hasWork(self, en)) {
      if (en.log.undoing != null) {
        switch (en.undoStep(budget)) {
          case (#paused) break work;
          case (#done l) {
            undone(self, en, l);
            en.log.undoing := null;
            syncSet(self, chain, ?en);
          };
        };
      } else if (en.log.pendingFrees() > 0) {
        if (not en.freeStep(budget)) break work;
      } else switch (self.progress) {
        case (?p) {
          let before = self.newest;
          failed := applyPending(self, chain, d, en, p, budget);
          // Paused, or the block waits for its bytes.
          if (failed == null and self.newest == before) break work;
        };
        case null break work;
      };
    };
    // Whatever stopped the step (the budget, a block waiting for its
    // bytes, a failed check, no work), the mempool settles what its
    // spends left (Mempool.applied).
    en.onApply(#rest);
    evict(self);
    failed;
  };

  // The block is stored (and applied, with an engine): write its record,
  // with the fee fields when applied, and move c to it.
  func complete(self : State, p : Progress, fees : ?BlockEngine.Fees) {
    let header = p.entry.offsets[0].toNat();
    let (outputsBefore, inputsBefore) = if (self.recordCount == 0) (0, 0) else {
      let r = loadRecord(self, self.recordCount - 1 : Nat);
      (r.outputsTotal, r.inputsTotal);
    };
    appendRecord(
      self,
      {
        size = header + p.size;
        strippedSize = header + p.stripped;
        weight = 3 * (header + p.stripped) + header + p.size;
        fees = switch fees { case (?f) f.fees; case null 0 };
        feeRates = switch fees { case (?f) f.rates; case null [0, 0, 0, 0, 0, 0, 0] };
        w = p.w;
        reserved = p.reserved;
        outputsTotal = outputsBefore + p.outputs;
        inputsTotal = inputsBefore + p.inputs;
      },
    );
    self.newest := ?(p.hash, p.height);
    self.progress := null;
    self.wtxids.remove(Blob.compare, p.hash);
  };

  // ---------------------------------------------------------------------
  // Reads, for the routes.
  // ---------------------------------------------------------------------

  // The raw bytes of transaction `pos` of block `hash`, if they're in the
  // ring.
  public func txBytes(self : State, hash : Blob, pos : Nat) : ?Blob {
    let e = switch (self.entries.get(Blob.compare, hash)) { case (?e) e; case null return null };
    if (pos >= e.complete) return null;
    let at = e.start + e.offsets[pos].toNat64();
    if (not inRing(self, at)) return null;
    ?ringRead(self, at, (e.offsets[pos + 1] - e.offsets[pos]).toNat());
  };

  // The serialized block `hash`, if all of it is in the ring.
  public func blockBytes(self : State, hash : Blob) : ?Blob {
    let e = switch (self.entries.get(Blob.compare, hash)) { case (?e) e; case null return null };
    let n = e.offsets.size() - 1 : Nat;
    if (e.complete < n or not inRing(self, e.start)) return null;
    ?ringRead(self, e.start, e.offsets[n].toNat());
  };

  // For a body streamed in pieces (Esplora): where the bytes of block
  // `hash` (pos null) or of its transaction `pos` begin in the ring, and
  // their size, if all of them are in it.
  func span(self : State, hash : Blob, pos : ?Nat) : ?(Nat64, Nat) {
    let e = switch (self.entries.get(Blob.compare, hash)) { case (?e) e; case null return null };
    if (not inRing(self, e.start)) return null;
    switch pos {
      case (?i) {
        if (i >= e.complete) return null;
        ?(e.start + e.offsets[i].toNat64(), (e.offsets[i + 1] - e.offsets[i]).toNat());
      };
      case null {
        let n = e.offsets.size() - 1 : Nat;
        if (e.complete < n) return null;
        ?(e.start, e.offsets[n].toNat());
      };
    };
  };

  // The size of block `hash` (pos null) or of its transaction `pos`, if
  // stored whole in the ring.
  public func sizeOf(self : State, hash : Blob, pos : ?Nat) : ?Nat = do ? { span(self, hash, pos)!.1 };

  // `len` of those bytes from byte `from`, if stored and in range.
  public func rangeOf(self : State, hash : Blob, pos : ?Nat, from : Nat, len : Nat) : ?Blob {
    let (start, size) = switch (span(self, hash, pos)) { case (?s) s; case null return null };
    if (from + len > size) return null;
    ?ringRead(self, start + from.toNat64(), len);
  };

  // The full serialization of the stored, witness-stripped coinbase `cb` of
  // a block with a witness commitment and the reserved value `reserved`:
  // the marker and flag after the version, the witness before the locktime.
  public func coinbaseWithWitness(cb : Blob, reserved : Blob) : Blob {
    let n = cb.size();
    join([slice(cb, 0, 4), "\00\01", slice(cb, 4, n - 8 : Nat), "\01\20", reserved, slice(cb, n - 4 : Nat, 4)]);
  };

};
