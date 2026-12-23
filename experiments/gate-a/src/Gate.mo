// Gate A: the wasm32 mempool canister's prototype, for the bench only
// (docs/mempool-canister-plan.md, "Go/no-go"). moc 1.16.x,
// --legacy-persistence --incremental-gc.
//
// - The UTXO set: UtxoPages, a salted table of 64 KiB pages in a Region.
// - Headers: `push_headers`, each checked by Gate itself as block_explorer
//   checks them (HeaderChain.mo): the heaviest chain it knows, over a
//   trailing window of 6,144. The node that sends them is no source of
//   truth: only what Gate can verify counts. Anyone may send them.
// - Blocks: `push_block(header, txs)`, the transactions stripped of their
//   witnesses: only the block of the heaviest chain's header at the tip's
//   height + 1 (`chain_state` says which), checked against its merkle
//   root, and applied whole in one message: spends, new groups, an undo
//   record, and the mempool's events (Mempool.applied), as block_explorer's
//   block engine sends them.
// - Undos: when a header makes another branch the heaviest, Gate undoes
//   its blocks down to the branches' common ancestor by itself, one block
//   per message (self-calls), and serves nothing meanwhile.
// - The mempool: block_explorer's Mempool.mo (PR #121's hash indexes),
//   with `push_mempool`, `mempool_precheck` and `mempool_txids` as
//   block_explorer has them. The verifier is a stub that says yes.
// - The bench's setup: `fill_synthetic` (made-up groups in every page the
//   replay touches), `add_coins` (the replay's real prevouts), `set_tip`
//   and `set_headers` (the tip and the heights BIP68 asks about), then
//   `set_raw_headers` (the header window's seed).
// - `stats`: instructions by part, the garbage collector's, heap, table.
// - `set_mempool_cap`: the mempool's cap, the controllers' (stable).
// - `set_signature_checks`: whether uploads' signatures go to the verifier,
//   the controllers' switch (stable).
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Error "mo:core/Error";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Principal "mo:core/Principal";
import Random "mo:core/Random";
import Region "mo:core/Region";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import Time "mo:core/Time";
import Timer "mo:core/Timer";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import Prim "mo:⛔";

import HeaderChain "HeaderChain";
import Pow "Pow";
import PR "PR";
import Prof "Prof";
import UtxoPages "UtxoPages";
import Chain "mempool/Chain";
import Checks "mempool/Checks";
import Mempool "mempool/Mempool";
import RawBlocks "mempool/RawBlocks";
import TxRecords "mempool/TxRecords";
import BlockEngine "mempool/BlockEngine";
import Esplora "mempool/Esplora";

persistent actor class Gate(init : { salt : Blob; buckets : Nat; verifier : Principal }) {
  // ------------------------------------------------------------------
  // State: the table, the headers, the undo log (Regions); the tip.
  // ------------------------------------------------------------------

  // Gate A's profiler (Prof.mo): the table, the records and the mempool
  // share it.
  let prof = Prof.new();

  let table = UtxoPages.new(init.salt, init.buckets, prof);

  // Per height: hash 32, median time past 4, time 4, first seen 4 (s).
  // A constant, so `transient`: a plain `let` in a persistent actor is
  // stable, and an upgrade would keep its old value. Every Gate installed
  // has this layout (it took 44 bytes before Gate B's first install).
  transient let HEADER_BYTES : Nat64 = 44;
  let headers = Region.new();
  var tipHeight : Nat = 0;
  var tipHash : Blob = "";
  var tipMtp : Nat32 = 0;
  var times : [Nat32] = []; // the last 11 blocks' times, oldest first
  // Per applied block, the time it pushed out of `times` (0 for none), so
  // that an undo puts it back.
  var timesDropped : [Nat32] = [];
  var fCount : Nat = 0; // transactions applied, block_explorer's F

  // Undo records: per block (height, hash, offset, bytes), the newest
  // last, at most `undoBlocks` of them, in a ring of `undoRing` bytes: a
  // block's record starts at 0 again once the one before it ended past the
  // ring, and the records it writes over go, with all older ones. (A record
  // is written whole after the one before it, so the Region may pass the
  // ring by one record.) A reorg deeper than the records held puts Gate
  // out of service.
  let undo = Region.new();
  var undoEnd : Nat64 = 0;
  var undoIndex : [(Nat, Blob, Nat64, Nat64)] = [];
  // Lowered by `set_undo_ring` for the tests; an upgrade restores them.
  transient var undoBlocks : Nat = 100;
  transient var undoRing : Nat64 = 268_435_456;

  // The headers Gate verified (HeaderChain.mo): the heaviest chain, over a
  // window, and the branches beside it. Seeded by `set_raw_headers`, at the
  // tip. They may run ahead of the blocks, by HEADERS_AHEAD at most (one
  // more for a header that makes a branch beside the heaviest chain the
  // heaviest: a tie at the limit can't hold Gate on the first branch seen),
  // so that the tip and the 2,016 headers below it stay in the window, and
  // the checks of a branch 2,000 below the tip (HeaderChain.WINDOW's size).
  let hdrs = HeaderChain.new();
  transient let HEADERS_AHEAD : Nat = 2016;
  // `push_headers`' headers looked at, and their instructions, since the
  // start (for `stats`).
  transient var headersSeen = 0;
  transient var headersInstructions = 0;
  // Headers in one `push_headers` call, at most.
  transient let MAX_HEADERS : Nat = 2000;
  // A stranger's call, at most: `inspect` lets in every copy of a call
  // until the first one runs (its first header is new till then), and Gate
  // pays each one's ingress, so a stranger's stay small (~8 KB).
  transient let STRANGER_HEADERS : Nat = 100;

  // The buckets the synthetic fill wrote.
  let filled = VarArray.repeat<Nat8>(0, init.buckets / 8 + 1);

  transient let zero32 : Blob = "\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00";
  transient let sha = Sha256.new(#sha256);
  transient let raw = RawBlocks.new();
  // The per-transaction records (step 2f), stable as block_explorer's:
  // they outlive the mempool, at an upgrade and where an undo drops
  // it whole. New ones would each leave a Region that nothing reclaims.
  let records = TxRecords.newIn(prof);
  // The mempool's cap (Mempool.State.cap): its transactions' bytes, as
  // uploaded. Stable, so that an upgrade keeps what `set_mempool_cap` set;
  // Mempool.CAP_BYTES until then. Every mempool Gate builds takes it.
  var mempoolCap : Nat = Mempool.CAP_BYTES;
  func newMempool() : Mempool.State {
    let p = Mempool.keeping(Mempool.newLog(), records);
    p.cap := mempoolCap;
    p;
  };
  transient var mempool = newMempool();
  // Every start: the mempool's hash indexes get a secret seed from
  // `raw_rand`, as block_explorer's do, so that nobody can choose txids
  // that pile into one run of a table (Mempool.SEED until then; the
  // mempool starts empty). Kept for the mempool that an undo starts
  // afresh.
  transient var indexSeed : ?Nat64 = null;
  func reseed() = switch indexSeed { case (?s) Mempool.reseed(mempool, s); case null {} };
  ignore Timer.setTimer<system>(#seconds 0, func() : async () { indexSeed := ?(await Random.nat64()); reseed() });
  transient let verifier = actor (Principal.toText(init.verifier)) : actor {
    verify_paid : [Checks.Check] -> async [Bool];
  };
  // What a `verify_paid` call carries (the verifier's DEPOSIT): it keeps
  // the price of the call's instructions, and the rest comes back.
  transient let VERIFIER_DEPOSIT = 5_000_000_000;

  // ------------------------------------------------------------------
  // Who may change the state (Gate B): the controllers, and the
  // principals they name (the block feeder and the fill). Anyone may push
  // mempool transactions, as to block_explorer.
  // ------------------------------------------------------------------

  var feeders : [Principal] = [];

  func trusted(caller : Principal) : Bool {
    if (Prim.isController(caller)) return true;
    for (p in feeders.values()) if (p == caller) return true;
    false;
  };

  func admin(caller : Principal) {
    if (not trusted(caller)) Runtime.trap("only a controller or a feeder may call this");
  };

  public shared ({ caller }) func set_feeders(ps : [Principal]) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may name the feeders");
    feeders := ps;
  };

  public query func get_feeders() : async [Principal] { feeders };

  // The mempool's cap, in bytes of its transactions as uploaded: the
  // controllers' alone, any Nat. They are trusted to choose it with care:
  // memory is what it costs (wasm32 stops at 4 GiB, Gate's limit is 3 GiB;
  // full at 200 MB, Gate's memory reached 1.275 GB). `stats` reads it
  // (`mempool_cap`). Raised, the mempool takes more at once. Lowered under
  // what it holds, nothing goes for it in this message: an upload then
  // needs room as when the mempool is full, from the ROOM_WALK lowest
  // ranked below it (Mempool.roomCheck), else it's "mempool full"; an
  // undo's trim is bounded the same way; and blocks take the mempool down
  // under the cap. At 0 nothing comes in.
  public shared ({ caller }) func set_mempool_cap(bytes : Nat) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may set the mempool's cap");
    mempoolCap := bytes;
    mempool.cap := bytes;
  };

  // Whether an upload's signatures go to the verifier (`verify_paid`): the
  // controllers' switch, on until it's set, in a stable variable. Off, for
  // a trusted uploader, no verifier call is made and every check is taken
  // to pass: a transaction with a bad signature is admitted as a good one
  // would be. From anyone, since uploads are open to all. The other checks
  // (the coins, the fee, the scripts' standardness, the limits) stay as
  // they are. `stats` reads it (`signature_checks`) and counts the checks
  // taken on trust (`checks_trusted`).
  var signatureChecks : Bool = true;

  public shared ({ caller }) func set_signature_checks(on : Bool) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may switch the signature checks");
    signatureChecks := on;
  };

  // The service's switch and its stops before Gate verified headers. No
  // call sets them any more: the service follows from the state
  // (`outOfService`). A Gate that an earlier version stopped (its seed's
  // block left the chain, which nothing could undo, or `set_serving`)
  // comes out of an upgrade with `serving` false, and stays out of service
  // until it applies a block on the heaviest chain (`push_block`), as after
  // a seed: its tip may be off a chain it can't see. `stop` is no longer
  // read; it stays because an upgrade drops a stable variable only by a
  // migration.
  var serving = true;
  var stop : Int = 0;
  ignore stop;

  // Seeded from a fill, and no block applied since: Gate serves from the
  // first block after its seed on. The snapshot's block may have left the
  // chain between the seed's last look and `set_tip`, and that first
  // block, on a verified header, says the chain goes on from it.
  var awaitingFeeder = false;

  // The undo of blocks that left the heaviest chain (`undoChain`): whether
  // it runs, and why it stopped if one of its messages failed (a trap).
  // A failure stays until the tip is on the heaviest chain again, or an
  // upgrade (which tries again).
  transient var undoing = false;
  var undoFailed : ?Text = null;

  // The tip is off the heaviest chain Gate knows: its blocks down to the
  // common ancestor are to be undone.
  func offChain() : Bool = hdrs.ready and tipHash != "" and HeaderChain.hashAt(hdrs, tipHeight) != ?tipHash;

  // The highest height at which the tip's chain and the heaviest one meet.
  func commonHeight() : Nat {
    var h = tipHeight;
    label down while (h > hdrs.low) {
      if (HeaderChain.hashAt(hdrs, h) == hashAt(h)) break down;
      h -= 1;
    };
    h;
  };

  // The tip has an undo record (the seed's block has none).
  func undoable() : Bool = undoIndex.size() > 0 and undoIndex[undoIndex.size() - 1].0 == tipHeight;

  // Why Gate doesn't serve; null when it does.
  func outOfService() : ?Text {
    if (tipHash == "") return ?"Gate is out of service: it has no tip yet (to be filled and seeded)";
    if (not hdrs.ready) return ?"Gate is out of service: it has no headers yet (set_raw_headers, from the tip's ancestry)";
    if (offChain()) {
      let to = commonHeight();
      switch undoFailed {
        case (?e) return ?("Gate is out of service: its tip " # tipHeight.toText() # " left the heaviest chain, and the undo failed: " # e);
        case null {};
      };
      if (not undoable()) return ?("Gate is out of service: its tip " # tipHeight.toText() # " left the heaviest chain (which meets it at " # to.toText() # "), and Gate holds no undo record for it (the seed's block, or a reorg deeper than its undo records, at most " # undoBlocks.toText() # " blocks): reinstall it, dump and fill again, unless that branch comes back");
      return ?("Gate is out of service: its tip " # tipHeight.toText() # " left the heaviest chain, and Gate undoes its blocks down to " # to.toText());
    };
    if (not serving) return ?"Gate is out of service: an earlier version stopped it (its seed's block left the chain, or set_serving), and it serves again from the next block it applies on the heaviest chain";
    if (awaitingFeeder) return ?"Gate is out of service: it was seeded, and waits for the first block after its seed";
    null;
  };

  public query func is_serving() : async Bool { outOfService() == null };

  // Why not, and at which tip; null when it serves.
  public query func out_of_service() : async ?{ why : Text; tip : Blob } {
    switch (outOfService()) {
      case (?why) ?{ why; tip = tipHash };
      case null null;
    };
  };

  // What a feeder needs: the tip, the heaviest chain's tip (its headers),
  // and the block Gate takes next (by hash), or the height its undo goes
  // down to while the tip is off that chain.
  public type ChainState = {
    tip : { height : Nat; hash : Blob };
    header_tip : { height : Nat; hash : Blob; low : Nat; ready : Bool };
    next : ?{ height : Nat; hash : Blob };
    undo_to : ?Nat;
    undo_failed : ?Text;
  };

  public query func chain_state() : async ChainState {
    let off = offChain();
    {
      tip = { height = tipHeight; hash = tipHash };
      header_tip = {
        height = hdrs.tip;
        hash = switch (HeaderChain.hashAt(hdrs, hdrs.tip)) { case (?h) h; case null "" };
        low = hdrs.low;
        ready = hdrs.ready;
      };
      next = if (off or not hdrs.ready) null else switch (HeaderChain.hashAt(hdrs, tipHeight + 1)) {
        case (?h) ?{ height = tipHeight + 1; hash = h };
        case null null;
      };
      undo_to = if off ?commonHeight() else null;
      undo_failed = undoFailed;
    };
  };

  // Which of `hashes` (headers' hashes, in internal byte order) Gate holds,
  // on its heaviest chain in the window or on a branch beside it: for the
  // feeder, which sends a branch bitcoind knows only where Gate doesn't
  // hold its tip, and keeps nothing about what it sent. No count limit: a
  // message's 2 MB holds ~60K hashes, a lookup each, far below a query's
  // instruction limit.
  public query func headers_held(hashes : [Blob]) : async [Bool] {
    Array.map<Blob, Bool>(hashes, func(h) = HeaderChain.holds(hdrs, h));
  };

  // The tip: its height and hash ("" before `set_tip`).
  public query func tip() : async (Nat, Blob) { (tipHeight, tipHash) };

  // ------------------------------------------------------------------
  // Measures.
  // ------------------------------------------------------------------

  // Instruction counts are the profiler's counters (Prof.mo, `G_*`): a
  // count stored on the heap would box, and allocate more on Linux.
  type Source = { #first; #callback; #block; #other };
  transient var lastSource : Source = #other;
  transient let m = {
    var pushCalls = 0;
    var pushTxs = 0;
    var admitted = 0;
    var known = 0;
    var rejected = 0;
    var verifierCalls = 0;
    var checks = 0;
    var checksTrusted = 0;
    var blockCalls = 0;
    var blockTxs = 0;
    var blockInputs = 0;
    var blockOutputs = 0;
    var rejections : [Text] = [];
  };

  func instructions() : Nat = Prim.nat64ToNat(Prim.performanceCounter(0));

  // The garbage collection at this message's start, for the last
  // part's source (as block_explorer's Cost.mo reads it). Once a message:
  // the collector's count is this message's.
  //
  // Not read with the profiler on: the count is a Nat, a bignum on wasm32
  // from 2^30, so a collection over 2^30 on Linux and under it on macOS
  // would allocate on Linux alone. GC comes from the runs without the
  // profiler, where that can still happen (40 bytes, now and then).
  func seeGc() {
    if (prof.enabled) return;
    let slot = switch lastSource {
      case (#first) Prof.G_GC_FIRST;
      case (#callback) Prof.G_GC_CALLBACK;
      case (#block) Prof.G_GC_BLOCK;
      case (#other) Prof.G_GC_OTHER;
    };
    Prof.addNat(prof, slot, Prim.rts_collector_instructions());
  };

  // ------------------------------------------------------------------
  // Headers.
  // ------------------------------------------------------------------

  func ensureHeaders(height : Nat) {
    let need = (Prim.natToNat64(height) + 1) * HEADER_BYTES;
    let have = Region.size(headers) * UtxoPages.PAGE;
    if (need > have) ignore Region.grow(headers, (need - have + UtxoPages.PAGE - 1) / UtxoPages.PAGE + 16);
  };

  func storeHeader(height : Nat, hash : Blob, mtp : Nat32, time : Nat32, seen : Nat32) {
    ensureHeaders(height);
    let at = Prim.natToNat64(height) * HEADER_BYTES;
    PR.storeBlob(prof, Prof.HEADERS_R, headers, at, hash);
    PR.storeNat32(prof, Prof.HEADERS_R, headers, at + 32, mtp);
    PR.storeNat32(prof, Prof.HEADERS_R, headers, at + 36, time);
    PR.storeNat32(prof, Prof.HEADERS_R, headers, at + 40, seen);
  };

  // When the canister first saw block `height` (s), 0 if unknown.
  func seenAt(height : Nat) : ?Nat32 {
    if (height > tipHeight) return null;
    let at = Prim.natToNat64(height) * HEADER_BYTES;
    if (at + HEADER_BYTES > Region.size(headers) * UtxoPages.PAGE) return null;
    ?PR.loadNat32(prof, Prof.HEADERS_R, headers, at + 40);
  };

  // Now, in seconds.
  func nowSeconds() : Nat32 = Prim.nat64ToNat32(Prim.intToNat64Wrap(Time.now()) / 1_000_000_000);

  func hashAt(height : Nat) : ?Blob {
    if (height > tipHeight) return null;
    let at = Prim.natToNat64(height) * HEADER_BYTES;
    if (at + HEADER_BYTES > Region.size(headers) * UtxoPages.PAGE) return null;
    let h = PR.loadBlob(prof, Prof.HEADERS_R, headers, at, 32);
    if (h == zero32) null else ?h;
  };

  func mtpAt(height : Nat) : ?Nat32 {
    if (height > tipHeight) return null;
    let at = Prim.natToNat64(height) * HEADER_BYTES;
    if (at + HEADER_BYTES > Region.size(headers) * UtxoPages.PAGE) return null;
    ?PR.loadNat32(prof, Prof.HEADERS_R, headers, at + 32);
  };

  // An upgrade makes `raw` and `chain` anew: the tip again. An undo that
  // failed, or that the upgrade cut short, starts again.
  system func postupgrade() {
    syncChain();
    undoFailed := null;
    if (offChain() and undoable()) undoLater<system>(0);
  };

  // What Mempool.mo reads of the chain (mempool/Chain.mo).
  transient let chain = Chain.new(hashAt, mtpAt, seenAt, func(txid : Blob) : ?Nat = UtxoPages.hasTx(table, txid));

  func median(ts : [Nat32]) : Nat32 {
    let s = ts.sort(Nat32.compare);
    s[s.size() / 2];
  };

  func le32(b : Blob, i : Nat) : Nat32 {
    Prim.natToNat32(Prim.nat8ToNat(b[i]) + 256 * Prim.nat8ToNat(b[i + 1]) + 65536 * Prim.nat8ToNat(b[i + 2]) + 16777216 * Prim.nat8ToNat(b[i + 3]));
  };

  func slice(b : Blob, from : Nat, n : Nat) : Blob = Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func i = b[from + i]));

  func sha256d(b : Blob) : Blob {
    sha.reset();
    sha.writeBlob(b);
    sha.sumDouble();
  };

  func merkleRoot(txids : [Blob]) : Blob {
    var level = txids;
    while (level.size() > 1) {
      let n = level.size();
      level := Array.tabulate<Blob>(
        (n + 1) / 2,
        func i {
          let a = level[2 * i];
          let b = if (2 * i + 1 < n) level[2 * i + 1] else a;
          sha.reset();
          sha.writeBlob(a);
          sha.writeBlob(b);
          sha.sumDouble();
        },
      );
    };
    level[0];
  };

  // ------------------------------------------------------------------
  // The base the mempool reads.
  // ------------------------------------------------------------------

  func base() : Result.Result<Mempool.Base, Text> {
    Mempool.base(chain, raw, func(txid : Blob, vout : Nat32) : ?Mempool.SetCoin = UtxoPages.get(table, txid, vout), Prim.nat32ToNat(tipMtp), (table.spends, table.creates, table.undone));
  };

  func syncChain() {
    raw.newest := if (tipHash == "") null else ?(tipHash, tipHeight);
    chain.bodiesNextHeight := tipHeight + 1;
  };

  // ------------------------------------------------------------------
  // Blocks.
  // ------------------------------------------------------------------

  // Before a new record [start, end) goes in: the records it wrote over go,
  // with all older ones (an undo goes down the newest first, so those
  // below a gap could never be reached), and the oldest past
  // `undoBlocks` - 1.
  func keepUndo(start : Nat64, end : Nat64) {
    var first = 0;
    for (i in undoIndex.keys()) {
      let (_, _, s, n) = undoIndex[i];
      if (s < end and s + n > start) first := i + 1;
    };
    let max = if (undoBlocks > 0) undoBlocks - 1 else 0;
    if (undoIndex.size() > first + max) first := undoIndex.size() - max;
    if (first > 0) undoIndex := Array.tabulate<(Nat, Blob, Nat64, Nat64)>(undoIndex.size() - first, func j = undoIndex[first + j]);
  };

  // Undo bytes, appended at `undoEnd`.
  func putUndo(b : Blob) {
    let need = undoEnd + Prim.natToNat64(b.size());
    let have = Region.size(undo) * UtxoPages.PAGE;
    if (need > have) ignore Region.grow(undo, (need - have + UtxoPages.PAGE - 1) / UtxoPages.PAGE + 16);
    PR.storeBlob(prof, Prof.UNDO_R, undo, undoEnd, b);
    undoEnd := need;
  };
  func putUndo32(x : Nat32) {
    let need = undoEnd + 4;
    let have = Region.size(undo) * UtxoPages.PAGE;
    if (need > have) ignore Region.grow(undo, 16);
    PR.storeNat32(prof, Prof.UNDO_R, undo, undoEnd, x);
    undoEnd := need;
  };
  func putUndo64(x : Nat64) {
    let need = undoEnd + 8;
    let have = Region.size(undo) * UtxoPages.PAGE;
    if (need > have) ignore Region.grow(undo, 16);
    PR.storeNat64(prof, Prof.UNDO_R, undo, undoEnd, x);
    undoEnd := need;
  };

  func spendable(script : Blob) : Bool = script.size() <= 10_000 and not (script.size() > 0 and script[0] == 0x6a);

  // `parse`: parsing, txids and the merkle root; `table`: spends,
  // creations and the undo record; `mempool`: Mempool.applied.
  // The instructions are `last_block`'s: a count in the reply would box.
  public type BlockResult = { height : Nat; txs : Nat; inputs : Nat; outputs : Nat; mempool_removed : Nat };

  // A block on the tip: its header and its transactions without witnesses.
  // Only the block of the heaviest chain's header at the tip's height + 1
  // (`chain_state`'s `next`), and only while the tip is on that chain.
  public shared ({ caller }) func push_block(header : Blob, txs : [Blob]) : async BlockResult {
    admin(caller);
    seeGc();
    Prof.begin(prof);
    Prof.zero(prof, Prof.G_MEMPOOL);
    Prof.zero(prof, Prof.G_EVENT);
    Prof.zero(prof, Prof.G_EVENT + 1);
    Prof.zero(prof, Prof.G_EVENT + 2);
    if (header.size() != 80) Runtime.trap("a header is 80 bytes");
    if (tipHash == "") Runtime.trap("Gate has no tip: fill and seed it first");
    if (slice(header, 4, 32) != tipHash) Runtime.trap("the block's parent isn't the tip");
    if (not hdrs.ready) Runtime.trap("Gate has no headers yet: set_raw_headers first");
    let hash = sha256d(header);
    if (HeaderChain.hashAt(hdrs, tipHeight + 1) != ?hash) Runtime.trap("the block isn't the heaviest chain's next: push its header first (chain_state says which block Gate takes)");
    Prof.enter(prof, Prof.PARSE);
    let parsed = txs.map<Blob, BitcoinTx.Tx>(func r = switch (BitcoinTx.parse(r)) { case (#ok t) t; case (#err e) Runtime.trap("a transaction doesn't parse: " # e) });
    let txids = Array.tabulate<Blob>(txs.size(), func k = BitcoinTx.txid(sha, txs[k], parsed[k]));
    if (merkleRoot(txids) != slice(header, 36, 32)) Runtime.trap("the merkle root doesn't match");
    Prof.leave(prof);
    Prof.stamp(prof, Prof.G_PARSE);
    func applied(a : BlockEngine.Apply) {
      Prof.stamp(prof, Prof.G_STAMP);
      Prof.enter(prof, Prof.MEMPOOL);
      Mempool.applied(mempool, chain, raw, a, now);
      Prof.leave(prof);
      let i = switch a { case (#spend _) 0; case (#tx _) 1; case _ 2 };
      Prof.addSince(prof, Prof.G_MEMPOOL, Prof.G_EVENT + i, Prof.G_STAMP);
    };
    let height = tipHeight + 1;
    let now = Time.now();
    let mempoolBefore = mempool.txs.size;
    let seen = nowSeconds();
    chain.applying := ?{ hash; height; first = fCount; txids; seen };
    raw.applying := ?{ hash; raws = txs };
    if (undoEnd >= undoRing) undoEnd := 0;
    let undoStart = undoEnd;
    putUndo32(Prim.natToNat32(txs.size()));
    var inputs = 0;
    var outputs = 0;
    for (k in parsed.keys()) {
      let tx = parsed[k];
      let txid = txids[k];
      // The txid, its output count (for the undo of its groups) and its
      // input count, then each input's outpoint and coin.
      putUndo(txid);
      putUndo32(Prim.natToNat32(tx.outputs.size()));
      putUndo32(Prim.natToNat32(if (k > 0) tx.inputs.size() else 0));
      if (k > 0) for (input in tx.inputs.values()) {
        let ?c = UtxoPages.spend(table, input.prevTxid, input.prevVout) else Runtime.trap("a spent output isn't in the set");
        putUndo(input.prevTxid);
        putUndo32(input.prevVout);
        putUndo64(c.value);
        putUndo32(Prim.natToNat32(c.height * 2 + (if (c.coinbase) 1 else 0)));
        putUndo32(Prim.natToNat32(c.script.size()));
        putUndo(c.script);
        applied(#spend(fCount + k, input.prevTxid, Prim.nat32ToNat(input.prevVout)));
        inputs += 1;
      };
      // Its outputs, by chunk of 64.
      let outs = tx.outputs;
      var chunk = 0;
      while (chunk * 64 < outs.size()) {
        let group = List.empty<UtxoPages.Out>();
        var v = chunk * 64;
        while (v < outs.size() and v < (chunk + 1) * 64) {
          let o = outs[v];
          if (spendable(o.script)) group.add((Prim.natToNat8(v % 64), o.value, o.script));
          v += 1;
        };
        if (group.size() > 0) {
          UtxoPages.create(table, txid, Prim.natToNat32(chunk), height, k == 0, group.toArray());
          outputs += group.size();
        };
        chunk += 1;
      };
      let rbf = k > 0 and tx.inputs.any(func(i : { prevTxid : Blob; prevVout : Nat32; scriptSig : Blob; sequence : Nat32 }) : Bool = i.sequence < 0xffff_fffe);
      applied(#tx { f = fCount + k; pos = k; hash; height; rbf });
    };
    applied(#finish);
    Prof.stamp(prof, Prof.G_LOOP);
    keepUndo(undoStart, undoEnd);
    undoIndex := undoIndex.concat([(height, hash, undoStart, undoEnd - undoStart)]);
    // The new tip.
    let time = le32(header, 68);
    timesDropped := timesDropped.concat([if (times.size() < 11) (0 : Nat32) else times[0]]);
    // One a block, as the records: as many as they are, the newest.
    let nd = timesDropped.size();
    if (nd > undoIndex.size()) timesDropped := Array.tabulate<Nat32>(undoIndex.size(), func j = timesDropped[nd - undoIndex.size() + j]);
    times := if (times.size() < 11) times.concat([time]) else Array.tabulate<Nat32>(11, func i = if (i < 10) times[i + 1] else time);
    tipMtp := median(times);
    tipHeight := height;
    tipHash := hash;
    awaitingFeeder := false;
    serving := true;
    storeHeader(height, hash, tipMtp, time, seen);
    fCount += txs.size();
    chain.applying := null;
    raw.applying := null;
    syncChain();
    Prof.stamp(prof, Prof.G_LAST_BLOCK);
    Prof.addSlot(prof, Prof.G_BLOCK, Prof.G_LAST_BLOCK);
    m.blockCalls += 1;
    m.blockTxs += txs.size();
    m.blockInputs += inputs;
    m.blockOutputs += outputs;
    lastSource := #block;
    Prof.endInto(prof, Prof.BLOCK);
    {
      height;
      txs = txs.size();
      inputs;
      outputs;
      mempool_removed = mempoolBefore - Nat.min(mempoolBefore, mempool.txs.size);
    };
  };

  // The last push_block's instructions: in all; at the end of parsing;
  // in the table (its loop, less the mempool's part); in the mempool, in
  // all and by event (#spend, #tx, #finish).
  public query func last_block() : async { instructions : Nat; parse : Nat; table : Nat; mempool : Nat; mempool_by_event : [Nat] } {
    let parse = Prof.get(prof, Prof.G_PARSE);
    let mem = Prof.get(prof, Prof.G_MEMPOOL);
    {
      instructions = Prof.get(prof, Prof.G_LAST_BLOCK);
      parse;
      table = Prof.get(prof, Prof.G_LOOP) - parse - mem : Nat;
      mempool = mem;
      mempool_by_event = [Prof.get(prof, Prof.G_EVENT), Prof.get(prof, Prof.G_EVENT + 1), Prof.get(prof, Prof.G_EVENT + 2)];
    };
  };

  // An undo's evictions, and the ranking's settling after them, stop
  // past this many instructions of the message's 40B. The 20B left are a
  // fixed reserve for the last of them, the undo's end and the collector's
  // increment at the message's end.
  // - moc's incremental collector ignores the 40B limit. At the end of
  //   each update message it runs an increment of min(5M + 50 x the objects
  //   allocated during the collection since the last increment, the rest
  //   of the collection) steps, and checks no instructions
  //   (rts/motoko-rts/src/gc/incremental.rs, `instance()`, moc 1.16.2 and
  //   2.3.1).
  // - So a long message needs a reserve: one that allocates heavily while
  //   a collection is under way gets, at worst, the whole rest of it.
  // - Measured on macOS PocketIC 15.0.0 (mainnet may cost up to 2x): a
  //   whole collection takes ~22 instructions a byte of small-object live
  //   data on wasm32, and a message that stopped at 35B trapped from a
  //   6.4B increment on a 194 MB heap.
  // - So 20B covers a whole collection of up to ~0.7-0.8 GB of live data.
  //   Gate's live peak at the 200 MB cap was 451 MB; a much higher cap
  //   needs this checked again.
  transient var evictLimit : Nat64 = 20_000_000_000;

  func undoIsLong() : Bool = Prim.performanceCounter(0) > evictLimit;

  // The last undo: the new tip, the mempool's transactions it evicted
  // (`Mempool.orphaned`; all of them when those were too many for the
  // message), the instructions.
  public type Undone = { height : Nat; hash : Blob; evicted : Nat; instructions : Nat };
  transient var lastUndo : ?Undone = null;
  transient var undos = 0;

  public query func last_undo() : async ?Undone { lastUndo };

  // Undoes the tip's block, one per message, while the tip is off the
  // heaviest chain and has an undo record. A header that brings its branch
  // back stops it between two blocks. A message that fails (a trap) stops
  // it too, and Gate stays out of service with the reason, until that
  // branch comes back or an upgrade tries again. A failure counts for the
  // block it was sent for, and only while that block is still the tip, off
  // the chain: where the tip moved while the message or its answer was on
  // its way (its branch came back, a block went on it, a header took that
  // off again), the undo goes on with the tip as it is now. A stale failure
  // would keep that tip's undo from starting (`undoNeeded`). A message that
  // couldn't be sent at all (the canister's queue full, or its cycles at
  // the freezing threshold) fails nothing: the undo tries again a minute
  // later.
  func undoChain() : async () {
    label work while (offChain() and undoable()) {
      let (height, hash) = (tipHeight, tipHash);
      try { await undoStep() } catch (e) {
        switch (e.code()) {
          case (#call_error _) {
            undoing := false;
            undoLater<system>(60);
            return;
          };
          case _ {};
        };
        if (tipHeight == height and tipHash == hash) {
          if (offChain()) undoFailed := ?("the undo of block " # height.toText() # " failed: " # e.message());
          break work;
        };
      };
    };
    undoing := false;
  };

  // The undo, by a timer: after an upgrade (which cut it short, or found it
  // failed), and where one of its messages couldn't be sent. Setting a
  // timer sends nothing; where its message can't be sent either, or the
  // undo's own, it tries again a minute later. `undoing` is never left set
  // without an undo on its way: `undoNeeded` would wait for it forever.
  func undoLater<system>(secs : Nat) {
    ignore Timer.setTimer<system>(
      #seconds secs,
      func() : async () {
        if (not undoNeeded()) return;
        undoing := true;
        try { await undoChain() } catch (_) {
          undoing := false;
          undoLater<system>(60);
        };
      },
    );
  };

  // Started where the tip is off the heaviest chain: by the header that
  // made another branch the heaviest, or after an upgrade.
  func undoNeeded() : Bool = offChain() and undoable() and undoFailed == null and not undoing;

  // The newest block undone, in a message of its own: its groups deleted,
  // its spends restored, and the mempool told as block_explorer's engine
  // tells it (#undo, then #undone); then the mempool's spenders of the
  // outputs the block made, which lost an input, evicted.
  func undoStep() : async () {
    if (not offChain() or not undoable()) return;
    seeGc();
    Prof.begin(prof);
    let (height, hash, start, _) = undoIndex[undoIndex.size() - 1];
    if (height != tipHeight) Runtime.trap("the undo log isn't at the tip");
    var at = start;
    let n = Prim.nat32ToNat(PR.loadNat32(prof, Prof.UNDO_R, undo, at));
    at += 4;
    let txs = List.empty<(Blob, Nat, [(Blob, Nat32, UtxoPages.Coin)])>();
    var k = 0;
    while (k < n) {
      let txid = PR.loadBlob(prof, Prof.UNDO_R, undo, at, 32);
      let nOut = Prim.nat32ToNat(PR.loadNat32(prof, Prof.UNDO_R, undo, at + 32));
      let nIn = Prim.nat32ToNat(PR.loadNat32(prof, Prof.UNDO_R, undo, at + 36));
      at += 40;
      let ins = Array.tabulate<(Blob, Nat32, UtxoPages.Coin)>(
        nIn,
        func _ {
          let prev = PR.loadBlob(prof, Prof.UNDO_R, undo, at, 32);
          let vout = PR.loadNat32(prof, Prof.UNDO_R, undo, at + 32);
          let value = PR.loadNat64(prof, Prof.UNDO_R, undo, at + 36);
          let hc = Prim.nat32ToNat(PR.loadNat32(prof, Prof.UNDO_R, undo, at + 44));
          let len = Prim.nat32ToNat(PR.loadNat32(prof, Prof.UNDO_R, undo, at + 48));
          let script = PR.loadBlob(prof, Prof.UNDO_R, undo, at + 52, len);
          at += 52 + Prim.natToNat64(len);
          (prev, vout, { value; script; height = hc / 2; coinbase = hc % 2 == 1 });
        },
      );
      txs.add((txid, nOut, ins));
      k += 1;
    };
    let all = txs.toArray();
    let seen : Nat32 = switch (seenAt(height)) { case (?s) s; case null 0 };
    chain.applying := ?{ hash; height; first = fCount - n; txids = all.map<(Blob, Nat, [(Blob, Nat32, UtxoPages.Coin)]), Blob>(func x = x.0); seen };
    Prof.enter(prof, Prof.MEMPOOL);
    Mempool.applied(mempool, chain, raw, #undo, Time.now());
    Prof.leave(prof);
    var i = all.size();
    while (i > 0) {
      i -= 1;
      let (txid, nOut, ins) = all[i];
      var chunk = 0;
      while (chunk * 64 < nOut) { UtxoPages.removeGroup(table, txid, Prim.natToNat32(chunk)); chunk += 1 };
      var j = ins.size();
      while (j > 0) {
        j -= 1;
        let (prev, vout, c) = ins[j];
        UtxoPages.restore(table, prev, vout, c);
      };
    };
    Prof.enter(prof, Prof.MEMPOOL);
    Mempool.applied(mempool, chain, raw, #undone { hash; height; txCount = n; inProgress = null }, Time.now());
    let held = mempool.txs.size;
    let evicted = switch (Mempool.orphaned(mempool, all.map<(Blob, Nat, [(Blob, Nat32, UtxoPages.Coin)]), Blob>(func x = x.0), undoIsLong)) {
      case (?n) n;
      // Too many for this message, which must end for the undo to hold:
      // the whole mempool goes instead, as at an upgrade, and the uploader
      // fills it again.
      case null {
        let settleEachInput = mempool.settleEachInput;
        mempool := newMempool();
        mempool.settleEachInput := settleEachInput;
        reseed();
        held;
      };
    };
    Prof.leave(prof);
    chain.applying := null;
    undoIndex := Array.tabulate<(Nat, Blob, Nat64, Nat64)>(undoIndex.size() - 1, func j = undoIndex[j]);
    undoEnd := start;
    fCount -= n;
    tipHeight -= 1;
    tipHash := switch (hashAt(tipHeight)) { case (?h) h; case null "" };
    let shorter = if (times.size() > 1) Array.tabulate<Nat32>(times.size() - 1, func j = times[j]) else times;
    let nd = timesDropped.size();
    times := if (nd > 0 and timesDropped[nd - 1] != 0) [timesDropped[nd - 1]].concat(shorter) else shorter;
    if (nd > 0) timesDropped := Array.tabulate<Nat32>(nd - 1, func j = timesDropped[j]);
    tipMtp := switch (mtpAt(tipHeight)) { case (?x) x; case null tipMtp };
    syncChain();
    lastSource := #block;
    Prof.endInto(prof, Prof.UNDO);
    undos += 1;
    lastUndo := ?{ height = tipHeight; hash = tipHash; evicted; instructions = instructions() };
  };

  // ------------------------------------------------------------------
  // The mempool, as block_explorer's push_mempool and checkAndAdmit.
  // ------------------------------------------------------------------

  // An upload's argument, at most, as block_explorer's MEMPOOL_ARG_LIMIT.
  transient let MEMPOOL_ARG_LIMIT : Nat = 1_900_000;

  // A call from a canister has no `inspect`: its count and bytes are
  // checked here, before the filter's work.
  public func push_mempool(txs : [Blob]) : async Result.Result<[Mempool.Verdict], Text> {
    switch (outOfService()) { case (?e) return #err e; case null {} };
    seeGc();
    Prof.begin(prof);
    if (txs.size() > Mempool.MAX_BATCH) { Prof.abort(prof); return #err("over " # Mempool.MAX_BATCH.toText() # " transactions") };
    var bytes = 0;
    for (t in txs.values()) bytes += t.size();
    if (bytes > MEMPOOL_ARG_LIMIT) { Prof.abort(prof); return #err("over " # MEMPOOL_ARG_LIMIT.toText() # " bytes") };
    let b = switch (base()) { case (#ok b) b; case (#err e) { Prof.abort(prof); return #err e } };
    Prof.enter(prof, Prof.MEMPOOL);
    let items = Mempool.filter(mempool, b, sha, txs, true, func() = Prim.performanceCounter(0) > Mempool.FILTER_LIMIT.toNat64());
    Prof.leave(prof);
    switch (Mempool.sizeError(items, instructions())) { case (?e) { Prof.abort(prof); return #err e }; case null {} };
    Prof.enter(prof, Prof.MEMPOOL);
    let col = Mempool.collect(items);
    // The switch as this upload began: off, no call, every check passes.
    let verify = signatureChecks;
    let groups = if verify Mempool.groups(col.checks) else [];
    Prof.leave(prof);
    if (not verify) m.checksTrusted += col.checks.size();
    let calls = List.empty<async [Bool]>();
    for (g in groups.values()) {
      calls.add((with cycles = VERIFIER_DEPOSIT) verifier.verify_paid(g));
      m.verifierCalls += 1;
      m.checks += g.size();
    };
    Prof.stamp(prof, Prof.G_FIRST_STAMP);
    m.pushCalls += 1;
    m.pushTxs += txs.size();
    Prof.addSlot(prof, Prof.G_FIRST, Prof.G_FIRST_STAMP);
    Prof.copySlot(prof, Prof.G_LAST_FIRST, Prof.G_FIRST_STAMP);
    lastSource := #first;
    Prof.endInto(prof, Prof.FIRST);
    // Each group's verdicts, one per check, or nothing is admitted: a
    // reply of another length would move the later groups' verdicts onto
    // other checks. After a failure the other calls, sent already, are
    // still awaited, their answers dropped.
    let verdicts = List.empty<Bool>();
    if (not verify) for (_ in col.checks.values()) verdicts.add(true);
    var failure : ?Text = null;
    for (i in groups.keys()) {
      try {
        let r = await calls.at(i);
        if (r.size() != groups[i].size()) failure := ?("the verifier answered " # r.size().toText() # " verdicts for " # groups[i].size().toText() # " checks");
        for (v in r.values()) verdicts.add(v);
      } catch (e) failure := ?("the verifier call failed: " # e.message());
      // The collection at the end of the message before.
      seeGc();
    };
    switch failure { case (?e) return #err e; case null {} };
    // Without a verifier call, the admission runs in the first message.
    if (calls.size() > 0) Prof.begin(prof) else Prof.resume(prof);
    // Again: an undo may have ended the service while the verifier ran,
    // and nothing may be admitted to a mempool that's given up.
    switch (outOfService()) { case (?e) { Prof.abort(prof); return #err e }; case null {} };
    let b2 = switch (base()) { case (#ok b) b; case (#err e) { Prof.abort(prof); return #err e } };
    Prof.enter(prof, Prof.MEMPOOL);
    // ADMIT_LIMIT counts admission's own instructions, from here: with the
    // signature checks off, it runs in this first message, after the
    // filter and the scripts, 5B for a legacy transaction of 100 kB.
    let from = Prim.performanceCounter(0);
    let out = Mempool.admit(mempool, b, b2, sha, items, col, verdicts.toArray(), Time.now(), func() = Prim.performanceCounter(0) - from > Mempool.ADMIT_LIMIT.toNat64());
    Prof.leave(prof);
    for (v in out.values()) switch (v.outcome) {
      case (#admitted) m.admitted += 1;
      case (#known) m.known += 1;
      case (#rejected r) {
        m.rejected += 1;
        if (m.rejections.size() < 50) m.rejections := m.rejections.concat([r]);
      };
      case (#ok _) {};
    };
    if (calls.size() == 0) Prof.setSince(prof, Prof.G_LAST_CALLBACK, Prof.G_FIRST_STAMP) else Prof.stamp(prof, Prof.G_LAST_CALLBACK);
    Prof.addSlot(prof, Prof.G_CALLBACK, Prof.G_LAST_CALLBACK);
    lastSource := #callback;
    Prof.endInto(prof, Prof.CALLBACK);
    #ok out;
  };

  // Gate pays for an ingress call whatever comes of it, some 2,000 cycles a
  // byte. What `inspect` refuses costs it nothing. From strangers, that is:
  // - `push_mempool`, as block_explorer's `inspect` has it (Mempool.inspect):
  //   a batch over its limit, or in which any transaction fails the filter
  //   or none is new; `mempool_precheck` says which. No signature is
  //   verified. A batch that takes more than the IC's 200M instructions
  //   for `inspect` is refused too: send a smaller one. A transaction of
  //   more than INSPECT_INPUTS inputs that comes alone is only sampled: the
  //   checks that read no coin, and that its first INSPECT_INPUTS inputs'
  //   coins are there. The rest, its fee too, is the update's, at Gate's
  //   cost.
  // - What only the controllers and the feeders may call. Their own calls all
  //   pass: a push of theirs gets the update's verdict on each transaction,
  //   as the harness's measurements need.
  // Other queries pass, called as updates, as block_explorer's do.
  system func inspect({
    caller : Principal;
    arg : Blob;
    msg : {
      #add_coins : Any;
      #bench_table : Any;
      #coin : Any;
      #fill_begin : Any;
      #fill_groups : Any;
      #fill_state : Any;
      #fill_synthetic : Any;
      #get : Any;
      #get_feeders : Any;
      #chain_state : Any;
      #headers_held : Any;
      #is_serving : Any;
      #last_undo : Any;
      #last_block : Any;
      #mempool_digest : Any;
      #mempool_precheck : Any;
      #mempool_txids : Any;
      #noop : Any;
      #out_of_service : Any;
      #page_bench : Any;
      #page_use : Any;
      #prof_sums : Any;
      #push_block : Any;
      #push_headers : () -> (raws : [Blob]);
      #push_mempool : () -> (txs : [Blob]);
      #reset_counts : Any;
      #set_evict_limit : Any;
      #set_undo_ring : Any;
      #set_feeders : Any;
      #set_headers : Any;
      #set_mempool_cap : Any;
      #set_profile : Any;
      #set_settle_each_input : Any;
      #set_signature_checks : Any;
      #set_raw_headers : Any;
      #set_tip : Any;
      #stats : Any;
      #tip : Any;
    };
  }) : Bool {
    if (trusted(caller)) return true;
    switch msg {
      // A stranger's headers (`strangerHeaders`; the call checks them
      // again, for a canister's call, which skips `inspect`).
      case (#push_headers f) {
        if (arg.size() > STRANGER_HEADERS * 90 + 100) return false;
        strangerHeaders(f()) == null;
      };
      case (#push_mempool txs) {
        if (arg.size() > MEMPOOL_ARG_LIMIT or outOfService() != null) return false;
        switch (base()) {
          case (#ok b) Mempool.inspect(mempool, b, sha, txs());
          case (#err _) false;
        };
      };
      case (#add_coins _ or #bench_table _ or #fill_begin _ or #fill_groups _ or #fill_synthetic _ or #mempool_digest _ or #noop _ or #page_bench _ or #push_block _ or #reset_counts _ or #set_evict_limit _ or #set_feeders _ or #set_headers _ or #set_mempool_cap _ or #set_profile _ or #set_raw_headers _ or #set_settle_each_input _ or #set_signature_checks _ or #set_tip _ or #set_undo_ring _) false;
      case _ true;
    };
  };

  public query func mempool_precheck(txs : [Blob]) : async Result.Result<[Mempool.Verdict], Text> {
    switch (outOfService()) { case (?e) return #err e; case null {} };
    let b = switch (base()) { case (#ok b) b; case (#err e) return #err e };
    #ok(Mempool.verdicts(Mempool.filter(mempool, b, sha, txs, true, func() = false)));
  };

  public query func mempool_txids(start : ?Blob, max : Nat) : async { txids : [Blob]; next : ?Blob } {
    Mempool.txids(mempool, start, Nat.min(max, 10_000));
  };

  // ------------------------------------------------------------------
  // The bench's setup.
  // ------------------------------------------------------------------

  // The bench wrote made-up groups or single coins into the table: no
  // conversion may fill it then (`fill_begin`), nor the bench write into
  // one that a conversion fills (`fixture`).
  var fixtures = false;

  func fixture() {
    if (converted()) Runtime.trap("a conversion fills this table: no made-up groups or single coins in it");
    fixtures := true;
  };

  // The buckets of outpoints `keys` (txid, vout), each filled with `per`
  // made-up groups unless filled before, or in use: a page with an
  // unspent output or an overflow page is left as it is
  // (`UtxoPages.isEmpty`). The pages filled.
  public shared ({ caller }) func fill_synthetic(keys : [(Blob, Nat32)], per : Nat, seed : Nat64) : async Nat {
    admin(caller);
    fixture();
    var n = 0;
    for ((txid, vout) in keys.values()) {
      let (lo, _) = UtxoPages.hash(table, txid, vout >> 6);
      let p = UtxoPages.bucketOf(table, lo);
      let i = Prim.nat64ToNat(p);
      let bit = Prim.natToNat8(1) << Prim.natToNat8(i % 8);
      if (filled[i / 8] & bit == 0) {
        filled[i / 8] |= bit;
        if (UtxoPages.isEmpty(table, p)) {
          ignore UtxoPages.fillSynthetic(table, p, per, seed);
          n += 1;
        };
      };
    };
    n;
  };

  // The fill (Gate B): groups the offline tool (gate-fill) encoded from
  // `dumptxoutset`. One conversion fills the table, `fill`: the first
  // `fill_begin` names it, and nothing else goes in until a reinstall.
  public type Fill = {
    sha256 : Blob; // of the whole payload, however it's cut into calls
    base : Blob; // the snapshot's block
    // What the groups are laid out for: the table's buckets, and the salt
    // (`saltCheck`).
    buckets : Nat;
    salt_check : Blob;
    filled : Nat; // the buckets with groups: what a whole fill writes
  };
  var fill : ?Fill = null;
  var fillBuckets : Nat = 0; // the buckets it wrote so far

  // Says which salt it is without giving it away: the salt is 16 random
  // bytes.
  func saltCheck() : Blob {
    let d = Sha256.new(#sha256);
    d.writeBlob(Text.encodeUtf8("gate-fill salt"));
    d.writeBlob(init.salt);
    d.sum();
  };

  func openFill() {
    if (tipHash != "") Runtime.trap("the fill is closed, Gate is seeded: reinstall it for another fill");
  };

  // Whether the table holds a conversion, or takes one: also one from
  // before conversions had names (its canister upgraded since).
  func converted() : Bool = fill != null or fillBuckets > 0;

  // Whether a call is of the conversion that fills the table, which is
  // still open.
  func ofFill(sha256 : Blob) {
    openFill();
    switch fill {
      case (?f) if (f.sha256 != sha256) Runtime.trap("another conversion fills this table: reinstall Gate for this one");
      case null Runtime.trap("no fill has begun (fill_begin): start the upload again");
    };
  };

  // Names the conversion that fills the table, again by a restart or
  // another cut of its calls. Which buckets have it: bit b % 8 of byte
  // b / 8 (140,000 buckets, 17.5 KB), so that the canister, not a local
  // checkpoint, says what's left. An update, as a query's answer may be a
  // replica's from before a reinstall.
  public shared ({ caller }) func fill_begin(f : Fill) : async Blob {
    admin(caller);
    openFill();
    if (f.buckets != init.buckets) Runtime.trap("the conversion is for " # f.buckets.toText() # " buckets, the table has " # init.buckets.toText());
    if (f.salt_check != saltCheck()) Runtime.trap("the conversion is for another salt");
    switch fill {
      case (?g) if (f != g) Runtime.trap("another conversion fills this table: reinstall Gate for this one");
      case null {
        if (fillBuckets > 0) Runtime.trap("the table holds buckets of an unnamed conversion: reinstall Gate");
        if (fixtures) Runtime.trap("the table holds the bench's groups or coins: reinstall Gate");
        fill := ?f;
      };
    };
    Blob.fromVarArray(filled);
  };

  // Buckets of the conversion whose payload is `sha256`: per bucket
  // `bucket u32 | groups u32 | bytes u32` (LE), then its groups
  // (UtxoPages.fillGroup). A bucket filled before (a call sent again, or
  // in parallel) is skipped. The buckets filled so far.
  public shared ({ caller }) func fill_groups(sha256 : Blob, data : Blob) : async Nat {
    admin(caller);
    ofFill(sha256);
    func u32(i : Nat) : Nat = Prim.nat8ToNat(data[i]) + 256 * (Prim.nat8ToNat(data[i + 1]) + 256 * (Prim.nat8ToNat(data[i + 2]) + 256 * Prim.nat8ToNat(data[i + 3])));
    let size = data.size();
    var i = 0;
    while (i + 12 <= size) {
      let b = u32(i);
      let n = u32(i + 4);
      let bytes = u32(i + 8);
      i += 12;
      if (b >= init.buckets) Runtime.trap("no bucket " # b.toText());
      let bit = Prim.natToNat8(1) << Prim.natToNat8(b % 8);
      if (filled[b / 8] & bit == 0) {
        let gs = VarArray.repeat<UtxoPages.Src>(("", 0, 0), n);
        var at = i;
        var k = 0;
        while (k < n) {
          let (src, next) = UtxoPages.fillGroup(table, data, at);
          gs[k] := src;
          at := next;
          k += 1;
        };
        if (at != i + bytes) Runtime.trap("bucket " # b.toText() # ": its groups take " # Nat.toText(at - i : Nat) # " bytes, not " # bytes.toText());
        UtxoPages.fillPage(table, Prim.natToNat64(b), VarArray.toArray(gs));
        filled[b / 8] |= bit;
        fillBuckets += 1;
      };
      i += bytes;
    };
    if (i != size) Runtime.trap("the data ends inside a bucket");
    fillBuckets;
  };

  // Whether the fill wrote bucket `b`, and the buckets it wrote.
  public query func fill_state(b : Nat) : async (Bool, Nat) {
    (b < init.buckets and filled[b / 8] & (Prim.natToNat8(1) << Prim.natToNat8(b % 8)) != 0, fillBuckets);
  };

  // Real outputs: (txid, vout, value, script, height, coinbase).
  public shared ({ caller }) func add_coins(coins : [(Blob, Nat32, Nat64, Blob, Nat32, Bool)]) : async () {
    admin(caller);
    fixture();
    for ((txid, vout, value, script, height, coinbase) in coins.values()) {
      UtxoPages.add(table, txid, vout, { value; script; height = Prim.nat32ToNat(height); coinbase });
    };
  };

  // The tip the replay starts from, with the last 11 blocks' times. After
  // a fill: its seed, which must be the conversion's own block, on a whole
  // fill, once. It closes the fill.
  public shared ({ caller }) func set_tip(height : Nat, hash : Blob, lastTimes : [Nat32]) : async () {
    admin(caller);
    switch fill {
      case (?f) {
        if (tipHash != "") Runtime.trap("Gate is seeded already");
        if (hash != f.base) Runtime.trap("the tip isn't the block of the snapshot that fills the table");
        if (fillBuckets != f.filled) Runtime.trap("the fill isn't whole: " # fillBuckets.toText() # " of " # f.filled.toText() # " buckets");
        awaitingFeeder := true;
      };
      case null if (converted()) Runtime.trap(if (tipHash != "") "Gate is seeded already" else "the table holds buckets of an unnamed conversion: reinstall Gate");
    };
    tipHeight := height;
    tipHash := hash;
    times := lastTimes;
    timesDropped := [];
    tipMtp := median(lastTimes);
    storeHeader(height, hash, tipMtp, lastTimes[lastTimes.size() - 1], 0);
    // The header window is the old tip's: seeded anew (set_raw_headers).
    hdrs.ready := false;
    syncChain();
  };

  // The header window's seed: the raw headers of the tip's ancestry, ending
  // at the tip, from far enough back for the next header's checks and a
  // branch's that forks up to 100 below the tip (HeaderChain.seedFrom: the
  // current difficulty period's first block, and that branch's median
  // times and retarget). Each must link to the one before, the
  // last must be the tip, and each must hash to the block Gate holds at its
  // height: nothing rests on the sender. Once, after `set_tip` or after an
  // upgrade from a Gate without headers; a controller may seed again.
  public shared ({ caller }) func set_raw_headers(raws : [Blob]) : async () {
    admin(caller);
    if (hdrs.ready and not Prim.isController(caller)) Runtime.trap("the headers are seeded already");
    if (tipHash == "") Runtime.trap("Gate has no tip: seed it first (set_tip)");
    switch (HeaderChain.seed(hdrs, sha, raws, tipHeight, tipHash, hashAt, Pow.EASY)) {
      case (#err e) Runtime.trap(e);
      case (#ok) {};
    };
    undoFailed := null;
  };

  // What `push_headers` did: the new headers it stored, those it held
  // already, how often the heaviest chain switched to another branch, and
  // the first header it refused (by its index in the call; those after it
  // aren't looked at).
  public type HeadersResult = {
    taken : Nat;
    known : Nat;
    switched : Nat;
    refused : ?{ index : Nat; why : Text };
    header_tip : Nat;
  };

  // A stranger's headers, before any other work: up to STRANGER_HEADERS of
  // 80 bytes, the first new and passing every check (`HeaderChain.verify`:
  // proof of work at the expected bits, so each call carries real work),
  // and not one Gate would prune at once. The rest are checked by the
  // call, which stops at the first refused. Why not, or null.
  func strangerHeaders(raws : [Blob]) : ?Text {
    if (raws.size() == 0 or raws.size() > STRANGER_HEADERS) return ?("a stranger's call carries 1 to " # STRANGER_HEADERS.toText() # " headers");
    if (not raws.all(func(r : Blob) : Bool = r.size() == 80)) return ?"a header is 80 bytes";
    switch (HeaderChain.verify(hdrs, sha, raws[0], Time.now() / 1_000_000_000, Pow.EASY, tipHeight + HEADERS_AHEAD, tipHeight)) {
      case (#ok(#new _)) null;
      case (#ok(#known)) ?"a stranger's first header must be new: Gate holds it";
      case (#err e) ?("a stranger's first header: " # e);
    };
  };

  // Headers, in order, each checked by Gate (HeaderChain.push): on the
  // heaviest chain or beside it. One that makes another branch the
  // heaviest, with the tip off it, starts the undo of the tip's blocks.
  // Open to anyone: nothing rests on the sender. A stranger's call, from a
  // canister too, goes on only past `strangerHeaders`.
  public shared ({ caller }) func push_headers(raws : [Blob]) : async HeadersResult {
    if (raws.size() > MAX_HEADERS) Runtime.trap("over " # MAX_HEADERS.toText() # " headers");
    if (not hdrs.ready) Runtime.trap("Gate has no headers yet: set_raw_headers first");
    if (not trusted(caller)) switch (strangerHeaders(raws)) {
      case (?e) Runtime.trap(e);
      case null {};
    };
    let now = Time.now() / 1_000_000_000;
    var taken = 0;
    var known = 0;
    var switched = 0;
    var refused : ?{ index : Nat; why : Text } = null;
    label each for (i in raws.keys()) {
      switch (HeaderChain.push(hdrs, sha, raws[i], now, Pow.EASY, tipHeight + HEADERS_AHEAD, tipHeight)) {
        case (#ok(#known)) known += 1;
        case (#ok(#switched _)) { taken += 1; switched += 1 };
        case (#ok _) taken += 1;
        case (#err e) { refused := ?{ index = i; why = e }; break each };
      };
    };
    if (not offChain()) undoFailed := null;
    if (undoNeeded()) {
      undoing := true;
      // The undo's first message must go out with the switch: where it
      // can't (the canister's queue full, or its cycles at the freezing
      // threshold), the call fails as a whole, the headers and the switch
      // with it, and the feeder sends them again. A call that threw instead
      // would keep the switch, and `undoing` without an undo on its way.
      try { ignore undoChain() } catch (e) {
        Runtime.trap("the undo of the blocks off the heaviest chain couldn't start: " # e.message() # "; send the headers again");
      };
    };
    headersSeen += taken + known;
    headersInstructions += instructions();
    { taken; known; switched; refused; header_tip = hdrs.tip };
  };

  // Heights' hashes and median times past, for BIP68: after a fill, the
  // ancestry of its snapshot's block, sent with the conversion's `sha256`
  // before the seed closes the fill, so that another branch's can't come
  // in. The bench, without a fill, sends "".
  public shared ({ caller }) func set_headers(sha256 : Blob, hs : [(Nat, Blob, Nat32)]) : async () {
    admin(caller);
    if (converted() or sha256 != "") ofFill(sha256);
    for ((h, hash, mtp) in hs.values()) storeHeader(h, hash, mtp, mtp, 0);
  };

  // The set's counters back to 0 after the setup (the mempool's version).
  // The profiler on or off (on by default): off, its calls cost a branch.
  public shared ({ caller }) func set_profile(b : Bool) : async () { admin(caller); prof.enabled := b };

  public shared ({ caller }) func reset_counts() : async () {
    admin(caller);
    Prof.clearSums(prof);
    table.spends := 0;
    table.creates := 0;
    table.undone := 0;
  };

  // The table's operations on `keys` (coins in the set), each part's
  // instructions: hashing, lookups, spends each restored.
  public shared ({ caller }) func bench_table(keys : [(Blob, Nat32)]) : async (Nat, Nat, Nat) {
    admin(caller);
    let c0 = instructions();
    for ((t, v) in keys.values()) ignore UtxoPages.hash(table, t, v >> 6);
    let c1 = instructions();
    for ((t, v) in keys.values()) ignore UtxoPages.get(table, t, v);
    let c2 = instructions();
    for ((t, v) in keys.values()) switch (UtxoPages.spend(table, t, v)) {
      case (?c) { UtxoPages.restore(table, t, v, c); table.undone -= 1 };
      case null {};
    };
    (c1 - c0 : Nat, c2 - c1 : Nat, instructions() - c2 : Nat);
  };

  // For fill_test: another limit of an undo's evictions (an upgrade
  // restores it).
  public shared ({ caller }) func set_evict_limit(n : Nat64) : async () { admin(caller); evictLimit := n };

  // For headers_test: a smaller ring of undo records, in blocks and bytes
  // (an upgrade restores 100 and 256 MiB). Taken at the next block.
  public shared ({ caller }) func set_undo_ring(blocks : Nat, bytes : Nat64) : async () {
    if (not Prim.isController(caller)) Runtime.trap("only a controller may change the undo ring");
    undoBlocks := blocks;
    undoRing := bytes;
  };

  // Gate A's variant: settle the mempool once a block (Mempool.spent).
  public shared ({ caller }) func set_settle_each_input(b : Bool) : async () { admin(caller); mempool.settleEachInput := b };

  // A digest of the mempool's ranking (keys and txids, in order), to
  // compare two runs. It reads the whole mempool, as `page_bench` can: for
  // the bench only, so not for strangers.
  public shared query ({ caller }) func mempool_digest() : async (Nat, Blob) {
    admin(caller);
    let d = Sha256.new(#sha256);
    var n = 0;
    for ((k, r) in mempool.ranking.entries()) {
      d.writeBlob(Text.encodeUtf8(debug_show (k, r.1, r.2)));
      d.writeBlob(r.0);
      n += 1;
    };
    (n, d.sum());
  };

  // A page of the mempool (sort 0 first seen, 1 fee rate, 2 vsize), from
  // the order maps (`scan` false: Mempool.page) or from one scan of the
  // entries (`scan` true: Mempool.pageScan): its instructions and txids.
  // One query each, so neither finds pages the other touched.
  public shared query ({ caller }) func page_bench(scan : Bool, sort : Nat, descending : Bool, offset : Nat, limit : Nat) : async (Nat64, [Blob]) {
    admin(caller);
    let s : Mempool.Sort = if (sort == 1) #fee_rate else if (sort == 2) #vsize else #first_seen;
    let c0 = Prim.performanceCounter(0);
    let p = if scan Mempool.pageScan(mempool, chain, s, descending, offset, limit) else Mempool.page(mempool, chain, s, descending, offset, limit);
    let c1 = Prim.performanceCounter(0);
    (c1 - c0, p.rows.map<Mempool.Row, Blob>(func r = r.txid));
  };

  // A message that does nothing with its argument: the fixed costs. It
  // reads the collection of the message before it, as every update does,
  // for the source that last ran: a collection's reading is replaced by
  // the next message's own.
  public shared ({ caller }) func noop(_ : [Blob]) : async () { admin(caller); seeGc() };

  // The profiler's sums since `reset_counts` (Prof.mo): by bucket, the
  // instructions, and the Region pages first touched and first written.
  public query func prof_sums() : async { first : P; callback : P; block : P; undo : P } {
    { first = Prof.sums(prof, Prof.FIRST); callback = Prof.sums(prof, Prof.CALLBACK); block = Prof.sums(prof, Prof.BLOCK); undo = Prof.sums(prof, Prof.UNDO) };
  };
  type P = { acc : [Nat]; touched : [Nat]; dirtied : [Nat] };

  public type Stats = {
    push_calls : Nat;
    push_txs : Nat;
    admitted : Nat;
    known : Nat;
    rejected : Nat;
    first_instructions : Nat;
    callback_instructions : Nat;
    gc_first : Nat;
    gc_callback : Nat;
    gc_block : Nat;
    gc_other : Nat;
    verifier_calls : Nat;
    checks : Nat;
    signature_checks : Bool;
    checks_trusted : Nat;
    block_calls : Nat;
    block_instructions : Nat;
    block_txs : Nat;
    block_inputs : Nat;
    block_outputs : Nat;
    last_first : Nat;
    last_callback : Nat;
    last_block : Nat;
    heap : Nat;
    max_live : Nat;
    memory : Nat;
    allocated : Nat;
    groups : Nat;
    outputs : Nat;
    pages : Nat;
    overflow_pages : Nat;
    compactions : Nat;
    collisions : Nat;
    mempool_txs : Nat;
    mempool_bytes : Nat;
    mempool_cap : Nat;
    tip : Nat;
    tip_mtp : Nat32;
    header_tip : Nat;
    header_low : Nat;
    header_switches : Nat;
    header_forks : Nat;
    headers_seen : Nat;
    headers_instructions : Nat;
    undos : Nat;
    undoing : Bool;
    undo_records : Nat;
    undo_low : Nat;
    undo_bytes : Nat;
    undo_end : Nat;
    undo_region : Nat;
    rejections : [Text];
  };

  public query func stats() : async Stats {
    {
      push_calls = m.pushCalls;
      push_txs = m.pushTxs;
      admitted = m.admitted;
      known = m.known;
      rejected = m.rejected;
      first_instructions = Prof.get(prof, Prof.G_FIRST);
      callback_instructions = Prof.get(prof, Prof.G_CALLBACK);
      gc_first = Prof.get(prof, Prof.G_GC_FIRST);
      gc_callback = Prof.get(prof, Prof.G_GC_CALLBACK);
      gc_block = Prof.get(prof, Prof.G_GC_BLOCK);
      gc_other = Prof.get(prof, Prof.G_GC_OTHER);
      verifier_calls = m.verifierCalls;
      checks = m.checks;
      signature_checks = signatureChecks;
      checks_trusted = m.checksTrusted;
      block_calls = m.blockCalls;
      block_instructions = Prof.get(prof, Prof.G_BLOCK);
      block_txs = m.blockTxs;
      block_inputs = m.blockInputs;
      block_outputs = m.blockOutputs;
      last_first = Prof.get(prof, Prof.G_LAST_FIRST);
      last_callback = Prof.get(prof, Prof.G_LAST_CALLBACK);
      last_block = Prof.get(prof, Prof.G_LAST_BLOCK);
      heap = Prim.rts_heap_size();
      max_live = Prim.rts_max_live_size();
      memory = Prim.rts_memory_size();
      allocated = Prim.rts_total_allocation();
      groups = table.groups;
      outputs = table.outputs;
      pages = Prim.nat64ToNat(table.pages);
      overflow_pages = table.overflowPages;
      compactions = table.compactions;
      collisions = table.collisions;
      mempool_txs = mempool.txs.size;
      mempool_bytes = mempool.bytes;
      mempool_cap = mempool.cap;
      tip = tipHeight;
      tip_mtp = tipMtp;
      header_tip = hdrs.tip;
      header_low = hdrs.low;
      header_switches = hdrs.switches;
      header_forks = HeaderChain.forkCount(hdrs);
      headers_seen = headersSeen;
      headers_instructions = headersInstructions;
      undos;
      undoing;
      undo_records = undoIndex.size();
      undo_low = if (undoIndex.size() > 0) undoIndex[0].0 else 0;
      undo_bytes = undoIndex.foldLeft<(Nat, Blob, Nat64, Nat64), Nat>(0, func(a, r) = a + Prim.nat64ToNat(r.3));
      undo_end = Prim.nat64ToNat(undoEnd);
      undo_region = Prim.nat64ToNat(Region.size(undo)) * Prim.nat64ToNat(UtxoPages.PAGE);
      rejections = m.rejections;
    };
  };

  // Page `p`'s groups and bytes, for checking the fill.
  public query func page_use(p : Nat) : async (Nat, Nat) = async UtxoPages.pageUse(table, Prim.natToNat64(p));

  public query func coin(txid : Blob, vout : Nat32) : async ?UtxoPages.Coin = async UtxoPages.get(table, txid, vout);

  // ------------------------------------------------------------------
  // block_explorer's typed query, for the parts Gate holds: the mempool's
  // (its count and last admitted, the summary, a page, the projected
  // blocks and fee estimates, the double-spends), answered as
  // block_explorer's `get` answers them, in its Candid types. The
  // frontend asks Gate for these parts when its backend choice is Gate,
  // and block_explorer for the rest. A request's other fields (chain,
  // blocks, txs, script, ...) are ignored: the reply leaves them out,
  // which a client of block_explorer's type reads as null.
  // ------------------------------------------------------------------

  public type QueryError = {
    #not_found : Text;
    #unavailable : Text;
    #too_large : Text;
    #invalid : Text;
    #internal : Text;
  };

  public type QueryRequest = {
    mempool : ?();
    mempool_summary : ?();
    mempool_page : ?{ sort : Mempool.Sort; descending : Bool; offset : Nat; limit : Nat };
    mempool_blocks : ?();
    double_spends : ?{ after : ?Blob };
  };

  public type QueryResponse = {
    state_time : Nat64;
    tip : { height : Nat; hash : Blob; time : Nat32 };
    mempool : ?{ count : Nat; recent : [Esplora.PoolRecent] };
    mempool_summary : ?Mempool.Summary;
    mempool_page : ?Mempool.Page;
    mempool_blocks : ?{ blocks : [Esplora.ProjectedBlock]; estimates : [Esplora.Estimate] };
    double_spends : ?{ #ok : [Esplora.DoubleSpend]; #err : QueryError };
  };

  // block_explorer's budget for the typed query (Query.INSTRUCTIONS): the
  // projection's reads stop there, and its part is then null.
  transient let QUERY_INSTRUCTIONS : Nat64 = 4_000_000_000;

  public query func get(req : QueryRequest) : async QueryResponse {
    switch (outOfService()) { case (?e) Runtime.trap(e); case null {} };
    let now = Time.now();
    let pool = Mempool.pool(mempool, chain, raw, now, func() = Prim.performanceCounter(0) >= QUERY_INSTRUCTIONS);
    let mempoolPart = do ? {
      req.mempool!;
      { count = Mempool.status(mempool).count; recent = pool.recent() };
    };
    let summary = do ? { req.mempool_summary!; Mempool.summary(mempool, now) };
    let page = do ? {
      let q = req.mempool_page!;
      Mempool.page(mempool, chain, q.sort, q.descending, q.offset, q.limit);
    };
    // Unavailable on Gate: a row's status (double-spent while a block holds
    // its winner, at that block's height) reads which block holds a
    // transaction, and Gate keeps no txid index (Chain.mo's
    // `indexedTxLocation` is always null), so every row would read
    // pending.
    let doubleSpends : ?{ #ok : [Esplora.DoubleSpend]; #err : QueryError } = do ? {
      ignore req.double_spends!;
      #err(#unavailable("Gate keeps no txid index, so it can't tell which block holds a double-spend's winner"));
    };
    // Last, as block_explorer: the projection, from what the rest left.
    let blocks = do ? {
      req.mempool_blocks!;
      let bs = pool.blocks();
      let es = pool.estimates();
      if (pool.stopped()) null!;
      { blocks = bs; estimates = es };
    };
    {
      state_time = Prim.time();
      tip = { height = tipHeight; hash = tipHash; time = if (times.size() == 0) 0 else times[times.size() - 1] };
      mempool = mempoolPart;
      mempool_summary = summary;
      mempool_page = page;
      mempool_blocks = blocks;
      double_spends = doubleSpends;
    };
  };
};
