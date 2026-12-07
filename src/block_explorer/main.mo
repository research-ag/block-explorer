// Bitcoin block-header importer with full reorg support.
//
// Two ways to add headers:
//   - import_next(n)        : pull next N from the official Bitcoin canister
//                             (ghsi2-tqaaa-aaaan-aaaca-cai)
//   - push_header(raw)      : push a single 80-byte raw header (blob);
//                             push_header_hex is the hex convenience wrapper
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
import Int "mo:core/Int";
import Nat "mo:core/Nat";
import Nat64 "mo:core/Nat64";
import Nat32 "mo:core/Nat32";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Time "mo:core/Time";

import Prim "mo:⛔";

import Sha256 "mo:sha2/Sha256";

import PT "mo:promtracker";
import StableTrie "mo:stable-trie/Enumeration";

import Header "mo:btc/Header";
import HeaderValue "HeaderValue";
import Headers "Headers";
import Chain "Chain";
import Coinbases "Coinbases";
import Esplora "Esplora";
import RawBlocks "RawBlocks";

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
  // Bitcoin canister interface (ghsi2-tqaaa-aaaan-aaaca-cai).
  // ---------------------------------------------------------------------

  type Network = { #mainnet; #testnet };

  type GetBlockHeadersRequest = {
    start_height : Nat32;
    end_height : ?Nat32;
    network : Network;
  };

  type GetBlockHeadersResponse = {
    tip_height : Nat32;
    block_headers : [Blob];
  };

  type BitcoinCanister = actor {
    bitcoin_get_block_headers : (GetBlockHeadersRequest) -> async GetBlockHeadersResponse;
  };

  transient let bitcoin_canister : BitcoinCanister = actor ("ghsi2-tqaaa-aaaan-aaaca-cai");

  var cyclesPerCall : Nat = 10_000_000_000;
  transient let MAX_BATCH : Nat = 100;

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
  let raw : RawBlocks.State = RawBlocks.newState(Nat.max(Coinbases.SEGWIT_HEIGHT, if (chain.bodiesHeight() == 0) 0 else chain.bodiesHeight() - 1 : Nat));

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

  // Call raw.sync(chain) first, so the records are the canonical blocks'.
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

  // Standard single push: raw 80-byte header in, raw hash out.
  public shared ({ caller }) func push_header(raw_header : Blob) : async Result.Result<Chain.PushOk, Text> {
    chain.push(sha, raw_header, nowSecs(), caller);
  };

  // Hex convenience wrapper (single only): hex header in, hex hash out.
  public type PushOkHex = {
    height : Nat;
    hash_be_hex : Text;
    is_canonical : Bool;
    reorg_depth : Nat;
  };

  public shared ({ caller }) func push_header_hex(raw_hex : Text) : async Result.Result<PushOkHex, Text> {
    chain.push(sha, Header.hexToBlob(raw_hex), nowSecs(), caller).mapOk(func(ok) = {
        height = ok.height;
        hash_be_hex = Header.bytesToHex(Header.reverse32(ok.hash));
        is_canonical = ok.is_canonical;
        reorg_depth = ok.reorg_depth;
      }, );
  };

  // Loop body of push_headers, also reusable by inspect_message as a true
  // dry-run. Pushes headers in order, halting at the first rejection. Any
  // state mutations made from inspect_message's invocation are discarded by
  // the IC when inspect returns, so calling this from there is safe.
  func pushHeadersImpl(headers : [Blob], caller : Principal) : BatchPushResult {
    let now = nowSecs();
    var accepted : Nat = 0;
    var lastErr : ?Text = null;
    label loopH for (h in headers.values()) {
      switch (chain.push(sha, h, now, caller)) {
        case (#ok _) accepted += 1;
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
    if (headers.size() > MAX_PUSH_BATCH) return #err("batch too large: max " # debug_show MAX_PUSH_BATCH # " headers per call");
    #ok(pushHeadersImpl(headers, caller));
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
    pushBodyInsnsEntry.update(Prim.performanceCounter(0).toNat());
    let r = chain.pushBodyWithObserver(block_hash_internal, txids, coinbase_tx, ?onMerkleInsns);
    pushBodyInsnsExit.update(Prim.performanceCounter(0).toNat());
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
    pushBodyChunkInsnsEntry.update(Prim.performanceCounter(0).toNat());
    pushBodyChunkTxids.update(txids.size());
    let r = chain.pushBodyChunkWithObserver(block_hash_internal, start, txids, proof, ?onVerifyInsns);
    pushBodyChunkInsnsExit.update(Prim.performanceCounter(0).toNat());
    r;
  };

  // Closure for Chain.pushBodyChunkWithObserver: the instruction delta across
  // Chunks.advance (see onMerkleInsns).
  func onVerifyInsns(delta : Nat64) { pushBodyChunkInsnsVerify.update(delta.toNat()) };

  // Batched upload; processes entries in order, stopping at the first
  // real failure (returned in last_error). Already-indexed bodies are
  // counted as duplicates and don't halt the batch.
  public func push_bodies(batch : [(Blob, [Blob], Blob)]) : async Result.Result<BodyBatchResult, Text> {
    if (batch.size() == 0) return #err("empty batch");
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
    chain.pushCoinbasesBackfill(start_height, coinbases);
  };

  // Backfill one fork block's coinbase (anytime, any order). Validated
  // against the fork body's first txid and the length pin. Idempotent.
  // Open to any caller.
  public func push_fork_coinbase(block_hash_internal : Blob, coinbase : Blob) : async Result.Result<(), Text> {
    chain.pushForkCoinbase(block_hash_internal, coinbase);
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

  public query func txid_status() : async TxidStatus {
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
      case (?t) ?Header.bytesToHex(Header.reverse32(t));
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
    raw.pushWtxids(chain, sha, block_hash_internal, start, wtxids, proof, true);
  };

  // The next raw chunk of the block `expected_next` names in `raw`, from
  // transaction `pos`: whole transactions, or the pieces of one over 1 MiB
  // (see RawBlocks.Entry). A chunk is at most RawBlocks.INSPECT_LIMIT by
  // RawBlocks.chunkCost.
  public func push_raw(
    block_hash_internal : Blob,
    pos : Nat,
    entries : [RawBlocks.Entry],
  ) : async Result.Result<RawBlocks.RawOk, Text> {
    raw.pushRaw(chain, sha, block_hash_internal, pos, entries, true);
  };

  public query func expected_next() : async RawBlocks.Expected = raw.expected(chain);

  // The newest stored block, the block in progress and its cursor, and
  // whether the uploads are halted or the raw upload stands before an
  // invalid block.
  public query func status() : async RawBlocks.Status = raw.status(chain);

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
  //   push_raw                       — RawBlocks.pushRaw without `full`:
  //                                    one hash per transaction (or piece)
  //                                    and the cost limit, no parse.
  //   push_coinbases_backfill        — Chain.validatePushCoinbasesBackfillFirst.
  //   push_fork_coinbase             — Chain.validatePushForkCoinbase.
  //   set_cycles_per_call            — controller-only (match real check).
  //   import_next, http_request,
  //     plus all queries             — accept (nothing to validate).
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
      #coinbase_backfill_status : () -> ();
      #cycles_balance : () -> ();
      #expected_next : () -> ();
      #find_tx : () -> (txid_be_hex : Text);
      #get_body : () -> (height : Nat);
      #get_by_hash : () -> (hash_be_hex : Text);
      #get_coinbase : () -> (height : Nat);
      #get_cycles_per_call : () -> ();
      #get_fork_coinbase : () -> (block_hash_be_hex : Text);
      #get_view : () -> (height : ?Nat);
      #have_hashes : () -> (hashes_be_hex : [Text]);
      #header_db_memory_stats : () -> ();
      #http_request : () -> (req : Esplora.Request);
      #import_next : () -> (max_batch : Nat);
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
      #rehash : () -> (start : Nat, n : Nat);
      #reorg_log : () -> (offset : Nat, limit : Nat);
      #set_cycles_per_call : () -> (n : Nat);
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
    ignore arg;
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
        isOk(raw.pushWtxids(chain, sha, hash, start, wtxids, proof, false));
      };
      case (#push_raw fetch) {
        let (hash, pos, entries) = fetch();
        isOk(raw.pushRaw(chain, sha, hash, pos, entries, false));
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
      case (#set_cycles_per_call _) {
        // Match the real function's controller gate so a non-controller
        // caller gets rejected at ingress instead of trapping an update.
        caller.isController();
      };
      case (_) true;
    };
  };

  // Helper: `Result.isOk` across the validate-only Chain entry points.
  // Keeps the inspect body tidy.
  transient func isOk<A, E>(r : Result.Result<A, E>) : Bool {
    switch (r) { case (#ok _) true; case (#err _) false };
  };

  // ---------------------------------------------------------------------
  // Pull API.
  // ---------------------------------------------------------------------

  // Headers fetched from the Bitcoin canister are attributed to the
  // anonymous principal rather than to the caller of `import_next`,
  // since the caller is only triggering the relay — the content
  // originates from the IC's Bitcoin integration, not from a user.
  transient let ANONYMOUS_PRINCIPAL : Principal = Principal.fromText("2vxsx-fae");

  // Only this principal may invoke `import_next`. The function spends
  // canister cycles on every call, so it's restricted to a single
  // operator identity.
  transient let IMPORT_OPERATOR : Principal = Principal.fromText(
    "5yxw4-okdhg-twoqv-qjshi-uammo-kn5yg-guwus-r3u4m-codgm-3lle6-oae"
  );

  public shared ({ caller }) func import_next(max_batch : Nat) : async Result.Result<Nat, Text> {
    if (caller != IMPORT_OPERATOR) {
      return #err("unauthorized: import_next is restricted");
    };
    let nextHeight = chain.tipHeight() + 1;
    let batch = if (max_batch == 0) 1 else if (max_batch > MAX_BATCH) MAX_BATCH else max_batch;

    let req : GetBlockHeadersRequest = {
      start_height = nextHeight.toNat32();
      end_height = ?Nat.toNat32(nextHeight + batch - 1 : Nat);
      network = #mainnet;
    };

    let resp = try {
      await (with cycles = cyclesPerCall)
      bitcoin_canister.bitcoin_get_block_headers(req);
    } catch (_) {
      return #err("call to bitcoin canister failed");
    };

    var imported : Nat = 0;
    var firstErr : ?Text = null;
    label loopH for (h in resp.block_headers.values()) {
      switch (chain.push(sha, h, nowSecs(), ANONYMOUS_PRINCIPAL)) {
        case (#ok _) imported += 1;
        case (#err msg) { firstErr := ?msg; break loopH };
      };
      if (heapExceeded()) break loopH;
    };
    heapAfterHeadersBatch.update(Prim.rts_heap_size());
    batchSizeHeaders.update(imported);
    switch (firstErr) {
      case (?msg) if (imported == 0) return #err(msg);
      case null {};
    };
    #ok(imported);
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
    raw.sync(chain);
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
    raw.sync(chain);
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
  public query func uploader_leaderboard(top : Nat) : async [UploaderEntry] {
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
    raw.sync(chain);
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
  // Cycles.
  // ---------------------------------------------------------------------

  public query func cycles_balance() : async Nat { Cycles.balance() };

  public query func get_cycles_per_call() : async Nat { cyclesPerCall };

  public shared ({ caller }) func set_cycles_per_call(n : Nat) : async () {
    if (not caller.isController()) {
      Runtime.trap("unauthorized: set_cycles_per_call is controller-only");
    };
    cyclesPerCall := n;
  };

  // ---------------------------------------------------------------------
  // HTTP gateway: serves /metrics (Prometheus exposition) and a subset
  // of the Esplora REST API under /api/... See src/Esplora.mo for the
  // route list. We define `http_request` ourselves (rather than using
  // the PromHttp mixin) so the same handler can dispatch all routes.
  // ---------------------------------------------------------------------

  public query func http_request(req : Esplora.Request) : async Esplora.Response {
    Esplora.handle(chain, raw, renderer.renderExposition, req);
  };
};
