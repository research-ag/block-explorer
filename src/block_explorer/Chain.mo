// Bitcoin block-header chain with full reorg support.
//
// This is a plain MODULE (no class, no share/unshare): all state lives in a
// `State` record and every operation is a function taking that record, so
// callers use dot-notation (`chain.push(raw, now, who)` == `Chain.push(chain,
// raw, now, who)`). The actor declares the two tries as top-level `let`s and
// bundles them with the heap structures into one top-level `let chain :
// Chain.State`. Because top-level `let` initializers run only on fresh
// install, an upgrade restores the persisted state directly — no constructor
// re-runs, nothing is re-allocated, and no pre/postupgrade hooks are needed.
//
// Storage model
// -------------
//   Canonical chain (stable):  `headerTrie`, a mo:stable-trie Enumeration
//     holding ONLY the canonical chain in height order (index == height).
//     See Headers.mo. Values are compressed: no prev_hash is stored, since
//     the parent of index i is index i-1.
//   Fork store (stable):       all NON-canonical blocks, in full — `forks`
//     (see ForkStore.mo).
//   Uploader registry (stable): principal <-> id + per-id block lists —
//     `uploaders` (see Uploaders.mo).
//   Txid index (stable):       `txTrie`, txid -> height, in canonical tx order.
//   Reorg log (stable):        one record per reorg event.
//
// Hash convention: internally everything is Bitcoin "internal" little-endian
// (natural sha-256d output order). Big-endian (display) hex appears only at
// API boundaries.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import List "mo:core/List";
import Map "mo:core/Map";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Set "mo:core/Set";

import Prim "mo:⛔";

import Sha256 "mo:sha2/Sha256";
import StableTrie "mo:stable-trie/Enumeration";

import Bitcoin "mo:merkle/Bitcoin";
import Chunks "mo:merkle/Chunks";

import ForkStore "mo:heaviest-chain/ForkStore";
import Reorg "mo:heaviest-chain/Reorg";

import Header "mo:bitcoin-primitives/Header";
import HeaderValue "HeaderValue";
import Coinbases "Coinbases";
import Headers "Headers";
import Uploaders "Uploaders";

module {

  // ---------------------------------------------------------------------
  // Public types.
  // ---------------------------------------------------------------------

  // The body of a fork block: its transaction ids (each a 32-byte Blob in
  // internal LE order, in block order) plus its first-tx serial number F in
  // the would-be canonical ordering. Present only once all ancestors' bodies
  // are known (see pushBody).
  //
  // `coinbase` holds the raw (witness-stripped) coinbase bytes if they have
  // been supplied. Fork coinbases live on heap (not in the canonical
  // coinbasesRegion), both so a fork pruning drops them cleanly and so the
  // canonical region stays a deterministic log keyed by height. May be null
  // when the fork body was uploaded before the coinbase storage feature
  // existed (set to null by the migration) or when `push_fork_coinbase`
  // hasn't been called yet for this fork.
  public type ForkBody = {
    txids : [Blob];
    firstTxIndex : Nat;
    coinbase : ?Blob;
  };

  // A non-canonical block, stored in full in the generic fork store.
  public type ForkBlock = {
    hash : Blob; // internal LE order, 32 bytes
    prevHash : Blob; // internal LE order, 32 bytes
    version : Nat32;
    merkle : Blob; // internal LE order, 32 bytes
    time : Nat32;
    bits : Nat32;
    nonce : Nat32;
    height : Nat;
    cumWork : Nat;
    firstSeen : Nat32;
    body : ?ForkBody;
  };

  // A "stored block" view returned by queries. Built on demand from the
  // canonical trie or the fork store; not persisted in this shape.
  public type StoredBlock = {
    hash : Blob; // internal LE order, 32 bytes
    height : Nat;
    cumWork : Nat;
    value : Blob; // 76-byte HeaderValue blob
    prevHash : Blob; // internal LE order, 32 bytes (zero for genesis)
    isCanonical : Bool;
  };

  // Raw bytes only — rendering the hash as display hex costs ~5 KB per call
  // (128 Text-concat allocations), and batch callers discard the result
  // anyway. The candid boundary (main.mo) hexifies for the one endpoint
  // that returns it.
  public type PushOk = {
    height : Nat;
    hash : Blob; // internal LE order, 32 bytes
    is_canonical : Bool;
    reorg_depth : Nat;
  };

  public type Fork = {
    tip_height : Nat;
    tip_hash_be_hex : Text;
    length : Nat;
    branch_height : Nat;
    branch_hash_be_hex : Text;
  };

  // One reorg event, appended whenever the canonical chain switches branch.
  public type ReorgEvent = {
    time : Int; // seconds (as firstSeen)
    common_height : Nat;
    fork_length : Nat;
    displaced : Nat;
    old_tip_hash_be_hex : Text;
    old_tip_height : Nat;
    new_tip_hash_be_hex : Text;
    new_tip_height : Nat;
  };

  // A promtracker pull `Value`: one `read()` returns several samples.
  public type MetricValue = { read : () -> [(Text, Text, Nat)] };

  // Body summary for a canonical block whose transactions are indexed.
  public type BodyInfo = {
    height : Nat;
    tx_count : Nat;
    first_tx_index : Nat; // F (only meaningful when canonical_indexed)
    canonical_indexed : Bool;
  };

  // A transaction's canonical location.
  public type TxCanonLoc = { height : Nat; position : Nat; index : Nat };
  // A transaction's location in a fork block.
  public type TxForkLoc = { hash : Blob; height : Nat; position : Nat };

  public type PushBodyOk = {
    height : Nat;
    tx_count : Nat;
    first_tx_index : Nat;
    canonical_indexed : Bool;
    duplicate : Bool;
  };

  // A canonical block body arriving in chunks (push_body_chunk), verified
  // chunk by chunk by State.chunkVerifier (merkle's Chunks), which is reset
  // for it on the first chunk. At most one exists, and it is always for the
  // canonical block at `bodiesNextHeight`. The accepted txids are already in
  // `txTrie`, from `firstTxIndex` on (and F is written into the block's
  // HeaderValue on the first chunk); `bodiesNextHeight` advances, and the
  // coinbase is stored, only when the last chunk is accepted. A reorg that
  // displaces the block drops it together with its txids (fork bodies are
  // only ever stored whole), and so does a whole-body push_body for it.
  public type BodyChunks = {
    hash : Blob; // internal LE order, 32 bytes
    height : Nat;
    firstTxIndex : Nat;
    coinbase : Blob; // raw witness-stripped coinbase from the first chunk
  };

  public type BodyChunkOk = {
    height : Nat;
    // Txids of this block accepted so far: the offset of the next chunk, or
    // the block's transaction count once `complete`.
    offset : Nat;
    complete : Bool; // the last chunk (empty proof) has been accepted
    first_tx_index : Nat;
  };

  // Where a chunk starts. The first chunk carries the block's raw
  // witness-stripped coinbase and so starts at offset 0; every later chunk
  // carries its offset (> 0) instead, which must be the txid tip's.
  public type ChunkStart = { #coinbase_tx : Blob; #offset : Nat };

  // Where the next txid upload goes: the block at `height` (the body tip,
  // = bodiesNextHeight), from transaction `offset` within it (0 unless a
  // chunked upload is in progress).
  public type TxidTip = { height : Nat; offset : Nat };

  // The whole chain state. Declared top-level in the actor (the two tries as
  // their own `let`s, then bundled here). `var` fields are the only mutable
  // scalars; every other field is mutated in place through its own module.
  public type State = {
    headerTrie : StableTrie.Enumeration; // canonical chain, index == height
    txTrie : StableTrie.Enumeration; // txid -> height, canonical tx order
    forks : ForkStore.ForkStore<ForkBlock>;
    uploaders : Uploaders.Uploaders;
    reorgLog : List.List<ReorgEvent>;
    // Deterministic log of canonical coinbases, byte-identical across any
    // ingest history. Each entry is `coinbaseEnd(h) - coinbaseEnd(h-1)`
    // bytes at offset `coinbaseEnd(h-1)` (with the sentinel coinbaseEnd(-1)
    // := 0). The per-height end-offset is stored inline in the HeaderValue
    // (bytes 32..36). On reorg, the demoted bytes are moved onto the fork
    // body's heap-side `coinbase` field and the region's write-tail is
    // rewound — see Coinbases.mo for the mechanics.
    coinbasesRegion : Coinbases.Store;
    var coinbasesRegionSize : Nat64; // write-tail (next append offset)
    // Smallest canonical height whose coinbase is NOT yet in `coinbasesRegion`.
    // Equivalently: next height to backfill. Backfill advances it one block
    // at a time; a reorg that demotes heights `[D, tip]` resets it to
    // `min(cursor, D)` so the gap below is re-filled on resumption. The
    // gated path in `pushBody` only stores when the arriving canonical
    // height equals this cursor (= backfill has caught up to the tip).
    var coinbaseBackfillCursor : Nat;
    var tipWork : Nat; // cumulative work of the canonical tip
    var bodiesNextHeight : Nat; // canonical bodies known for [0, this)
    // A chunked upload of the body at `bodiesNextHeight`, if one is in
    // progress. See BodyChunks.
    var bodyChunks : ?BodyChunks;
    // The chunk verifier, allocated once and reset for the upload of block
    // after block; at most one upload is in progress at a time. It is idle
    // until the first upload; between uploads (bodyChunks == null) its root
    // and state mean nothing. See newChunkVerifier.
    chunkVerifier : Chunks.Verifier;
    // Timestamps of the canonical tip and its ancestors, newest first, at
    // most MTP_WINDOW (11) entries — the median-time-past context. Kept in
    // sync on every canonical append / reorg so the per-push MTP check never
    // reads the header trie.
    var recentTimes : [Nat32];
    // Single-entry memo of the nBits -> (target, per-block work) conversion.
    // bits is constant within a 2016-block difficulty period, so this hits
    // on every push except the first of each period, avoiding a 2^256
    // bignum division (chainWork) and an nBitsToTarget per header. The
    // initial { bits = 0; ... } sentinel is itself semantically correct
    // (nBitsToTarget(0) == 0, chainWork(0) == 0).
    var workMemo : WorkMemo;
    var initialized : Bool;
  };

  public type WorkMemo = {
    bits : Nat32;
    target : Nat; // nBitsToTarget(bits)
    work : Nat; // chainWork(bits) = 2^256 / (target + 1)
  };

  // ---------------------------------------------------------------------
  // Construction.
  // ---------------------------------------------------------------------

  // BIP30 duplicate-coinbase handling. Two early blocks repeated an
  // existing coinbase txid (91722's was repeated by 91880; 91812's by
  // 91842). A keyed txid trie cannot hold the same txid twice, so the
  // SINGLE-TX block of each pair is stored "compressed": verified normally,
  // then recorded with an empty txid segment (length 0 by F-arithmetic).
  // Since every real block has >= 1 transaction (the coinbase), a
  // zero-length segment unambiguously means "compressed single-tx block",
  // and its only txid is recovered from the header's merkle root (txid ==
  // merkle root for single-tx blocks). This makes txid attribution match
  // Esplora on both pairs (91812 and 91880 win) and keeps F exact
  // everywhere. The heights are consensus history; BIP30 + BIP34 guarantee
  // no further duplicates can occur.
  func isCompressedBodyHeight(height : Nat) : Bool = height == 91_722 or height == 91_842;

  // Production root_aridity for the txid trie (= 4^14). Allocates a ~1 GB
  // flat root region at trie creation (fine on the IC; tests pass a small
  // value to avoid the upfront allocation).
  public let TX_ROOT_ARIDITY : Nat = 268_435_456;

  // Header trie: 28-byte (or 32 for tests) keys -> 80-byte HeaderValue blobs
  // (raw-header-mirroring layout, see HeaderValue.mo); root_aridity 4^9
  // (root region 262144 x 3 = 768 KB). pointer_size 3 caps the trie at
  // 2^23 ≈ 8.4 M headers — ~140 years of blocks at 144/day.
  public func newHeaderTrie(keySize : Nat) : StableTrie.Enumeration = StableTrie.empty({
    pointer_size = 3;
    aridity = 4;
    root_aridity = ?262144; // = 4^9
    value_size = HeaderValue.SIZE;
    key_size = keySize;
  });

  // Txid trie: 32-byte txids -> 3-byte LE height. See sizing notes on
  // TX_ROOT_ARIDITY (pointer_size 4 caps ~2.1 B txids; value_size 3 = 2^24
  // heights; root_aridity 4^14 ≈ 1 GB flat root, ~1-2 lookup hops at 2 B keys).
  public func newTxTrie(rootAridity : Nat) : StableTrie.Enumeration = StableTrie.empty({
    pointer_size = 4;
    aridity = 4;
    root_aridity = ?rootAridity;
    key_size = 32;
    value_size = 3;
  });

  // Bundle pre-built tries (declared top-level in the actor) with fresh heap
  // structures into a State. Does NOT seed genesis — call initGenesis/initRoot.
  public func newState(headerTrie : StableTrie.Enumeration, txTrie : StableTrie.Enumeration) : State = {
    headerTrie;
    txTrie;
    forks = ForkStore.empty<ForkBlock>();
    uploaders = Uploaders.empty();
    reorgLog = List.empty<ReorgEvent>();
    coinbasesRegion = Coinbases.newStore();
    var coinbasesRegionSize : Nat64 = 0;
    var coinbaseBackfillCursor = 0;
    var tipWork = 0;
    var bodiesNextHeight = 0;
    var bodyChunks = null;
    chunkVerifier = newChunkVerifier();
    var recentTimes = [];
    var workMemo = { bits = 0 : Nat32; target = 0; work = 0 };
    var initialized = false;
  };

  // ---------------------------------------------------------------------
  // Module-local helpers.
  // ---------------------------------------------------------------------

  func bytesToHexBE(b : Blob) : Text = Header.bytesToHex(Header.reverse32(b));

  let ZERO_HASH_BLOB : Blob = "\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00";

  func nat32OfNowSecs(s : Int) : Nat32 {
    if (s <= 0) 0 else Nat.toNat32(Int.abs(s) % 0x1_0000_0000);
  };

  // One year in seconds (365 days). Freshness check on pushed headers.
  let ONE_YEAR_SECS : Nat = 31_536_000;

  // Byte at little-endian position `i` (0..3) of a Nat32. Narrow the masked
  // byte Nat32 -> Nat16 -> Nat8 via `let` Prim aliases (no Nat detour).
  func le32Byte(v : Nat32, i : Nat) : Nat8 {
    ((v >> (i.toNat32() * 8)) & 0xff).toNat16().toNat8();
  };

  // Encode a block height as a 3-byte little-endian blob (txid-trie value).
  func encodeHeight(h : Nat) : Blob {
    if (h > 0xFF_FFFF) Runtime.trap("Chain: height overflow for txid trie value (> 2^24)");
    let v = h.toNat32();
    [le32Byte(v, 0), le32Byte(v, 1), le32Byte(v, 2)].toBlob();
  };

  func decodeHeight(b : Blob) : Nat {
    b[0].toNat() + b[1].toNat() * 0x100 + b[2].toNat() * 0x1_0000;
  };

  // ---------------------------------------------------------------------
  // Initialization.
  // ---------------------------------------------------------------------

  public func initGenesis(self : State, sha : Sha256.Digest, firstSeenSecs : Nat32, uploader : Principal) {
    initRoot(self, sha, Header.hexToBlob(Header.GENESIS_HEADER_HEX), firstSeenSecs, uploader);
  };

  // Seed index-0 from an arbitrary 80-byte header (genesis in production; a
  // checkpoint block in tests). Height 0, cumWork = its own block work; its
  // real prev_hash is ignored (height-0 reports a zero prev_hash).
  public func initRoot(self : State, sha : Sha256.Digest, raw : Blob, firstSeenSecs : Nat32, uploader : Principal) {
    if (self.initialized) return;
    let parsed = switch (Header.parseHeader(raw)) {
      case (?p) p;
      case null Runtime.trap("root header invalid");
    };
    let hash = Header.headerHashBlob(sha, raw);
    let work = targetWorkFor(self, parsed.bits).1;
    let value = HeaderValue.encodeFromRaw(raw, 0, 0, work, firstSeenSecs);
    let idx = Headers.add(self.headerTrie, hash, value);
    assert idx == 0;
    self.uploaders.record(hash, uploader);
    self.tipWork := work;
    self.recentTimes := [parsed.time];
    self.initialized := true;
  };

  // ---------------------------------------------------------------------
  // Internal: building StoredBlock views.
  // ---------------------------------------------------------------------

  func canonPrevHash(self : State, idx : Nat) : Blob {
    if (idx == 0) return ZERO_HASH_BLOB;
    switch (Headers.get(self.headerTrie, idx - 1)) {
      case (?(h, _)) h;
      case null Runtime.trap("canonPrevHash: missing index " # debug_show(idx - 1 : Nat));
    };
  };

  // Narrow reads: fetch a canonical block's 76-byte value by INDEX (no trie
  // descend, no key expansion) and extract single fields at the Blob level
  // (the HeaderValue accessors allocate nothing).
  func canonValueAt(self : State, height : Nat) : Blob {
    switch (Headers.valueAt(self.headerTrie, height)) {
      case (?v) v;
      case null Runtime.trap("canonValueAt: missing index " # debug_show height);
    };
  };

  func canonTimeAt(self : State, height : Nat) : Nat32 = HeaderValue.timeOf(canonValueAt(self, height));

  // ---------------------------------------------------------------------
  // Internal: median-time-past timestamp cache.
  //
  // `recentTimes` mirrors the timestamps of the canonical tip and its
  // ancestors (newest first, <= MTP_WINDOW entries). The hot push path
  // reads its MTP context from here instead of the header trie.
  // ---------------------------------------------------------------------

  let MTP_WINDOW : Nat = 11;

  // Record a new canonical tip timestamp (on append / promote).
  func pushRecentTime(self : State, t : Nat32) {
    let old = self.recentTimes;
    let size = if (old.size() < MTP_WINDOW) old.size() + 1 else MTP_WINDOW;
    self.recentTimes := Array.tabulate<Nat32>(size, func(i) = if (i == 0) t else old[i - 1]);
  };

  // Rebuild the cache from the trie tip downwards (narrow index reads).
  // Needed only when the tip moves backwards (reorg rollback).
  func rebuildRecentTimes(self : State) {
    let tip = tipHeight(self);
    let count = if (tip + 1 < MTP_WINDOW) tip + 1 else MTP_WINDOW;
    self.recentTimes := Array.tabulate<Nat32>(count, func(i) = canonTimeAt(self, tip - i));
  };

  // (target, per-block work) for `bits`, via the single-entry memo. bits is
  // constant within a difficulty period, so the 2^256 division happens once
  // per 2016 blocks instead of once per header.
  func targetWorkFor(self : State, bits : Nat32) : (Nat, Nat) {
    let memo = self.workMemo;
    if (bits == memo.bits) return (memo.target, memo.work);
    let target = Header.nBitsToTarget(bits);
    let work = if (target == 0) 0 else Header.TWO_POW_256 / (target + 1);
    self.workMemo := { bits; target; work };
    (target, work);
  };

  func storedCanonAt(self : State, idx : Nat) : StoredBlock {
    switch (Headers.get(self.headerTrie, idx)) {
      case (?(hash, value)) {
        {
          hash;
          height = idx;
          cumWork = HeaderValue.cumWorkOf(value);
          value;
          prevHash = canonPrevHash(self, idx);
          isCanonical = true;
        };
      };
      case null Runtime.trap("storedCanonAt: missing index " # debug_show idx);
    };
  };

  func storedFork(fb : ForkBlock) : StoredBlock {
    let value = HeaderValue.encode({
      version = fb.version;
      firstTxIndex = 0;
      merkle = fb.merkle;
      time = fb.time;
      bits = fb.bits;
      nonce = fb.nonce;
      height = fb.height;
      cumWork = fb.cumWork;
      firstSeen = fb.firstSeen;
    });
    {
      hash = fb.hash;
      height = fb.height;
      cumWork = fb.cumWork;
      value;
      prevHash = fb.prevHash;
      isCanonical = false;
    };
  };

  // ---------------------------------------------------------------------
  // Internal: ancestor walking (canonical or fork).
  // ---------------------------------------------------------------------

  public func byHashInternal(self : State, hash : Blob) : ?StoredBlock {
    if (hash.size() != 32) return null;
    switch (self.forks.get(hash)) {
      case (?fb) ?storedFork(fb);
      case null {
        switch (Headers.lookup(self.headerTrie, hash)) {
          case (?(value, idx)) ?{
            hash;
            height = idx;
            cumWork = HeaderValue.cumWorkOf(value);
            value;
            prevHash = canonPrevHash(self, idx);
            isCanonical = true;
          };
          case null null;
        };
      };
    };
  };

  func parentOf(self : State, b : StoredBlock) : ?StoredBlock {
    if (b.height == 0) return null;
    if (b.isCanonical) return ?storedCanonAt(self, b.height - 1);
    // Fork block: its parent is either another fork block (heap map) or the
    // canonical block at height b.height - 1 — check by INDEX and compare
    // hashes instead of descending the trie by hash.
    switch (self.forks.get(b.prevHash)) {
      case (?fb) ?storedFork(fb);
      case null {
        let idx = b.height - 1 : Nat;
        if (idx > tipHeight(self)) return null;
        switch (Headers.get(self.headerTrie, idx)) {
          case (?(h, value)) {
            if (h != b.prevHash) return null;
            ?{
              hash = h;
              height = idx;
              cumWork = HeaderValue.cumWorkOf(value);
              value;
              prevHash = canonPrevHash(self, idx);
              isCanonical = true;
            };
          };
          case null null;
        };
      };
    };
  };

  // Lightweight parent view for the push path: exactly the fields push
  // needs, no prev_hash read, no 76-byte value re-encode for fork blocks.
  type ParentInfo = {
    hash : Blob;
    height : Nat;
    cumWork : Nat;
    bits : Nat32;
    time : Nat32;
    isCanonical : Bool;
  };

  // Resolve a new header's parent by prev_hash.
  //   1. The canonical tip (the overwhelmingly common case) — found with a
  //      single INDEX read and a hash compare; cumWork comes from the
  //      cached tipWork, so nothing is decoded.
  //   2. A fork block — heap map hit, fields read directly.
  //   3. A canonical non-tip block — the one case that needs a trie descend.
  func resolveParent(self : State, prevHash : Blob) : ?ParentInfo {
    let tipIdx = tipHeight(self);
    switch (Headers.get(self.headerTrie, tipIdx)) {
      case (?(h, value)) if (h == prevHash) {
        return ?{
          hash = prevHash;
          height = tipIdx;
          cumWork = self.tipWork;
          bits = HeaderValue.bitsOf(value);
          time = HeaderValue.timeOf(value);
          isCanonical = true;
        };
      };
      case _ {};
    };
    switch (self.forks.get(prevHash)) {
      case (?fb) {
        return ?{
          hash = fb.hash;
          height = fb.height;
          cumWork = fb.cumWork;
          bits = fb.bits;
          time = fb.time;
          isCanonical = false;
        };
      };
      case null {};
    };
    switch (Headers.lookup(self.headerTrie, prevHash)) {
      case (?(value, idx)) ?{
        hash = prevHash;
        height = idx;
        cumWork = HeaderValue.cumWorkOf(value);
        bits = HeaderValue.bitsOf(value);
        time = HeaderValue.timeOf(value);
        isCanonical = true;
      };
      case null null;
    };
  };

  // Timestamps of `start` and its ancestors, newest first, up to n.
  // The canonical-tip case is served from the recentTimes cache (zero trie
  // reads); otherwise canonical segments use narrow index reads (timeOf
  // only — no StoredBlock, no cumWork decode, no prev_hash read) and fork
  // segments read the heap ForkBlock records, with no trie descend even at
  // the fork-to-canonical transition (the parent height is known).
  func lastTimestampsFrom(self : State, startHash : Blob, startHeight : Nat, startIsCanonical : Bool, n : Nat) : [Nat32] {
    if (n == 0) return [];
    if (startIsCanonical and startHeight == tipHeight(self)) {
      let cached = self.recentTimes;
      let take = if (n < cached.size()) n else cached.size();
      return Array.tabulate<Nat32>(take, func(i) = cached[i]);
    };
    let buf = List.empty<Nat32>();
    var remaining = n;
    // Fork segment (if any): walk the heap fork store down to the
    // canonical anchor.
    var canonFrom : ?Nat = if (startIsCanonical) ?startHeight else null;
    if (not startIsCanonical) {
      var curHash = startHash;
      label walk while (remaining > 0) {
        switch (self.forks.get(curHash)) {
          case (?fb) {
            buf.add(fb.time);
            remaining -= 1;
            if (fb.height == 0) break walk;
            curHash := fb.prevHash;
            // Parent not in the fork store => canonical at fb.height - 1.
            if (not self.forks.contains(curHash)) {
              canonFrom := ?(fb.height - 1 : Nat);
              break walk;
            };
          };
          case null break walk;
        };
      };
    };
    switch (canonFrom) {
      case (?h0) {
        var h = h0;
        label canon while (remaining > 0) {
          buf.add(canonTimeAt(self, h));
          remaining -= 1;
          if (h == 0) break canon;
          h -= 1;
        };
      };
      case null {};
    };
    buf.toArray();
  };

  // Timestamp of `parent`'s ancestor at `targetHeight` (for the retarget
  // rule). Canonical parents resolve with one narrow index read; fork
  // parents walk the heap fork store down to the canonical anchor.
  func ancestorTimeAt(self : State, parent : ParentInfo, targetHeight : Nat) : ?Nat32 {
    if (targetHeight > parent.height) return null;
    if (parent.isCanonical) return ?canonTimeAt(self, targetHeight);
    if (targetHeight == parent.height) return ?parent.time;
    var curHash = parent.hash;
    loop {
      switch (self.forks.get(curHash)) {
        case (?fb) {
          if (fb.height == targetHeight) return ?fb.time;
          if (fb.height == 0) return null;
          curHash := fb.prevHash;
        };
        // Left the fork store: every remaining ancestor is canonical.
        case null return ?canonTimeAt(self, targetHeight);
      };
    };
  };

  func expectedBitsFor(self : State, parent : ParentInfo, newHeight : Nat) : Nat32 {
    let parentBits = parent.bits;
    if (newHeight % Header.RETARGET_INTERVAL == 0 and newHeight >= Header.RETARGET_INTERVAL) {
      let firstHeight = newHeight - Header.RETARGET_INTERVAL : Nat;
      switch (ancestorTimeAt(self, parent, firstHeight)) {
        case (?firstTime) Header.computeRetargetNBits(parent.time, parentBits, firstTime);
        case null parentBits;
      };
    } else {
      parentBits;
    };
  };

  // ---------------------------------------------------------------------
  // Internal: reorg.
  // ---------------------------------------------------------------------

  // Switch the canonical chain to the heavier branch ending at `newTipHash`
  // if it outweighs the current tip. Returns the number of canonical blocks
  // displaced (0 if no reorg happened). The fork-choice algorithm itself
  // lives in mo:heaviest-chain/Reorg — this function provides the world:
  // how blocks are stored (trie encode/decode), the body demotion/
  // re-indexing, and the timestamp-cache maintenance.
  func maybeReorg(self : State, newTipHash : Blob, newWork : Nat, now : Int) : Nat {
    if (newWork <= self.tipWork) return 0;

    let oldTipHeight = tipHeight(self);
    let oldTipHash = switch (Headers.get(self.headerTrie, oldTipHeight)) {
      case (?(h, _)) h;
      case null Runtime.trap("maybeReorg: missing old tip");
    };

    // Bodies extracted from the txid trie in beforeRollback travel into the
    // demoted ForkBlocks via this map (shared by the two closures).
    let demotedBodies = Map.empty<Nat, ForkBody>();

    let acc : Reorg.Accessors<ForkBlock> = {
      id = func(b : ForkBlock) : Blob = b.hash;
      parent = func(b : ForkBlock) : Blob = b.prevHash;
      height = func(b : ForkBlock) : Nat = b.height;
    };

    let canon : Reorg.Canonical<ForkBlock> = {
      tipHeight = func() : Nat = tipHeight(self);
      idAt = func(h : Nat) : ?Blob {
        switch (Headers.get(self.headerTrie, h)) {
          case (?(k, _)) ?k;
          case null null;
        };
      };
      // Promote a branch block: encode and append its value, keep the
      // timestamp cache current, and re-index its body if known (the
      // all-ancestors-known invariant keeps fork bodies contiguous from the
      // common ancestor, so the frontier advances without gaps).
      append = func(fb : ForkBlock) {
        let value = HeaderValue.encode({
          version = fb.version;
          firstTxIndex = 0;
          merkle = fb.merkle;
          time = fb.time;
          bits = fb.bits;
          nonce = fb.nonce;
          height = fb.height;
          cumWork = fb.cumWork;
          firstSeen = fb.firstSeen;
        });
        ignore Headers.add(self.headerTrie, fb.hash, value);
        pushRecentTime(self, fb.time);
        switch (fb.body) {
          case (?b) if (fb.height == self.bodiesNextHeight) {
            appendCanonicalBody(self, fb.height, value, b.txids);
            // If the promoted fork carried a coinbase and the backfill
            // cursor is at this height, append it to the canonical region.
            // Otherwise the coinbase stays on the fork body — `maybeReorg`
            // doesn't drop fork bodies here, just marks the block
            // canonical — and backfill (or a later promote) will have to
            // fill the slot via `push_coinbases_backfill`.
            switch (b.coinbase) {
              case (?cb) if (fb.height == self.coinbaseBackfillCursor) {
                storeCanonicalCoinbase(self, fb.height, cb);
              };
              case _ {};
            };
            self.bodiesNextHeight += 1;
          };
          case null {};
        };
      };
      // Demote the canonical tip into a full ForkBlock, attaching the body
      // extracted in beforeRollback (if any).
      demoteTip = func() : ForkBlock {
        let h = tipHeight(self);
        let (rmHash, rmValue) = switch (Headers.removeLast(self.headerTrie)) {
          case (?x) x;
          case null Runtime.trap("maybeReorg: removeLast on empty trie");
        };
        let prevH = switch (Headers.get(self.headerTrie, h - 1)) {
          case (?(ph, _)) ph;
          case null Runtime.trap("maybeReorg: missing parent of displaced block");
        };
        {
          hash = rmHash;
          prevHash = prevH;
          version = HeaderValue.versionOf(rmValue);
          merkle = HeaderValue.merkleOf(rmValue);
          time = HeaderValue.timeOf(rmValue);
          bits = HeaderValue.bitsOf(rmValue);
          nonce = HeaderValue.nonceOf(rmValue);
          height = h;
          cumWork = HeaderValue.cumWorkOf(rmValue);
          firstSeen = HeaderValue.firstSeenOf(rmValue);
          body = demotedBodies.get(Nat.compare, h);
        };
      };
    };

    let hooks : Reorg.Hooks = {
      // Before any header is removed: extract each displaced canonical
      // block's transactions (with its F) from the txid trie so they travel
      // with the block into the fork store, then truncate the trie to the
      // common ancestor.
      beforeRollback = func(commonHeight : Nat) {
        // A chunked upload in progress is for the block at bodiesNextHeight.
        // If that block is displaced, drop its accepted txids: fork bodies
        // are only ever stored whole. (When it isn't, bodiesNextHeight <=
        // commonHeight and nothing below touches the trie either.)
        switch (self.bodyChunks) {
          case (?p) if (p.height > commonHeight) discardBodyChunks(self);
          case _ {};
        };
        if (self.bodiesNextHeight > commonHeight + 1) {
          let truncPoint = switch (Headers.get(self.headerTrie, commonHeight + 1)) {
            case (?(_, v)) HeaderValue.firstTxIndexOf(v);
            case null Runtime.trap("maybeReorg: missing first displaced block");
          };
          var h = commonHeight + 1;
          while (h < self.bodiesNextHeight) {
            let value = switch (Headers.get(self.headerTrie, h)) {
              case (?(_, v)) v;
              case null Runtime.trap("maybeReorg: missing displaced body block");
            };
            let lo = HeaderValue.firstTxIndexOf(value);
            let hi = if (h + 1 < self.bodiesNextHeight) {
              switch (Headers.get(self.headerTrie, h + 1)) {
                case (?(_, v)) HeaderValue.firstTxIndexOf(v);
                case null Runtime.trap("maybeReorg: missing displaced body block");
              };
            } else completeTxEnd(self);
            // Pull the demoted canonical coinbase (if stored) onto the
            // heap fork body so it survives the reorg and travels with
            // the block into the fork store. Heights at/above the cursor
            // have no stored coinbase, so coinbase = null there.
            let coinbase = if (h < self.coinbaseBackfillCursor) {
              getCanonicalCoinbase(self, h);
            } else null;
            demotedBodies.add(Nat.compare, h, { txids = extractTxids(self, lo, hi); firstTxIndex = lo; coinbase = coinbase });
            h += 1;
          };
          self.txTrie.truncate(truncPoint);
          self.bodiesNextHeight := commonHeight + 1;
        };
        // Rewind the canonical coinbase region to the common ancestor's
        // end-offset. The bytes beyond that tail have been copied onto
        // the demoted fork bodies above; the region's page allocation
        // doesn't shrink (Region.grow is one-way), but subsequent
        // appends overwrite the orphaned bytes starting at the new tail.
        if (self.coinbaseBackfillCursor > commonHeight + 1) {
          let newEnd : Nat64 = switch (Headers.get(self.headerTrie, commonHeight)) {
            case (?(_, v)) HeaderValue.coinbaseEndOf(v).toNat64();
            case null 0;
          };
          self.coinbasesRegionSize := newEnd;
          self.coinbaseBackfillCursor := commonHeight + 1;
        };
      };
      // The rollback moved the tip below the old window — refill the
      // timestamp cache from the surviving canonical tail; the promoted
      // branch's timestamps then come from the ForkBlocks in append.
      afterRollback = func() = rebuildRecentTimes(self);
    };

    switch (Reorg.maybeReorg(self.forks, acc, canon, hooks, newTipHash, newWork, self.tipWork)) {
      case null 0;
      case (?ev) {
        self.tipWork := newWork;
        self.reorgLog.add({
          time = now;
          common_height = ev.commonHeight;
          fork_length = ev.promoted;
          displaced = ev.displaced;
          old_tip_hash_be_hex = bytesToHexBE(oldTipHash);
          old_tip_height = oldTipHeight;
          new_tip_hash_be_hex = bytesToHexBE(newTipHash);
          new_tip_height = tipHeight(self);
        });
        ev.displaced;
      };
    };
  };

  func storeAndMaybeReorg(
    self : State,
    raw : Blob,
    parsed : Header.Parsed,
    hash : Blob,
    parent : ParentInfo,
    firstSeenSecs : Nat32,
    uploader : Principal,
    now : Int,
  ) : PushOk {
    let newHeight = parent.height + 1;
    let cumWork = parent.cumWork + targetWorkFor(self, parsed.bits).1;

    self.uploaders.record(hash, uploader);

    var isCanonical = false;
    var reorgDepth : Nat = 0;

    if (parent.isCanonical and parent.height == tipHeight(self)) {
      // version and merkle|time|bits|nonce are copied straight from the raw
      // header bytes — no re-serialization of parsed fields.
      let value = HeaderValue.encodeFromRaw(raw, 0, newHeight, cumWork, firstSeenSecs);
      ignore Headers.add(self.headerTrie, hash, value);
      pushRecentTime(self, parsed.time);
      self.tipWork := cumWork;
      isCanonical := true;
    } else {
      self.forks.add(hash, newHeight, {
        hash;
        prevHash = parsed.prev_hash;
        version = parsed.version;
        merkle = parsed.merkle;
        time = parsed.time;
        bits = parsed.bits;
        nonce = parsed.nonce;
        height = newHeight;
        cumWork;
        firstSeen = firstSeenSecs;
        body = null;
      });
      reorgDepth := maybeReorg(self, hash, cumWork, now);
      if (reorgDepth > 0) isCanonical := true;
    };

    {
      height = newHeight;
      hash;
      is_canonical = isCanonical;
      reorg_depth = reorgDepth;
    };
  };

  // ---------------------------------------------------------------------
  // Public mutating API.
  // ---------------------------------------------------------------------

  public func push(self : State, sha : Sha256.Digest, raw : Blob, nowSecs : Int, uploader : Principal) : Result.Result<PushOk, Text> {
    if (raw.size() != 80) return #err("header is not 80 bytes");
    let parsed = switch (Header.parseHeader(raw)) {
      case (?p) p;
      case null return #err("could not parse header");
    };
    let hash = Header.headerHashBlob(sha, raw);
    switch (byHashInternal(self, hash)) {
      case (?_) return #err("duplicate: hash already present");
      case null {};
    };
    let parent = switch (resolveParent(self, parsed.prev_hash)) {
      case (?p) p;
      case null return #err("unknown previous block hash");
    };
    // Reject headers whose timestamp is more than ONE_YEAR_SECS before the
    // current canonical tip's timestamp (tip time from the cache).
    let tipTimeNat = self.recentTimes[0].toNat();
    let parsedTimeNat = parsed.time.toNat();
    if (parsedTimeNat + ONE_YEAR_SECS < tipTimeNat) {
      return #err(
        "header timestamp " # debug_show parsedTimeNat #
        " is more than 1 year before current tip timestamp " #
        debug_show tipTimeNat
      );
    };
    let newHeight = parent.height + 1;
    let expectedBits = expectedBitsFor(self, parent, newHeight);
    let stamps = lastTimestampsFrom(self, parent.hash, parent.height, parent.isCanonical, if (newHeight < MTP_WINDOW) newHeight else MTP_WINDOW);
    let mtp = Header.medianTimePast(stamps);

    switch (Header.validateParsed(parsed, hash, newHeight, expectedBits, parsed.prev_hash, mtp, nowSecs)) {
      case (#err msg) return #err(msg);
      case (#ok()) {};
    };
    let firstSeen = nat32OfNowSecs(nowSecs);
    #ok(storeAndMaybeReorg(self, raw, parsed, hash, parent, firstSeen, uploader, nowSecs));
  };

  // Validate-only mirror of `push`: runs the same checks a real push does
  // and returns the same `#err` on failure, but writes no state and
  // computes no reorg. Used by `system func inspect` in main.mo to deny
  // ingress calls that would be rejected by the real update, without
  // consuming the full update's instruction budget on the dry run.
  //
  // KEEP IN SYNC WITH `push` ABOVE — every check-in-push must have a
  // corresponding check here, in the same order with the same error
  // messages. The code below is a line-for-line mirror of push's
  // pre-`storeAndMaybeReorg` section.
  public func validatePush(self : State, sha : Sha256.Digest, raw : Blob, nowSecs : Int) : Result.Result<(), Text> {
    if (raw.size() != 80) return #err("header is not 80 bytes");
    let parsed = switch (Header.parseHeader(raw)) {
      case (?p) p;
      case null return #err("could not parse header");
    };
    let hash = Header.headerHashBlob(sha, raw);
    switch (byHashInternal(self, hash)) {
      case (?_) return #err("duplicate: hash already present");
      case null {};
    };
    let parent = switch (resolveParent(self, parsed.prev_hash)) {
      case (?p) p;
      case null return #err("unknown previous block hash");
    };
    let tipTimeNat = self.recentTimes[0].toNat();
    let parsedTimeNat = parsed.time.toNat();
    if (parsedTimeNat + ONE_YEAR_SECS < tipTimeNat) {
      return #err(
        "header timestamp " # debug_show parsedTimeNat #
        " is more than 1 year before current tip timestamp " #
        debug_show tipTimeNat
      );
    };
    let newHeight = parent.height + 1;
    let expectedBits = expectedBitsFor(self, parent, newHeight);
    let stamps = lastTimestampsFrom(self, parent.hash, parent.height, parent.isCanonical, if (newHeight < MTP_WINDOW) newHeight else MTP_WINDOW);
    let mtp = Header.medianTimePast(stamps);
    switch (Header.validateParsed(parsed, hash, newHeight, expectedBits, parsed.prev_hash, mtp, nowSecs)) {
      case (#err msg) #err(msg);
      case (#ok()) #ok(());
    };
  };

  public func pushUnchecked(self : State, sha : Sha256.Digest, raw : Blob, nowSecs : Int, uploader : Principal) : Result.Result<PushOk, Text> {
    if (raw.size() != 80) return #err("header is not 80 bytes");
    let parsed = switch (Header.parseHeader(raw)) {
      case (?p) p;
      case null return #err("could not parse header");
    };
    let hash = Header.headerHashBlob(sha, raw);
    switch (byHashInternal(self, hash)) {
      case (?_) return #err("duplicate: hash already present");
      case null {};
    };
    let parent = switch (resolveParent(self, parsed.prev_hash)) {
      case (?p) p;
      case null return #err("unknown previous block hash");
    };
    #ok(storeAndMaybeReorg(self, raw, parsed, hash, parent, nat32OfNowSecs(nowSecs), uploader, nowSecs));
  };

  // ---------------------------------------------------------------------
  // Public queries.
  // ---------------------------------------------------------------------

  // Total headers ever stored (canonical + fork).
  public func size(self : State) : Nat = Headers.size(self.headerTrie) + self.forks.size();

  public func memoryStats(self : State) : Headers.MemoryStats = Headers.memoryStats(self.headerTrie);

  public func tipHeight(self : State) : Nat = Headers.size(self.headerTrie) - 1 : Nat;

  public func tipBlock(self : State) : StoredBlock = storedCanonAt(self, tipHeight(self));

  public func canonicalAt(self : State, height : Nat) : ?StoredBlock {
    if (height > tipHeight(self)) null else ?storedCanonAt(self, height);
  };

  public func allAt(self : State, height : Nat) : [StoredBlock] {
    let out = List.empty<StoredBlock>();
    if (height <= tipHeight(self)) {
      out.add(storedCanonAt(self, height));
    };
    for (h in self.forks.at(height).values()) {
      switch (self.forks.get(h)) {
        case (?fb) out.add(storedFork(fb));
        case null {};
      };
    };
    out.toArray();
  };

  public func byHashBE(self : State, hex : Text) : ?StoredBlock {
    let bytes = Header.hexToBlob(hex);
    if (bytes.size() != 32) return null;
    byHashInternal(self, Header.reverse32(bytes));
  };

  public func hasHashBE(self : State, hex : Text) : Bool {
    let bytes = Header.hexToBlob(hex);
    if (bytes.size() != 32) return false;
    let internal = Header.reverse32(bytes);
    if (self.forks.contains(internal)) return true;
    switch (Headers.lookup(self.headerTrie, internal)) {
      case (?_) true;
      case null false;
    };
  };

  public func isOnCanonical(b : StoredBlock) : Bool = b.isCanonical;

  public func canonicalChildOf(self : State, b : StoredBlock) : ?StoredBlock {
    canonicalAt(self, b.height + 1);
  };

  public func prevHashOf(b : StoredBlock) : Blob = b.prevHash;

  // Bitcoin-Core "median time past": median of `b` and its 10 ancestors.
  public func mediantimeOf(self : State, b : StoredBlock) : Nat32 {
    let stamps = lastTimestampsFrom(self, b.hash, b.height, b.isCanonical, MTP_WINDOW);
    let sorted = stamps.sort(Nat32.compare);
    sorted[sorted.size() / 2];
  };

  // Reconstruct the canonical 80-byte raw header: the stored value IS the
  // raw header with the prev_hash window repurposed — patch it back in.
  public func rawHeaderOf(b : StoredBlock) : Blob = HeaderValue.toRawHeader(b.value, b.prevHash);

  // Recompute the canonical chain's hashes from stored data, heights
  // start..n: read each value by index, patch the running parent hash into
  // the prev_hash window, sha256d, carry forward. The chain is seeded at
  // `start` with the stored prev_hash of that block (zeros at height 0,
  // otherwise the stored trie key at start-1), so a sub-range can be verified
  // without re-walking from genesis. Returns the hash of the block at height
  // n (internal LE order), or null if n is beyond the tip or start > n. Pure
  // integrity check: the result equals the stored trie key at height n iff
  // the stored headers re-hash into a consistent chain. Touches no state.
  public func rehashChain(self : State, sha : Sha256.Digest, start : Nat, n : Nat) : ?Blob {
    if (start > n or n > tipHeight(self)) return null;
    var prev : Blob = canonPrevHash(self, start);
    var h = start;
    while (h <= n) {
      let raw = HeaderValue.toRawHeader(canonValueAt(self, h), prev);
      prev := Header.headerHashBlob(sha, raw);
      h += 1;
    };
    ?prev;
  };

  // All current forks (non-canonical branches), one entry per tip.
  public func forks(self : State) : [Fork] {
    // A fork block is a tip iff no other fork block names it as parent.
    let referenced = Set.empty<Blob>();
    for ((_, fb) in self.forks.entries()) {
      if (self.forks.contains(fb.prevHash)) {
        referenced.add(Blob.compare, fb.prevHash);
      };
    };
    let out = List.empty<Fork>();
    for ((hash, fb) in self.forks.entries()) {
      if (not referenced.contains(Blob.compare, hash)) {
        // Walk down from the tip to the canonical branch point.
        var cur = storedFork(fb);
        var length : Nat = 0;
        var branch : StoredBlock = cur;
        label walk loop {
          length += 1;
          switch (parentOf(self, cur)) {
            case (?p) {
              if (p.isCanonical) { branch := p; break walk };
              cur := p;
            };
            case null Runtime.trap("forks: walked past genesis");
          };
        };
        out.add({
          tip_height = fb.height;
          tip_hash_be_hex = bytesToHexBE(fb.hash);
          length;
          branch_height = branch.height;
          branch_hash_be_hex = bytesToHexBE(branch.hash);
        });
      };
    };
    out.toArray();
  };

  public func reorgs(self : State) : [ReorgEvent] = self.reorgLog.toArray();

  // ---------------------------------------------------------------------
  // Uploader queries (thin pass-throughs to the Uploaders module).
  // ---------------------------------------------------------------------

  public func uploaderOf(self : State, hash : Blob) : Principal = self.uploaders.of(hash);

  public func uploaderStats(self : State) : [(Principal, Nat)] = self.uploaders.stats();

  public func blocksByUploader(self : State, p : Principal, offset : Nat, limit : Nat) : [Blob] =
    self.uploaders.blocksByUploader(p, offset, limit);

  // ---------------------------------------------------------------------
  // Block bodies.
  //
  // A block's body may be uploaded only once the bodies of ALL its ancestors
  // are known — i.e. its first-tx serial F is determined:
  //   * canonical block: its height must equal the body frontier
  //     (bodiesNextHeight); bodies fill in strict chain order and go straight
  //     into the stable txid trie;
  //   * fork block: its parent's body must be known; the body is stored in the
  //     ForkBlock record.
  // ---------------------------------------------------------------------

  public func bodiesHeight(self : State) : Nat = self.bodiesNextHeight;

  public func totalIndexedTxids(self : State) : Nat = self.txTrie.size();

  // Number of fork blocks that currently carry a body.
  public func forkBodyCount(self : State) : Nat {
    var n = 0;
    for ((_, fb) in self.forks.entries()) {
      switch (fb.body) { case (?_) n += 1; case null {} };
    };
    n;
  };

  // Read txids stored in the canonical trie at indices [lo, hi) into a
  // `[Blob]` (moves a demoted block's body into the fork store).
  func extractTxids(self : State, lo : Nat, hi : Nat) : [Blob] {
    Array.tabulate<Blob>(
      hi - lo : Nat,
      func(k) = switch (self.txTrie.get(lo + k)) {
        case (?(key, _)) key;
        case null Runtime.trap("extractTxids: missing txid " # debug_show(lo + k));
      },
    );
  };

  // End of the txids that belong to COMPLETE canonical bodies: the trie's
  // size, minus the txids of a chunked upload in progress (which sit at the
  // tail, from its firstTxIndex on).
  func completeTxEnd(self : State) : Nat {
    switch (self.bodyChunks) {
      case (?p) p.firstTxIndex;
      case null self.txTrie.size();
    };
  };

  // Drop a chunked upload in progress together with the txids it has put
  // into the trie.
  func discardBodyChunks(self : State) {
    switch (self.bodyChunks) {
      case (?p) {
        self.txTrie.truncate(p.firstTxIndex);
        self.bodyChunks := null;
      };
      case null {};
    };
  };

  // Append one block's body (its `[Blob]` of txids) to the tail of the
  // canonical txid trie, setting its F. The two BIP30 single-tx blocks are
  // stored compressed (F set, no txids — see isCompressedBodyHeight); any
  // other cross-block duplicate txid would silently corrupt the F-arithmetic,
  // so it traps (impossible on mainnet post-BIP30/34).
  func appendCanonicalBody(self : State, height : Nat, value : Blob, body : [Blob]) {
    let f = self.txTrie.size();
    Headers.put(self.headerTrie, height, HeaderValue.withFirstTxIndex(value, f));
    if (isCompressedBodyHeight(height)) return;
    let n = body.size();
    let hv = encodeHeight(height);
    var i = 0;
    while (i < n) { ignore self.txTrie.add(body[i], hv); i += 1 };
    if (self.txTrie.size() != f + n) {
      Runtime.trap("appendCanonicalBody: unexpected duplicate txid at height " # debug_show height);
    };
  };

  // Body stored in a fork block's record, if any.
  func forkBodyOf(self : State, hash : Blob) : ?ForkBody {
    switch (self.forks.get(hash)) {
      case (?fb) fb.body;
      case null null;
    };
  };

  // Is this block's body already known?
  func bodyKnown(self : State, b : StoredBlock) : Bool {
    (b.isCanonical and b.height < self.bodiesNextHeight) or (switch (forkBodyOf(self, b.hash)) { case (?_) true; case null false });
  };

  // F of the block immediately after `parent` (= F(parent) + N(parent)), if
  // `parent`'s body is known; else null.
  func firstTxAfter(self : State, parent : StoredBlock) : ?Nat {
    if (parent.isCanonical) {
      if (parent.height < self.bodiesNextHeight) {
        ?(HeaderValue.firstTxIndexOf(parent.value) + trieTxCount(self, parent.height));
      } else null;
    } else switch (forkBodyOf(self, parent.hash)) {
      case (?body) ?(body.firstTxIndex + body.txids.size());
      case null null;
    };
  };

  // Width of a block's txid segment in the trie: [F(h), F(h+1)).
  func segmentWidth(self : State, height : Nat) : Nat {
    let f = switch (Headers.get(self.headerTrie, height)) { case (?(_, v)) HeaderValue.firstTxIndexOf(v); case null return 0 };
    let next = if (height + 1 < self.bodiesNextHeight) {
      switch (Headers.get(self.headerTrie, height + 1)) { case (?(_, v)) HeaderValue.firstTxIndexOf(v); case null return 0 };
    } else completeTxEnd(self);
    next - f : Nat;
  };

  // tx_count of a canonical block whose body is indexed. A zero-width
  // segment can only be a compressed single-tx block (every real block has
  // a coinbase), so it counts as 1.
  func trieTxCount(self : State, height : Nat) : Nat {
    let w = segmentWidth(self, height);
    if (w == 0) 1 else w;
  };

  func bodyResult(self : State, b : StoredBlock, duplicate : Bool) : PushBodyOk {
    if (b.isCanonical and b.height < self.bodiesNextHeight) {
      let f = switch (Headers.get(self.headerTrie, b.height)) { case (?(_, v)) HeaderValue.firstTxIndexOf(v); case null 0 };
      return { height = b.height; tx_count = trieTxCount(self, b.height); first_tx_index = f; canonical_indexed = true; duplicate };
    };
    switch (forkBodyOf(self, b.hash)) {
      case (?body) ({ height = b.height; tx_count = body.txids.size(); first_tx_index = body.firstTxIndex; canonical_indexed = false; duplicate });
      case null ({ height = b.height; tx_count = 0; first_tx_index = 0; canonical_indexed = false; duplicate });
    };
  };

  // Index a block's body — allowed only when all ancestor bodies are known.
  // Canonical bodies go to the txid trie in chain order; fork bodies into the
  // ForkBlock record. Re-upload is a no-op.
  // Three-arg wrapper used by tests (and anywhere else that doesn't want
  // the measurement side-channel). Equivalent to `pushBodyWithObserver`
  // with `onMerkleInsns = null`.
  public func pushBody(
    self : State,
    blockHashInternal : Blob,
    txids : [Blob],
    coinbaseTx : Blob,
  ) : Result.Result<PushBodyOk, Text> = pushBodyWithObserver(self, blockHashInternal, txids, coinbaseTx, null);

  // `onMerkleInsns` is an optional observer that gets the Wasm instruction
  // delta across the Bitcoin.merkleRoot(txids) call (per-call cost, in isolation).
  // Called only on the real recompute path — a duplicate push, a bad coinbase
  // dSHA, or any pre-merkle error returns before the call and the observer
  // is not invoked. Lets main.mo bump a promtracker gauge without Chain.mo
  // having to know about promtracker.
  public func pushBodyWithObserver(
    self : State,
    blockHashInternal : Blob,
    txids : [Blob],
    coinbaseTx : Blob,
    onMerkleInsns : ?((Nat64) -> ()),
  ) : Result.Result<PushBodyOk, Text> {
    if (blockHashInternal.size() != 32) return #err("block hash must be 32 bytes");
    // Per-element size and non-empty checks are not needed here —
    // Bitcoin.merkleRoot walks every leaf through `Hasher.combineBlob32` or
    // `loadBlob32`, which trap if a leaf is not 32 bytes, and asserts
    // `txids.size() >= 1` before the walk. A malformed body therefore
    // bounces inside Bitcoin.merkleRoot with the hasher's
    // own trap message (less specific than our old `#err("txids[i] is X bytes
    // ...")` but same effect — the update rolls back, nothing lands).
    // Depth-of-tree binding (no inclusion proof needed). Every internal merkle
    // node is `dSHA256(32-byte || 32-byte) = dSHA256(exactly 64 bytes)`, so an
    // uploader passing `coinbase_tx` of any length other than 64 cannot have
    // their `dSHA256(coinbase_tx)` equal an internal node's value except by
    // SHA-256 preimage — infeasible. Rejecting the single length that would
    // let the attack through pins `txids[0]` to a real leaf-level tx, which
    // (combined with the merkle recompute below) forces the whole body to be
    // real leaves. Real Bitcoin coinbases are always well above this (minimum
    // ~90 bytes pre-BIP34, 150+ with the segwit commitment); this check is
    // only tight at the attack boundary.
    if (coinbaseTx.size() <= 64) {
      return #err("coinbase_tx must be > 64 bytes (depth-of-tree binding)");
    };
    let b = switch (byHashInternal(self, blockHashInternal)) {
      case (?b) b;
      case null return #err("unknown block header hash");
    };
    if (bodyKnown(self, b)) return #ok(bodyResult(self, b, true));
    let merkleRoot = HeaderValue.merkleOf(b.value);
    // Bind `coinbase_tx` to this body: its double-SHA must be the body's
    // first txid. Keeps an attacker from stapling a coinbase from another
    // block onto this body.
    let cbSha = Sha256.new(#sha256);
    cbSha.writeBlob(coinbaseTx);
    if (cbSha.sumDouble() != txids[0]) {
      return #err("coinbase_tx hash does not match first txid");
    };
    // Mutated bodies (CVE-2012-2459): Bitcoin.merkleRoot runs `Bitcoin.mutated` over
    // the complete txid list before building the tree and TRAPS on a flagged
    // list, e.g. `[cb, t1, t2, t2]` for the real `[cb, t1, t2]`, which has the
    // same root. The trap rolls back the whole call (in push_bodies: every
    // entry of the batch, not just this one).
    //
    // Only read Prim.performanceCounter when an observer is subscribed —
    // the counter traps in wasi test mode ("cannot get performance_counter
    // when running locally"), so the measurement path has to be gated.
    let got = switch (onMerkleInsns) {
      case null Bitcoin.merkleRoot(txids);
      case (?f) {
        let m0 = Prim.performanceCounter(0);
        let r = Bitcoin.merkleRoot(txids);
        f(Prim.performanceCounter(0) - m0);
        r;
      };
    };
    if (got != merkleRoot) return #err("merkle root mismatch");

    if (b.isCanonical) {
      if (b.height != self.bodiesNextHeight) {
        return #err(
          "ancestor bodies unknown: expected canonical body for height " #
          debug_show self.bodiesNextHeight # ", got " # debug_show b.height
        );
      };
      // A chunked upload of this block in progress is superseded by the
      // whole, verified body: drop its txids and index the body from F.
      discardBodyChunks(self);
      appendCanonicalBody(self, b.height, b.value, txids);
      // Gated canonical coinbase storage: only append + record the
      // end-offset when the backfill cursor has reached this height.
      // Otherwise the raw bytes are discarded — the dSHA + length checks
      // above still prove the uploader held a valid coinbase, which is
      // enough for the depth-of-tree binding. Once backfill catches up to
      // the tip, this condition becomes a tautology and every new block's
      // coinbase lands in the region.
      if (b.height == self.coinbaseBackfillCursor) {
        storeCanonicalCoinbase(self, b.height, coinbaseTx);
      };
      self.bodiesNextHeight += 1;
      #ok(bodyResult(self, b, false));
    } else {
      let parent = switch (parentOf(self, b)) {
        case (?p) p;
        case null return #err("fork block has no parent");
      };
      let f = switch (firstTxAfter(self, parent)) {
        case (?f) f;
        case null return #err("ancestor bodies unknown for this fork block");
      };
      let fb = switch (self.forks.get(b.hash)) {
        case (?x) x;
        case null return #err("fork block missing from store");
      };
      // Fork bodies always stash the coinbase on heap — cheap, and we
      // need it later for promotion. The canonical region is left
      // untouched.
      self.forks.update(b.hash, { fb with body = ?{ txids = txids; firstTxIndex = f; coinbase = ?coinbaseTx } });
      #ok(bodyResult(self, b, false));
    };
  };

  // Validate-only mirror of `pushBody`. Runs the CHEAP input checks a
  // real pushBody does and returns the same `#err` on those; defers the
  // merkle-root recomputation to the real update because that work alone
  // can exceed the 200M-instruction `canister_inspect_message` limit on
  // large blocks (a ~5000-tx block needs ~160M+ instructions just for
  // Bitcoin.merkleRoot). A body with a bad merkle still bounces inside the
  // real update — this just moves that specific denial from inspect to
  // update. Everything else (sizes, hash lookup, coinbase hash match,
  // canonical/fork ordering) stays at ingress.
  //
  // KEEP IN SYNC WITH `pushBody` ABOVE — same cheap checks, same order,
  // same error strings. The one check deliberately skipped here is
  // `Bitcoin.merkleRoot(txids) != merkleRoot`.
  public func validatePushBody(self : State, blockHashInternal : Blob, txids : [Blob], coinbaseTx : Blob) : Result.Result<(), Text> {
    if (blockHashInternal.size() != 32) return #err("block hash must be 32 bytes");
    // The per-element size check and non-empty check that `pushBody` used to
    // run are removed here too — see pushBody for the rationale (both would
    // trap downstream in Bitcoin.merkleRoot's hasher anyway, and this is the
    // 200M-budget hot path). The downstream `txids[0]` access on the dSHA
    // line below traps on an empty txids array, which inspect translates to
    // a false-return rejection — same effect as a `#err`.
    if (coinbaseTx.size() <= 64) {
      return #err("coinbase_tx must be > 64 bytes (depth-of-tree binding)");
    };
    let b = switch (byHashInternal(self, blockHashInternal)) {
      case (?b) b;
      case null return #err("unknown block header hash");
    };
    if (bodyKnown(self, b)) return #ok(());
    let cbSha = Sha256.new(#sha256);
    cbSha.writeBlob(coinbaseTx);
    if (cbSha.sumDouble() != txids[0]) {
      return #err("coinbase_tx hash does not match first txid");
    };
    // Mutated-body check (CVE-2012-2459), the one pushBody's Bitcoin.merkleRoot runs
    // up front and traps on. At most log2(n) Blob comparisons, no hashing, so
    // it is cheap enough for the inspect budget.
    if (Bitcoin.mutated(txids)) {
      return #err("mutated transaction list (CVE-2012-2459)");
    };
    // Bitcoin.merkleRoot(txids) check deliberately skipped — too heavy for the
    // 200M inspect budget on blocks with more than a few thousand txs.
    if (b.isCanonical) {
      if (b.height != self.bodiesNextHeight) {
        return #err(
          "ancestor bodies unknown: expected canonical body for height " #
          debug_show self.bodiesNextHeight # ", got " # debug_show b.height
        );
      };
    } else {
      let parent = switch (parentOf(self, b)) {
        case (?p) p;
        case null return #err("fork block has no parent");
      };
      switch (firstTxAfter(self, parent)) {
        case (?_) {};
        case null return #err("ancestor bodies unknown for this fork block");
      };
      switch (self.forks.get(b.hash)) {
        case (?_) {};
        case null return #err("fork block missing from store");
      };
    };
    #ok(());
  };

  // ---------------------------------------------------------------------
  // Chunked block bodies (push_body_chunk).
  //
  // A canonical body may also arrive in chunks, in order, each verified on
  // arrival against the header's Merkle root with the uploader's proof for
  // the leaves still to come: merkle's Chunks, one verifier kept across
  // blocks and reset for each (State.chunkVerifier), with the proofs of
  // merkle's MerkleTree.rightPeaks. The
  // first chunk carries the raw coinbase, which pins txids[0] to a real
  // transaction and with it the depth of the tree; later chunks carry none.
  // A chunk with an empty proof is the last one, and only then is the
  // block's transaction count known. The whole body as one chunk with an
  // empty proof is allowed.
  //
  // Accepted txids go into the txid trie right away; `txidTip` says where
  // the next chunk starts. Only the canonical block at the body tip
  // (bodiesNextHeight) can be uploaded this way; fork bodies use push_body.
  // ---------------------------------------------------------------------

  // Deepest tree the chunk verifier has room for: 2^20 transactions, far
  // above any Bitcoin block (about 17K transactions at most fit in 4M weight
  // units).
  let CHUNK_MAX_DEPTH : Nat = 20;

  // State.chunkVerifier: Bitcoin's rules (double SHA-256, an odd last node
  // paired with itself, equal siblings rejected) on a tree of
  // CHUNK_MAX_DEPTH + 2 hashers (22), taking proofs of at most
  // CHUNK_MAX_DEPTH peaks. It is created idle, without a root; every upload
  // resets it to its block's root.
  public func newChunkVerifier() : Chunks.Verifier = Bitcoin.verifier(CHUNK_MAX_DEPTH);

  public func txidTip(self : State) : TxidTip {
    {
      height = self.bodiesNextHeight;
      offset = switch (self.bodyChunks) {
        case (?_) self.chunkVerifier.count().toNat();
        case null 0;
      };
    };
  };

  // The checks shared by pushBodyChunk and its inspect mirror, up to (not
  // including) the Merkle verification: block, height, start and coinbase
  // binding. Returns the block and the upload in progress, if any (none
  // means this is a valid-looking first chunk). The offset check is what
  // lets concurrent uploaders lose a race cheaply: a chunk that does not
  // start at the txid tip is rejected before anything is hashed.
  func checkBodyChunk(self : State, blockHashInternal : Blob, start : ChunkStart, txids : [Blob]) : Result.Result<(StoredBlock, ?BodyChunks), Text> {
    if (blockHashInternal.size() != 32) return #err("block hash must be 32 bytes");
    if (txids.size() == 0) return #err("empty chunk");
    switch (start) {
      case (#offset 0) return #err("the chunk at offset 0 is the first one and carries the coinbase: use #coinbase_tx");
      case _ {};
    };
    let b = switch (byHashInternal(self, blockHashInternal)) {
      case (?b) b;
      case null return #err("unknown block header hash");
    };
    if (not b.isCanonical) {
      return #err("chunked upload is for canonical blocks only; use push_body for fork blocks");
    };
    if (b.height < self.bodiesNextHeight) {
      return #err("body already complete at height " # debug_show b.height);
    };
    if (b.height > self.bodiesNextHeight) {
      return #err(
        "ancestor bodies unknown: expected canonical body for height " #
        debug_show self.bodiesNextHeight # ", got " # debug_show b.height
      );
    };
    func mismatch(offset : Nat, tip : Nat) : Result.Result<(StoredBlock, ?BodyChunks), Text> = #err(
      "offset " # debug_show offset # " does not match the txid tip: height " #
      debug_show b.height # ", offset " # debug_show tip
    );
    switch (self.bodyChunks, start) {
      case (?p, #offset o) {
        let tip = self.chunkVerifier.count().toNat();
        if (o != tip) return mismatch(o, tip);
        // Invariant: an upload in progress is for the canonical block at
        // bodiesNextHeight, which is `b`.
        if (p.hash != b.hash) Runtime.trap("pushBodyChunk: upload in progress is for another block");
        #ok((b, ?p));
      };
      case (?_, #coinbase_tx _) mismatch(0, self.chunkVerifier.count().toNat());
      case (null, #offset o) mismatch(o, 0);
      case (null, #coinbase_tx cb) {
        // Depth-of-tree binding, as in pushBody: a coinbase longer than 64
        // bytes whose dSHA is txids[0] makes leaf 0 a real transaction,
        // which fixes the depth of the tree and the level of every leaf.
        if (cb.size() <= 64) return #err("coinbase_tx must be > 64 bytes (depth-of-tree binding)");
        let d = Sha256.new(#sha256);
        d.writeBlob(cb);
        if (d.sumDouble() != txids[0]) return #err("coinbase_tx hash does not match first txid");
        #ok((b, null));
      };
    };
  };

  // Accept the next chunk of the canonical body at the body tip: the txids
  // from the txid tip's offset on, named by `start` (the coinbase for the
  // first chunk, the offset for later ones). `proof` is
  // the proof for the leaves after the chunk (merkle's
  // MerkleTree.rightPeaks(Bitcoin.merkleTree(txids), m) for a chunk ending at
  // leaf m); empty for the last chunk. A chunk that
  // fails a check before the verification returns #err; one that does not
  // verify TRAPS (see verifyBodyChunk). Either way the upload stays as it was.
  // Wrapper without the measurement side-channel (tests and anywhere else);
  // `pushBodyChunkWithObserver` with `onVerifyInsns = null`.
  public func pushBodyChunk(
    self : State,
    blockHashInternal : Blob,
    start : ChunkStart,
    txids : [Blob],
    proof : [Blob],
  ) : Result.Result<BodyChunkOk, Text> = pushBodyChunkWithObserver(self, blockHashInternal, start, txids, proof, null);

  // `onVerifyInsns` is an optional observer that gets the Wasm instruction
  // delta across `Chunks.advance` (the chunk's Merkle work: hashing its leaves
  // and closing the tree with the proof; with an empty proof a full root
  // check, the counterpart of pushBody's `onMerkleInsns`). Not called on the
  // checks that return before it; for a chunk that does not verify it is
  // called, but the trap that follows rolls the gauge update back with the
  // rest, so in effect only verified chunks are measured.
  public func pushBodyChunkWithObserver(
    self : State,
    blockHashInternal : Blob,
    start : ChunkStart,
    txids : [Blob],
    proof : [Blob],
    onVerifyInsns : ?((Nat64) -> ()),
  ) : Result.Result<BodyChunkOk, Text> {
    let (b, p, isFirst) = switch (verifyBodyChunk(self, blockHashInternal, start, txids, proof, onVerifyInsns)) {
      case (#ok x) x;
      case (#err e) return #err(e);
    };
    // Verified: from here on only the writes.
    if (isFirst) {
      // Record F in the header value and start the upload.
      Headers.put(self.headerTrie, b.height, HeaderValue.withFirstTxIndex(b.value, p.firstTxIndex));
      self.bodyChunks := ?p;
    };
    // Index the chunk's txids right away, behind those already accepted.
    // The two BIP30 single-tx blocks stay compressed, as in
    // appendCanonicalBody; a cross-block duplicate txid traps there too.
    if (not isCompressedBodyHeight(b.height)) {
      let hv = encodeHeight(b.height);
      for (t in txids.values()) ignore self.txTrie.add(t, hv);
      if (self.txTrie.size() != p.firstTxIndex + self.chunkVerifier.count().toNat()) {
        Runtime.trap("pushBodyChunk: unexpected duplicate txid at height " # debug_show b.height);
      };
    };
    let complete = self.chunkVerifier.complete();
    if (complete) {
      // Same gated coinbase storage as pushBody.
      if (b.height == self.coinbaseBackfillCursor) {
        storeCanonicalCoinbase(self, b.height, p.coinbase);
      };
      self.bodiesNextHeight += 1;
      self.bodyChunks := null;
    };
    #ok({
      height = b.height;
      offset = self.chunkVerifier.count().toNat();
      complete;
      first_tx_index = p.firstTxIndex;
    });
  };

  // The verification of a chunk, the one code path for pushBodyChunk and its
  // inspect mirror: checkBodyChunk (the block, the start against the txid tip
  // and, for the first chunk, the coinbase: dSHA == txids[0], > 64 bytes),
  // then the chunk and its proof against the header's root with
  // Chunks.advance, its equal-sibling checks included (which also reject
  // a mutated block, CVE-2012-2459, where the duplicated tail meets its
  // original).
  //
  // It writes no stable structure and no field of State but one, the chunk
  // verifier: the first chunk resets it to the block's root, and a chunk
  // that verifies advances it. It returns the upload the chunk belongs to
  // (for the first chunk a new one, not yet stored) and whether the chunk is
  // its first.
  //
  // A chunk that does not verify TRAPS: the verifier keeps no backup of the
  // peaks, so it is left failed (Chunks.broken), and the trap rolls that
  // back with the rest of the call (in inspect: rejects the message). The
  // checks of checkBodyChunk, which come before the verifier is touched,
  // return #err as before.
  //
  // `onVerifyInsns` gets the instruction delta across Chunks.advance (see
  // pushBodyChunkWithObserver). The performance counter is read only with an
  // observer: it traps in wasi test mode.
  func verifyBodyChunk(
    self : State,
    blockHashInternal : Blob,
    start : ChunkStart,
    txids : [Blob],
    proof : [Blob],
    onVerifyInsns : ?((Nat64) -> ()),
  ) : Result.Result<(StoredBlock, BodyChunks, Bool), Text> {
    let (b, inProgress) = switch (checkBodyChunk(self, blockHashInternal, start, txids)) {
      case (#ok x) x;
      case (#err e) return #err(e);
    };
    let p : BodyChunks = switch (inProgress) {
      case (?p) p;
      case null {
        let cb = switch (start) {
          case (#coinbase_tx cb) cb;
          case (#offset _) Runtime.trap("pushBodyChunk: first chunk without coinbase");
        };
        // No upload is in progress, so nothing else uses the verifier.
        self.chunkVerifier.reset(HeaderValue.merkleOf(b.value));
        {
          hash = b.hash;
          height = b.height;
          firstTxIndex = self.txTrie.size();
          coinbase = cb;
        };
      };
    };
    let v = self.chunkVerifier;
    let isFirst = v.count() == 0;
    let verified = switch (onVerifyInsns) {
      case null v.advance(txids, proof);
      case (?f) {
        let v0 = Prim.performanceCounter(0);
        let ok = v.advance(txids, proof);
        f(Prim.performanceCounter(0) - v0);
        ok;
      };
    };
    if (not verified) {
      Runtime.trap("pushBodyChunk: chunk rejected: " # rejectionText(v.rejection()));
    };
    #ok((b, p, isFirst));
  };

  // Why the verifier rejected a chunk, for the trap message. (An empty chunk
  // never reaches it: checkBodyChunk refuses one first.)
  func rejectionText(r : ?Chunks.Reject) : Text = switch r {
    case (?#emptyChunk) "empty chunk";
    case (?#tooLongProof) "proof longer than the tree has levels (at most " # debug_show CHUNK_MAX_DEPTH # " peaks)";
    case (?#malformedLeaf) "a txid is not 32 bytes";
    case (?#malformedProof) "a proof entry is not 32 bytes";
    case (?#tooManyLeaves) "more txids than the verifier's 2^" # debug_show CHUNK_MAX_DEPTH # " leaves";
    case (?#equalSiblings) "two equal siblings would combine (a mutated block, CVE-2012-2459)";
    case (?#rootMismatch) "does not verify against the block's merkle root with this proof";
    case null "the verifier is not running";
  };

  // Inspect mirror of pushBodyChunk: verifyBodyChunk, the same verification
  // the call runs, without the writes that follow it there. One check of the
  // call is part of those writes and so is not mirrored: the trap on a txid
  // that is already indexed (a cross-block duplicate), which the trie only
  // reports when the txid is added.
  //
  // A chunk that verifies advances the upload's verifier (see
  // verifyBodyChunk). In inspect that is discarded with all its state
  // changes; called outside inspect (the tests), a passing check must not be
  // followed by pushBodyChunk on the same state.
  //
  // Cost: about 16.6K instructions per txid for the verification (measured
  // on mainnet with sha2 0.4, push_body_chunk_insns_verify; 25.5K with sha2
  // 0.3), plus about 1.3K for decoding the arguments: a 10000-txid chunk
  // (the uploader's limit) takes about 180M of inspect's 200M, and a chunk
  // of more than about 11000 txids runs out of the budget and is rejected at
  // ingress.
  public func validatePushBodyChunk(
    self : State,
    blockHashInternal : Blob,
    start : ChunkStart,
    txids : [Blob],
    proof : [Blob],
  ) : Result.Result<(), Text> {
    switch (verifyBodyChunk(self, blockHashInternal, start, txids, proof, null)) {
      case (#ok _) #ok(());
      case (#err e) #err(e);
    };
  };

  // --- Coinbase storage helpers ---------------------------------------
  //
  // `storeCanonicalCoinbase` appends to `coinbasesRegion`, writes the
  // new end-offset into the HeaderValue for height `h` (bytes 32..36),
  // and advances the backfill cursor. Caller must have verified the
  // coinbase bytes match the stored first txid (dSHA check).

  func storeCanonicalCoinbase(self : State, h : Nat, coinbase : Blob) {
    let newEnd = Coinbases.append(self.coinbasesRegion, self.coinbasesRegionSize, coinbase);
    self.coinbasesRegionSize := newEnd;
    // Patch HeaderValue[h] with the new end-offset (bytes 32..36).
    let v = switch (Headers.get(self.headerTrie, h)) {
      case (?(_, value)) value;
      case null Runtime.trap("storeCanonicalCoinbase: header missing for height " # debug_show h);
    };
    // Nat64 end offset fits in Nat32 for the realistic lifetime of this
    // canister (4 GB region cap ≫ even a thousand years of coinbases),
    // but trap defensively if it would overflow.
    if (newEnd > 0xffff_ffff) {
      Runtime.trap("storeCanonicalCoinbase: coinbasesRegion end-offset overflows Nat32 at height " # debug_show h);
    };
    Headers.put(self.headerTrie, h, HeaderValue.withCoinbaseEnd(v, newEnd.toNat32()));
    self.coinbaseBackfillCursor := h + 1;
  };

  // Byte range `[start, end)` of a canonical height's coinbase in the
  // region. Returns null if the coinbase isn't stored (end-offset is the
  // 0 sentinel), the exceptional case being height 0 whose end-offset is
  // never 0 after storage (any coinbase has non-zero length).
  func coinbaseRangeOf(self : State, h : Nat) : ?(Nat32, Nat32) {
    let v = switch (Headers.get(self.headerTrie, h)) {
      case (?(_, value)) value;
      case null return null;
    };
    let end = HeaderValue.coinbaseEndOf(v);
    if (end == 0) return null;
    let start : Nat32 = if (h == 0) 0 else {
      let vp = switch (Headers.get(self.headerTrie, h - 1)) {
        case (?(_, value)) value;
        case null return null;
      };
      HeaderValue.coinbaseEndOf(vp);
    };
    ?(start, end);
  };

  // Load the raw coinbase bytes of canonical block `h`, or null if not
  // stored.
  public func getCanonicalCoinbase(self : State, h : Nat) : ?Blob {
    switch (coinbaseRangeOf(self, h)) {
      case null null;
      case (?(start, end)) ?Coinbases.load(self.coinbasesRegion, start, end);
    };
  };

  // Load the raw coinbase bytes of a fork block (`?Blob`-null if the
  // block isn't a known fork, has no body, or its coinbase hasn't been
  // uploaded yet).
  public func getForkCoinbase(self : State, hashInternal : Blob) : ?Blob {
    switch (self.forks.get(hashInternal)) {
      case null null;
      case (?fb) switch (fb.body) {
        case null null;
        case (?body) body.coinbase;
      };
    };
  };

  // Extract the scriptSig (miner's bytes) from any block's coinbase —
  // canonical or fork, whichever route produces data. Returns null if
  // the coinbase isn't stored.
  public func getScriptSig(self : State, b : StoredBlock) : ?Blob {
    let coinbase = if (b.isCanonical) {
      getCanonicalCoinbase(self, b.height);
    } else {
      getForkCoinbase(self, b.hash);
    };
    switch (coinbase) {
      case null null;
      case (?cb) ?Coinbases.scriptSig(cb);
    };
  };

  public type CoinbaseBackfillStatus = {
    cursor : Nat;              // next canonical height to backfill
    canonical_tip : Nat;       // current tip height
    region_bytes : Nat64;      // write-tail of coinbasesRegion
    complete : Bool;           // cursor > canonical_tip
  };

  public func coinbaseBackfillStatus(self : State) : CoinbaseBackfillStatus = {
    cursor = self.coinbaseBackfillCursor;
    canonical_tip = tipHeight(self);
    region_bytes = self.coinbasesRegionSize;
    complete = self.coinbaseBackfillCursor > tipHeight(self);
  };

  // Backfill a contiguous batch of canonical coinbases starting at
  // `startHeight` (must equal `coinbaseBackfillCursor`). Each entry at
  // height `startHeight + i` is validated against the stored first txid
  // of the canonical block at that height and the > 64 byte depth pin,
  // then appended. Stops on the first mismatch — any accepted entries
  // before the failure stay in the region (region grows are permanent).
  //
  // Open to any caller: the hash check is self-authenticating, so a
  // garbage upload simply bounces at verification.
  public func pushCoinbasesBackfill(self : State, startHeight : Nat, coinbases : [Blob]) : Result.Result<{ accepted : Nat }, Text> {
    if (startHeight != self.coinbaseBackfillCursor) {
      return #err(
        "startHeight " # debug_show startHeight #
        " != coinbase_backfill_cursor " # debug_show self.coinbaseBackfillCursor
      );
    };
    var i = 0;
    let n = coinbases.size();
    while (i < n) {
      let h = startHeight + i;
      let cb = coinbases[i];
      if (cb.size() <= 64) {
        return if (i == 0) #err("coinbases[" # debug_show i # "] must be > 64 bytes") else #ok({ accepted = i });
      };
      // Compute dSHA(cb) and compare to the canonical first txid at height h.
      let cbSha = Sha256.new(#sha256);
      cbSha.writeBlob(cb);
      let cbTxid = cbSha.sumDouble();
      let want = firstTxidAt(self, h);
      switch (want) {
        case null {
          return if (i == 0) #err("no canonical block body at height " # debug_show h) else #ok({ accepted = i });
        };
        case (?w) {
          if (cbTxid != w) {
            return if (i == 0) #err("coinbases[" # debug_show i # "] does not match first txid at height " # debug_show h) else #ok({ accepted = i });
          };
        };
      };
      storeCanonicalCoinbase(self, h, cb);
      i += 1;
    };
    #ok({ accepted = n });
  };

  // Validate-only mirror of `pushCoinbasesBackfill`, limited to the FIRST
  // entry of the batch. The real function returns `#ok({accepted = i})`
  // after the first mismatch — i.e. it rejects the CALL only when `i == 0`
  // (nothing could be stored). So inspect only needs to check: would the
  // first entry be accepted? If so, the real call is non-denying; if not,
  // deny the call.
  //
  // KEEP IN SYNC WITH `pushCoinbasesBackfill` ABOVE — mirrors its
  // first-iteration checks, same errors.
  public func validatePushCoinbasesBackfillFirst(self : State, startHeight : Nat, coinbases : [Blob]) : Result.Result<(), Text> {
    if (startHeight != self.coinbaseBackfillCursor) {
      return #err(
        "startHeight " # debug_show startHeight #
        " != coinbase_backfill_cursor " # debug_show self.coinbaseBackfillCursor
      );
    };
    if (coinbases.size() == 0) return #ok(());
    let cb = coinbases[0];
    if (cb.size() <= 64) return #err("coinbases[0] must be > 64 bytes");
    let cbSha = Sha256.new(#sha256);
    cbSha.writeBlob(cb);
    let cbTxid = cbSha.sumDouble();
    switch (firstTxidAt(self, startHeight)) {
      case null #err("no canonical block body at height " # debug_show startHeight);
      case (?w) if (cbTxid != w) #err("coinbases[0] does not match first txid at height " # debug_show startHeight) else #ok(());
    };
  };

  // First txid at canonical height `h`, resolved from the body-side
  // state. For a 1-tx block (either the only tx or a BIP30 compressed
  // single-tx block), this is the header's merkle root. For a multi-tx
  // block, it's the txid at trie index F(h). Null if the body hasn't
  // been indexed yet.
  func firstTxidAt(self : State, h : Nat) : ?Blob {
    if (h >= self.bodiesNextHeight) return null;
    let v = switch (Headers.get(self.headerTrie, h)) {
      case (?(_, value)) value;
      case null return null;
    };
    // BIP30 compressed single-tx block: body width 0 means the only txid
    // IS the merkle root.
    if (segmentWidth(self, h) == 0) return ?HeaderValue.merkleOf(v);
    // Otherwise read the txid at the block's F(h).
    let f = HeaderValue.firstTxIndexOf(v);
    switch (self.txTrie.get(f)) {
      case (?(k, _)) ?k;
      case null null;
    };
  };

  // Backfill one fork block's coinbase. Verifies against the fork body's
  // first txid (the body must have been uploaded first) and the > 64
  // byte depth pin. Idempotent: a second call with matching bytes
  // succeeds; mismatched bytes fail.
  public func pushForkCoinbase(self : State, hashInternal : Blob, coinbase : Blob) : Result.Result<(), Text> {
    if (hashInternal.size() != 32) return #err("block hash must be 32 bytes");
    if (coinbase.size() <= 64) return #err("coinbase must be > 64 bytes (depth-of-tree binding)");
    let fb = switch (self.forks.get(hashInternal)) {
      case (?x) x;
      case null return #err("not a known fork block");
    };
    let body = switch (fb.body) {
      case (?b) b;
      case null return #err("fork body not yet uploaded");
    };
    let cbSha = Sha256.new(#sha256);
    cbSha.writeBlob(coinbase);
    if (cbSha.sumDouble() != body.txids[0]) {
      return #err("coinbase hash does not match the fork body's first txid");
    };
    self.forks.update(hashInternal, { fb with body = ?{ body with coinbase = ?coinbase } });
    #ok();
  };

  // Validate-only mirror of `pushForkCoinbase`.
  // KEEP IN SYNC WITH `pushForkCoinbase` ABOVE.
  public func validatePushForkCoinbase(self : State, hashInternal : Blob, coinbase : Blob) : Result.Result<(), Text> {
    if (hashInternal.size() != 32) return #err("block hash must be 32 bytes");
    if (coinbase.size() <= 64) return #err("coinbase must be > 64 bytes (depth-of-tree binding)");
    let fb = switch (self.forks.get(hashInternal)) {
      case (?x) x;
      case null return #err("not a known fork block");
    };
    let body = switch (fb.body) {
      case (?b) b;
      case null return #err("fork body not yet uploaded");
    };
    let cbSha = Sha256.new(#sha256);
    cbSha.writeBlob(coinbase);
    if (cbSha.sumDouble() != body.txids[0]) {
      return #err("coinbase hash does not match the fork body's first txid");
    };
    #ok();
  };

  // tx_count of any block by internal hash, or null if its body is not known.
  public func txCountOfHash(self : State, hash : Blob) : ?Nat {
    switch (byHashInternal(self, hash)) {
      case null null;
      case (?b) txCountOf(self, b);
    };
  };

  // F of the coinbase of any block by internal hash (canonical: from its
  // header record; fork: from its body), or null if its body is not known.
  // A block displaced by a reorg keeps its F in its demoted body.
  public func firstTxOfHash(self : State, hash : Blob) : ?Nat {
    switch (byHashInternal(self, hash)) {
      case null null;
      case (?b) if (b.isCanonical) {
        if (b.height < self.bodiesNextHeight) ?HeaderValue.firstTxIndexOf(b.value) else null;
      } else switch (forkBodyOf(self, b.hash)) {
        case (?body) ?body.firstTxIndex;
        case null null;
      };
    };
  };

  // tx_count of a stored block (canonical or fork), or null if its body is
  // not known. A canonical block counts only once its body is complete: the
  // block of a chunked upload in progress has none yet.
  public func txCountOf(self : State, b : StoredBlock) : ?Nat {
    if (b.isCanonical) txCountAt(self, b.height) else switch (forkBodyOf(self, b.hash)) {
      case (?body) ?body.txids.size();
      case null null;
    };
  };

  // tx_count of the canonical block at `height`, or null if not yet indexed.
  public func txCountAt(self : State, height : Nat) : ?Nat {
    if (height < self.bodiesNextHeight) ?trieTxCount(self, height) else null;
  };

  public func bodyAt(self : State, height : Nat) : ?BodyInfo {
    if (height >= self.bodiesNextHeight) return null;
    let f = switch (Headers.get(self.headerTrie, height)) { case (?(_, v)) HeaderValue.firstTxIndexOf(v); case null return null };
    ?{ height; tx_count = trieTxCount(self, height); first_tx_index = f; canonical_indexed = true };
  };

  // Does the fork body `body` contain `txid`?
  func bodyContains(body : [Blob], txid : Blob) : Bool {
    let n = body.size();
    var i = 0;
    while (i < n) { if (body[i] == txid) return true; i += 1 };
    false;
  };

  // Every known block containing `txid` (internal LE): the canonical height
  // (from the txid trie) plus all fork blocks whose stored body holds it.
  public func lookupTxid(self : State, txid : Blob) : { canonical : ?Nat; forks : [Blob] } {
    if (txid.size() != 32) return { canonical = null; forks = [] };
    let canonical = switch (self.txTrie.lookup(txid)) {
      case (?(v, _)) ?decodeHeight(v);
      case null null;
    };
    let fks = List.empty<Blob>();
    for ((hash, fb) in self.forks.entries()) {
      switch (fb.body) {
        case (?body) if (bodyContains(body.txids, txid)) fks.add(hash);
        case null {};
      };
    };
    { canonical; forks = fks.toArray() };
  };

  // The txid (internal LE) at global canonical serial `index`, with the
  // height of its block (the txid trie's value), or null. One read by
  // index.
  public func txidAtIndex(self : State, index : Nat) : ?(Blob, Nat) {
    switch (self.txTrie.get(index)) { case (?(k, v)) ?(k, decodeHeight(v)); case null null };
  };

  // The index F of `txid` (internal LE) in the txid trie, with its block's
  // height, or null. Includes the txids of a chunked upload in progress.
  // The UTXO set maps an input's previous txid to its outpoint's F with it.
  public func txIndexOf(self : State, txid : Blob) : ?(Nat, Nat) {
    if (txid.size() != 32) return null;
    switch (self.txTrie.lookup(txid)) { case (?(v, idx)) ?(idx, decodeHeight(v)); case null null };
  };

  // Position of `txid` within fork body `body`, or null.
  func bodyPositionOf(body : [Blob], txid : Blob) : ?Nat {
    let n = body.size();
    var i = 0;
    while (i < n) { if (body[i] == txid) return ?i; i += 1 };
    null;
  };

  // The canonical occurrence of `txid` (internal LE, 32 bytes) per the txid
  // trie, or null. Includes the txids of a chunked upload in progress.
  func canonicalLocation(self : State, txid : Blob) : ?TxCanonLoc {
    switch (self.txTrie.lookup(txid)) {
      case (?(v, idx)) {
        let height = decodeHeight(v);
        let f = switch (Headers.get(self.headerTrie, height)) { case (?(_, hv)) HeaderValue.firstTxIndexOf(hv); case null 0 };
        ?{ height; position = idx - f : Nat; index = idx };
      };
      case null null;
    };
  };

  // The canonical occurrence of `txid` (internal LE) in a block whose body is
  // completely indexed, or null. Unlike `txLocations`, it leaves out the
  // txids of a chunked upload in progress (their block lists no txids and
  // has no tx_count until its last chunk), and it does not scan the fork
  // bodies: a trie lookup and one header read.
  public func indexedTxLocation(self : State, txid : Blob) : ?TxCanonLoc {
    if (txid.size() != 32) return null;
    switch (canonicalLocation(self, txid)) {
      case (?l) if (l.height < self.bodiesNextHeight) ?l else null;
      case null null;
    };
  };

  // All locations of `txid` (internal LE): the canonical occurrence (with its
  // global serial index and in-block position) plus each fork block holding it.
  public func txLocations(self : State, txid : Blob) : { canonical : ?TxCanonLoc; forks : [TxForkLoc] } {
    if (txid.size() != 32) return { canonical = null; forks = [] };
    let canonical = canonicalLocation(self, txid);
    let fks = List.empty<TxForkLoc>();
    for ((hash, fb) in self.forks.entries()) {
      switch (fb.body) {
        case (?body) switch (bodyPositionOf(body.txids, txid)) {
          case (?pos) fks.add({ hash; height = fb.height; position = pos });
          case null {};
        };
        case null {};
      };
    };
    { canonical; forks = fks.toArray() };
  };

  // Txids of the block `hash` (canonical or fork) in block order, internal LE,
  // paginated. Empty if the block or its body isn't known.
  public func blockTxids(self : State, hash : Blob, offset : Nat, limit : Nat) : [Blob] {
    switch (byHashInternal(self, hash)) {
      case null [];
      case (?b) blockTxidsOf(self, b, offset, limit);
    };
  };

  // Txids of the stored block `b` in block order, internal LE, paginated.
  // Empty if its body isn't known (see `txCountOf`).
  public func blockTxidsOf(self : State, b : StoredBlock, offset : Nat, limit : Nat) : [Blob] {
    if (b.isCanonical and b.height < self.bodiesNextHeight) {
      // A zero-width segment is a compressed single-tx block (BIP30
      // pair member): its only txid is the header's merkle root.
      if (segmentWidth(self, b.height) == 0) {
        if (offset >= 1 or limit == 0) return [];
        return [HeaderValue.merkleOf(b.value)];
      };
      let f = HeaderValue.firstTxIndexOf(b.value);
      let n = trieTxCount(self, b.height);
      if (offset >= n) return [];
      let rem : Nat = n - offset;
      let take = if (limit < rem) limit else rem;
      Array.tabulate<Blob>(
        take,
        func(i) = switch (self.txTrie.get(f + offset + i)) {
          case (?(k, _)) k;
          case null Runtime.trap("blockTxids: missing txid");
        },
      );
    } else switch (forkBodyOf(self, b.hash)) {
      case (?body) {
        let n = body.txids.size();
        if (offset >= n) return [];
        let rem : Nat = n - offset;
        let take = if (limit < rem) limit else rem;
        Array.tabulate<Blob>(take, func(i) = body.txids[offset + i]);
      };
      case null [];
    };
  };

  // ---------------------------------------------------------------------
  // Metrics (promtracker pull Values).
  // ---------------------------------------------------------------------

  // Heap fork-store + reorg-history metrics, computed once per scrape.
  public func heapStatsValue(self : State) : MetricValue = {
    read = func() : [(Text, Text, Nat)] {
      let fs = forks(self);
      var longest : Nat = 0;
      var highestTip : Nat = 0;
      var highestTipCommon : Nat = 0;
      for (f in fs.values()) {
        if (f.length > longest) longest := f.length;
        if (f.tip_height > highestTip) {
          highestTip := f.tip_height;
          highestTipCommon := f.branch_height;
        };
      };
      var reorgLastCommon : Nat = 0;
      var reorgMaxDisplaced : Nat = 0;
      for (e in self.reorgLog.values()) {
        reorgLastCommon := e.common_height;
        if (e.displaced > reorgMaxDisplaced) reorgMaxDisplaced := e.displaced;
      };
      let nr = self.reorgLog.size();
      [
        ("chain_fork_tips", "", fs.size()),
        ("chain_fork_blocks", "", self.forks.size()),
        ("chain_fork_bodies", "", forkBodyCount(self)),
        ("chain_fork_longest", "", longest),
        ("chain_fork_highest_tip_height", "", highestTip),
        ("chain_fork_highest_tip_common_height", "", highestTipCommon),
        ("chain_reorg_count", "", nr),
        ("chain_reorg_last_common_height", "", reorgLastCommon),
        ("chain_reorg_max_displaced", "", reorgMaxDisplaced),
      ];
    };
  };

  // ---------------------------------------------------------------------
  // Test helpers.
  // ---------------------------------------------------------------------

  // Small txid-trie root for tests (the wasm test runtime can't allocate the
  // production ~1 GB root region).
  let TEST_TX_ROOT_ARIDITY : Nat = 256;

  // A fresh chain seeded with genesis, full 32-byte keys (synthetic non-PoW
  // headers store without tripping the trailing-zero truncation invariant).
  public func emptyForTest() : State {
    let s = newState(newHeaderTrie(Headers.HASH_SIZE), newTxTrie(TEST_TX_ROOT_ARIDITY));
    initGenesis(s, Sha256.new(#sha256), 0, Principal.fromText("aaaaa-aa"));
    s;
  };

  // A chain anchored at an arbitrary checkpoint header (hex). `keySize` selects
  // the trie key width — pass Headers.KEY_SIZE (28) to exercise the production
  // truncation path with real PoW headers.
  public func fromRootHex(rawHex : Text, keySize : Nat) : State {
    let s = newState(newHeaderTrie(keySize), newTxTrie(TEST_TX_ROOT_ARIDITY));
    initRoot(s, Sha256.new(#sha256), Header.hexToBlob(rawHex), 0, Principal.fromText("aaaaa-aa"));
    s;
  };

  // A chain rooted at a mainnet header at its real height (test only; step
  // 1c's harness): heights stay indexes of the header trie, so every height
  // below the root holds a placeholder. Build it in three steps:
  //   1. `fillPlaceholdersForTest` until the trie holds `height` entries
  //      (in several calls: about a million entries);
  //   2. optionally `seedTxidsForTest`: txids of blocks below the root (the
  //      UTXO subset's old transactions), at their real heights, in order;
  //      they take the indexes F before the root's first transaction;
  //   3. `initRootAtForTest`: the root header at index `height`, with the
  //      next F as its first index. Its body then goes in as push_body
  //      takes it, and the chain grows from there.
  // A placeholder is never canonical data: its key is 0xff 0xfe and the
  // height (big-endian), its value zero. Nothing reads one but a walk below
  // the root, which the tests don't make.
  public func emptyForTestAt(keySize : Nat) : State = newState(newHeaderTrie(keySize), newTxTrie(TEST_TX_ROOT_ARIDITY));

  // Adds placeholders, at most `limit`, up to `height` entries; returns the
  // number of entries.
  public func fillPlaceholdersForTest(self : State, height : Nat, limit : Nat) : Nat {
    if (self.initialized) Runtime.trap("fillPlaceholdersForTest: the root is in already");
    let value = Array.repeat<Nat8>(0, HeaderValue.SIZE).toBlob();
    var n = 0;
    while (Headers.size(self.headerTrie) < height and n < limit) {
      let h = Headers.size(self.headerTrie);
      let key = Array.tabulate<Nat8>(
        32,
        func(i) = switch i {
          case 0 0xff;
          case 1 0xfe;
          case 2 ((h / 0x100_0000) % 256).toNat8();
          case 3 ((h / 0x1_0000) % 256).toNat8();
          case 4 ((h / 0x100) % 256).toNat8();
          case 5 (h % 256).toNat8();
          case _ 0;
        },
      ).toBlob();
      ignore Headers.add(self.headerTrie, key, value);
      n += 1;
    };
    Headers.size(self.headerTrie);
  };

  // Appends txids below the root, each with its block's height; returns the
  // next index.
  public func seedTxidsForTest(self : State, txids : [(Blob, Nat)]) : Nat {
    if (self.initialized) Runtime.trap("seedTxidsForTest: the root is in already");
    for ((t, h) in txids.values()) {
      let before = self.txTrie.size();
      if (self.txTrie.add(t, encodeHeight(h)) != before) Runtime.trap("seedTxidsForTest: a txid twice");
    };
    self.txTrie.size();
  };

  // The root's body indexed as `txids`, which need not be its own (no
  // merkle check, no coinbase): for a real block on a real root whose
  // transactions a test neither has nor reads (step 1g's Esplora test).
  public func pushRootBodyForTest(self : State, txids : [Blob]) {
    let ?b = canonicalAt(self, self.bodiesNextHeight) else Runtime.trap("pushRootBodyForTest: no block at the next body height");
    if (self.bodiesNextHeight != self.coinbaseBackfillCursor) Runtime.trap("pushRootBodyForTest: not the root");
    appendCanonicalBody(self, b.height, b.value, txids);
    self.bodiesNextHeight += 1;
    self.coinbaseBackfillCursor += 1;
  };

  // The root header at its real height, after the placeholders.
  public func initRootAtForTest(self : State, sha : Sha256.Digest, raw : Blob, height : Nat, firstSeenSecs : Nat32, uploader : Principal) {
    if (self.initialized) Runtime.trap("initRootAtForTest: initialized already");
    if (Headers.size(self.headerTrie) != height) Runtime.trap("initRootAtForTest: fill the placeholders first");
    let parsed = switch (Header.parseHeader(raw)) {
      case (?p) p;
      case null Runtime.trap("root header invalid");
    };
    let hash = Header.headerHashBlob(sha, raw);
    let work = targetWorkFor(self, parsed.bits).1;
    let value = HeaderValue.encodeFromRaw(raw, self.txTrie.size(), height, work, firstSeenSecs);
    let idx = Headers.add(self.headerTrie, hash, value);
    assert idx == height;
    self.uploaders.record(hash, uploader);
    self.tipWork := work;
    self.recentTimes := [parsed.time];
    self.bodiesNextHeight := height;
    self.coinbaseBackfillCursor := height;
    self.initialized := true;
  };

};
