// Canonical coinbase byte store.
//
// Layout: one stable Region holding the raw coinbase bytes of every
// canonical block, in canonical height order, back-to-back with no
// framing. The end-offset of each block's coinbase lives inline in that
// block's HeaderValue (bytes 32..36 — see HeaderValue.mo). The length of
// block h's coinbase is therefore `coinbaseEnd(h) - coinbaseEnd(h - 1)`,
// with `coinbaseEnd(-1) := 0` by convention, so no length prefix is
// stored in the region itself.
//
// Properties:
//   * Deterministic — bytes in the region are a function of
//     (canonical height, coinbase bytes), independent of upload order.
//     Two canisters that ingested the same chain history (whatever the
//     interleaving of push_body / backfill / fork promotions) end up
//     with byte-identical region contents.
//   * Fork coinbases are NOT stored here. Fork bodies on the heap carry
//     their coinbase as `?Blob`. Promotion appends to the region;
//     demotion truncates the region tail and moves the demoted bytes
//     onto the heap-side fork body.
//   * Grow-only during normal operation, with the single exception of a
//     tail truncation on reorg (which just rewinds `size`; the region's
//     page allocation itself is never shrunk, since `Region.grow` is
//     one-way).
//
// Access: this module exposes helpers that take a `Store` (opaque type
// alias for `Region.Region`) and a `size : Nat64` passed by the caller
// (Chain's `coinbasesRegionSize` var). Keeping the size out of the Region
// frees us from having to probe `Region.size` (page count, not byte count)
// on every append. Keeping the Region type and constructor behind this
// module means callers (Chain, Migration) never touch `mo:core/Region`
// directly.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Region "mo:core/Region";
import Runtime "mo:core/Runtime";

module {

  // Opaque alias for the backing stable region. Chain/Migration refer to
  // this type (and `newStore()` below) so neither has to import
  // `mo:core/Region` directly.
  public type Store = Region.Region;

  public func newStore() : Store = Region.new();

  // One region page = 64 KiB.
  let PAGE : Nat64 = 65536;

  // Grow `region` by whole pages until it can hold at least `size` bytes.
  // Idempotent / cheap when the region is already large enough. Returns
  // nothing — the caller keeps its own `size` cursor; this just extends
  // the allocation.
  public func ensureCapacity(region : Store, size : Nat64) {
    let havePages = region.size();
    let needPages = (size +% (PAGE -% 1)) / PAGE;
    if (needPages > havePages) {
      let grow = needPages -% havePages;
      let got = region.grow(grow);
      if (got == 0xffff_ffff_ffff_ffff) {
        Runtime.trap("Coinbases: region grow failed (" # debug_show grow # " pages)");
      };
    };
  };

  // Append `coinbase` to the end of the region. Returns the new byte
  // size (= end-offset of the just-written entry). Caller updates its
  // size cursor from the return value.
  //
  // Grows the region as needed. No framing bytes written — the caller is
  // responsible for recording the end-offset in the per-height index
  // (HeaderValue.withCoinbaseEnd).
  public func append(region : Store, oldSize : Nat64, coinbase : Blob) : Nat64 {
    let n = coinbase.size().toNat64();
    let newSize = oldSize +% n;
    ensureCapacity(region, newSize);
    region.storeBlob(oldSize, coinbase);
    newSize;
  };

  // Read the coinbase at byte range `[start, end)` from the region. The
  // caller derives `start` from the previous block's `coinbaseEnd` (or
  // `0` for height 0) and `end` from the current block's `coinbaseEnd`.
  // Traps on an inconsistent range (end < start, or end past the region
  // size) — these would indicate corrupted index state.
  public func load(region : Store, start : Nat32, end : Nat32) : Blob {
    if (end < start) Runtime.trap("Coinbases: load with end < start");
    let len = (end -% start) : Nat32;
    region.loadBlob(start.toNat64(), len.toNat());
  };

  // ---------------------------------------------------------------------
  // Coinbase scriptSig extraction.
  // ---------------------------------------------------------------------
  //
  // Pulls the miner-controlled bytes out of a raw (witness-stripped)
  // coinbase. The caller has already verified the bytes form a valid
  // coinbase via dSHA at ingest, so the parse never fails on a byte that
  // slipped through — it only traps on fundamentally malformed input,
  // which indicates a bug in whoever stored the bytes.
  //
  // Layout at the input script (witness-stripped Bitcoin tx):
  //
  //   off | bytes
  //  -----+-------------------------------
  //     0 |     4   version (little-endian)
  //     4 |     1   input count varint (always 0x01 for a coinbase)
  //     5 |    32   prev txid (all zeros for a coinbase)
  //    37 |     4   prev vout (0xffffffff — the coinbase sentinel)
  //    41 |   1-3   script_len varint (BIP34 caps at 100 bytes, so always 1)
  //    42 |  2-100  scriptSig (the "coinbase field" — miner's bytes)
  //       |     4   sequence (not read)
  //       |   …     outputs / locktime (not read)

  // Read a 1-byte Bitcoin varint at `off`. BIP34 constrains coinbase
  // scriptSig to <=100 bytes, so this never needs the 2/4/8-byte encodings
  // — a single byte < 0xfd always suffices. For safety we still accept the
  // 0xfd (3-byte) form, which covers up to 65535 bytes.
  func readScriptLenVarint(cb : Blob, off : Nat) : (len : Nat, size : Nat) {
    let b0 = cb[off];
    if (b0 < 0xfd) return (b0.toNat(), 1);
    if (b0 == 0xfd) {
      let lo = cb[off + 1].toNat16();
      let hi = cb[off + 2].toNat16();
      return (((hi << 8) | lo).toNat(), 3);
    };
    Runtime.trap("Coinbases: scriptSig length varint too large (" # debug_show b0 # ")");
  };

  // Extract the coinbase scriptSig from raw bytes. Returns a sub-Blob
  // viewing bytes [42 + varint_size, 42 + varint_size + script_len) of
  // the input.
  //
  // Traps on obviously-malformed input (coinbase shorter than the fixed
  // 42-byte prefix, or script_len that overruns the buffer). The dSHA
  // check at ingest means these never happen for bytes we accepted; this
  // defensiveness is for callers that may pass heap-side fork-body
  // coinbases without re-verifying.
  public func scriptSig(cb : Blob) : Blob {
    if (cb.size() < 42) Runtime.trap("Coinbases: coinbase shorter than 42-byte header prefix");
    let (len, varintSize) = readScriptLenVarint(cb, 41);
    let start = 41 + varintSize;
    if (start + len > cb.size()) Runtime.trap("Coinbases: scriptSig length overruns coinbase bytes");
    // Copy out the scriptSig bytes into a fresh Blob so the caller doesn't
    // retain a reference to the full coinbase.
    let out = Array.tabulate<Nat8>(len, func(i) = cb[start + i]);
    out.toBlob();
  };

  // ---------------------------------------------------------------------
  // Witness commitment.
  // ---------------------------------------------------------------------
  //
  // Whether a raw witness-stripped coinbase has a BIP141 witness
  // commitment output: a scriptPubKey of at least 38 bytes that starts
  // `6a 24 aa 21 a9 ed` (OP_RETURN, push 36, the commitment header). In a
  // block whose coinbase has one (with segwit active), consensus requires
  // the coinbase input's witness to be exactly one 32-byte item, the
  // witness reserved value, which isn't stored: the full serialization of
  // such a coinbase is then not known. Without one, no transaction of the
  // block may carry witness data, so the stripped bytes are the full
  // serialization. Before segwit activation no transaction may carry
  // witness data at all, and an output of that shape means nothing (13 245
  // mainnet coinbases between 434 499 and 481 823 have one).
  //
  // Null if `cb` doesn't parse as a transaction with one input that ends
  // exactly at the end of the bytes. Never traps.

  // First mainnet block with segwit (BIP141) active.
  public let SEGWIT_HEIGHT : Nat = 481_824;

  // Whether the stored (witness-stripped) canonical coinbase `cb` at
  // `height` is the coinbase's full serialization: below segwit activation
  // always; from activation on, when it has no witness commitment output.
  public func isFullSerialization(height : Nat, cb : Blob) : Bool {
    height < SEGWIT_HEIGHT or witnessCommitted(cb) == ?false;
  };

  // The witness reserved value of mainnet's committed coinbases, for the
  // blocks that have no per-block record: those at or below the start
  // height H0 (docs/utxo-set-spec.md, "Coinbases at or below the start
  // height"). Without the block's W the canister can't check it; anyone
  // with a node can (scripts/scan-reserved.py).
  //
  // Every committed coinbase from segwit activation up to
  // RESERVED_SCANNED_TO was read from a Bitcoin Core node: up to 977,357 on
  // 2026-11-24, then up to 979,126 on 2026-12-07, when the tip was 979,132,
  // and up to 979,139 the same day (tip 979,150): the deployed canister's
  // H0, the raw uploads' start height (main.mo pins H0 once; a fresh install
  // gets 481,824). Esplora's rawTx takes a block's reserved value from its
  // per-block record and falls back on knownReserved, at any height up to
  // RESERVED_SCANNED_TO. Records exist only above H0 (once the raw upload
  // has stored the block), so RESERVED_SCANNED_TO must be at least H0:
  // committed coinbases between the two would answer 404.
  // All have a zero reserved value except the 36 at P2POOL_HEIGHTS, whose
  // value is `[P2Pool]` four times in ASCII.
  //
  // The scan read the blocks of one chain, the one through
  // RESERVED_SCANNED_HASH at RESERVED_SCANNED_TO. The values hold only while
  // that block is canonical: then every canonical block below it is the
  // scanned one. After a reorg that replaces it they are unknown.
  public let RESERVED_SCANNED_TO : Nat = 979_139;

  // Block 979,139, 00000000000000000001287d9489d031ab9127b2430a421a98efac37aaf7e620,
  // in internal byte order.
  public let RESERVED_SCANNED_HASH : Blob = "\20\e6\f7\aa\37\ac\ef\98\1a\42\0a\43\b2\27\91\ab\31\d0\89\94\7d\28\01\00\00\00\00\00\00\00\00\00";

  public let P2POOL_RESERVED : Blob = "[P2Pool][P2Pool][P2Pool][P2Pool]";

  // Ascending.
  public let P2POOL_HEIGHTS : [Nat] = [
    483_802, 485_919, 495_092, 499_956, 501_946, 508_566, 514_382, 514_940, 515_828,
    516_592, 519_817, 522_202, 523_089, 523_859, 524_623, 525_343, 525_396, 531_616,
    532_221, 532_888, 535_946, 541_168, 549_400, 551_795, 558_473, 558_545, 560_340,
    561_255, 562_667, 615_433, 732_085, 767_471, 785_117, 824_116, 886_688, 955_609,
  ];

  // The reserved value of the committed coinbase at `height`, from the
  // scan above. `scanTip` is the hash (internal byte order) of the
  // canonical block at RESERVED_SCANNED_TO, if the chain has one. Null below
  // activation, above RESERVED_SCANNED_TO, and unless `scanTip` is the
  // scanned block.
  public func knownReserved(height : Nat, scanTip : ?Blob) : ?Blob {
    if (height < SEGWIT_HEIGHT or height > RESERVED_SCANNED_TO) return null;
    if (scanTip != ?RESERVED_SCANNED_HASH) return null;
    for (h in P2POOL_HEIGHTS.values()) if (h == height) return ?P2POOL_RESERVED;
    ?Array.repeat<Nat8>(0, 32).toBlob();
  };

  // A CompactSize at `off`: (value, bytes taken), or null past the end.
  func compactSize(cb : Blob, off : Nat) : ?(Nat, Nat) {
    if (off >= cb.size()) return null;
    let b0 = cb[off];
    let k : Nat = if (b0 < 0xfd) return ?(b0.toNat(), 1) else if (b0 == 0xfd) 2 else if (b0 == 0xfe) 4 else 8;
    if (off + 1 + k > cb.size()) return null;
    var v = 0;
    var i = k;
    while (i > 0) { i -= 1; v := v * 256 + cb[off + 1 + i].toNat() };
    ?(v, 1 + k);
  };

  // Scans a raw witness-stripped coinbase for the BIP141 witness commitment
  // output, `6a 24 aa 21 a9 ed` and at least 32 bytes more. Null if `cb`
  // doesn't parse as one input and its outputs, with the locktime and
  // nothing after it; `?null` if no output has that shape; otherwise the
  // offset of the 32 commitment bytes in the last output of that shape
  // (Core's GetWitnessCommitmentIndex: the highest index wins). Never traps.
  func commitmentOffset(cb : Blob) : ??Nat {
    let n = cb.size();
    // version (4), one input: prevout (36), scriptSig, sequence (4)
    let ?(inputs, s1) = compactSize(cb, 4) else return null;
    if (inputs != 1) return null;
    let ?(sigLen, s2) = compactSize(cb, 4 + s1 + 36) else return null;
    var off = 4 + s1 + 36 + s2 + sigLen + 4;
    let ?(outputs, s3) = compactSize(cb, off) else return null;
    off += s3;
    var at : ?Nat = null;
    var o = 0;
    while (o < outputs) {
      off += 8; // value
      let ?(scriptLen, s) = compactSize(cb, off) else return null;
      off += s;
      if (off + scriptLen > n) return null;
      if (
        scriptLen >= 38 and cb[off] == 0x6a and cb[off + 1] == 0x24 and cb[off + 2] == 0xaa and cb[off + 3] == 0x21 and cb[off + 4] == 0xa9 and cb[off + 5] == 0xed
      ) at := ?(off + 6);
      off += scriptLen;
      o += 1;
    };
    if (off + 4 != n) return null; // locktime, and nothing after it
    ?at;
  };

  // Whether a raw witness-stripped coinbase has a witness commitment
  // output; null if it doesn't parse (see `commitmentOffset`).
  public func witnessCommitted(cb : Blob) : ?Bool {
    switch (commitmentOffset(cb)) {
      case (?at) ?(at != null);
      case null null;
    };
  };

  // The BIP141 witness commitment of a raw witness-stripped coinbase: the
  // 32 bytes after `6a 24 aa 21 a9 ed` in the last output of that shape.
  // Null if no output has that shape, or if `cb` doesn't parse (see
  // `commitmentOffset`). Meaningful only from segwit activation on. Never
  // traps.
  public func witnessCommitment(cb : Blob) : ?Blob {
    switch (commitmentOffset(cb)) {
      case (??p) ?Array.tabulate<Nat8>(32, func(i) = cb[p + i]).toBlob();
      case _ null;
    };
  };

};
