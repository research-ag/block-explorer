// @testmode wasi
// Tests for RawBlocks (step 1b of docs/utxo-set-spec.md): the wtxid upload
// and the raw upload, with transactions over 1 MiB in pieces, the
// per-block records, the raw buffer and its routes, the hostile cases,
// inspect/update parity, and reorgs.
//
// The chains are synthetic (Chain.pushUnchecked, no proof of work) but the
// transactions are real-format: a segwit coinbase with a witness
// commitment, legacy and segwit transactions, all parsed by
// mo:bitcoin-primitives/Tx. The start height is 0, so records begin at
// block 1.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";

import Header "mo:bitcoin-primitives/Header";
import Tx "mo:bitcoin-primitives/Tx";
import Chain "../src/block_explorer/Chain";
import Esplora "../src/block_explorer/Esplora";
import HeaderValue "../src/block_explorer/HeaderValue";
import RawBlocks "../src/block_explorer/RawBlocks";

// --- Bytes -----------------------------------------------------------------

let SHA = Sha256.new(#sha256);
let NOW : Int = 9_999_999_999;
let UPLOADER = Principal.fromText("aaaaa-aa");
let EASY_BITS : Nat32 = 0x1d00ffff;
let ZERO32 : Blob = Array.repeat<Nat8>(0, 32).toBlob();
let P = RawBlocks.PIECE;

func join(parts : [Blob]) : Blob {
  var n = 0;
  for (p in parts.values()) n += p.size();
  let out = VarArray.repeat<Nat8>(0, n);
  var j = 0;
  for (p in parts.values()) for (byte in p.values()) { out[j] := byte; j += 1 };
  out.toBlob();
};

func slice(b : Blob, from : Nat, len : Nat) : Blob = Array.tabulate<Nat8>(len, func(i) = b[from + i]).toBlob();

func le(n : Nat, k : Nat) : Blob = Array.tabulate<Nat8>(k, func(i) = ((n / (256 ** i)) % 256).toNat8()).toBlob();

func cs(n : Nat) : Blob = Tx.compactSizeBytes(n);

// `n` bytes from `seed`, never all zero.
func fill(n : Nat, seed : Nat) : Blob = Array.tabulate<Nat8>(n, func(i) = ((seed * 31 + i * 7 + 1) % 251 + 1).toNat8()).toBlob();

func dSha(b : Blob) : Blob {
  let d = Sha256.new(#sha256);
  d.writeBlob(b);
  d.sumDouble();
};

func be(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));

func cat<T>(a : [T], b : [T]) : [T] = Array.tabulate<T>(a.size() + b.size(), func(i) = if (i < a.size()) a[i] else b[i - a.size()]);

func sub<T>(a : [T], from : Nat, to : Nat) : [T] = Array.tabulate<T>(to - from : Nat, func(i) = a[from + i]);

// --- Transactions ------------------------------------------------------------

// A transaction's full serialization and its serialization without witness.
type T = { full : Blob; stripped : Blob };

// One input, one P2WPKH output, no witness.
func legacy(seed : Nat) : T {
  let b = join([le(1, 4), cs(1), fill(32, seed), le(seed % 4, 4), cs(2), fill(2, seed + 1), le(0xffff_fffe, 4), cs(1), le(1000 + seed, 8), cs(22), "\00\14", fill(20, seed + 2), le(0, 4)]);
  { full = b; stripped = b };
};

// One input, two outputs, a witness of two items, the first `witnessLen`
// bytes long.
func segwit(seed : Nat, witnessLen : Nat) : T {
  let inputs = join([cs(1), fill(32, seed), le(1, 4), cs(0), le(0xffff_fffd, 4)]);
  let outputs = join([cs(2), le(5000, 8), cs(22), "\00\14", fill(20, seed + 3), le(7000, 8), cs(34), "\00\20", fill(32, seed + 4)]);
  let witness = join([cs(2), cs(witnessLen), fill(witnessLen, seed + 5), cs(33), fill(33, seed + 6)]);
  let lock = le(seed, 4);
  { full = join([le(2, 4), "\00\01", inputs, outputs, witness, lock]); stripped = join([le(2, 4), inputs, outputs, lock]) };
};

// A coinbase: one payout output, and a witness commitment output with the
// reserved value as its witness if `commit` is given. `witness` overrides
// the witness bytes (for hostile encodings).
func coinbase(seed : Nat, commit : ?(Blob, Blob), witness : ?Blob) : T {
  let input = join([cs(1), ZERO32, le(0xffff_ffff, 4), cs(4), "\03", fill(3, seed), le(0xffff_ffff, 4)]);
  let payout = join([le(625_000_000, 8), cs(22), "\00\14", fill(20, seed + 9)]);
  switch (commit) {
    case null {
      let b = join([le(1, 4), input, cs(1), payout, le(0, 4)]);
      { full = b; stripped = b };
    };
    case (?(commitment, reserved)) {
      let outputs = join([cs(2), payout, le(0, 8), cs(38), "\6a\24\aa\21\a9\ed", commitment]);
      let w = switch (witness) { case (?w) w; case null join(["\01\20", reserved]) };
      { full = join([le(1, 4), "\00\01", input, outputs, w, le(0, 4)]); stripped = join([le(1, 4), input, outputs, le(0, 4)]) };
    };
  };
};

// --- Blocks --------------------------------------------------------------------

type Blk = {
  header : Blob;
  hash : Blob;
  txs : [Blob];
  stripped : [Blob];
  txids : [Blob]; // as the txid upload stored them
  wtxids : [Blob]; // the coinbase's zero
  w : Blob;
  reserved : Blob;
  committed : Bool;
};

func writeInto(buf : [var Nat8], at : Nat, b : Blob) {
  for (i in b.keys()) buf[at + i] := b[i];
};

func mkHeader(prev : Blob, nonce : Nat, merkle : Blob) : Blob {
  let buf = VarArray.repeat<Nat8>(0, 80);
  writeInto(buf, 0, le(1, 4));
  writeInto(buf, 4, prev);
  writeInto(buf, 36, merkle);
  writeInto(buf, 68, le(1_700_000_000 + nonce, 4));
  writeInto(buf, 72, le(EASY_BITS.toNat(), 4));
  writeInto(buf, 76, le(nonce, 4));
  buf.toBlob();
};

// A block on `prev` with a coinbase from `nonce` and `others` after it.
// `badTxid`: the txid stored at that position is wrong (an invalid block).
func mkBlockWith(prev : Blob, nonce : Nat, others : [T], committed : Bool, badTxid : ?Nat) : Blk {
  let reserved = if (committed) fill(32, nonce + 100) else ZERO32;
  let wtxids = cat([ZERO32], others.map<T, Blob>(func(t) = dSha(t.full)));
  let w = if (committed) Bitcoin.merkleRoot(wtxids) else ZERO32;
  let cb = if (committed) coinbase(nonce, ?(dSha(join([w, reserved])), reserved), null) else coinbase(nonce, null, null);
  let txs = cat([cb.full], others.map<T, Blob>(func(t) = t.full));
  let stripped = cat([cb.stripped], others.map<T, Blob>(func(t) = t.stripped));
  let txids = Array.tabulate<Blob>(stripped.size(), func(i) = if (?i == badTxid) fill(32, 999) else dSha(stripped[i]));
  let header = mkHeader(prev, nonce, Bitcoin.merkleRoot(txids));
  { header; hash = Header.headerHashBlob(SHA, header); txs; stripped; txids; wtxids; w; reserved; committed };
};

func mkBlock(prev : Blob, nonce : Nat, others : [T]) : Blk = mkBlockWith(prev, nonce, others, true, null);

func serialized(b : Blk) : Blob = join(cat([b.header, cs(b.txs.size())], b.txs));

// --- Chains ------------------------------------------------------------------

let GENESIS_COINBASE : Blob = Header.hexToBlob("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000");

func newChain() : (Chain.State, Blob) {
  let c = Chain.emptyForTest();
  let g = switch (c.canonicalAt(0)) { case (?g) g; case null Runtime.trap("no genesis") };
  switch (c.pushBody(g.hash, [HeaderValue.merkleOf(g.value)], GENESIS_COINBASE)) {
    case (#ok _) {};
    case (#err e) Runtime.trap(e);
  };
  (c, g.hash);
};

func addHeader(c : Chain.State, b : Blk) {
  switch (c.pushUnchecked(SHA, b.header, NOW, UPLOADER)) { case (#ok _) {}; case (#err e) Runtime.trap(e) };
};

func addBody(c : Chain.State, b : Blk) {
  switch (c.pushBody(b.hash, b.txids, b.stripped[0])) { case (#ok _) {}; case (#err e) Runtime.trap(e) };
};

func add(c : Chain.State, b : Blk) { addHeader(c, b); addBody(c, b) };

// --- Uploads -------------------------------------------------------------------

func get<A>(r : Result.Result<A, Text>) : A = switch r {
  case (#ok a) a;
  case (#err e) Runtime.trap("expected #ok, got #err: " # e);
};

func isErr<A>(r : Result.Result<A, Text>) : Bool = switch r { case (#err _) true; case (#ok _) false };

func errText<A>(r : Result.Result<A, Text>) : Text = switch r {
  case (#err e) e;
  case (#ok _) Runtime.trap("expected #err");
};

func wtxidStart(b : Blk, off : Nat) : RawBlocks.WtxidStart = if (off == 0) #first { w = b.w; reserved = b.reserved } else #offset off;

func wtxidProof(b : Blk, end : Nat) : [Blob] = if (end == b.wtxids.size()) [] else Bitcoin.merkleTree(b.wtxids).rightPeaks(end);

func pushWtxidsChunk(raw : RawBlocks.State, c : Chain.State, b : Blk, off : Nat, end : Nat) : Result.Result<RawBlocks.WtxidOk, Text> = raw.pushWtxids(c, SHA, b.hash, wtxidStart(b, off), sub(b.wtxids, off, end), wtxidProof(b, end), true);

func uploadWtxids(raw : RawBlocks.State, c : Chain.State, b : Blk, chunk : Nat) {
  let n = b.wtxids.size();
  var off = 0;
  while (off < n) {
    let end = Nat.min(off + chunk, n);
    let ok = get(pushWtxidsChunk(raw, c, b, off, end));
    assert ok.offset == end and ok.complete == (end == n);
    off := end;
  };
};

// A raw chunk as inspect and then the update see it. Parity: inspect
// accepts what the update accepts, and rejects what it rejects, except for
// the second checks, which only the update makes.
func pushBoth(raw : RawBlocks.State, c : Chain.State, hash : Blob, pos : Nat, entries : [RawBlocks.Entry]) : Result.Result<RawBlocks.RawOk, Text> {
  let i = raw.pushRaw(c, SHA, hash, pos, entries, false);
  let u = raw.pushRaw(c, SHA, hash, pos, entries, true);
  switch (i, u) {
    case (#ok a, #ok b) assert a == b;
    case (#err a, #err b) assert a == b;
    case (#ok _, #err e) assert e.contains(#text "failed a check");
    case (#err e, #ok _) Runtime.trap("inspect rejects what the update accepts: " # e);
  };
  u;
};

// Rejected by inspect and the update alike, with nothing changed.
func rejectBoth(raw : RawBlocks.State, c : Chain.State, hash : Blob, pos : Nat, entries : [RawBlocks.Entry]) : Text {
  let before = raw.status(c);
  let r = pushBoth(raw, c, hash, pos, entries);
  assert isErr(r);
  assert raw.status(c) == before;
  errText(r);
};

func uploadRaw(raw : RawBlocks.State, c : Chain.State, b : Blk, perChunk : Nat) {
  let n = b.txs.size();
  var pos = 0;
  while (pos < n) {
    let end = Nat.min(pos + perChunk, n);
    let ok = get(pushBoth(raw, c, b.hash, pos, sub(b.txs, pos, end).map<Blob, RawBlocks.Entry>(func(t) = #whole t)));
    assert ok.pos == end and ok.complete == (end == n) and ok.piece == null;
    pos := end;
  };
};

func upload(raw : RawBlocks.State, c : Chain.State, b : Blk) {
  if (b.committed) uploadWtxids(raw, c, b, 3);
  uploadRaw(raw, c, b, 2);
};

func expectRaw(raw : RawBlocks.State, c : Chain.State, hash : Blob, pos : Nat, piece : ?Nat) {
  switch (raw.expected(c).raw) {
    case (#raw r) assert r.hash == hash and r.pos == pos and r.piece == piece;
    case (other) Runtime.trap("the raw upload expects " # debug_show other);
  };
};

func expectWtxids(raw : RawBlocks.State, c : Chain.State, hash : Blob, offset : Nat) {
  switch (raw.expected(c).wtxids) {
    case (#wtxids w) assert w.hash == hash and w.offset == offset;
    case (other) Runtime.trap("the wtxid upload expects " # debug_show other);
  };
};

func newest(raw : RawBlocks.State, c : Chain.State) : ?(Blob, Nat) = switch (raw.status(c).newest) {
  case (?n) ?(n.hash, n.height);
  case null null;
};

// What the record of block `b` must hold, given the totals before it.
func checkRecord(raw : RawBlocks.State, height : Nat, b : Blk, outputsBefore : Nat, inputsBefore : Nat) : RawBlocks.Record {
  let r = switch (raw.recordAt(height)) { case (?r) r; case null Runtime.trap("no record at " # height.toText()) };
  let headerLen = 80 + cs(b.txs.size()).size();
  var size = headerLen;
  var stripped = headerLen;
  var inputs = 0;
  var outputs = 0;
  for (i in b.txs.keys()) {
    size += b.txs[i].size();
    stripped += b.stripped[i].size();
    let t = switch (Tx.parse(b.txs[i])) { case (#ok t) t; case (#err e) Runtime.trap(e) };
    if (i > 0) inputs += t.inputs.size();
    outputs += t.outputs.size();
  };
  assert r.size == size;
  assert r.strippedSize == stripped;
  assert r.weight == 3 * stripped + size;
  assert r.fees == 0;
  assert r.w == b.w and r.reserved == b.reserved;
  assert r.inputsTotal == inputsBefore + inputs;
  assert r.outputsTotal == outputsBefore + outputs;
  r;
};

func http(c : Chain.State, raw : RawBlocks.State, url : Text) : Esplora.Response = Esplora.handle(c, raw, null, SHA, func() = "", { method = "GET"; url; headers = []; body = "" });

func httpText(c : Chain.State, raw : RawBlocks.State, url : Text) : Text {
  let r = http(c, raw, url);
  assert r.status_code == 200;
  switch (r.body.decodeUtf8()) { case (?t) t; case null Runtime.trap("not UTF-8") };
};

// The midstate after the first `n` bytes of `b`.
func midstate(b : Blob, n : Nat) : Blob {
  let d = Sha256.new(#sha256);
  d.writeAccessor(func(i) = b[i], 0, n);
  RawBlocks.midstateOf(d);
};

// Transaction `pos` of `b`, over P bytes, in pieces: its tail after the
// whole transactions `before`, its middle pieces, then its head alone.
func pushSplit(raw : RawBlocks.State, c : Chain.State, b : Blk, pos : Nat, before : [RawBlocks.Entry]) {
  let tx = b.txs[pos];
  let L = tx.size();
  let n = (L + P - 1 : Nat) / P;
  let tailStart = (n - 1 : Nat) * P;
  let tail : RawBlocks.Entry = #tail { bytes = slice(tx, tailStart, L - tailStart : Nat); midstate = midstate(tx, tailStart); length = L };
  ignore get(pushBoth(raw, c, b.hash, pos - before.size() : Nat, cat(before, [tail])));
  var k = n - 2 : Nat;
  while (k > 0) {
    ignore get(pushBoth(raw, c, b.hash, pos, [#middle { bytes = slice(tx, k * P, P); midstate = midstate(tx, k * P) }]));
    k -= 1;
  };
  ignore get(pushBoth(raw, c, b.hash, pos, [#head(slice(tx, 0, P))]));
};

// A body over a canister's 3 MiB reply: a 200 with the first piece, then
// the pieces the callback gives (Esplora.piece), `pieces` in all, none
// over MAX_BODY. The body put together.
func streamedBody(raw : RawBlocks.State, r : Esplora.Response, pieces : Nat) : Blob {
  assert r.status_code == 200;
  let parts : [var Blob] = [var r.body, "", "", "", ""];
  assert r.body.size() == Esplora.MAX_BODY;
  var n = 1;
  var next = r.next;
  label follow while true {
    let t = switch next { case (?t) t; case null break follow };
    switch (Esplora.piece(raw, t)) {
      case (#ok p) {
        assert p.body.size() <= Esplora.MAX_BODY and p.body.size() > 0;
        parts[n] := p.body;
        n += 1;
        next := p.token;
      };
      case (#err why) Runtime.trap("piece: " # why);
    };
  };
  assert n == pieces;
  join(Array.tabulate<Blob>(n, func(i) = parts[i]));
};

func contentTypeOf(r : Esplora.Response) : Text = r.headers[0].1;

func pieceErr(raw : RawBlocks.State, t : Esplora.Token) : Text = switch (Esplora.piece(raw, t)) {
  case (#err why) why;
  case (#ok _) Runtime.trap("a piece for a bad token");
};

// =============================================================================

suite(
  "RawBlocks: whole transactions",
  func() {
    test(
      "a committed block: wtxids, raw chunks, the record, the buffer and the routes",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlock(g, 1, [legacy(11), segwit(12, 100), segwit(13, 70), legacy(14), segwit(15, 1)]);
        addHeader(c, b1);
        // Header only: its txids aren't uploaded yet.
        switch (raw.expected(c)) {
          case ({ wtxids = #waiting { reason = #txids }; raw = #waiting { reason = #txids } }) {};
          case (other) Runtime.trap(debug_show other);
        };
        addBody(c, b1);
        assert newest(raw, c) == ?(g, 0);
        expectWtxids(raw, c, b1.hash, 0);
        switch (raw.expected(c).raw) { case (#waiting { reason = #wtxids }) {}; case _ assert false };

        // The wtxids in chunks of 4 and 2.
        ignore get(pushWtxidsChunk(raw, c, b1, 0, 4));
        expectWtxids(raw, c, b1.hash, 4);
        ignore get(pushWtxidsChunk(raw, c, b1, 4, 6));
        switch (raw.expected(c).wtxids) { case (#waiting { reason = #txids }) {}; case _ assert false };
        expectRaw(raw, c, b1.hash, 0, null);

        // The raw transactions in chunks of 2.
        uploadRaw(raw, c, b1, 2);
        assert newest(raw, c) == ?(b1.hash, 1);
        assert raw.status(c).records == 1 and raw.status(c).in_progress == null and raw.status(c).wtxid_blocks == 0;
        ignore checkRecord(raw, 1, b1, 0, 0);
        assert raw.recordAt(0) == null and raw.recordAt(2) == null;

        // The buffer.
        for (i in b1.txs.keys()) assert raw.txBytes(b1.hash, i) == ?b1.txs[i];
        assert raw.blockBytes(b1.hash) == ?serialized(b1);

        // The routes.
        let r = raw.recordAt(1);
        let j = httpText(c, raw, "/api/block/" # be(b1.hash));
        switch (r) {
          case (?r) assert j.contains(#text("\"tx_count\":6,\"size\":" # r.size.toText() # ",\"weight\":" # r.weight.toText() # ",\"merkle_root\""));
          case null assert false;
        };
        assert httpText(c, raw, "/api/tx/" # be(b1.txids[2]) # "/hex") == Header.bytesToHex(b1.txs[2]);
        assert http(c, raw, "/api/tx/" # be(b1.txids[0]) # "/raw").body == b1.txs[0];
        let blockRaw = http(c, raw, "/api/block/" # be(b1.hash) # "/raw");
        assert blockRaw.status_code == 200 and blockRaw.body == serialized(b1);
        // Genesis is at the start height: no record, no raw block.
        let g0 = httpText(c, raw, "/api/block/" # be(g));
        assert not g0.contains(#text "\"size\"");
        assert http(c, raw, "/api/block/" # be(g) # "/raw").status_code == 404;
      },
    );

    test(
      "a block without a commitment skips the wtxid upload",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlockWith(g, 1, [legacy(21), legacy(22), legacy(23)], false, null);
        add(c, b1);
        switch (raw.expected(c).wtxids) { case (#waiting { reason = #txids }) {}; case _ assert false };
        expectRaw(raw, c, b1.hash, 0, null);
        // Wtxids for it are refused.
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, #first { w = ZERO32; reserved = ZERO32 }, [ZERO32], [], true));
        uploadRaw(raw, c, b1, 3);
        ignore checkRecord(raw, 1, b1, 0, 0);
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
      },
    );

    test(
      "cumulative counts, the wtxid upload up to 6 blocks ahead, and the coinbase with its witness",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        var prev = g;
        let blocks = Array.tabulate<Blk>(
          8,
          func(i) {
            let b = mkBlock(prev, 30 + i, [legacy(300 + 10 * i), segwit(301 + 10 * i, 5)]);
            add(c, b);
            prev := b.hash;
            b;
          },
        );
        for (i in Nat.range(0, 6)) uploadWtxids(raw, c, blocks[i], 2);
        switch (raw.expected(c).wtxids) { case (#waiting { reason = #ahead }) {}; case _ assert false };
        assert isErr(raw.pushWtxids(c, SHA, blocks[6].hash, wtxidStart(blocks[6], 0), blocks[6].wtxids, [], true));
        uploadRaw(raw, c, blocks[0], 2);
        expectWtxids(raw, c, blocks[6].hash, 0);
        uploadWtxids(raw, c, blocks[6], 2);
        // Its raw transactions wait for block 2.
        ignore rejectBoth(raw, c, blocks[6].hash, 0, [#whole(blocks[6].txs[0])]);
        var outs = 0;
        var ins = 0;
        let r1 = checkRecord(raw, 1, blocks[0], outs, ins);
        outs := r1.outputsTotal;
        ins := r1.inputsTotal;
        for (i in Nat.range(1, 8)) {
          if (i == 7) upload(raw, c, blocks[i]) else uploadRaw(raw, c, blocks[i], 2);
          let r = checkRecord(raw, i + 1, blocks[i], outs, ins);
          outs := r.outputsTotal;
          ins := r.inputsTotal;
        };
        assert newest(raw, c) == ?(blocks[7].hash, 8);
        // The coinbase rebuilt from its stored, stripped bytes and the
        // record's reserved value is the one uploaded.
        for (b in blocks.values()) {
          assert RawBlocks.coinbaseWithWitness(b.stripped[0], b.reserved) == b.txs[0];
        };
      },
    );
  },
);

suite(
  "RawBlocks: hostile chunks",
  func() {
    test(
      "wtxids: zero first, the commitment, offsets, order, races, level-1 nodes",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlock(g, 1, [legacy(41), segwit(42, 3), segwit(43, 4)]);
        let b2 = mkBlock(b1.hash, 2, [segwit(44, 5)]);
        add(c, b1);
        add(c, b2);
        let n = b1.wtxids.size();
        // A first wtxid that isn't zero.
        let nonZero = cat([fill(32, 7)], sub(b1.wtxids, 1, n));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, wtxidStart(b1, 0), nonZero, [], true));
        // W or the reserved value that don't make the commitment.
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, #first { w = fill(32, 8); reserved = b1.reserved }, b1.wtxids, [], true));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, #first { w = b1.w; reserved = ZERO32 }, b1.wtxids, [], true));
        // The wrong block, a later offset first, too many, a proof on the
        // last chunk.
        assert isErr(raw.pushWtxids(c, SHA, b2.hash, wtxidStart(b2, 0), b2.wtxids, [], true));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, #offset 2, sub(b1.wtxids, 2, n), [], true));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, wtxidStart(b1, 0), cat(b1.wtxids, [ZERO32]), [], true));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, wtxidStart(b1, 0), b1.wtxids, [fill(32, 9)], true));
        assert raw.status(c).wtxid_blocks == 0;
        expectWtxids(raw, c, b1.hash, 0);

        // Two uploaders race: the second copy of each chunk is refused.
        ignore get(pushWtxidsChunk(raw, c, b1, 0, 2));
        assert isErr(pushWtxidsChunk(raw, c, b1, 0, 2));
        assert isErr(raw.pushWtxids(c, SHA, b1.hash, #offset 3, sub(b1.wtxids, 3, n), [], true));
        ignore get(pushWtxidsChunk(raw, c, b1, 2, n));
        assert isErr(pushWtxidsChunk(raw, c, b1, 2, n));
        expectWtxids(raw, c, b2.hash, 0);

        // Level-1 Merkle nodes as wtxids: the verifier rejects them (in
        // inspect's mode, since the update traps; a fresh state, since
        // inspect's changes are only discarded on the IC).
        let raw2 = RawBlocks.newState(0);
        ignore get(pushWtxidsChunk(raw2, c, b1, 0, 2));
        let tree = Bitcoin.merkleTree(b1.wtxids);
        let level1 = tree.levels[1][1]; // the parent of wtxids 2 and 3
        let r = raw2.pushWtxids(c, SHA, b1.hash, #offset 2, [level1, fill(32, 5)], [], false);
        assert errText(r).contains(#text "chunk rejected");
      },
    );

    test(
      "whole transactions: hashes, the coinbase's witness, order, races",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlock(g, 1, [legacy(51), segwit(52, 9), legacy(53)]);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        let reserved = b1.reserved;
        let commitment = dSha(join([b1.w, reserved]));
        func cbWith(witness : Blob) : Blob = coinbase(1, ?(commitment, reserved), ?witness).full;
        // The coinbase's witness: non-minimal, another value, two items,
        // none at all.
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(cbWith(join(["\01\fd\20\00", reserved])))]);
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(cbWith(join(["\01\20", fill(32, 1)])))]);
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(cbWith(join(["\02\20", reserved, "\00"])))]);
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.stripped[0])]);
        // A changed byte; a stripped segwit transaction (its txid, not its
        // wtxid); the wrong order; the wrong pos; the wrong block; empty.
        let bad = Array.tabulate<Nat8>(b1.txs[1].size(), func(i) = if (i == 10) b1.txs[1][i] ^ 1 else b1.txs[1][i]).toBlob();
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #whole bad]);
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #whole(b1.txs[1]), #whole(b1.stripped[2])]);
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.txs[1])]);
        ignore rejectBoth(raw, c, b1.hash, 1, [#whole(b1.txs[1])]);
        ignore rejectBoth(raw, c, g, 0, [#whole(b1.txs[0])]);
        ignore rejectBoth(raw, c, b1.hash, 0, []);
        // A tail for a transaction of at most P bytes.
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #tail { bytes = b1.txs[1]; midstate = midstate(b1.txs[1], 0); length = b1.txs[1].size() }]);
        // More entries than transactions.
        ignore rejectBoth(raw, c, b1.hash, 0, cat(b1.txs.map<Blob, RawBlocks.Entry>(func(t) = #whole t), [#whole(b1.txs[3])]));
        assert raw.status(c).in_progress == null;

        // Two uploaders race.
        ignore get(pushBoth(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #whole(b1.txs[1])]));
        ignore rejectBoth(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #whole(b1.txs[1])]);
        ignore get(pushBoth(raw, c, b1.hash, 2, [#whole(b1.txs[2]), #whole(b1.txs[3])]));
        ignore rejectBoth(raw, c, b1.hash, 2, [#whole(b1.txs[2]), #whole(b1.txs[3])]);
        ignore checkRecord(raw, 1, b1, 0, 0);
      },
    );

    test(
      "a chunk over inspect's limit",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlock(g, 1, [legacy(61)]);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        // 9000 small entries: about 32K each, so about 290M.
        let many = Array.tabulate<RawBlocks.Entry>(9000, func(_) = #whole(b1.txs[1]));
        assert RawBlocks.chunkCost(many) > RawBlocks.INSPECT_LIMIT;
        assert rejectBoth(raw, c, b1.hash, 0, cat<RawBlocks.Entry>([#whole(b1.txs[0])], many)).contains(#text "estimated cost");
      },
    );

    test(
      "a second check fails: the block is flagged until a reorg replaces it",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        // A wrong txid is stored for transaction 2; its wtxid is right.
        let bad = mkBlockWith(g, 1, [legacy(71), segwit(72, 8), legacy(73)], true, ?2);
        add(c, bad);
        uploadWtxids(raw, c, bad, 4);
        ignore get(pushBoth(raw, c, bad.hash, 0, [#whole(bad.txs[0]), #whole(bad.txs[1])]));
        // inspect passes it (one hash, the wtxid); the update doesn't.
        assert not isErr(raw.pushRaw(c, SHA, bad.hash, 2, [#whole(bad.txs[2])], false));
        assert errText(raw.pushRaw(c, SHA, bad.hash, 2, [#whole(bad.txs[2])], true)).contains(#text "failed a check");
        switch (raw.expected(c).raw) { case (#invalidBlock { hash }) assert hash == bad.hash; case _ assert false };
        assert raw.status(c).invalid_block == ?bad.hash and raw.status(c).in_progress == null;
        assert isErr(raw.pushRaw(c, SHA, bad.hash, 0, [#whole(bad.txs[0])], true));
        assert raw.recordAt(1) == null;

        // A heavier branch replaces it.
        let b1 = mkBlock(g, 2, [legacy(74)]);
        let b2 = mkBlock(b1.hash, 3, [segwit(75, 6)]);
        add(c, b1);
        add(c, b2);
        assert raw.status(c).invalid_block == null;
        expectWtxids(raw, c, b1.hash, 0);
        upload(raw, c, b1);
        upload(raw, c, b2);
        assert newest(raw, c) == ?(b2.hash, 2);
      },
    );
  },
);

suite(
  "RawBlocks: a transaction over 1 MiB",
  func() {
    test(
      "tail, middle and head, back to front, and the hostile pieces",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let big = segwit(81, 2 * P + 200_000);
        let L = big.full.size();
        assert L > 2 * P and L <= 3 * P; // three pieces
        let b1 = mkBlock(g, 1, [legacy(82), big, legacy(83)]);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        let tail = slice(big.full, 2 * P, L - 2 * P : Nat);
        let middle = slice(big.full, P, P);
        let headPiece = slice(big.full, 0, P);
        let mid1 = midstate(big.full, P);
        let mid2 = midstate(big.full, 2 * P);
        let cb : RawBlocks.Entry = #whole(b1.txs[0]);
        let l1 : RawBlocks.Entry = #whole(b1.txs[1]);

        // Whole, though over P.
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #whole(big.full)]);
        // A tail that isn't the fixed cut: one byte more, or 64 bytes.
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = slice(big.full, 2 * P - 1, L - 2 * P + 1 : Nat); midstate = mid2; length = L }]);
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = slice(big.full, L - 64 : Nat, 64); midstate = midstate(big.full, L - 64 : Nat); length = L }]);
        // The wrong length, the wrong midstate, not last.
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = tail; midstate = mid2; length = L + 1 }]);
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = tail; midstate = mid1; length = L }]);
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = tail; midstate = mid2; length = L }, #whole(b1.txs[3])]);
        // A head or a middle piece with nothing split.
        ignore rejectBoth(raw, c, b1.hash, 0, [cb, l1, #head headPiece]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#middle { bytes = middle; midstate = mid1 }]);

        // The tail.
        let t = get(pushBoth(raw, c, b1.hash, 0, [cb, l1, #tail { bytes = tail; midstate = mid2; length = L }]));
        assert t.pos == 2 and t.piece == ?1 and not t.complete;
        expectRaw(raw, c, b1.hash, 2, ?1);
        assert raw.txBytes(b1.hash, 1) == ?b1.txs[1] and raw.txBytes(b1.hash, 2) == null;
        // Middle pieces: 64 bytes, the wrong midstate, not alone, a head
        // before it, a whole transaction instead.
        ignore rejectBoth(raw, c, b1.hash, 2, [#middle { bytes = slice(middle, 0, 64); midstate = mid1 }]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#middle { bytes = middle; midstate = mid2 }]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#middle { bytes = middle; midstate = mid1 }, #whole(b1.txs[3])]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#head headPiece]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#whole(b1.txs[3])]);
        // The middle piece.
        let m = get(pushBoth(raw, c, b1.hash, 2, [#middle { bytes = middle; midstate = mid1 }]));
        assert m.pos == 2 and m.piece == ?0;
        ignore rejectBoth(raw, c, b1.hash, 2, [#middle { bytes = middle; midstate = mid1 }]);
        // Heads: another first piece, not first, too short.
        ignore rejectBoth(raw, c, b1.hash, 2, [#head(slice(middle, 0, P))]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#whole(b1.txs[3]), #head headPiece]);
        ignore rejectBoth(raw, c, b1.hash, 2, [#head(slice(headPiece, 0, P - 64 : Nat))]);
        // The head, and the rest of the block.
        let h = get(pushBoth(raw, c, b1.hash, 2, [#head headPiece, #whole(b1.txs[3])]));
        assert h.pos == 4 and h.piece == null and h.complete;
        assert raw.txBytes(b1.hash, 2) == ?big.full;
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
        ignore checkRecord(raw, 1, b1, 0, 0);
      },
    );

    test(
      "two uploaders racing on every piece: the second copy, and a late one, are refused",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let big = segwit(84, 3 * P + 100_000);
        let L = big.full.size();
        assert L > 3 * P and L <= 4 * P; // four pieces: two middle ones
        let b1 = mkBlock(g, 1, [legacy(85), big, legacy(86)]);
        let b2 = mkBlock(b1.hash, 2, [legacy(87)]);
        add(c, b1);
        add(c, b2);
        uploadWtxids(raw, c, b1, 4);
        uploadWtxids(raw, c, b2, 4);
        let tailChunk : [RawBlocks.Entry] = [
          #whole(b1.txs[0]),
          #whole(b1.txs[1]),
          #tail { bytes = slice(big.full, 3 * P, L - 3 * P : Nat); midstate = midstate(big.full, 3 * P); length = L },
        ];
        func middle(k : Nat) : [RawBlocks.Entry] = [#middle { bytes = slice(big.full, k * P, P); midstate = midstate(big.full, k * P) }];
        let headChunk : [RawBlocks.Entry] = [#head(slice(big.full, 0, P)), #whole(b1.txs[3])];

        // The tail: the second copy is refused.
        ignore get(pushBoth(raw, c, b1.hash, 0, tailChunk));
        ignore rejectBoth(raw, c, b1.hash, 0, tailChunk);
        expectRaw(raw, c, b1.hash, 2, ?2);
        // Each middle piece: the second copy, and the chunk before it
        // from an uploader one step behind.
        ignore get(pushBoth(raw, c, b1.hash, 2, middle(2)));
        ignore rejectBoth(raw, c, b1.hash, 2, middle(2));
        ignore rejectBoth(raw, c, b1.hash, 0, tailChunk);
        expectRaw(raw, c, b1.hash, 2, ?1);
        ignore get(pushBoth(raw, c, b1.hash, 2, middle(1)));
        ignore rejectBoth(raw, c, b1.hash, 2, middle(1));
        ignore rejectBoth(raw, c, b1.hash, 2, middle(2));
        expectRaw(raw, c, b1.hash, 2, ?0);
        // The head, which completes the block: the second copy, and the
        // last middle piece late, are refused, and the next block is
        // untouched.
        let h = get(pushBoth(raw, c, b1.hash, 2, headChunk));
        assert h.complete;
        ignore rejectBoth(raw, c, b1.hash, 2, headChunk);
        ignore rejectBoth(raw, c, b1.hash, 2, middle(1));
        expectRaw(raw, c, b2.hash, 0, null);
        assert raw.txBytes(b1.hash, 2) == ?big.full;
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
        ignore checkRecord(raw, 1, b1, 0, 0);
        uploadRaw(raw, c, b2, 2);
        assert newest(raw, c) == ?(b2.hash, 2);
      },
    );

    test(
      "tails shorter than the locktime: the piece before gives the rest",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        // segwit(seed, n) is n bytes and a fixed overhead long, for n of 5-byte compactSize.
        let base = segwit(95, 65_536).full.size() - 65_536 : Nat;
        // Tails of 1 to 4 bytes after a head (two pieces), and of 1 byte after
        // a middle piece (three).
        let lengths = [P + 1, P + 2, P + 3, P + 4, 2 * P + 1];
        let txs = Array.tabulate<T>(lengths.size(), func(i) = segwit(96 + i, lengths[i] - base : Nat));
        for (i in txs.keys()) assert txs[i].full.size() == lengths[i];
        let b1 = mkBlock(g, 1, txs);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        pushSplit(raw, c, b1, 1, [#whole(b1.txs[0])]);
        for (i in Nat.range(2, b1.txs.size())) pushSplit(raw, c, b1, i, []);
        // Stored, not flagged: the txid checks, which need the locktime, passed.
        assert raw.status(c).invalid_block == null;
        for (i in b1.txs.keys()) assert raw.txBytes(b1.hash, i) == ?b1.txs[i];
        ignore checkRecord(raw, 1, b1, 0, 0);
      },
    );

    test(
      "bodies over a canister's 3 MiB reply go out in pieces",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        // segwit(seed, n) is n bytes and a fixed overhead long, for n of 5-byte compactSize.
        let base = segwit(91, 65_536).full.size() - 65_536 : Nat;
        let atLimit = segwit(91, Esplora.MAX_BODY - base : Nat);
        let over = segwit(92, Esplora.MAX_BODY + 1 - base : Nat);
        assert atLimit.full.size() == Esplora.MAX_BODY and over.full.size() == Esplora.MAX_BODY + 1;
        let b1 = mkBlock(g, 1, [atLimit, over]);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        pushSplit(raw, c, b1, 1, [#whole(b1.txs[0])]);
        pushSplit(raw, c, b1, 2, []);
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
        ignore checkRecord(raw, 1, b1, 0, 0);

        // /raw: the transaction at the limit whole; the one over it, and
        // the block, in pieces of MAX_BODY bytes.
        let r = http(c, raw, "/api/tx/" # be(b1.txids[1]) # "/raw");
        assert r.status_code == 200 and r.body == atLimit.full and r.next == null;
        assert streamedBody(raw, http(c, raw, "/api/tx/" # be(b1.txids[2]) # "/raw"), 2) == over.full;
        let block = serialized(b1);
        assert block.size() > 2 * Esplora.MAX_BODY;
        assert streamedBody(raw, http(c, raw, "/api/block/" # be(b1.hash) # "/raw"), 3) == block;
        // /hex is twice the bytes: pieces of MAX_BODY / 2 bytes, as hex.
        let hexAt = streamedBody(raw, http(c, raw, "/api/tx/" # be(b1.txids[1]) # "/hex"), 2);
        assert hexAt == Header.bytesToHex(atLimit.full).encodeUtf8();
        let hexOver = streamedBody(raw, http(c, raw, "/api/tx/" # be(b1.txids[2]) # "/hex"), 3);
        assert hexOver == Header.bytesToHex(over.full).encodeUtf8();
        assert contentTypeOf(http(c, raw, "/api/tx/" # be(b1.txids[2]) # "/hex")) == "text/plain; charset=utf-8";
        assert contentTypeOf(http(c, raw, "/api/block/" # be(b1.hash) # "/raw")) == "application/octet-stream";
        // Tokens the callback refuses: anyone may call it.
        let t : Esplora.Token = { route = "block"; hash = b1.hash; pos = 0; size = block.size(); offset = Esplora.MAX_BODY };
        assert pieceErr(raw, { t with route = "json" }) == "no such route: json";
        assert pieceErr(raw, { t with size = block.size() + 1 }) == "the bytes have left the raw buffer";
        assert pieceErr(raw, { t with hash = b1.txids[1] }) == "the bytes have left the raw buffer";
        assert pieceErr(raw, { t with offset = block.size() }) == "past the end";
        assert pieceErr(raw, { t with route = "raw"; pos = 3; size = 1 }) == "the bytes have left the raw buffer";
        // The coinbase and the block's JSON as before.
        assert httpText(c, raw, "/api/tx/" # be(b1.txids[0]) # "/hex") == Header.bytesToHex(b1.txs[0]);
        assert httpText(c, raw, "/api/block/" # be(b1.hash)).contains(#text "\"size\"");
      },
    );
  },
);

suite(
  "RawBlocks: reorgs and the ring",
  func() {
    test(
      "A -> B -> A, with blocks partly uploaded",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let a1 = mkBlock(g, 1, [legacy(101), segwit(102, 4)]);
        let a2 = mkBlock(a1.hash, 2, [segwit(103, 5), legacy(104)]);
        add(c, a1);
        add(c, a2);
        upload(raw, c, a1);
        let recA1 = checkRecord(raw, 1, a1, 0, 0);
        uploadWtxids(raw, c, a2, 4);
        ignore get(pushBoth(raw, c, a2.hash, 0, [#whole(a2.txs[0])]));

        // B: three blocks off genesis; bodies of B1 and B2 known as forks.
        let b1 = mkBlock(g, 11, [legacy(111)]);
        let b2 = mkBlock(b1.hash, 12, [segwit(112, 6)]);
        let b3 = mkBlock(b2.hash, 13, [legacy(113), legacy(114)]);
        add(c, b1);
        add(c, b2);
        assert newest(raw, c) == ?(a1.hash, 1);
        add(c, b3); // the reorg
        assert newest(raw, c) == ?(g, 0);
        assert raw.status(c).records == 0 and raw.status(c).in_progress == null and raw.status(c).wtxid_blocks == 0;
        // A2's chunk is refused: it isn't the block the raw upload expects.
        ignore rejectBoth(raw, c, a2.hash, 1, [#whole(a2.txs[1])]);
        expectWtxids(raw, c, b1.hash, 0);
        upload(raw, c, b1);
        upload(raw, c, b2);
        ignore get(pushWtxidsChunk(raw, c, b3, 0, 1)); // B3's wtxids, partly
        assert raw.status(c).wtxid_blocks == 1;
        // Routes: A1 isn't canonical, B1 is.
        assert not httpText(c, raw, "/api/block/" # be(a1.hash)).contains(#text "\"size\"");
        assert httpText(c, raw, "/api/block/" # be(b1.hash)).contains(#text "\"size\"");
        // A1's bytes are still in the buffer: they are A1's.
        assert raw.blockBytes(a1.hash) == ?serialized(a1);

        // Back to A: A3 and A4 make it heavier; A1 and A2's bodies return.
        let a3 = mkBlock(a2.hash, 3, [legacy(105)]);
        let a4 = mkBlock(a3.hash, 4, [segwit(106, 7)]);
        addHeader(c, a3);
        addBody(c, a3);
        assert newest(raw, c) == ?(b2.hash, 2);
        add(c, a4);
        assert newest(raw, c) == ?(g, 0);
        assert raw.status(c).wtxid_blocks == 0;
        expectWtxids(raw, c, a1.hash, 0);
        upload(raw, c, a1);
        assert checkRecord(raw, 1, a1, 0, 0) == recA1;
        var outs = recA1.outputsTotal;
        var ins = recA1.inputsTotal;
        for ((h, b) in [(2, a2), (3, a3), (4, a4)].values()) {
          upload(raw, c, b);
          let r = checkRecord(raw, h, b, outs, ins);
          outs := r.outputsTotal;
          ins := r.inputsTotal;
        };
        assert newest(raw, c) == ?(a4.hash, 4);
        assert raw.blockBytes(a2.hash) == ?serialized(a2);
      },
    );

    test(
      "a reorg below the start height halts",
      func() {
        let (c, g) = newChain();
        let a1 = mkBlock(g, 1, [legacy(121)]);
        add(c, a1);
        let raw = RawBlocks.newState(1); // H0 = 1: records from block 2
        let a2 = mkBlock(a1.hash, 2, [legacy(122)]);
        add(c, a2);
        upload(raw, c, a2);
        assert newest(raw, c) == ?(a2.hash, 2) and raw.recordAt(1) == null and raw.recordAt(2) != null;
        let b1 = mkBlock(g, 11, [legacy(131)]);
        let b2 = mkBlock(b1.hash, 12, [legacy(132)]);
        let b3 = mkBlock(b2.hash, 13, [legacy(133)]);
        add(c, b1);
        add(c, b2);
        add(c, b3);
        assert raw.status(c).halted;
        switch (raw.expected(c)) { case ({ wtxids = #halted; raw = #halted }) {}; case _ assert false };
        // A2's record isn't served for B2, which now stands at its height.
        assert raw.recordAt(2) == null;
        assert not httpText(c, raw, "/api/block/" # be(b2.hash)).contains(#text "\"size\"");
        assert isErr(raw.pushRaw(c, SHA, b2.hash, 0, [#whole(b2.txs[0])], true));
      },
    );

    test(
      "the ring wraps, and evicts the oldest blocks",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newStateWithRing(0, 1000);
        var prev = g;
        let blocks = Array.tabulate<Blk>(
          6,
          func(i) {
            let b = mkBlock(prev, 140 + i, [legacy(1400 + 10 * i), legacy(1401 + 10 * i)]);
            add(c, b);
            prev := b.hash;
            b;
          },
        );
        var total = 0;
        for (b in blocks.values()) {
          upload(raw, c, b);
          total += serialized(b).size();
          // The newest block is whole, wherever the ring wrapped.
          assert raw.blockBytes(b.hash) == ?serialized(b);
          for (i in b.txs.keys()) assert raw.txBytes(b.hash, i) == ?b.txs[i];
        };
        assert total > 2 * 1000;
        assert raw.status(c).ring_position.toNat() == total;
        // Everything still listed is intact; the first blocks are gone.
        assert raw.blockBytes(blocks[0].hash) == null and raw.txBytes(blocks[0].hash, 0) == null;
        assert raw.status(c).buffered_blocks < 6;
        // A body streamed in pieces whose block the ring overwrote since:
        // its next piece is refused (the callback traps).
        let gone : Esplora.Token = { route = "block"; hash = blocks[0].hash; pos = 0; size = serialized(blocks[0]).size(); offset = 1 };
        assert pieceErr(raw, gone) == "the bytes have left the raw buffer";
        assert raw.sizeOf(blocks[0].hash, null) == null and raw.rangeOf(blocks[0].hash, ?0, 0, 1) == null;
        let last = blocks[blocks.size() - 1 : Nat];
        assert raw.sizeOf(last.hash, null) == ?serialized(last).size();
        assert raw.rangeOf(last.hash, null, 1, 2) == ?Blob.fromArray([serialized(last)[1], serialized(last)[2]]);
        for (b in blocks.values()) switch (raw.blockBytes(b.hash)) {
          case (?bytes) assert bytes == serialized(b);
          case null {};
        };
        // Records don't depend on the ring.
        for (i in blocks.keys()) assert raw.recordAt(i + 1) != null;
      },
    );
  },
);

// --- Transactions from the mempool ----------------------------------------------

// The mempool as `#mempool` entries see it: block `b`'s transactions at
// `positions`, by txid, as admitted (their own wtxids and bytes).
func heldFrom(b : Blk, positions : [Nat]) : Blob -> ?RawBlocks.Held {
  heldOf(positions.map<Nat, (Blob, Blob, Blob)>(func(i) = (b.txids[i], b.wtxids[i], b.txs[i])));
};

// A mempool of (txid, wtxid, bytes).
func heldOf(txs : [(Blob, Blob, Blob)]) : Blob -> ?RawBlocks.Held {
  func(txid) {
    for ((k, wtxid, full) in txs.values()) if (k == txid) {
      let t = switch (Tx.parse(full)) { case (#ok t) t; case (#err e) Runtime.trap(e) };
      return ?{ wtxid; raw = full; weight = t.weight; inputs = t.inputs.size(); outputs = t.outputs.size() };
    };
    null;
  };
};

// As pushBoth, with `held`.
func pushHeld(raw : RawBlocks.State, c : Chain.State, hash : Blob, pos : Nat, entries : [RawBlocks.Entry], held : Blob -> ?RawBlocks.Held) : Result.Result<RawBlocks.RawOk, Text> {
  let i = raw.pushRawHeld(c, SHA, hash, pos, entries, false, null, held);
  let u = raw.pushRawHeld(c, SHA, hash, pos, entries, true, null, held);
  switch (i, u) {
    case (#ok a, #ok b) assert a == b;
    case (#err a, #err b) assert a == b;
    case (#ok _, #err e) assert e.contains(#text "failed a check");
    case (#err e, #ok _) Runtime.trap("inspect rejects what the update accepts: " # e);
  };
  u;
};

// As rejectBoth, with `held`.
func rejectHeld(raw : RawBlocks.State, c : Chain.State, hash : Blob, pos : Nat, entries : [RawBlocks.Entry], held : Blob -> ?RawBlocks.Held) : Text {
  let before = raw.status(c);
  let r = pushHeld(raw, c, hash, pos, entries, held);
  assert isErr(r);
  assert raw.status(c) == before;
  errText(r);
};

suite(
  "RawBlocks: transactions from the mempool",
  func() {
    test(
      "placeholders store the block byte for byte, with the same record",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlock(g, 1, [legacy(21), segwit(22, 100), segwit(23, 70), legacy(24), segwit(25, 1)]);
        add(c, b1);
        let held = heldFrom(b1, [1, 2, 4, 5]);
        // Not before the block's wtxids are in.
        assert raw.heldBitmap(c, b1.hash, null, held) == null;
        uploadWtxids(raw, c, b1, 3);
        // Positions 1, 2, 4 and 5: 0b0011_0110.
        assert raw.heldBitmap(c, b1.hash, null, held) == ?"\36";
        assert raw.heldBitmap(c, b1.hash, null, RawBlocks.noneHeld) == ?"\00";
        // Not for a block the raw upload doesn't expect: a fork's, or one
        // above the next.
        let fork = mkBlock(g, 9, [legacy(26)]);
        add(c, fork);
        let b2 = mkBlock(b1.hash, 2, [legacy(27)]);
        add(c, b2);
        uploadWtxids(raw, c, b2, 3);
        assert raw.heldBitmap(c, fork.hash, null, heldFrom(fork, [1])) == null;
        assert raw.heldBitmap(c, b2.hash, null, heldFrom(b2, [1])) == null;

        let a = get(pushHeld(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #mempool, #mempool], held));
        assert a.pos == 3 and not a.complete;
        let z = get(pushHeld(raw, c, b1.hash, 3, [#whole(b1.txs[3]), #mempool, #mempool], held));
        assert z.pos == 6 and z.complete;

        ignore checkRecord(raw, 1, b1, 0, 0);
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
        for (i in b1.txs.keys()) assert raw.txBytes(b1.hash, i) == ?b1.txs[i];
        // Stored: no bitmap; the next block's now.
        assert raw.heldBitmap(c, b1.hash, null, held) == null;
        assert raw.heldBitmap(c, b2.hash, null, heldFrom(b2, [1])) == ?"\02";
      },
    );

    test(
      "a block without a commitment: placeholders for transactions without a witness",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let b1 = mkBlockWith(g, 1, [legacy(31), legacy(32), legacy(33)], false, null);
        add(c, b1);
        let held = heldFrom(b1, [1, 3]);
        // No wtxid upload to wait for.
        assert raw.heldBitmap(c, b1.hash, null, held) == ?"\0a";
        // A mempool version with a witness can't be the block's.
        let withWitness = heldOf([(b1.txids[2], fill(32, 77), b1.txs[2])]);
        assert raw.heldBitmap(c, b1.hash, null, withWitness) == ?"\00";
        ignore get(pushHeld(raw, c, b1.hash, 0, [#whole(b1.txs[0]), #mempool], held));
        assert rejectHeld(raw, c, b1.hash, 2, [#mempool], withWitness) == "the mempool holds transaction 2 with another witness";
        ignore get(pushHeld(raw, c, b1.hash, 2, [#whole(b1.txs[2]), #mempool], held));
        ignore checkRecord(raw, 1, b1, 0, 0);
        // Stored: no bitmap, though no wtxids were ever kept for it.
        assert raw.heldBitmap(c, b1.hash, null, held) == null;
        assert raw.blockBytes(b1.hash) == ?serialized(b1);
      },
    );

    test(
      "rejected, with nothing changed: the coinbase, a transaction the mempool lacks, another witness, a placeholder for a piece",
      func() {
        let (c, g) = newChain();
        let raw = RawBlocks.newState(0);
        let big : T = segwit(43, P + 1000);
        let b1 = mkBlock(g, 1, [segwit(41, 60), legacy(42), big]);
        add(c, b1);
        uploadWtxids(raw, c, b1, 4);
        // Transaction 1 with another witness: the same txid, another wtxid.
        let other = segwit(41, 61);
        assert dSha(other.stripped) == b1.txids[1] and dSha(other.full) != b1.wtxids[1];
        let held = heldOf([(b1.txids[1], dSha(other.full), other.full), (b1.txids[3], b1.wtxids[3], b1.txs[3])]);
        // Only the over-a-piece one matches, and it can't be a placeholder.
        assert raw.heldBitmap(c, b1.hash, null, held) == ?"\00";

        assert rejectHeld(raw, c, b1.hash, 0, [#mempool], held) == "the coinbase comes whole";
        ignore get(pushHeld(raw, c, b1.hash, 0, [#whole(b1.txs[0])], held));
        assert rejectHeld(raw, c, b1.hash, 1, [#mempool], held) == "the mempool holds transaction 1 with another witness";
        assert rejectHeld(raw, c, b1.hash, 1, [#whole(b1.txs[1]), #mempool], held) == "the mempool doesn't hold transaction 2";
        ignore get(pushHeld(raw, c, b1.hash, 1, [#whole(b1.txs[1]), #whole(b1.txs[2])], held));
        assert rejectHeld(raw, c, b1.hash, 3, [#mempool], held) == "a transaction over " # P.toText() # " bytes comes in pieces";

        // The big one in pieces; a placeholder where a piece is expected.
        let n = (big.full.size() + P - 1 : Nat) / P;
        let tailStart = (n - 1 : Nat) * P;
        ignore get(pushHeld(raw, c, b1.hash, 3, [#tail { bytes = slice(big.full, tailStart, big.full.size() - tailStart : Nat); midstate = midstate(big.full, tailStart); length = big.full.size() }], held));
        assert rejectHeld(raw, c, b1.hash, 3, [#mempool], held) == "transaction 3 expects piece " # (n - 2 : Nat).toText();
      },
    );

    test(
      "a placeholder's cost in the chunk estimate",
      func() {
        let w = fill(100, 1);
        assert RawBlocks.chunkCost([#mempool, #mempool, #whole w]) == RawBlocks.chunkCost([#whole w]) + 2 * RawBlocks.COST_PER_HELD;
      },
    );
  },
);
