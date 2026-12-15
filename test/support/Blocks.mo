// Test support for the block engine: real-format transactions that spend
// real outpoints, blocks with or without a witness commitment, a synthetic
// header chain (no proof of work) with its txid upload, and the uploads of
// RawBlocks driven with a UTXO set.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Principal "mo:core/Principal";
import Result "mo:core/Result";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";
import Bitcoin "mo:merkle/Bitcoin";
import MerkleTree "mo:merkle/MerkleTree";
import Text "mo:core/Text";

import Header "mo:bitcoin-primitives/Header";
import Tx "mo:bitcoin-primitives/Tx";

import BlockEngine "../../src/block_explorer/BlockEngine";
import Chain "../../src/block_explorer/Chain";
import HeaderValue "../../src/block_explorer/HeaderValue";
import RawBlocks "../../src/block_explorer/RawBlocks";

module {

  public let NOW : Int = 9_999_999_999;
  public let EASY_BITS : Nat32 = 0x1d00ffff;

  func uploader() : Principal = Principal.fromText("aaaaa-aa");

  public func zero32() : Blob = Array.repeat<Nat8>(0, 32).toBlob();

  public func join(parts : [Blob]) : Blob {
    var n = 0;
    for (p in parts.values()) n += p.size();
    let out = VarArray.repeat<Nat8>(0, n);
    var j = 0;
    for (p in parts.values()) for (b in p.values()) { out[j] := b; j += 1 };
    out.toBlob();
  };

  public func le(n : Nat, k : Nat) : Blob = Array.tabulate<Nat8>(k, func(i) = ((n / (256 ** i)) % 256).toNat8()).toBlob();

  public func cs(n : Nat) : Blob = Tx.compactSizeBytes(n);

  public func fill(n : Nat, seed : Nat) : Blob = Array.tabulate<Nat8>(n, func(i) = ((seed * 31 + i * 7 + 1) % 251 + 1).toNat8()).toBlob();

  public func dsha(d : Sha256.Digest, b : Blob) : Blob {
    d.reset();
    d.writeBlob(b);
    d.sumDouble();
  };

  // ---------------------------------------------------------------------
  // Transactions.
  // ---------------------------------------------------------------------

  public type Tx = {
    full : Blob;
    stripped : Blob;
    txid : Blob; // internal order
    wtxid : Blob;
  };

  public type In = (Blob, Nat); // previous txid (internal order), vout
  public type Out = (Nat, Blob); // amount, script

  // A transaction spending `ins` (empty scriptSigs) to `outs`. With
  // `witness = ?w`, each input has one witness item of w bytes (w >= 1).
  public func tx(d : Sha256.Digest, ins : [In], outs : [Out], witness : ?Nat, lock : Nat) : Tx = txSeq(d, ins, outs, witness, lock, 0xffff_ffff);

  // As `tx`, each input's sequence `seq` (below 0xfffffffe: it signals
  // replaceability, BIP125).
  public func txSeq(d : Sha256.Digest, ins : [In], outs : [Out], witness : ?Nat, lock : Nat, seq : Nat) : Tx {
    let parts = List.empty<Blob>();
    parts.add(cs(ins.size()));
    for ((t, v) in ins.values()) parts.add(join([t, le(v, 4), "\00", le(seq, 4)]));
    parts.add(cs(outs.size()));
    for ((a, s) in outs.values()) parts.add(join([le(a, 8), cs(s.size()), s]));
    let body = join(parts.toArray());
    let stripped = join([le(2, 4), body, le(lock, 4)]);
    let full = switch witness {
      case null stripped;
      case (?w) {
        let wit = List.empty<Blob>();
        for (k in ins.keys()) wit.add(join([cs(1), cs(w), fill(w, lock + k)]));
        join([le(2, 4), "\00\01", body, join(wit.toArray()), le(lock, 4)]);
      };
    };
    { full; stripped; txid = dsha(d, stripped); wtxid = dsha(d, full) };
  };

  // A coinbase for `height` paying `outs`, with a witness commitment to `w`
  // and `reserved` if given.
  public func coinbase(d : Sha256.Digest, height : Nat, outs : [Out], commit : ?(Blob, Blob)) : Tx {
    let input = join([cs(1), zero32(), le(0xffff_ffff, 4), cs(5), "\04", le(height, 4), le(0xffff_ffff, 4)]);
    let payouts = List.empty<Blob>();
    for ((a, s) in outs.values()) payouts.add(join([le(a, 8), cs(s.size()), s]));
    switch commit {
      case null {
        let b = join([le(1, 4), input, cs(outs.size()), join(payouts.toArray()), le(0, 4)]);
        { full = b; stripped = b; txid = dsha(d, b); wtxid = zero32() };
      };
      case (?(w, reserved)) {
        payouts.add(join([le(0, 8), cs(38), "\6a\24\aa\21\a9\ed", dsha(d, join([w, reserved]))]));
        let outputs = join([cs(outs.size() + 1), join(payouts.toArray())]);
        let stripped = join([le(1, 4), input, outputs, le(0, 4)]);
        let full = join([le(1, 4), "\00\01", input, outputs, "\01\20", reserved, le(0, 4)]);
        { full; stripped; txid = dsha(d, stripped); wtxid = zero32() };
      };
    };
  };

  // The vsize of a transaction, rounded up.
  public func weight(t : Tx) : Nat = 3 * t.stripped.size() + t.full.size();

  // ---------------------------------------------------------------------
  // Blocks.
  // ---------------------------------------------------------------------

  public type Blk = {
    header : Blob;
    hash : Blob;
    height : Nat;
    txs : [Tx]; // the coinbase first
    txids : [Blob]; // as the header commits to them and the txid upload stores them
    wtxids : [Blob]; // the coinbase's zero
    w : Blob;
    reserved : Blob;
    committed : Bool;
  };

  func writeInto(buf : [var Nat8], at : Nat, b : Blob) {
    for (i in b.keys()) buf[at + i] := b[i];
  };

  public func mkHeader(prev : Blob, nonce : Nat, merkle : Blob) : Blob {
    let buf = VarArray.repeat<Nat8>(0, 80);
    writeInto(buf, 0, le(1, 4));
    writeInto(buf, 4, prev);
    writeInto(buf, 36, merkle);
    writeInto(buf, 68, le(1_700_000_000 + nonce, 4));
    writeInto(buf, 72, le(EASY_BITS.toNat(), 4));
    writeInto(buf, 76, le(nonce, 4));
    buf.toBlob();
  };

  // A block at `height` on `prev`: a coinbase paying `payouts`, then
  // `others`. Committed (a witness commitment) or not; a block with a
  // witness transaction must be committed.
  public func mkBlock(d : Sha256.Digest, prev : Blob, height : Nat, payouts : [Out], others : [Tx], committed : Bool) : Blk = mkBlockWith(d, prev, height, payouts, others, committed, null);

  // As `mkBlock`; with `badTxid = ?i`, the header and the txid upload have
  // a wrong txid at position i (a block that fails the txid check).
  public func mkBlockWith(d : Sha256.Digest, prev : Blob, height : Nat, payouts : [Out], others : [Tx], committed : Bool, badTxid : ?Nat) : Blk {
    let reserved = if (committed) fill(32, height + 100) else zero32();
    let wtxids = Array.tabulate<Blob>(others.size() + 1, func(i) = if (i == 0) zero32() else others[i - 1].wtxid);
    let w = if (committed) Bitcoin.merkleRoot(wtxids) else zero32();
    let cb = coinbase(d, height, payouts, if (committed) ?(w, reserved) else null);
    let txs = Array.tabulate<Tx>(others.size() + 1, func(i) = if (i == 0) cb else others[i - 1]);
    let txids = Array.tabulate<Blob>(txs.size(), func(i) = if (?i == badTxid) fill(32, 999) else txs[i].txid);
    let header = mkHeader(prev, height, Bitcoin.merkleRoot(txids));
    { header; hash = Header.headerHashBlob(d, header); height; txs; txids; wtxids; w; reserved; committed };
  };

  // ---------------------------------------------------------------------
  // The chain: headers and the txid upload.
  // ---------------------------------------------------------------------

  let GENESIS_COINBASE = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

  // A chain at genesis with its body: the next F is 1.
  public func newChain() : (Chain.State, Blob) {
    let c = Chain.emptyForTest();
    let g = switch (c.canonicalAt(0)) { case (?g) g; case null Runtime.trap("no genesis") };
    switch (c.pushBody(g.hash, [HeaderValue.merkleOf(g.value)], Header.hexToBlob(GENESIS_COINBASE))) {
      case (#ok _) {};
      case (#err e) Runtime.trap(e);
    };
    (c, g.hash);
  };

  public func addHeader(d : Sha256.Digest, c : Chain.State, b : Blk) {
    switch (c.pushUnchecked(d, b.header, NOW, uploader())) { case (#ok _) {}; case (#err e) Runtime.trap(e) };
  };

  public func addBody(c : Chain.State, b : Blk) {
    switch (c.pushBody(b.hash, b.txids, b.txs[0].stripped)) {
      case (#ok _) {};
      case (#err e) Runtime.trap(e);
    };
  };

  public func add(d : Sha256.Digest, c : Chain.State, b : Blk) { addHeader(d, c, b); addBody(c, b) };

  // ---------------------------------------------------------------------
  // Results.
  // ---------------------------------------------------------------------

  public func get<A>(r : Result.Result<A, Text>) : A = switch r {
    case (#ok a) a;
    case (#err e) Runtime.trap("expected #ok, got #err: " # e);
  };

  public func errText<A>(r : Result.Result<A, Text>) : Text = switch r {
    case (#err e) e;
    case (#ok _) Runtime.trap("expected #err");
  };

  // ---------------------------------------------------------------------
  // Uploading with a set.
  // ---------------------------------------------------------------------

  // A budget of `steps` inputs and outputs per call.
  public func steps(n : Nat) : () -> Bool {
    var k = 0;
    func() : Bool { k += 1; k <= n };
  };

  public func uploadWtxids(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, b : Blk) {
    if (not b.committed) return;
    let n = b.wtxids.size();
    var off = 0;
    while (off < n) {
      let end = Nat.min(off + 5_000, n);
      let start : RawBlocks.WtxidStart = if (off == 0) #first { w = b.w; reserved = b.reserved } else #offset off;
      let proof = if (end == n) [] else Bitcoin.merkleTree(b.wtxids).rightPeaks(end);
      let entries = Array.tabulate<Blob>(end - off : Nat, func(i) = b.wtxids[off + i]);
      ignore get(raw.pushWtxidsSet(c, d, b.hash, start, entries, proof, true, ?e));
      off := end;
    };
  };

  // A raw chunk as inspect and then the update see it. Parity: inspect
  // accepts what the update accepts and rejects what it rejects, except the
  // second checks, which only the update makes. Both only store.
  public func pushBoth(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, hash : Blob, pos : Nat, entries : [RawBlocks.Entry]) : Result.Result<RawBlocks.RawOk, Text> = pushBothHeld(d, raw, c, e, hash, pos, entries, RawBlocks.noneHeld);

  // `pushBoth` with `held`, the mempool's transactions for `#mempool`
  // entries.
  public func pushBothHeld(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, hash : Blob, pos : Nat, entries : [RawBlocks.Entry], held : Blob -> ?RawBlocks.Held) : Result.Result<RawBlocks.RawOk, Text> {
    let i = raw.pushRawHeld(c, d, hash, pos, entries, false, ?e, held);
    let u = raw.pushRawHeld(c, d, hash, pos, entries, true, ?e, held);
    switch (i, u) {
      case (#ok a, #ok b) assert a.height == b.height and a.pos == b.pos and a.piece == b.piece and a.complete == b.complete;
      case (#err a, #err b) if (a != b) Runtime.trap("inspect says " # a # ", the update " # b);
      case (#ok _, #err e) if (not e.contains(#text "failed a check")) Runtime.trap("the update alone rejects: " # e);
      case (#err e, #ok _) Runtime.trap("inspect rejects what the update accepts: " # e);
    };
    u;
  };

  // `pushBoth`, then one step of the chain that applies, with `budget`, as
  // the chain's first step after a push_raw: #err with the push's error or
  // the step's failed check; else the push's answer, `complete` whether
  // the block is applied now.
  public func pushStep(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, hash : Blob, pos : Nat, entries : [RawBlocks.Entry], budget : () -> Bool) : Result.Result<RawBlocks.RawOk, Text> {
    let ok = switch (pushBoth(d, raw, c, e, hash, pos, entries)) {
      case (#ok ok) ok;
      case (#err why) return #err why;
    };
    if (raw.workPending(c, e)) switch (raw.step(c, d, e, budget)) {
      case (?why) return #err why;
      case null {};
    };
    #ok { ok with complete = raw.newest == ?(hash, ok.height) };
  };

  // Steps of the chain that applies while work is pending, each with a
  // budget of `perCall`. The number of steps.
  public func drain(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, perCall : Nat) : Nat {
    var calls = 0;
    while (raw.workPending(c, e)) {
      ignore raw.step(c, d, e, steps(perCall));
      calls += 1;
    };
    calls;
  };

  // Upload block `b`'s raw transactions, `perChunk` to a chunk, each push
  // followed by steps with a budget of `perCall` until no work is pending.
  // The number of pushes and steps. The block must be next.
  public func uploadRaw(d : Sha256.Digest, raw : RawBlocks.State, c : Chain.State, e : BlockEngine.Engine, b : Blk, perChunk : Nat, perCall : Nat) : Nat {
    uploadWtxids(d, raw, c, e, b);
    let n = b.txs.size();
    var pos = 0;
    var calls = 0;
    while (pos < n) {
      var end = pos;
      var bytes = 0;
      label cut while (end < n and end < pos + perChunk) {
        let t = b.txs[end].full;
        if (end > pos and bytes + t.size() > 900_000) break cut;
        bytes += t.size();
        end += 1;
      };
      let entries = Array.tabulate<RawBlocks.Entry>(end - pos : Nat, func(i) = #whole(b.txs[pos + i].full));
      let ok = get(pushBoth(d, raw, c, e, b.hash, pos, entries));
      assert ok.pos == end;
      calls += 1 + drain(d, raw, c, e, perCall);
      pos := end;
    };
    calls;
  };

  // The record's fee fields that block `b` should get: the fees, and the
  // fee-rate percentiles from each transaction's fee (by `fee(i)`, for
  // transaction i >= 1).
  public func expectedFees(b : Blk, fee : Nat -> Nat) : (Nat, [Nat]) {
    var total = 0;
    let rates = List.empty<Nat64>();
    var i = 1;
    while (i < b.txs.size()) {
      total += fee(i);
      let w = weight(b.txs[i]);
      rates.add(BlockEngine.pack(BlockEngine.feeRate(fee(i), w), w.toNat32()));
      i += 1;
    };
    (total, BlockEngine.percentiles(rates.toArray()));
  };
};
