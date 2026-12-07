// Tests for Tx: the BIP144 parser, the cheap head walk, CompactSize, the
// stripped ranges and the hashes. Fixtures: Txs.mo (mainnet transactions
// against blockstream.info's answers, Core's tx_valid.json, and
// mutations Core's deserializer rejects).

import { test; suite; expect } "mo:test";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";

import Sha256 "mo:sha2/Sha256";

import Bytes "../src/Bytes";
import Header "../src/Header";
import Tx "../src/Tx";
import F "fixtures/Txs";

let sha = Sha256.new(#sha256);

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);
func display(h : Blob) : Text = Header.bytesToHex(Header.reverse32(h));

func parsed(raw : Blob) : Tx.Tx {
  switch (Tx.parse(raw)) {
    case (#ok tx) tx;
    case (#err e) Runtime.trap("not parsed: " # e);
  };
};

func rejectReason(raw : Blob) : Text {
  switch (Tx.parse(raw)) {
    case (#ok _) "(parsed)";
    case (#err e) e;
  };
};

// Everything the parser reports against an expected transaction.
func check(e : F.Expected) {
  let raw = unhex(e.hex);
  let tx = parsed(raw);
  expect.text(display(Tx.txid(sha, raw, tx))).equal(e.txid);
  expect.text(display(Tx.wtxid(sha, raw))).equal(e.wtxid);
  assert tx.version == e.version;
  assert tx.locktime == e.locktime;
  assert tx.segwit == e.segwit;
  expect.nat(tx.size).equal(e.size);
  expect.nat(tx.strippedSize).equal(e.strippedSize);
  expect.nat(tx.weight).equal(e.weight);
  expect.nat(tx.vsize).equal((e.weight + 3) / 4);
  expect.nat(tx.outputsEnd).equal(e.outputsEnd);
  expect.nat(tx.inputs.size()).equal(e.inputs.size());
  expect.nat(tx.witnesses.size()).equal(e.inputs.size());
  for (k in e.inputs.keys()) {
    let i = tx.inputs[k];
    let x = e.inputs[k];
    expect.text(display(i.prevTxid)).equal(x.txid);
    assert i.prevVout == x.vout;
    expect.text(hex(i.scriptSig)).equal(x.scriptSig);
    assert i.sequence == x.sequence;
    let w = tx.witnesses[k];
    expect.nat(w.size()).equal(x.witness.size());
    for (j in w.keys()) expect.text(hex(w[j])).equal(x.witness[j]);
  };
  expect.nat(tx.outputs.size()).equal(e.outputs.size());
  for (k in e.outputs.keys()) {
    assert tx.outputs[k].value == e.outputs[k].value;
    expect.text(hex(tx.outputs[k].script)).equal(e.outputs[k].script);
  };

  // The stripped ranges hash to the txid and add up to the stripped size.
  var stripped = 0;
  for ((s, t) in Tx.strippedRanges(tx.segwit, tx.outputsEnd, tx.size).values()) stripped += t - s : Nat;
  expect.nat(stripped).equal(e.strippedSize);

  // The cheap walk agrees, on the whole transaction and on the prefix up
  // to the end of the outputs; one byte less is truncated.
  for (prefix in [raw, Bytes.slice(raw, 0, tx.outputsEnd)].values()) {
    switch (Tx.scanHead(prefix)) {
      case (#ok h) {
        assert h.segwit == tx.segwit;
        expect.nat(h.inputs).equal(tx.inputs.size());
        expect.nat(h.outputs).equal(tx.outputs.size());
        expect.nat(h.outputsEnd).equal(tx.outputsEnd);
      };
      case (#err e) expect.text(e).equal("(scanned)");
    };
  };
  switch (Tx.scanHead(Bytes.slice(raw, 0, tx.outputsEnd - 1 : Nat))) {
    case (#ok _) assert false;
    case (#err e) expect.text(e).equal("truncated");
  };
};

suite(
  "Tx.parse",
  func() {
    test(
      "mainnet transactions match blockstream.info",
      func() { for (e in F.ESPLORA.values()) check(e) },
    );

    test(
      "Core tx_valid.json entries",
      func() { for (e in F.CORE.values()) check(e) },
    );

    test(
      "coinbase of block 900,000: its witness is one 32-byte item, the reserved value",
      func() {
        let e = F.ESPLORA[3];
        expect.text(e.txid).equal("21a71ec52cee51aa32db9cb7c1d2a3f016ce9a182403a7d1892761c397c87c4c");
        let raw = unhex(e.hex);
        let tx = parsed(raw);
        assert Tx.isCoinbase(tx);
        assert tx.segwit;
        assert tx.witnesses.size() == 1 and tx.witnesses[0].size() == 1;
        let reserved = tx.witnesses[0][0];
        expect.nat(reserved.size()).equal(32);
        // Outside its stripped form, the bytes are exactly the marker and
        // flag `00 01` and the witness `01 20 ‖ reserved value`.
        assert raw[4] == 0x00 and raw[5] == 0x01;
        let w = tx.outputsEnd;
        assert raw[w] == 0x01 and raw[w + 1] == 0x20;
        assert Bytes.slice(raw, w + 2, 32) == reserved;
        expect.nat(tx.size).equal(tx.strippedSize + 2 + 2 + 32);
      },
    );

    test(
      "isCoinbase",
      func() {
        assert Tx.isCoinbase(parsed(unhex(F.ESPLORA[0].hex))); // genesis
        assert not Tx.isCoinbase(parsed(unhex(F.ESPLORA[1].hex)));
        for (e in F.CORE.values()) assert not Tx.isCoinbase(parsed(unhex(e.hex)));
      },
    );

    test(
      "rejects every mutation (non-minimal CompactSize in each position, flags, sizes)",
      func() {
        for (r in F.REJECTED.values()) {
          let raw = unhex(r.hex);
          expect.text(r.name # ": " # rejectReason(raw)).equal(r.name # ": " # r.reason);
          let head = switch (Tx.scanHead(raw)) {
            case (#ok _) "(accepted)";
            case (#err e) e;
          };
          let want = switch (r.headReason) { case (?w) w; case null "(accepted)" };
          expect.text(r.name # ", head: " # head).equal(r.name # ", head: " # want);
        };
      },
    );

    test(
      "a marker with flag 00 (no inputs, no outputs) is rejected",
      func() {
        // Core deserializes version ‖ 00 00 ‖ locktime as a transaction
        // without inputs or outputs; consensus never accepts one.
        expect.text(rejectReason(unhex("010000000000" # "00000000"))).equal("no inputs");
        switch (Tx.scanHead(unhex("0100000000000000"))) {
          case (#ok _) assert false;
          case (#err e) expect.text(e).equal("no inputs");
        };
      },
    );

    test(
      "every proper prefix is truncated, and the empty blob",
      func() {
        for (e in [F.ESPLORA[3], F.ESPLORA[5], F.CORE[0]].values()) {
          let raw = unhex(e.hex);
          var k = 0;
          while (k < raw.size()) {
            let why = rejectReason(Bytes.slice(raw, 0, k));
            if (why != "truncated") expect.text(debug_show k # ": " # why).equal(debug_show k # ": truncated");
            k += 1;
          };
        };
      },
    );

    test(
      "a count larger than the bytes could hold is truncated before allocating",
      func() {
        // version, 0xfe 0x02000000 inputs (= MAX_SIZE), and nothing else.
        expect.text(rejectReason(unhex("01000000" # "fe00000002"))).equal("truncated");
        // MAX_SIZE + 1
        expect.text(rejectReason(unhex("01000000" # "fe01000002"))).equal("CompactSize above MAX_SIZE");
        // 0xff with 2^32: minimal for its width, but above MAX_SIZE.
        expect.text(rejectReason(unhex("01000000" # "ff0000000001000000"))).equal("CompactSize above MAX_SIZE");
      },
    );
  },
);

suite(
  "CompactSize",
  func() {
    test(
      "readCompactSize: minimal encodings of each width",
      func() {
        let cases : [(Text, Nat, Nat)] = [
          ("00", 0, 1),
          ("fc", 252, 1),
          ("fdfd00", 253, 3),
          ("fdffff", 65_535, 3),
          ("fe00000100", 65_536, 5),
          ("fe00000002", 0x0200_0000, 5),
        ];
        for ((h, v, n) in cases.values()) {
          switch (Tx.readCompactSize(unhex(h), 0)) {
            case (#ok(got, taken)) { expect.nat(got).equal(v); expect.nat(taken).equal(n) };
            case (#err e) expect.text(h # ": " # e).equal(h);
          };
          expect.text(hex(Tx.compactSizeBytes(v))).equal(h);
        };
        expect.text(hex(Tx.compactSizeBytes(0x1_0000_0000))).equal("ff0000000001000000");
        expect.text(hex(Tx.compactSizeBytes(0xffff_ffff_ffff_ffff))).equal("ffffffffffffffffff");
      },
    );

    test(
      "readCompactSize: non-minimal, too large, truncated",
      func() {
        let cases : [(Text, Text)] = [
          ("fd0000", "non-minimal CompactSize"),
          ("fdfc00", "non-minimal CompactSize"),
          ("feffff0000", "non-minimal CompactSize"),
          ("ffffffffff00000000", "non-minimal CompactSize"),
          ("fe01000002", "CompactSize above MAX_SIZE"),
          ("ff0000000001000000", "CompactSize above MAX_SIZE"),
          ("", "truncated"),
          ("fd", "truncated"),
          ("fdfd", "truncated"),
          ("fe000001", "truncated"),
          ("ff00000000010000", "truncated"),
        ];
        for ((h, want) in cases.values()) {
          switch (Tx.readCompactSize(unhex(h), 0)) {
            case (#ok _) expect.text(h).equal(want);
            case (#err e) expect.text(h # ": " # e).equal(h # ": " # want);
          };
        };
        // An offset past the end.
        switch (Tx.readCompactSize(unhex("00"), 2)) {
          case (#ok _) assert false;
          case (#err e) expect.text(e).equal("truncated");
        };
      },
    );
  },
);
