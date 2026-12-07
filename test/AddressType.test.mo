// Tests for AddressType: every class of output script, its type byte and
// payload, and the round trip script -> (type, payload) -> script on all of
// them and on bitcoin-primitives' script fixtures, copied to test/fixtures
// (real mainnet outputs, scriptSigs, witness scripts, rust-bitcoin's
// vectors).

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";

import Header "mo:bitcoin-primitives/Header";
import Script "mo:bitcoin-primitives/Script";

import AddressType "../src/block_explorer/AddressType";
import S "fixtures/Scripts";
import T "fixtures/Txs";

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);

// `n` bytes: `first`, then `rest`.
func filled(n : Nat, first : Nat8, rest : Nat8) : Blob = Array.tabulate<Nat8>(n, func(i) = if (i == 0) first else rest).toBlob();

func zeros(n : Nat) : Text {
  var t = "";
  var i = 0;
  while (i < n) { t #= "00"; i += 1 };
  t;
};

let H20 = "751e76e8199196d454941c45d1b3a323f1433bd6";
let H32 = "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";
let X_OFF_CURVE = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"; // x >= p

// "t payload" for a short class, "long", or "unspendable".
func shown(c : AddressType.Class) : Text = switch (c) {
  case (#short(t, p)) debug_show t # " " # hex(p);
  case (#long) "long";
  case (#unspendable) "unspendable";
};

// The classification is consistent with the script: a short class gives
// back the script, a long one is 33–10,000 bytes, an unspendable one is
// Core's IsUnspendable.
func roundTrip(s : Blob) {
  switch (AddressType.classify(s)) {
    case (#short(t, p)) {
      if (t >= AddressType.LONG) Runtime.trap("short type " # debug_show t);
      expect.nat(p.size()).equal(AddressType.payloadSize(t));
      expect.text(hex(AddressType.script(t, p))).equal(hex(s));
    };
    case (#long) {
      assert not Script.isUnspendable(s);
      assert s.size() > AddressType.MAX_SHORT and s.size() <= Script.MAX_SCRIPT_SIZE;
    };
    case (#unspendable) assert Script.isUnspendable(s);
  };
};

suite(
  "AddressType.classify",
  func() {
    test(
      "templates: types 0 to 6 and their payloads",
      func() {
        let cases : [(Text, Text)] = [
          ("76a914" # H20 # "88ac", "0 " # H20),
          ("a914" # H20 # "87", "1 " # H20),
          ("0014" # H20, "2 " # H20),
          ("0020" # H32, "3 " # H32),
          ("5120" # H32, "4 " # H32),
          ("2102" # H32 # "ac", "5 " # H32),
          ("2103" # H32 # "ac", "6 " # H32),
          ("2102" # X_OFF_CURVE # "ac", "5 " # X_OFF_CURVE), // not a valid key: still type 5
          ("2103" # X_OFF_CURVE # "ac", "6 " # X_OFF_CURVE),
        ];
        for ((s, want) in cases.values()) {
          expect.text(s # ": " # shown(AddressType.classify(unhex(s)))).equal(s # ": " # want);
          roundTrip(unhex(s));
        };
      },
    );

    test(
      "scripts of 0 to 32 bytes: type 7 + length, zero-padded",
      func() {
        let cases : [(Text, Nat8)] = [
          ("", 7),
          ("51", 8), // OP_TRUE
          ("00", 8),
          ("5100", 9), // a trailing zero survives: the length is in the type
          ("51024e73", 11), // P2A
          ("5c020000", 11), // witness v12, 2-byte program
          ("736372697074", 13),
          ("0014" # H20 # "00", 30), // P2WPKH with a trailing byte
          ("0015" # H20 # "00", 30), // witness v0, 21 bytes
          ("76a914" # H20 # "88ad", 32), // P2PKH with OP_CHECKSIGVERIFY
          ("5101ff", 10),
        ];
        for ((s, t) in cases.values()) {
          let n = s.size() / 2;
          let want = debug_show t # " " # s # zeros(32 - n : Nat);
          expect.text(s # ": " # shown(AddressType.classify(unhex(s)))).equal(s # ": " # want);
          roundTrip(unhex(s));
        };
        // Every length, filled with OP_NOP.
        var n = 0;
        while (n <= 32) {
          let s = filled(n, 0x61, 0x61);
          switch (AddressType.classify(s)) {
            case (#short(t, _)) expect.nat(t.toNat()).equal(7 + n);
            case (c) expect.text(shown(c)).equal("short");
          };
          roundTrip(s);
          n += 1;
        };
      },
    );

    test(
      "scripts of 33 to 10,000 bytes that match no template are long",
      func() {
        let k33 = "21" # "02" # H32;
        let k65 = "41" # "04" # H32 # H32;
        let cases = [
          "2104" # H32 # "ac", // 35 bytes, prefix 04
          k65 # "ac", // uncompressed P2PK
          "51" # k33 # "51ae", // 1-of-1 multisig, 37 bytes
          "51" # k65 # "51ae", // 69 bytes
          "51" # k33 # k33 # "52ae", // 71 bytes
          "51" # k65 # k33 # "52ae", // 103 bytes
          "52" # k33 # k33 # k33 # "53ae", // 105 bytes
          "51" # k65 # k65 # "52ae", // 135 bytes
          "51" # k65 # k65 # k65 # "53ae", // 201 bytes
          "0021" # H32 # "00", // 35 bytes
          "5120" # H32 # "00", // P2TR with a trailing byte
          "0120" # H32, // 34 bytes like P2WSH, but 0x01 isn't OP_0
          "61" # H32, // exactly 33 bytes
        ];
        for (s in cases.values()) {
          expect.text(s # ": " # shown(AddressType.classify(unhex(s)))).equal(s # ": long");
          roundTrip(unhex(s));
        };
        expect.text(shown(AddressType.classify(filled(10_000, 0x00, 0x00)))).equal("long");
        expect.text(shown(AddressType.classify(filled(10_000, 0x51, 0x6a)))).equal("long");
      },
    );

    test(
      "OP_RETURN first, or over 10,000 bytes: unspendable",
      func() {
        for (s in ["6a", "6a00", "6a" # H32, "6a24aa21a9ed" # H32].values()) {
          expect.text(s # ": " # shown(AddressType.classify(unhex(s)))).equal(s # ": unspendable");
        };
        expect.text(shown(AddressType.classify(filled(10_000, 0x6a, 0x00)))).equal("unspendable");
        expect.text(shown(AddressType.classify(filled(10_001, 0x00, 0x00)))).equal("unspendable");
        expect.text(shown(AddressType.classify(filled(10_001, 0x51, 0x51)))).equal("unspendable");
      },
    );

    test(
      "round trip on bitcoin-primitives' script and transaction fixtures",
      func() {
        for (o in S.ESPLORA_OUTPUTS.values()) roundTrip(unhex(o.script));
        for ((s, _) in S.ESPLORA_SCRIPTSIGS.values()) roundTrip(unhex(s));
        for ((s, _) in S.ESPLORA_WITNESS_SCRIPTS.values()) roundTrip(unhex(s));
        for ((s, _) in S.RUST_BITCOIN.values()) roundTrip(unhex(s));
        for (e in T.ESPLORA.values()) for (o in e.outputs.values()) roundTrip(unhex(o.script));
        for (e in T.CORE.values()) for (o in e.outputs.values()) roundTrip(unhex(o.script));
      },
    );

    test(
      "a short script equal to a template's length but not its pattern",
      func() {
        // 22, 23, 25 bytes like P2WPKH, P2SH, P2PKH, but a byte off: length
        // types 29, 30, 32, never 0–2.
        for ((s, t) in [("0114" # H20, 29 : Nat8), ("a914" # H20 # "88", 30 : Nat8), ("76a914" # H20 # "87ac", 32 : Nat8)].values()) {
          switch (AddressType.classify(unhex(s))) {
            case (#short(got, _)) expect.nat(got.toNat()).equal(t.toNat());
            case (c) expect.text(shown(c)).equal("short");
          };
        };
      },
    );
  },
);

suite(
  "AddressType payloads",
  func() {
    test(
      "payload sizes; every type below 128",
      func() {
        var t : Nat8 = 0;
        while (t <= AddressType.LONG) {
          expect.nat(AddressType.payloadSize(t)).equal(if (t <= 2) 20 else 32);
          assert t < 128;
          t += 1;
        };
        assert AddressType.SHORT + AddressType.MAX_SHORT.toNat8() + 1 == AddressType.LONG;
      },
    );

    test(
      "longPayload and longRef: pointer and length, little-endian",
      func() {
        let cases : [(Nat32, Nat, Text)] = [
          (0, 33, "000000002100"),
          (0x1234_5678, 1_000, "78563412e803"),
          (0xffff_ffff, 10_000, "ffffffff1027"),
        ];
        for ((ptr, size, head) in cases.values()) {
          let p = AddressType.longPayload(ptr, size);
          expect.text(hex(p)).equal(head # zeros(26));
          let (ptr2, size2) = AddressType.longRef(p);
          assert ptr2 == ptr;
          expect.nat(size2).equal(size);
        };
      },
    );
  },
);
