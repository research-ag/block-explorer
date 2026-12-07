// Tests for Script: Core's IsUnspendable, the templates, witness programs,
// the builders, and the disassembly against blockstream.info and
// rust-bitcoin's own test vectors (fixtures/Scripts.mo).

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Header "../src/Header";
import Script "../src/Script";
import S "fixtures/Scripts";

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);

// `n` bytes: `first`, then zeros.
func filled(n : Nat, first : Nat8) : Blob = Array.tabulate<Nat8>(n, func(i) = if (i == 0) first else 0).toBlob();

let H20 = "751e76e8199196d454941c45d1b3a323f1433bd6";
let H32 = "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";

suite(
  "Script.isUnspendable",
  func() {
    test(
      "OP_RETURN first, or over 10,000 bytes; nothing else",
      func() {
        assert not Script.isUnspendable("");
        assert Script.isUnspendable("\6a");
        assert Script.isUnspendable(unhex("6a0401020304"));
        assert not Script.isUnspendable(unhex("516a")); // OP_RETURN not first
        assert not Script.isUnspendable(unhex("00"));
        assert not Script.isUnspendable(unhex("bb")); // OP_RETURN_187 isn't OP_RETURN
      },
    );

    test(
      "scripts of 10,000 and 10,001 bytes",
      func() {
        assert not Script.isUnspendable(filled(10_000, 0x00));
        assert Script.isUnspendable(filled(10_000, 0x6a));
        assert Script.isUnspendable(filled(10_001, 0x00));
        assert Script.isUnspendable(filled(10_001, 0x51));
      },
    );
  },
);

suite(
  "Script templates",
  func() {
    test(
      "each template matches its own pattern and no other",
      func() {
        let p2pkh = unhex("76a914" # H20 # "88ac");
        let p2sh = unhex("a914" # H20 # "87");
        let p2wpkh = unhex("0014" # H20);
        let p2wsh = unhex("0020" # H32);
        let p2tr = unhex("5120" # H32);
        let p2pk2 = unhex("2102" # H32 # "ac");
        let p2pk3 = unhex("2103" # H32 # "ac");
        let all = [p2pkh, p2sh, p2wpkh, p2wsh, p2tr, p2pk2, p2pk3];
        let preds = [Script.isP2pkh, Script.isP2sh, Script.isP2wpkh, Script.isP2wsh, Script.isP2tr, Script.isP2pkCompressed, Script.isP2pkCompressed];
        for (i in all.keys()) {
          for (j in preds.keys()) {
            let want = i == j or (i >= 5 and j >= 5);
            if (preds[j](all[i]) != want) expect.text(hex(all[i]) # " / " # debug_show j).equal("");
          };
        };
      },
    );

    test(
      "near misses match no template",
      func() {
        let misses = [
          "76a914" # H20 # "88ad", // OP_CHECKSIGVERIFY
          "76a915" # H20 # "0088ac", // 21-byte push
          "76a914" # H20 # "88ac00", // trailing byte
          "a914" # H20 # "88",
          "a914" # H20,
          "0015" # H20 # "00", // version 0, 21 bytes
          "0014" # H20 # "00",
          "0120" # H32, // not a version opcode
          "5220" # H32, // version 2
          "5120" # H32 # "00",
          "2104" # H32 # "ac", // prefix 04
          "2102" # H32 # "ad",
          "4104" # H32 # H32 # "ac", // uncompressed
          "",
        ];
        for (m in misses.values()) {
          let s = unhex(m);
          if (Script.isP2pkh(s) or Script.isP2sh(s) or Script.isP2wpkh(s) or Script.isP2wsh(s) or Script.isP2tr(s) or Script.isP2pkCompressed(s)) {
            expect.text(m).equal("(no template)");
          };
        };
      },
    );

    test(
      "builders produce the templates",
      func() {
        let h20 = unhex(H20);
        let h32 = unhex(H32);
        expect.text(hex(Script.p2pkh(h20))).equal("76a914" # H20 # "88ac");
        expect.text(hex(Script.p2sh(h20))).equal("a914" # H20 # "87");
        expect.text(hex(Script.witness(0, h20))).equal("0014" # H20);
        expect.text(hex(Script.witness(0, h32))).equal("0020" # H32);
        expect.text(hex(Script.witness(1, h32))).equal("5120" # H32);
        expect.text(hex(Script.witness(16, unhex("751e")))).equal("6002751e");
        expect.text(hex(Script.p2pk(unhex("02" # H32)))).equal("2102" # H32 # "ac");
        assert Script.isP2pkCompressed(Script.p2pk(unhex("03" # H32)));
      },
    );
  },
);

suite(
  "Script.witnessProgram",
  func() {
    test(
      "version opcodes and one push of 2 to 40 bytes",
      func() {
        let cases : [(Text, ?(Nat8, Text))] = [
          ("0014" # H20, ?(0, H20)),
          ("0020" # H32, ?(0, H32)),
          ("5120" # H32, ?(1, H32)),
          ("51024e73", ?(1, "4e73")), // P2A
          ("6002751e", ?(16, "751e")),
          ("0015" # H20 # "00", ?(0, H20 # "00")), // v0, 21 bytes: a program, no address
          ("5128" # H20 # H20, ?(1, H20 # H20)), // 40 bytes
          ("5129" # H20 # H20 # "00", null), // 41 bytes
          ("5101ff", null), // 1 byte
          ("0110020001", null), // 0x01 isn't a version opcode
          ("604c020001", null), // the push must be direct
          ("4f020001", null), // OP_1NEGATE
          ("0014" # H20 # "00", null), // trailing byte
          ("", null),
        ];
        for ((s, want) in cases.values()) {
          let got = switch (Script.witnessProgram(unhex(s))) {
            case (?(v, p)) debug_show v # " " # hex(p);
            case null "null";
          };
          let w = switch (want) { case (?(v, p)) debug_show v # " " # p; case null "null" };
          expect.text(s # ": " # got).equal(s # ": " # w);
        };
      },
    );
  },
);

suite(
  "Script.asm",
  func() {
    test(
      "output scripts match blockstream.info's scriptpubkey_asm",
      func() {
        for (o in S.ESPLORA_OUTPUTS.values()) expect.text(Script.asm(unhex(o.script))).equal(o.asm);
      },
    );

    test(
      "scriptSigs and witness scripts match blockstream.info",
      func() {
        for ((s, a) in S.ESPLORA_SCRIPTSIGS.values()) expect.text(Script.asm(unhex(s))).equal(a);
        for ((s, a) in S.ESPLORA_WITNESS_SCRIPTS.values()) expect.text(Script.asm(unhex(s))).equal(a);
      },
    );

    test(
      "rust-bitcoin's script_asm vectors, truncated pushes included",
      func() {
        for ((s, a) in S.RUST_BITCOIN.values()) expect.text(Script.asm(unhex(s))).equal(a);
      },
    );

    test(
      "the empty script, cut-off lengths after an opcode, empty pushes",
      func() {
        expect.text(Script.asm("")).equal("");
        expect.text(Script.asm(unhex("004c"))).equal("OP_0<unexpected end>");
        expect.text(Script.asm(unhex("51" # "4e010000"))).equal("OP_PUSHNUM_1<unexpected end>");
        expect.text(Script.asm(unhex("4c00"))).equal("OP_PUSHDATA1");
        expect.text(Script.asm(unhex("4d0000" # "51"))).equal("OP_PUSHDATA2 OP_PUSHNUM_1");
        expect.text(Script.asm(unhex("4c01ab" # "4e01000000cd"))).equal("OP_PUSHDATA1 ab OP_PUSHDATA4 cd");
        expect.text(Script.asm(unhex("6a" # "02abcd" # "03ef"))).equal("OP_RETURN OP_PUSHBYTES_2 abcd OP_PUSHBYTES_3 <push past end>");
      },
    );

    test(
      "opcode names",
      func() {
        let cases : [(Text, Text)] = [
          ("4f", "OP_PUSHNUM_NEG1"),
          ("50", "OP_RESERVED"),
          ("51", "OP_PUSHNUM_1"),
          ("60", "OP_PUSHNUM_16"),
          ("61", "OP_NOP"),
          ("65", "OP_VERIF"),
          ("6a", "OP_RETURN"),
          ("7e", "OP_CAT"),
          ("87", "OP_EQUAL"),
          ("a9", "OP_HASH160"),
          ("ac", "OP_CHECKSIG"),
          ("ae", "OP_CHECKMULTISIG"),
          ("b0", "OP_NOP1"),
          ("b1", "OP_CLTV"),
          ("b2", "OP_CSV"),
          ("b9", "OP_NOP10"),
          ("ba", "OP_CHECKSIGADD"),
          ("bb", "OP_RETURN_187"),
          ("fe", "OP_RETURN_254"),
          ("ff", "OP_INVALIDOPCODE"),
        ];
        for ((s, a) in cases.values()) expect.text(Script.asm(unhex(s))).equal(a);
      },
    );
  },
);

suite(
  "Script.esploraType",
  func() {
    test(
      "output scripts match blockstream.info's scriptpubkey_type",
      func() {
        for (o in S.ESPLORA_OUTPUTS.values()) {
          expect.text(o.script # ": " # Script.esploraType(unhex(o.script))).equal(o.script # ": " # o.esploraType);
        };
      },
    );

    test(
      "every name, the order of the tests, and the edges",
      func() {
        let k33 = "02" # H32;
        let k65 = "04" # H32 # H32;
        let cases : [(Text, Text)] = [
          ("", "empty"),
          ("6a", "op_return"),
          ("6a" # "21" # k33 # "ac", "op_return"),
          ("21" # k33 # "ac", "p2pk"),
          ("21" # "04" # H32 # "ac", "p2pk"), // any 33 bytes: the key isn't checked
          ("21" # "ff" # H32 # "ac", "p2pk"),
          ("41" # k65 # "ac", "p2pk"),
          ("41" # "02" # H32 # H32 # "ac", "p2pk"),
          ("21" # k33 # "ad", "unknown"), // OP_CHECKSIGVERIFY
          ("21" # k33, "unknown"),
          ("20" # H32 # "ac", "unknown"), // 32-byte key
          ("76a914" # H20 # "88ac", "p2pkh"),
          ("a914" # H20 # "87", "p2sh"),
          ("0014" # H20, "v0_p2wpkh"),
          ("0020" # H32, "v0_p2wsh"),
          ("5120" # H32, "v1_p2tr"),
          ("0015" # H20 # "00", "unknown"), // witness v0, 21 bytes
          ("5220" # H32, "unknown"), // witness v2
          ("51024e73", "unknown"), // P2A
          ("51" # "21" # k33 # "51ae", "unknown"), // bare multisig
          ("51", "unknown"),
          ("00", "unknown"),
          ("bb", "unknown"), // OP_RETURN_187 isn't OP_RETURN
          ("50", "unknown"), // OP_RESERVED
        ];
        for ((s, want) in cases.values()) {
          expect.text(s # ": " # Script.esploraType(unhex(s))).equal(s # ": " # want);
        };
        expect.text(Script.esploraType(filled(10_001, 0x00))).equal("unknown");
        expect.text(Script.esploraType(filled(10_001, 0x6a))).equal("op_return");
      },
    );

    test(
      "isP2pk takes any key; isP2pkCompressed only 02 and 03",
      func() {
        for (s in ["21" # "02" # H32 # "ac", "21" # "03" # H32 # "ac"].values()) {
          assert Script.isP2pk(unhex(s)) and Script.isP2pkCompressed(unhex(s));
        };
        for (s in ["21" # "04" # H32 # "ac", "21" # "00" # H32 # "ac", "41" # "04" # H32 # H32 # "ac"].values()) {
          assert Script.isP2pk(unhex(s)) and not Script.isP2pkCompressed(unhex(s));
        };
        for (s in ["", "ac", "21" # "02" # H32, "21" # "02" # H32 # "acac", "41" # "04" # H32 # H32 # "00ac", "41" # "04" # H32 # "ac"].values()) {
          assert not Script.isP2pk(unhex(s));
        };
      },
    );
  },
);
