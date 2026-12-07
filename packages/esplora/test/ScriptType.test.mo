// Tests for ScriptType: Esplora's `scriptpubkey_type` against
// blockstream.info's answers (fixtures/ScriptTypes.mo), every name, the
// order of the tests and the edges.

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Header "mo:bitcoin-primitives/Header";

import ScriptType "../src/ScriptType";
import F "fixtures/ScriptTypes";

func unhex(t : Text) : Blob = Header.hexToBlob(t);

// `n` bytes: `first`, then zeros.
func filled(n : Nat, first : Nat8) : Blob = Array.tabulate<Nat8>(n, func(i) = if (i == 0) first else 0).toBlob();

let H20 = "751e76e8199196d454941c45d1b3a323f1433bd6";
let H32 = "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";

suite(
  "ScriptType.of",
  func() {
    test(
      "output scripts match blockstream.info's scriptpubkey_type",
      func() {
        for ((script, want) in F.ESPLORA_OUTPUTS.values()) {
          expect.text(script # ": " # ScriptType.of(unhex(script))).equal(script # ": " # want);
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
          expect.text(s # ": " # ScriptType.of(unhex(s))).equal(s # ": " # want);
        };
        expect.text(ScriptType.of(filled(10_001, 0x00))).equal("unknown");
        expect.text(ScriptType.of(filled(10_001, 0x6a))).equal("op_return");
      },
    );
  },
);
