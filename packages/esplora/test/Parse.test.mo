// Tests for Parse (hashes and numbers in a path) and Errors (the answers
// to what doesn't parse or isn't found).

import { test; suite; expect } "mo:test";
import Text "mo:core/Text";

import Header "mo:bitcoin-primitives/Header";

import Errors "../src/Errors";
import Parse "../src/Parse";

let HASH = "0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af";
let Z62 = "00000000000000000000000000000000000000000000000000000000000000";
let Z63 = Z62 # "0";

suite(
  "Parse.hash",
  func() {
    test(
      "64 hex digits, either case, to internal byte order",
      func() {
        let want = ?Header.reverse32(Header.hexToBlob(HASH));
        assert Parse.hash(HASH) == want;
        assert Parse.hash(HASH.toUpper()) == want;
        // Byte order: the first display byte is the last internal one.
        switch (Parse.hash("01" # Z62)) {
          case (?h) assert h.size() == 32 and h[31] == 0x01 and h[0] == 0x00;
          case null assert false;
        };
        assert Parse.hash("abcdefABCDEF0123456789abcdefABCDEF0123456789abcdefABCDEF01234567") != null;
      },
    );

    test(
      "anything else is null, never a trap",
      func() {
        for (
          t in [
            "",
            "zz",
            "abc",
            Z63,
            HASH # "0",
            "zz" # Z62,
            "0x" # Z62,
            " " # Z63,
            Z63 # " ",
            "g" # Z63,
            "é" # Z63,
          ].values()
        ) {
          expect.bool(Parse.hash(t) == null).isTrue();
        };
      },
    );
  },
);

suite(
  "Parse.nat",
  func() {
    test(
      "decimal digits only",
      func() {
        assert Parse.nat("0") == ?0;
        assert Parse.nat("100002") == ?100_002;
        assert Parse.nat("007") == ?7;
        assert Parse.nat("340282366920938463463374607431768211456") == ?340_282_366_920_938_463_463_374_607_431_768_211_456;
        for (t in ["", "x", "-1", "+1", "1.0", " 1", "1 ", "0x10", "١"].values()) {
          expect.bool(Parse.nat(t) == null).isTrue();
        };
      },
    );
  },
);

suite(
  "Errors",
  func() {
    test(
      "electrs's status codes and texts",
      func() {
        let cases : [(Errors.Error, Nat16, Text)] = [
          (#invalidHex, 400, "Invalid hex string"),
          (#invalidNumber, 400, "Invalid number"),
          (#blockNotFound, 404, "Block not found"),
          (#txNotFound, 404, "Transaction not found"),
          (#txNotFoundOrUnconfirmed, 404, "Transaction not found or is unconfirmed"),
          (#txIndexOutOfRange, 404, "tx index out of range"),
        ];
        for ((e, status, text) in cases.values()) {
          assert Errors.status(e) == status;
          expect.text(Errors.text(e)).equal(text);
        };
      },
    );
  },
);
