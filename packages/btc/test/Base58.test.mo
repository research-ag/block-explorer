// Tests for Base58: Bitcoin Core's base58_encode_decode.json and
// base58_tests.cpp, and Base58Check round trips.

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Base58 "../src/Base58";
import Header "../src/Header";

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);

func shown(r : ?Blob) : Text = switch (r) { case (?b) hex(b); case null "null" };

// Core's src/test/data/base58_encode_decode.json: (hex, base58).
let CORE : [(Text, Text)] = [
  ("", ""),
  ("61", "2g"),
  ("626262", "a3gV"),
  ("636363", "aPEr"),
  ("73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"),
  ("00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"),
  ("516b6fcd0f", "ABnLTmg"),
  ("bf4f89001e670274dd", "3SEo3LWLoPntC"),
  ("572e4794", "3EFU7m"),
  ("ecac89cad93923c02321", "EJDM8drfXA6uyA"),
  ("10c8511e", "Rt5zm"),
  ("00000000000000000000", "1111111111"),
  ("00000000000000000000000000000000000000000000000000000000000000000000000000000000", "1111111111111111111111111111111111111111"),
  ("00000000000000000000000000000000000000000000000000000000000000000000000000000001", "1111111111111111111111111111111111111112"),
  ("0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ec39d04c37e71e5d591881f6", "111111111111111111111111111111111111111111111111111111111111111111111111111111111111115TYzLYH1udmLdzCLM"),
  ("000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5", "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"),
  ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "1cWB5HCBdLjAuqGGReWE3R3CguuwSjw6RHn39s2yuDRTS5NsBgNiFpWgAnEx6VQi8csexkgYw3mdYrMHr8x9i7aEwP8kZ7vccXWqKDvGv3u1GxFKPuAkn8JCPPGDMf3vMMnbzm6Nh9zh1gcNsMvH3ZNLmP5fSG6DGbbi2tuwMWPthr4boWwCxf7ewSgNQeacyozhKDDQQ1qL5fQFUW52QKUZDZ5fw3KXNQJMcNTcaB723LchjeKun7MuGW5qyCBZYzA1KjofN1gYBV3NqyhQJ3Ns746GNuf9N2pQPmHz4xpnSrrfCvy6TVVz5d4PdrjeshsWQwpZsZGzvbdAdN8MKV5QsBDY"),
  ("271f359e", "zzzzy"),
  ("271f359f", "zzzzz"),
  ("271f35a0", "211111"),
  ("271f35a1", "211112"),
];

suite(
  "Base58",
  func() {
    test(
      "Core's base58_encode_decode.json, both ways",
      func() {
        for ((h, b58) in CORE.values()) {
          expect.text(Base58.encode(unhex(h))).equal(b58);
          expect.text(b58 # ": " # shown(Base58.decode(b58))).equal(b58 # ": " # h);
        };
      },
    );

    test(
      "characters outside the alphabet, NUL and whitespace are rejected",
      func() {
        // Core's base58_tests.cpp, except that whitespace around the
        // string isn't skipped (rust-bitcoin, which Esplora uses, doesn't).
        for (s in ["invalid", "invalid\u{0}", "\u{0}invalid", "bad0IOl", "goodbad0IOl", "good\u{0}bad0IOl", " skip ", "skip\n", "\tskip", "sk ip", "é", "1l"].values()) {
          expect.text(s # ": " # shown(Base58.decode(s))).equal(s # ": null");
        };
        assert Base58.decode("good") != null;
        expect.text(shown(Base58.decode("skip"))).equal("971a55");
      },
    );

    test(
      "leading zero bytes are leading 1s, and back",
      func() {
        var k = 0;
        while (k < 6) {
          let b = Array.tabulate<Nat8>(k + 2, func(i) = if (i < k) 0 else 0x3a).toBlob();
          let s = Base58.encode(b);
          let ones = Array.tabulate<Nat8>(k, func _ = 0x31).toBlob();
          assert s.encodeUtf8().size() > k;
          assert Array.tabulate<Nat8>(k, func(i) = s.encodeUtf8()[i]).toBlob() == ones;
          expect.text(shown(Base58.decode(s))).equal(hex(b));
          k += 1;
        };
      },
    );
  },
);

suite(
  "Base58Check",
  func() {
    test(
      "a P2PKH address: genesis coinbase key's hash",
      func() {
        let payload = unhex("0062e907b15cbf27d5425399ebf6f0fb50ebb88f18");
        expect.text(Base58.encodeCheck(payload)).equal("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        expect.text(shown(Base58.decodeCheck("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))).equal(hex(payload));
      },
    );

    test(
      "round trips, a changed character, too short",
      func() {
        for (h in ["", "00", "05" # "4913b5ec0b8a03049620c8521105d0d750aebb9d", "ff00ff00ff"].values()) {
          let s = Base58.encodeCheck(unhex(h));
          expect.text(shown(Base58.decodeCheck(s))).equal(h);
        };
        // The last character of a valid address, changed.
        for (s in ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN", "2A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"].values()) {
          expect.text(s # ": " # shown(Base58.decodeCheck(s))).equal(s # ": null");
        };
        // Fewer than 4 bytes can't hold the checksum; "zzzzy" is 4 bytes
        // that aren't the empty payload's checksum.
        for (s in ["", "1", "111", "2g", "zzzzy"].values()) {
          expect.text(s # ": " # shown(Base58.decodeCheck(s))).equal(s # ": null");
        };
      },
    );
  },
);
