// Tests for Bech32: BIP173's and BIP350's test vectors (bech32 and
// bech32m strings, segwit addresses), convertBits, and round trips.

import { test; suite; expect } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";

import Bech32 "../src/Bech32";
import Header "../src/Header";
import Script "../src/Script";

func hex(b : Blob) : Text = Header.bytesToHex(b);

func encodingText(e : Bech32.Encoding) : Text = switch (e) {
  case (#bech32) "bech32";
  case (#bech32m) "bech32m";
};

// BIP173: valid Bech32.
let VALID_BECH32 = [
  "A12UEL5L",
  "a12uel5l",
  "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
  "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
  "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
  "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
  "?1ezyfcl",
];

// BIP350: valid Bech32m (and so invalid Bech32).
let VALID_BECH32M = [
  "A1LQFN3A",
  "a1lqfn3a",
  "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
  "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
  "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
  "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
  "?1v759aa",
];

// BIP173's and BIP350's invalid strings; each is invalid under both
// checksums. (0x80 is written as U+0080, two bytes in UTF-8, both
// outside 33–126.)
let INVALID = [
  " 1nwldj5", // HRP character out of range
  "\u{7f}1axkwrx",
  "\u{80}1eym55h",
  "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx", // too long
  "pzry9x0s0muk", // no separator
  "1pzry9x0s0muk", // empty HRP
  "x1b4n0q5v", // invalid data character
  "li1dgmt3", // too short checksum
  "de1lg7wt\u{ff}", // invalid character in checksum
  "A1G7SGD8", // checksum of the uppercase HRP
  "10a06t8", // empty HRP
  "1qzzfhee", // empty HRP
  " 1xj0phk",
  "\u{7f}1g6xzxy",
  "\u{80}1vctc34",
  "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
  "qyrz8wqd2c9m",
  "1qyrz8wqd2c9m",
  "y1b0jsk6g",
  "lt1igcx5c0",
  "in1muywd",
  "mm1crxm3i",
  "au1s5cgom",
  "M1VUXWEZ",
  "16plkw9",
  "1p2gdwpf",
];

// BIP350: valid segwit addresses (hrp, address, scriptPubKey).
let VALID_SEGWIT : [(Text, Text, Text)] = [
  ("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
  ("tb", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
  ("bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"),
  ("bc", "BC1SW50QGDZ25J", "6002751e"),
  ("bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"),
  ("tb", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
  ("tb", "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
  ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
];

// BIP350's invalid segwit addresses, then BIP173's (its v1+ addresses,
// valid before BIP350, are Bech32 and so invalid now).
let INVALID_SEGWIT = [
  "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", // invalid hrp
  "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // Bech32 for v1
  "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", // Bech32 for v2
  "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // Bech32 for v16
  "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", // Bech32m for v0
  "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", // Bech32m for v0
  "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", // invalid character
  "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", // version 17
  "bc1pw5dgrnzv", // 1-byte program
  "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", // 41 bytes
  "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", // v0, 16 bytes
  "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", // mixed case
  "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", // padding over 4 bits
  "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", // non-zero padding
  "bc1gmk9yu", // empty data
  "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
  "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
  "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
  "bc1rw5uspcuh",
  "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
  "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
  "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
  "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
  "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx", // BIP173 v1
  "BC1SW50QA3JX3S", // BIP173 v16
  "bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj", // BIP173 v2
];

func show(r : ?(Text, [Nat8], Bech32.Encoding)) : Text = switch (r) {
  case (?(h, _, e)) h # " " # encodingText(e);
  case null "null";
};

suite(
  "Bech32.decode",
  func() {
    test(
      "BIP173 strings are Bech32, BIP350 strings Bech32m; both re-encode",
      func() {
        for ((list, enc) in [(VALID_BECH32, #bech32), (VALID_BECH32M, #bech32m)].values()) {
          for (s in list.values()) {
            switch (Bech32.decode(s)) {
              case (?(h, data, e)) {
                expect.text(s # ": " # encodingText(e)).equal(s # ": " # encodingText(enc));
                expect.text(Bech32.encode(h, data, e)).equal(s.toLower());
              };
              case null expect.text(s).equal("(decoded)");
            };
          };
        };
      },
    );

    test(
      "invalid strings of both BIPs fail under both checksums",
      func() {
        for (s in INVALID.values()) expect.text(s # ": " # show(Bech32.decode(s))).equal(s # ": null");
      },
    );

    test(
      "a single changed character fails",
      func() {
        let s = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw";
        let b = s.encodeUtf8();
        var i = 7;
        while (i < b.size()) {
          let c = Array.tabulate<Nat8>(b.size(), func(k) = if (k == i) (if (b[k] == 0x71) 0x70 else 0x71) else b[k]).toBlob();
          let ?t = c.decodeUtf8() else return;
          expect.text(t # ": " # show(Bech32.decode(t))).equal(t # ": null");
          i += 1;
        };
      },
    );

    test(
      "90 characters decode, 91 don't",
      func() {
        let s90 = "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j";
        expect.nat(s90.size()).equal(Bech32.MAX_LENGTH);
        assert Bech32.decode(s90) != null;
        // A valid 91-character string: encode doesn't limit the length.
        let data = Array.tabulate<Nat8>(83, func _ = 0);
        let s91 = Bech32.encode("1", data, #bech32);
        expect.nat(s91.size()).equal(91);
        assert Bech32.decode(s91) == null;
      },
    );
  },
);

suite(
  "Bech32.convertBits",
  func() {
    test(
      "8 to 5 and back, padding rules",
      func() {
        let cases : [([Nat8], Nat, Nat, Bool, ?[Nat8])] = [
          ([], 8, 5, true, ?[]),
          ([0xff], 8, 5, true, ?[31, 28]),
          ([31, 28], 5, 8, false, ?[0xff]),
          ([31, 29], 5, 8, false, null), // non-zero padding
          ([0, 0], 5, 8, false, ?[0]), // 2 bits of zero padding
          ([0, 0, 0], 5, 8, false, null), // 7 bits of padding: 5 or more
          ([0, 0, 0, 0, 0, 0, 0, 0], 5, 8, false, ?[0, 0, 0, 0, 0]),
          ([32], 5, 8, true, null), // value too wide
          ([0x75, 0x1e], 8, 5, true, ?[14, 20, 15, 0]), // "w50q", as in BC1SW50Q…
          ([14, 20, 15, 0], 5, 8, false, ?[0x75, 0x1e]),
          ([14, 20, 15, 7], 5, 8, false, null), // non-zero padding
        ];
        for ((v, from, to, pad, want) in cases.values()) {
          expect.text(debug_show (v, from, to, pad) # ": " # debug_show Bech32.convertBits(v, from, to, pad)).equal(debug_show (v, from, to, pad) # ": " # debug_show want);
        };
      },
    );
  },
);

suite(
  "Bech32 segwit addresses",
  func() {
    test(
      "BIP350 valid addresses decode to their scripts and re-encode",
      func() {
        for ((hrp, a, script) in VALID_SEGWIT.values()) {
          switch (Bech32.decodeSegwit(hrp, a)) {
            case (?(v, p)) {
              expect.text(hex(Script.witness(v, p))).equal(script);
              expect.text(Bech32.encodeSegwit(hrp, v, p)).equal(a.toLower());
            };
            case null expect.text(a).equal("(decoded)");
          };
          // The other network's hrp rejects it.
          assert Bech32.decodeSegwit(if (hrp == "bc") "tb" else "bc", a) == null;
        };
      },
    );

    test(
      "invalid addresses fail for both hrps",
      func() {
        for (a in INVALID_SEGWIT.values()) {
          for (hrp in ["bc", "tb"].values()) {
            if (Bech32.decodeSegwit(hrp, a) != null) expect.text(hrp # " " # a).equal("(rejected)");
          };
        };
      },
    );

    test(
      "encodeSegwit round trips every version and program size",
      func() {
        var v : Nat8 = 0;
        while (v <= 16) {
          var n = 2;
          while (n <= 40) {
            if (v != 0 or n == 20 or n == 32) {
              let p = Array.tabulate<Nat8>(n, func(i) = ((i * 37 + v.toNat()) % 256).toNat8()).toBlob();
              let a = Bech32.encodeSegwit("bcrt", v, p);
              switch (Bech32.decodeSegwit("bcrt", a)) {
                case (?(v2, p2)) assert v2 == v and p2 == p;
                case null expect.text(a).equal("(decoded)");
              };
            };
            n += 1;
          };
          v += 1;
        };
      },
    );
  },
);
