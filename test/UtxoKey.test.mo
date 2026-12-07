// Tests for UtxoKey: the 6- and 7-byte keys of outpoints (F, vout), their
// inverses, the mix constants, and how evenly consecutive F spread over
// the first key byte. Reference values computed in Python:
// key = (F + vout * 2^32) * M mod 2^48 (2^56), big-endian.

import { test; suite; expect } "mo:test";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import VarArray "mo:core/VarArray";

import Header "mo:bitcoin-primitives/Header";

import UtxoKey "../src/block_explorer/UtxoKey";

func hex(b : Blob) : Text = Header.bytesToHex(b);
func unhex(t : Text) : Blob = Header.hexToBlob(t);

// A deterministic pseudo-random sequence (64-bit LCG, top bits).
func lcg(seed : Nat64) : () -> Nat64 {
  var s = seed;
  func() : Nat64 {
    s := s *% 6_364_136_223_846_793_005 +% 1_442_695_040_888_963_407;
    s >> 16;
  };
};

suite(
  "UtxoKey",
  func() {
    test(
      "6-byte keys: reference values",
      func() {
        let cases : [(Nat32, Nat16, Text)] = [
          (0, 0, "000000000000"),
          (1, 0, "9e3779b97f4b"), // the constant itself
          (0, 1, "7f4b00000000"),
          (4_294_967_295, 65_535, "61c8864680b5"),
          (123_456_789, 13_106, "8c17d3cf8027"),
        ];
        for ((f, v, k) in cases.values()) {
          expect.text(hex(UtxoKey.key6(f, v))).equal(k);
          let (f2, v2) = UtxoKey.outpoint6(unhex(k));
          assert f2 == f and v2 == v;
        };
      },
    );

    test(
      "7-byte keys: reference values",
      func() {
        let cases : [(Nat32, Nat32, Text)] = [
          (0, 0, "00000000000000"),
          (1, 65_536, "1b3779b97f4a7d"),
          (4_294_967_295, 16_777_215, "61c8864680b583"),
          (987_654_321, 70_000, "a36577e1ab486d"),
        ];
        for ((f, v, k) in cases.values()) {
          expect.text(hex(UtxoKey.key7(f, v))).equal(k);
          let (f2, v2) = UtxoKey.outpoint7(unhex(k));
          assert f2 == f and v2 == v;
        };
        expect.text(hex(UtxoKey.key7(1, 0))).equal("9e3779b97f4a7d");
      },
    );

    test(
      "the inverse constants",
      func() {
        assert UtxoKey.mix48(UtxoKey.unmix48(1)) == 1;
        assert UtxoKey.unmix48(UtxoKey.mix48(1)) == 1;
        assert UtxoKey.mix56(UtxoKey.unmix56(1)) == 1;
        assert UtxoKey.unmix56(UtxoKey.mix56(1)) == 1;
        // Bits above 48 (56) are ignored.
        assert UtxoKey.mix48(1 << 48 | 5) == UtxoKey.mix48(5);
        assert UtxoKey.mix56(1 << 56 | 5) == UtxoKey.mix56(5);
      },
    );

    test(
      "round trips: edges and pseudo-random outpoints; mix and unmix are inverse",
      func() {
        let fs : [Nat32] = [0, 1, 2, 0xff, 0x100, 0xffff, 0x1_0000, 0x7fff_ffff, 0x8000_0000, 0xffff_fffe, 0xffff_ffff];
        let vs6 : [Nat16] = [0, 1, 0xff, 0x100, 0x7fff, 0xfffe, 0xffff];
        let vs7 : [Nat32] = [0, 1, 0xffff, 0x1_0000, 0x7f_ffff, 0xff_fffe, UtxoKey.MAX_VOUT7];
        for (f in fs.values()) {
          for (v in vs6.values()) {
            let k = UtxoKey.key6(f, v);
            assert k.size() == 6;
            assert UtxoKey.outpoint6(k) == (f, v);
          };
          for (v in vs7.values()) {
            let k = UtxoKey.key7(f, v);
            assert k.size() == 7;
            assert UtxoKey.outpoint7(k) == (f, v);
          };
        };
        let next = lcg(42);
        var i = 0;
        while (i < 2_000) {
          let r = next();
          let f = (r & 0xffff_ffff).toNat32();
          let v6 = ((r >> 32) & 0xffff).toNat32().toNat16();
          let v7 = ((r >> 24) & 0xff_ffff).toNat32();
          assert UtxoKey.outpoint6(UtxoKey.key6(f, v6)) == (f, v6);
          assert UtxoKey.outpoint7(UtxoKey.key7(f, v7)) == (f, v7);
          let y = next();
          assert UtxoKey.mix48(UtxoKey.unmix48(y & 0xffff_ffff_ffff)) == y & 0xffff_ffff_ffff;
          assert UtxoKey.mix56(UtxoKey.unmix56(y & 0xff_ffff_ffff_ffff)) == y & 0xff_ffff_ffff_ffff;
          i += 1;
        };
      },
    );

    test(
      "4,096 consecutive F fill each first-byte value 15 to 17 times",
      func() {
        for (form in [6, 7].values()) {
          for (v in [0, 1, 7].values()) {
            let counts = VarArray.repeat<Nat>(0, 256);
            var f : Nat32 = 0;
            while (f < 4096) {
              let k = if (form == 6) UtxoKey.key6(f, v.toNat16()) else UtxoKey.key7(f, v.toNat32());
              counts[k[0].toNat()] += 1;
              f += 1;
            };
            for (c in counts.values()) {
              if (c < 15 or c > 17) expect.nat(c).equal(16);
            };
          };
        };
      },
    );
  },
);
