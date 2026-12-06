// Keys of the UTXO maps (docs/utxo-set-spec.md, "UTXO entry"): an outpoint
// (F, vout), F the creating transaction's index in the txid trie, mixed
// reversibly so that keys spread like random ones. Pure: no state.
//
// Two forms:
//   - 6 bytes: F (32 bits) and vout < 65,536 (16 bits), mixed mod 2^48;
//     the key of the main UTXO map;
//   - 7 bytes: F and vout < 2^24, mixed mod 2^56; the key of the map of
//     outputs with vout >= 65,536 and of the large-amount map.
//
// The mix: x = F + vout * 2^32 (the outpoint's bytes F ‖ vout read as one
// little-endian number), times an odd constant mod 2^48 (2^56). Its
// inverse multiplies by the constant's inverse. The key is the product in
// big-endian order, so its first bytes, from which the trie takes its root
// index and the levels below, are the product's high bits: those depend on
// every bit of x, and for consecutive F they are Fibonacci hashing, spread
// more evenly than random keys. (Low bits of a product depend only on low
// bits of x, so a little-endian key would be a poor trie key.)
//
// The constants are 2^64 / golden ratio (0x9e3779b97f4a7c15), cut to the
// top 48 and 56 bits and made odd.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Prim "mo:⛔";

module {

  let M48 : Nat64 = 0x9e37_79b9_7f4b;
  let M48_INV : Nat64 = 0x393d_ee21_9263; // M48 * M48_INV = 1 mod 2^48
  let MASK48 : Nat64 = 0xffff_ffff_ffff;

  let M56 : Nat64 = 0x9e_3779_b97f_4a7d;
  let M56_INV : Nat64 = 0x31_42d3_2a1b_fed5; // M56 * M56_INV = 1 mod 2^56
  let MASK56 : Nat64 = 0xff_ffff_ffff_ffff;

  // The mixes on 48- and 56-bit values (higher bits are ignored), and their
  // inverses. Wrapping multiplication mod 2^64 and a mask give the product
  // mod 2^48 (2^56) exactly.
  public func mix48(x : Nat64) : Nat64 = (x *% M48) & MASK48;
  public func unmix48(y : Nat64) : Nat64 = (y *% M48_INV) & MASK48;
  public func mix56(x : Nat64) : Nat64 = (x *% M56) & MASK56;
  public func unmix56(y : Nat64) : Nat64 = (y *% M56_INV) & MASK56;

  // The largest vout of the 7-byte form.
  public let MAX_VOUT7 : Nat32 = 0xff_ffff;

  // The 6-byte key of outpoint (f, vout).
  public func key6(f : Nat32, vout : Nat16) : Blob {
    let y = mix48(f.toNat64() | vout.toNat64() << 32);
    let (_, _, b5, b4, b3, b2, b1, b0) = Prim.explodeNat64(y);
    [b5, b4, b3, b2, b1, b0].toBlob();
  };

  // The outpoint (f, vout) of a 6-byte key.
  public func outpoint6(key : Blob) : (Nat32, Nat16) {
    if (key.size() != 6) Runtime.trap("UtxoKey.outpoint6: key is not 6 bytes");
    let x = unmix48(readBE(key));
    ((x & 0xffff_ffff).toNat32(), (x >> 32).toNat16());
  };

  // The 7-byte key of outpoint (f, vout). Traps if vout > MAX_VOUT7, which
  // no transaction can reach (it would need over 2^24 outputs of 9 bytes).
  public func key7(f : Nat32, vout : Nat32) : Blob {
    if (vout > MAX_VOUT7) Runtime.trap("UtxoKey.key7: vout above 2^24 - 1");
    let y = mix56(f.toNat64() | vout.toNat64() << 32);
    let (_, b6, b5, b4, b3, b2, b1, b0) = Prim.explodeNat64(y);
    [b6, b5, b4, b3, b2, b1, b0].toBlob();
  };

  // The outpoint (f, vout) of a 7-byte key.
  public func outpoint7(key : Blob) : (Nat32, Nat32) {
    if (key.size() != 7) Runtime.trap("UtxoKey.outpoint7: key is not 7 bytes");
    let x = unmix56(readBE(key));
    ((x & 0xffff_ffff).toNat32(), (x >> 32).toNat32());
  };

  // A big-endian number of up to 8 bytes.
  func readBE(b : Blob) : Nat64 {
    var x : Nat64 = 0;
    for (byte in b.values()) x := x << 8 | byte.toNat16().toNat32().toNat64();
    x;
  };

};
