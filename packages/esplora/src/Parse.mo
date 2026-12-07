// How Esplora reads the hashes and numbers in a route's path. A null
// means a malformed parameter, which Esplora answers with
// `Errors.#invalidHex` or `Errors.#invalidNumber`, before it looks
// anything up.
//
// The reference is electrs (Blockstream/electrs, branch new-index,
// src/rest.rs) as blockstream.info serves it.

import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";
import Prim "mo:⛔";

module {

  // The value of a hex digit (either case), or null.
  func nibble(c : Char) : ?Nat8 {
    let v = Prim.charToNat32(c);
    if (v >= 0x30 and v <= 0x39) return ?(v - 0x30).toNat().toNat8();
    if (v >= 0x61 and v <= 0x66) return ?(v - 0x57).toNat().toNat8();
    if (v >= 0x41 and v <= 0x46) return ?(v - 0x37).toNat().toNat8();
    null;
  };

  // A 32-byte hash (block hash or txid) from its 64-digit display hex,
  // either case, in internal byte order (the display is byte-reversed).
  // Null unless exactly 64 hex digits. Never traps.
  public func hash(t : Text) : ?Blob {
    if (t.size() != 64) return null;
    let out = VarArray.repeat<Nat8>(0, 32);
    var i = 0; // digit index; digit pair k is byte 31 - k
    for (c in t.chars()) {
      let n = switch (nibble(c)) { case (?n) n; case null return null };
      let k = 31 - i / 2 : Nat;
      if (i % 2 == 0) out[k] := n << 4 else out[k] := out[k] | n;
      i += 1;
    };
    ?out.toBlob();
  };

  // A Nat in decimal digits only (leading zeros allowed). Null if empty or
  // on any other character, a sign included.
  public func nat(t : Text) : ?Nat {
    if (t.size() == 0) return null;
    var n : Nat = 0;
    let zero = Prim.charToNat32('0');
    for (c in t.chars()) {
      let v32 = Prim.charToNat32(c);
      if (v32 < zero or v32 > zero + 9) return null;
      n := n * 10 + Nat32.toNat(v32 - zero);
    };
    ?n;
  };

};
