// The type byte and payload of an address record (docs/utxo-set-spec.md,
// "Address record"): an output script as (type, payload), and back, byte
// for byte. Pure: no state.
//
//   type   script                               payload
//   0      P2PKH  `76 a9 14 <20> 88 ac`         the 20-byte hash
//   1      P2SH   `a9 14 <20> 87`               the 20-byte hash
//   2      P2WPKH `00 14 <20>`                  the 20-byte hash
//   3      P2WSH  `00 20 <32>`                  the 32-byte hash
//   4      P2TR   `51 20 <32>`                  the 32-byte key
//   5, 6   P2PK   `21 02 <32> ac`, `21 03 <32> ac`  the x-coordinate
//   7–39   any other script of 0–32 bytes,      the script, zero-padded
//          length = type − 7                    to 32 bytes
//   40     any other script of 33–10,000 bytes  allocator pointer (4) and
//                                               length (2), the rest zero
//
// Types 0–2 have 20-byte payloads (the first address map), the others 32.
// Templates are byte patterns (Script.isP2pkh etc.): a P2PK key that isn't
// on the curve is still type 5 or 6, and a script that matches a template
// never takes a length type. Scripts that Core's `IsUnspendable` rejects
// (OP_RETURN first, or over 10,000 bytes) have no type: they're never
// stored. Bit 7 of the record's type byte is the probed flag; types here
// are below 128 and never carry it.
//
// Byte order (decided here; the spec leaves it open): the pointer and the
// length in a type-40 payload are little-endian, as everywhere else in
// the canister's layouts.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";

import Bytes "mo:bitcoin-primitives/Bytes";
import Script "mo:bitcoin-primitives/Script";

module {

  public let P2PKH : Nat8 = 0;
  public let P2SH : Nat8 = 1;
  public let P2WPKH : Nat8 = 2;
  public let P2WSH : Nat8 = 3;
  public let P2TR : Nat8 = 4;
  public let P2PK_EVEN : Nat8 = 5; // key prefix 02
  public let P2PK_ODD : Nat8 = 6; // key prefix 03
  public let SHORT : Nat8 = 7; // type of the empty script; SHORT + n for n bytes, n <= 32
  public let LONG : Nat8 = 40;

  public let MAX_SHORT : Nat = 32; // longest script of a length type

  public type Class = {
    // Types 0–39: the script is the type and the payload alone.
    #short : (Nat8, Blob);
    // Type 40: 33 to 10,000 bytes, stored whole in the allocator; the
    // payload is `longPayload(pointer, size)`.
    #long;
    // Never stored (Core's `IsUnspendable`).
    #unspendable;
  };

  // The payload size of `t` (types 0–40): 20 for types 0–2 (the first
  // address map), 32 for the others.
  public func payloadSize(t : Nat8) : Nat = if (t <= P2WPKH) 20 else 32;

  // The class of an output script.
  public func classify(script : Blob) : Class {
    if (Script.isUnspendable(script)) return #unspendable;
    let n = script.size();
    if (Script.isP2pkh(script)) return #short(P2PKH, Bytes.slice(script, 3, 20));
    if (Script.isP2sh(script)) return #short(P2SH, Bytes.slice(script, 2, 20));
    if (Script.isP2wpkh(script)) return #short(P2WPKH, Bytes.slice(script, 2, 20));
    if (Script.isP2wsh(script)) return #short(P2WSH, Bytes.slice(script, 2, 32));
    if (Script.isP2tr(script)) return #short(P2TR, Bytes.slice(script, 2, 32));
    if (Script.isP2pkCompressed(script)) {
      return #short(if (script[1] == 0x02) P2PK_EVEN else P2PK_ODD, Bytes.slice(script, 2, 32));
    };
    if (n <= MAX_SHORT) {
      let padded = Array.tabulate<Nat8>(32, func(i) = if (i < n) script[i] else 0).toBlob();
      return #short(SHORT + n.toNat8(), padded);
    };
    #long;
  };

  // The script of type `t` (0–39) and its payload: the inverse of
  // `classify` on #short. Traps on type 40 or above (a long script is in
  // the allocator) and on a payload of the wrong size.
  public func script(t : Nat8, payload : Blob) : Blob {
    if (t >= LONG) Runtime.trap("AddressType.script: not a short type");
    if (payload.size() != payloadSize(t)) Runtime.trap("AddressType.script: payload size");
    if (t == P2PKH) return Script.p2pkh(payload);
    if (t == P2SH) return Script.p2sh(payload);
    if (t == P2WPKH) return Script.witness(0, payload);
    if (t == P2WSH) return Script.witness(0, payload);
    if (t == P2TR) return Script.witness(1, payload);
    if (t == P2PK_EVEN or t == P2PK_ODD) {
      return Script.p2pk(Bytes.concat([if (t == P2PK_EVEN) "\02" else "\03", payload]));
    };
    Bytes.slice(payload, 0, (t - SHORT).toNat());
  };

  // The payload of a type-40 record: `pointer` (4 bytes LE), `size` (the
  // script's length, 33–10,000, 2 bytes LE), then 26 zero bytes.
  public func longPayload(pointer : Nat32, size : Nat) : Blob {
    if (size <= MAX_SHORT or size > Script.MAX_SCRIPT_SIZE) Runtime.trap("AddressType.longPayload: size");
    let out = Array.tabulate<Nat8>(
      32,
      func(i) {
        switch (i) {
          case 0 (pointer & 0xff).toNat16().toNat8();
          case 1 ((pointer >> 8) & 0xff).toNat16().toNat8();
          case 2 ((pointer >> 16) & 0xff).toNat16().toNat8();
          case 3 (pointer >> 24).toNat16().toNat8();
          case 4 (size % 256).toNat8();
          case 5 (size / 256).toNat8();
          case _ 0;
        };
      },
    );
    out.toBlob();
  };

  // (pointer, size) of a type-40 payload.
  public func longRef(payload : Blob) : (Nat32, Nat) {
    if (payload.size() != 32) Runtime.trap("AddressType.longRef: payload size");
    (Bytes.readLE32(payload, 0), Bytes.readLE16(payload, 4).toNat());
  };

};
