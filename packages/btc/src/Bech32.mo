// Bech32 (BIP173) and Bech32m (BIP350) strings, and segwit addresses in
// them, following the BIPs' reference implementations. Pure: no state.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

module {

  public type Encoding = { #bech32; #bech32m };

  // BIP173's limit on the whole string.
  public let MAX_LENGTH : Nat = 90;

  let CHARSET : Blob = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

  // ASCII code -> 5-bit value, either case; 0xff outside the charset.
  let REV : Blob = "\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\0f\ff\0a\11\15\14\1a\1e\07\05\ff\ff\ff\ff\ff\ff\ff\1d\ff\18\0d\19\09\08\17\ff\12\16\1f\1b\13\ff\01\00\03\10\0b\1c\0c\0e\06\04\02\ff\ff\ff\ff\ff\ff\1d\ff\18\0d\19\09\08\17\ff\12\16\1f\1b\13\ff\01\00\03\10\0b\1c\0c\0e\06\04\02\ff\ff\ff\ff\ff";

  // The constant the checksum polymod must leave (BIP350).
  func constant(e : Encoding) : Nat32 {
    switch (e) {
      case (#bech32) 1;
      case (#bech32m) 0x2bc8_30a3;
    };
  };

  // One step of BIP173's `bech32_polymod`.
  func step(chk : Nat32, v : Nat8) : Nat32 {
    let b = chk >> 25;
    var c = ((chk & 0x1ff_ffff) << 5) ^ v.toNat16().toNat32();
    if (b & 1 != 0) c ^= 0x3b6a_57b2;
    if (b & 2 != 0) c ^= 0x2650_8e6d;
    if (b & 4 != 0) c ^= 0x1ea1_19fa;
    if (b & 8 != 0) c ^= 0x3d42_33dd;
    if (b & 16 != 0) c ^= 0x2a14_62b3;
    c;
  };

  // The polymod state after the expanded human-readable part (BIP173's
  // `bech32_hrp_expand`), for lowercase ASCII `hrp`.
  func hrpState(hrp : Blob) : Nat32 {
    var chk : Nat32 = 1;
    for (c in hrp.values()) chk := step(chk, c >> 5);
    chk := step(chk, 0);
    for (c in hrp.values()) chk := step(chk, c & 31);
    chk;
  };

  func lower(c : Nat8) : Nat8 = if (c >= 0x41 and c <= 0x5a) c + 0x20 else c;

  func ascii(bytes : [var Nat8]) : Text {
    switch (bytes.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("Bech32: unreachable (pure ASCII)");
    };
  };

  // The string of human-readable part `hrp` (lowercase ASCII, 1 to 83
  // characters of codes 33 to 126) and 5-bit values `data`, with the
  // checksum of `encoding`. Traps on an invalid `hrp` or a value above 31.
  // Doesn't enforce MAX_LENGTH.
  public func encode(hrp : Text, data : [Nat8], encoding : Encoding) : Text {
    let h = hrp.encodeUtf8();
    let hn = h.size();
    if (hn < 1 or hn > 83) Runtime.trap("Bech32.encode: hrp length");
    for (c in h.values()) {
      if (c < 33 or c > 126 or (c >= 0x41 and c <= 0x5a)) Runtime.trap("Bech32.encode: hrp character");
    };
    let dn = data.size();
    let out = VarArray.repeat<Nat8>(0, hn + 1 + dn + 6);
    var chk = hrpState(h);
    var i = 0;
    while (i < hn) { out[i] := h[i]; i += 1 };
    out[hn] := 0x31; // '1'
    i := 0;
    while (i < dn) {
      let v = data[i];
      if (v > 31) Runtime.trap("Bech32.encode: value above 31");
      chk := step(chk, v);
      out[hn + 1 + i] := CHARSET[v.toNat()];
      i += 1;
    };
    i := 0;
    while (i < 6) { chk := step(chk, 0); i += 1 };
    chk ^= constant(encoding);
    i := 0;
    while (i < 6) {
      let v = (chk >> (5 * (5 - i : Nat)).toNat32()) & 31;
      out[hn + 1 + dn + i] := CHARSET[v.toNat()];
      i += 1;
    };
    ascii(out);
  };

  // Decode a Bech32 or Bech32m string: (lowercase hrp, 5-bit values
  // without the checksum, encoding), or null if it isn't valid in either
  // (BIP173's `bech32_decode` with BIP350's two constants): longer than
  // MAX_LENGTH, a character outside codes 33–126, mixed case, no
  // separator, an empty hrp, fewer than 6 data characters, a data
  // character outside the charset, or a wrong checksum.
  public func decode(text : Text) : ?(Text, [Nat8], Encoding) {
    let s = text.encodeUtf8();
    let n = s.size();
    if (n > MAX_LENGTH) return null;
    var hasLower = false;
    var hasUpper = false;
    var sep : ?Nat = null;
    var i = 0;
    while (i < n) {
      let c = s[i];
      if (c < 33 or c > 126) return null;
      if (c >= 0x61 and c <= 0x7a) hasLower := true;
      if (c >= 0x41 and c <= 0x5a) hasUpper := true;
      if (c == 0x31) sep := ?i;
      i += 1;
    };
    if (hasLower and hasUpper) return null;
    let ?p = sep else return null;
    if (p < 1 or p + 7 > n) return null;
    let hrp = VarArray.repeat<Nat8>(0, p);
    i := 0;
    while (i < p) { hrp[i] := lower(s[i]); i += 1 };
    var chk = hrpState(hrp.toBlob());
    let values = VarArray.repeat<Nat8>(0, n - p - 1 : Nat);
    i := p + 1;
    while (i < n) {
      let v = REV[s[i].toNat()];
      if (v == 0xff) return null;
      chk := step(chk, v);
      values[i - p - 1 : Nat] := v;
      i += 1;
    };
    let encoding = if (chk == constant(#bech32)) #bech32 else if (chk == constant(#bech32m)) #bech32m else return null;
    let data = Array.tabulate<Nat8>(values.size() - 6 : Nat, func(k) = values[k]);
    ?(ascii(hrp), data, encoding);
  };

  // Regroup bits (BIP173's `convertbits`) from `from`-bit to `to`-bit
  // values. With `pad`, a last partial group is zero-padded; without, a
  // padding of `from` bits or more, or non-zero padding, gives null.
  public func convertBits(values : [Nat8], from : Nat, to : Nat, pad : Bool) : ?[Nat8] {
    let fromBits = from.toNat32();
    let toBits = to.toNat32();
    let maxv : Nat32 = (1 << toBits) - 1;
    let maxAcc : Nat32 = (1 << (fromBits + toBits - 1)) - 1;
    var acc : Nat32 = 0;
    var bits : Nat32 = 0;
    let out = VarArray.repeat<Nat8>(0, (values.size() * from + to - 1) / to);
    var k = 0;
    for (v in values.values()) {
      let x = v.toNat16().toNat32();
      if (x >> fromBits != 0) return null;
      acc := ((acc << fromBits) | x) & maxAcc;
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        out[k] := ((acc >> bits) & maxv).toNat16().toNat8();
        k += 1;
      };
    };
    if (pad) {
      if (bits > 0) {
        out[k] := ((acc << (toBits - bits)) & maxv).toNat16().toNat8();
        k += 1;
      };
    } else if (bits >= fromBits or ((acc << (toBits - bits)) & maxv) != 0) {
      return null;
    };
    ?Array.tabulate<Nat8>(k, func(i) = out[i]);
  };

  // ---------------------------------------------------------------------
  // Segwit addresses (BIP173, BIP350).
  // ---------------------------------------------------------------------

  // The address of witness `version` (0–16) and `program`: Bech32 for
  // version 0, Bech32m for the others. Traps on a version above 16; the
  // program's length isn't checked.
  public func encodeSegwit(hrp : Text, version : Nat8, program : Blob) : Text {
    if (version > 16) Runtime.trap("Bech32.encodeSegwit: version above 16");
    let ?five = convertBits(program.toArray(), 8, 5, true) else Runtime.trap("Bech32.encodeSegwit: unreachable");
    let data = Array.tabulate<Nat8>(five.size() + 1, func(i) = if (i == 0) version else five[i - 1 : Nat]);
    encode(hrp, data, if (version == 0) #bech32 else #bech32m);
  };

  // (version, program) of a segwit address for human-readable part `hrp`
  // (lowercase), or null (BIP350's reference `decode`): not Bech32 or
  // Bech32m, another hrp, an empty data part, a version above 16, a
  // program under 2 or over 40 bytes, a version-0 program other than 20
  // or 32 bytes, bad padding, or the wrong encoding for the version.
  public func decodeSegwit(hrp : Text, address : Text) : ?(Nat8, Blob) {
    let ?(got, data, encoding) = decode(address) else return null;
    if (got != hrp) return null;
    if (data.size() == 0) return null;
    let version = data[0];
    if (version > 16) return null;
    let rest = Array.tabulate<Nat8>(data.size() - 1 : Nat, func(i) = data[i + 1]);
    let ?program = convertBits(rest, 5, 8, false) else return null;
    let len = program.size();
    if (len < 2 or len > 40) return null;
    if (version == 0 and len != 20 and len != 32) return null;
    if ((version == 0) != (encoding == #bech32)) return null;
    ?(version, program.toBlob());
  };

};
