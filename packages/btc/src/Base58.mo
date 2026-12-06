// Base58 and Base58Check, as Bitcoin Core's base58.cpp: big-endian, each
// leading zero byte written as '1', and a checksum of the first 4 bytes of
// the payload's double SHA-256. Pure: no state.
//
// Unlike Core's `DecodeBase58`, decoding doesn't skip leading or trailing
// whitespace (nor does rust-bitcoin, which Esplora uses).

import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Sha256 "mo:sha2/Sha256";

import Bytes "Bytes";

module {

  let ALPHABET : Blob = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  // ASCII code -> digit, 0xff for any byte outside the alphabet (codes
  // 0x80 and above are rejected before the lookup).
  let DIGIT : Blob = "\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\00\01\02\03\04\05\06\07\08\ff\ff\ff\ff\ff\ff\ff\09\0a\0b\0c\0d\0e\0f\10\ff\11\12\13\14\15\ff\16\17\18\19\1a\1b\1c\1d\1e\1f\20\ff\ff\ff\ff\ff\ff\21\22\23\24\25\26\27\28\29\2a\2b\ff\2c\2d\2e\2f\30\31\32\33\34\35\36\37\38\39\ff\ff\ff\ff\ff";

  // Core's `EncodeBase58`: repeated "b58 = b58 * 256 + byte" on a digit
  // array, in fixed-width arithmetic.
  public func encode(bytes : Blob) : Text {
    let n = bytes.size();
    var zeroes = 0;
    while (zeroes < n and bytes[zeroes] == 0) zeroes += 1;
    let size = (n - zeroes : Nat) * 138 / 100 + 1; // log(256) / log(58), rounded up
    let b58 = VarArray.repeat<Nat8>(0, size);
    var length = 0;
    var i = zeroes;
    while (i < n) {
      var carry : Nat32 = bytes[i].toNat16().toNat32();
      var k = 0;
      var j = size;
      while ((carry != 0 or k < length) and j > 0) {
        j -= 1;
        carry += 256 * b58[j].toNat16().toNat32();
        b58[j] := (carry % 58).toNat16().toNat8();
        carry /= 58;
        k += 1;
      };
      length := k;
      i += 1;
    };
    var it = size - length : Nat;
    while (it < size and b58[it] == 0) it += 1;
    let out = VarArray.repeat<Nat8>(0x31, zeroes + (size - it : Nat)); // '1'
    var o = zeroes;
    while (it < size) {
      out[o] := ALPHABET[b58[it].toNat()];
      o += 1;
      it += 1;
    };
    switch (out.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("Base58.encode: unreachable (pure ASCII)");
    };
  };

  // Core's `DecodeBase58`: null on any character outside the alphabet.
  public func decode(text : Text) : ?Blob {
    let s = text.encodeUtf8();
    let n = s.size();
    var zeroes = 0;
    while (zeroes < n and s[zeroes] == 0x31) zeroes += 1;
    let size = (n - zeroes : Nat) * 733 / 1000 + 1; // log(58) / log(256), rounded up
    let b256 = VarArray.repeat<Nat8>(0, size);
    var length = 0;
    var i = zeroes;
    while (i < n) {
      let c = s[i];
      if (c >= 0x80) return null;
      let d = DIGIT[c.toNat()];
      if (d == 0xff) return null;
      var carry : Nat32 = d.toNat16().toNat32();
      var k = 0;
      var j = size;
      while ((carry != 0 or k < length) and j > 0) {
        j -= 1;
        carry += 58 * b256[j].toNat16().toNat32();
        b256[j] := (carry % 256).toNat16().toNat8();
        carry /= 256;
        k += 1;
      };
      length := k;
      i += 1;
    };
    let from = size - length : Nat;
    let out = VarArray.repeat<Nat8>(0, zeroes + length);
    var j = 0;
    while (j < length) {
      out[zeroes + j] := b256[from + j];
      j += 1;
    };
    ?out.toBlob();
  };

  // The 4-byte checksum: the first bytes of the double SHA-256.
  func checksum(payload : Blob) : Blob {
    let d = Sha256.new(#sha256);
    d.writeBlob(payload);
    Bytes.slice(d.sumDouble(), 0, 4);
  };

  // Core's `EncodeBase58Check`: `payload` followed by its checksum.
  public func encodeCheck(payload : Blob) : Text {
    encode(Bytes.concat([payload, checksum(payload)]));
  };

  // Core's `DecodeBase58Check`: the payload, or null if the text isn't
  // Base58, is shorter than the checksum, or the checksum doesn't match.
  public func decodeCheck(text : Text) : ?Blob {
    let ?all = decode(text) else return null;
    let n = all.size();
    if (n < 4) return null;
    let payload = Bytes.slice(all, 0, n - 4 : Nat);
    if (checksum(payload) != Bytes.slice(all, n - 4 : Nat, 4)) return null;
    ?payload;
  };

};
