// Compute-heavy costs, the same source for wasm32 (moc 1.x, --legacy-persistence)
// and wasm64 (moc 2.x, EOP): what the interpreter, txids and the set's bucket
// hash would cost. Each method returns the instructions of its work alone.
//   sha256d(n)  SHA-256d of n bytes (sha2's streaming Digest, as raw txs use)
//   siphash(k)  k SipHash-1-3 (64-bit, keyed) of a 36-byte outpoint, inline
import Prim "mo:⛔";
import Sha256 "mo:sha2/Sha256";

persistent actor {
  transient var data : Blob = "";

  public func setup(n : Nat) : async () {
    data := Prim.arrayToBlob(Prim.Array_tabulate<Nat8>(n, func i = Prim.natToNat8(i % 251)));
  };

  public func sha256d() : async Nat64 {
    let t0 = Prim.performanceCounter(0);
    let d = Sha256.new(#sha256);
    d.writeBlob(data);
    let h = d.sumDouble();
    let t1 = Prim.performanceCounter(0);
    if (h.size() == 1) Prim.debugPrint("never");
    t1 - t0;
  };

  func b64(x : Nat8) : Nat64 = Prim.nat32ToNat64(Prim.nat16ToNat32(Prim.nat8ToNat16(x)));

  // A 64-bit little-endian word of b at i.
  func word(b : Blob, i : Nat) : Nat64 {
    b64(b[i]) | (b64(b[i + 1]) << 8) | (b64(b[i + 2]) << 16) | (b64(b[i + 3]) << 24) | (b64(b[i + 4]) << 32) | (b64(b[i + 5]) << 40) | (b64(b[i + 6]) << 48) | (b64(b[i + 7]) << 56);
  };

  public func siphash(k : Nat) : async Nat64 {
    let txid : Blob = "\00\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f\10\11\12\13\14\15\16\17\18\19\1a\1b\1c\1d\1e\1f";
    let k0 : Nat64 = 0x0706050403020100;
    let k1 : Nat64 = 0x0f0e0d0c0b0a0908;
    var acc : Nat64 = 0;
    let t0 = Prim.performanceCounter(0);
    var j = 0;
    while (j < k) {
      var v0 = k0 ^ 0x736f6d6570736575;
      var v1 = k1 ^ 0x646f72616e646f6d;
      var v2 = k0 ^ 0x6c7967656e657261;
      var v3 = k1 ^ 0x7465646279746573;
      // 4 words of the txid, then the vout with the length (36) in the top byte.
      var i = 0;
      while (i < 5) {
        let m : Nat64 = if (i < 4) word(txid, 8 * i) else (Prim.natToNat64(j) & 0xffffffff) | (36 << 56);
        v3 ^= m;
        // one SipRound
        v0 +%= v1; v1 := (v1 <<> 13); v1 ^= v0; v0 := (v0 <<> 32);
        v2 +%= v3; v3 := (v3 <<> 16); v3 ^= v2;
        v0 +%= v3; v3 := (v3 <<> 21); v3 ^= v0;
        v2 +%= v1; v1 := (v1 <<> 17); v1 ^= v2; v2 := (v2 <<> 32);
        v0 ^= m;
        i += 1;
      };
      v2 ^= 0xff;
      var r = 0;
      while (r < 3) {
        v0 +%= v1; v1 := (v1 <<> 13); v1 ^= v0; v0 := (v0 <<> 32);
        v2 +%= v3; v3 := (v3 <<> 16); v3 ^= v2;
        v0 +%= v3; v3 := (v3 <<> 21); v3 ^= v0;
        v2 +%= v1; v1 := (v1 <<> 17); v1 ^= v2; v2 := (v2 <<> 32);
        r += 1;
      };
      acc ^= v0 ^ v1 ^ v2 ^ v3;
      j += 1;
    };
    let t1 = Prim.performanceCounter(0);
    if (acc == 1) Prim.debugPrint("never");
    t1 - t0;
  };
};
