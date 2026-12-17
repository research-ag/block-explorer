// Test support: ECDSA keys and signatures on secp256k1, on motoko-bitcoin's
// curve arithmetic, for transactions whose checks must pass (the mempool's
// sample in `inspect`, its admission). The nonce is derived from the key
// and the hash, not RFC 6979: for tests only. The signature has a low S,
// strict DER, and the hash type appended.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import VarArray "mo:core/VarArray";

import List "mo:core/List";

import Sha256 "mo:sha2/Sha256";

import Curves "mo:bitcoin/ec/Curves";
import Field "mo:bitcoin/ec/Field";
import Jacobi "mo:bitcoin/ec/Jacobi";
import Der "mo:bitcoin/ecdsa/Der";

import Interpreter "mo:bitcoin-primitives/Interpreter";
import Script "mo:bitcoin-primitives/Script";
import Sighash "mo:bitcoin-primitives/Sighash";
import BitcoinTx "mo:bitcoin-primitives/Tx";

import B "Blocks";

module {

  let curve = Curves.secp256k1;
  let N : Nat = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

  // The compressed public key of private key `d` (1 <= d < N).
  public func publicKey(d : Nat) : Blob = Jacobi.toBytes(Jacobi.mulBase(d, curve), true).toBlob();

  func be(b : Blob) : Nat {
    var n = 0;
    for (x in b.values()) n := n * 256 + x.toNat();
    n;
  };

  func be32(n : Nat) : [Nat8] {
    var m = n;
    let out = VarArray.repeat<Nat8>(0, 32);
    var i = 32;
    while (i > 0) {
      i -= 1;
      out[i] := (m % 256).toNat8();
      m /= 256;
    };
    out.toArray();
  };

  // A signature by `d` of the 32-byte signature hash `hash` (as the
  // interpreter computes it, read big-endian as secp256k1 reads a
  // message), DER, with hash type `hashType` appended.
  public func sign(d : Nat, hash : Blob, hashType : Nat8) : Blob = signWith(d, hash, hashType, 0);

  // As `sign`, with `nonce` in the deterministic k: another valid
  // signature of the same hash.
  public func signWith(d : Nat, hash : Blob, hashType : Nat8, nonce : Nat) : Blob {
    let z = be(hash) % N;
    let k = (d * 0x9e3779b97f4a7c15 + z + 1 + nonce) % N;
    let r = switch (Jacobi.toAffine(Jacobi.mulBase(k, curve))) {
      case (#point(x, _, _)) x.value % N;
      case (#infinity _) Runtime.trap("Sign: R at infinity");
    };
    let ?kInv = Field.inverse(k, N) else Runtime.trap("Sign: no inverse");
    var s = (kInv * ((z + r * d) % N)) % N;
    if (s > N / 2) s := N - s;
    if (r == 0 or s == 0) Runtime.trap("Sign: a zero r or s");
    let der = Der.encodeSignature(be32(r).concat(be32(s)).toBlob());
    der.toArray().concat([hashType]).toBlob();
  };
  // The P2WPKH script of private key `key`.
  public func p2wpkh(key : Nat) : Blob = Script.witness(0, Interpreter.hash160(publicKey(key)));

  // A version-2 transaction spending P2WPKH coins of `key`, each
  // (txid, vout, amount), to `outs`, every input signed (SIGHASH_ALL).
  public func spendP2wpkh(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out]) : B.Tx = spendWith(d, key, ins, outs, false, 0, 0xffff_ffff, 2, false);

  // As `spendP2wpkh`, each input's sequence 0xfffffffd: it signals
  // replaceability (BIP125).
  public func spendP2wpkhRbf(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out]) : B.Tx = spendWith(d, key, ins, outs, false, 0, 0xffff_fffd, 2, false);

  // As `spendP2wpkh`, signed with another nonce: the same txid, another
  // witness (and wtxid).
  public func spendP2wpkhNonce(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out], nonce : Nat) : B.Tx = spendWith(d, key, ins, outs, false, nonce, 0xffff_ffff, 2, false);

  // As `spendP2wpkh`, each signature made for another hash: well-formed,
  // and failing its check.
  public func spendP2wpkhBadSig(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out]) : B.Tx = spendWith(d, key, ins, outs, true, 0, 0xffff_ffff, 2, false);

  // As `spendP2wpkh`, version 3 (TRUC).
  public func spendP2wpkhV3(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out]) : B.Tx = spendWith(d, key, ins, outs, false, 0, 0xffff_ffff, 3, false);

  // A pay-to-anchor output's script (P2A), which anyone can spend, without
  // a witness.
  public let ANCHOR : Blob = "\51\02\4e\73";

  // As `spendP2wpkhV3`, the first of `ins` a pay-to-anchor output.
  public func spendAnchorV3(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out]) : B.Tx = spendWith(d, key, ins, outs, false, 0, 0xffff_ffff, 3, true);

  func spendWith(d : Sha256.Digest, key : Nat, ins : [(Blob, Nat, Nat)], outs : [B.Out], bad : Bool, nonce : Nat, seq : Nat, version : Nat, anchor : Bool) : B.Tx {
    let pub = publicKey(key);
    let pkh = Interpreter.hash160(pub);
    let v2 = B.txSeq(d, ins.map<(Blob, Nat, Nat), B.In>(func((t, v, _)) = (t, v)), outs, null, 0, seq).stripped;
    let stripped = B.join([B.le(version, 4), v2.toArray().sliceToArray(4, v2.size()).toBlob()]);
    let tx = switch (BitcoinTx.parse(stripped)) {
      case (#ok t) t;
      case (#err e) Runtime.trap("Sign.spendP2wpkh: " # e);
    };
    let spent = Array.tabulate<BitcoinTx.Output>(ins.size(), func k = { value = ins[k].2.toNat64(); script = if (anchor and k == 0) ANCHOR else Script.witness(0, pkh) });
    let c = Sighash.cache(tx, spent);
    let code = B.join(["\76\a9\14", pkh, "\88\ac"]);
    let wit = List.empty<Blob>();
    for (k in ins.keys()) if (anchor and k == 0) wit.add("\00" : Blob) else {
      let h = Sighash.segwitV0(c, code, k, 1, spent[k].value);
      let sig = signWith(key, if bad B.dsha(d, h) else h, 1, nonce);
      wit.add(B.join([B.cs(2), B.cs(sig.size()), sig, B.cs(pub.size()), pub]));
    };
    let n = stripped.size();
    let body = stripped.toArray().sliceToArray(4, n - 4 : Nat).toBlob();
    let full = B.join([B.le(version, 4), "\00\01", body, B.join(wit.toArray()), B.le(0, 4)]);
    { full; stripped; txid = B.dsha(d, stripped); wtxid = B.dsha(d, full) };
  };
};
