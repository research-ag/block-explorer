// @testmode wasi
// Tests for Core's policy (Policy.mo, step 2c): output types as Core's
// Solver names them, dust, fees, sigops, CheckTransaction, IsStandardTx,
// AreInputsStandard and IsWitnessStandard, IsFinalTx and BIP68, each with
// Core's reason.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Script "mo:bitcoin-primitives/Script";

import Policy "../src/block_explorer/Policy";
import B "support/Blocks";

let KEY33 : Blob = B.join(["\02", B.fill(32, 1)]);
let P2PKH = Script.p2pkh(B.fill(20, 2));
let P2WPKH = Script.witness(0, B.fill(20, 3));
let P2WSH = Script.witness(0, B.fill(32, 4));
let P2TR = Script.witness(1, B.fill(32, 5));
let P2SH = Script.p2sh(B.fill(20, 6));

// A minimal push of up to 255 bytes.
func push(b : Blob) : Blob = if (b.size() <= 75) B.join([B.le(b.size(), 1), b]) else B.join(["\4c", B.le(b.size(), 1), b]);

// A count as Core's minimal encoding has it: OP_1..OP_16, or a push of
// one byte from 17.
func count(n : Nat) : Blob = if (n <= 16) [(0x50 + n).toNat8()].toBlob() else B.join(["\01", [n.toNat8()].toBlob()]);

func multisig(m : Nat, n : Nat) : Blob = B.join([count(m), B.join(Array.tabulate<Blob>(n, func(_) = push(KEY33))), count(n), "\ae"]);

func input(txid : Nat, vout : Nat32, scriptSig : Blob, sequence : Nat32) : BitcoinTx.Input = {
  prevTxid = B.fill(32, txid);
  prevVout = vout;
  scriptSig;
  sequence;
};

// A transaction record as parse makes it, sizes as given.
func txOf(version : Nat32, inputs : [BitcoinTx.Input], outputs : [BitcoinTx.Output], witnesses : [[Blob]], locktime : Nat32, stripped : Nat, size : Nat) : BitcoinTx.Tx = {
  version;
  inputs;
  outputs;
  witnesses;
  locktime;
  segwit = witnesses.size() > 0;
  outputsEnd = 0;
  size;
  strippedSize = stripped;
  weight = 3 * stripped + size;
  vsize = (3 * stripped + size + 3) / 4;
};

func plain(inputs : [BitcoinTx.Input], outputs : [BitcoinTx.Output]) : BitcoinTx.Tx = txOf(2, inputs, outputs, [], 0, 200, 200);

let OUT = { value = 10_000 : Nat64; script = P2WPKH };

suite(
  "Policy",
  func() {
    test(
      "output types",
      func() {
        assert Policy.outputType(P2PKH) == #p2pkh;
        assert Policy.outputType(P2WPKH) == #p2wpkh;
        assert Policy.outputType(P2WSH) == #p2wsh;
        assert Policy.outputType(P2TR) == #p2tr;
        assert Policy.outputType(P2SH) == #p2sh;
        assert Policy.outputType(B.join([push(KEY33), "\ac"])) == #p2pk;
        assert Policy.outputType(multisig(1, 3)) == #multisig(1, 3);
        // Up to 20 keys, the counts past 16 a push of one byte; not as a
        // push of 1 to 16, nor past 20.
        assert Policy.outputType(multisig(1, 17)) == #multisig(1, 17);
        assert Policy.outputType(multisig(20, 20)) == #multisig(20, 20);
        assert Policy.outputType(multisig(1, 21)) == #nonstandard;
        assert Policy.outputType(B.join(["\01\01", push(KEY33), "\51\ae"])) == #nonstandard;
        assert Policy.outputType("\51\02\4e\73") == #anchor;
        assert Policy.outputType(Script.witness(2, B.fill(32, 7))) == #witnessUnknown;
        assert Policy.outputType(Script.witness(0, B.fill(25, 7))) == #nonstandard;
        assert Policy.outputType(B.join(["\6a", push(B.fill(80, 8))])) == #nullData;
        assert Policy.outputType("\6a\ac") == #nonstandard;
        assert Policy.outputType("\51") == #nonstandard;
      },
    );
    test(
      "dust and fees",
      func() {
        assert Policy.dustThreshold(P2WPKH) == 294;
        assert Policy.dustThreshold(P2PKH) == 546;
        assert Policy.dustThreshold(P2TR) == 330;
        assert Policy.dustThreshold("\6a") == 0;
        assert Policy.isDust(293, P2WPKH) and not Policy.isDust(294, P2WPKH);
        assert Policy.feeAt(100, 141) == 15 and Policy.feeAt(100, 5) == 1 and Policy.feeAt(0, 141) == 0;
        assert Policy.sigopVsize(400, 0) == 100 and Policy.sigopVsize(400, 30) == 150;
      },
    );
    test(
      "sigops",
      func() {
        assert Policy.sigops(P2PKH, true) == 1;
        assert Policy.sigops(multisig(2, 3), true) == 3 and Policy.sigops(multisig(2, 3), false) == 20;
        // A P2WPKH spend costs 1, a P2PKH one nothing (its scriptSig is
        // pushes; Core counts the outputs' scripts, not the spent ones),
        // a P2SH 2-of-3 one 12 (its redeem script, scaled); a P2PKH
        // output 4.
        let t = plain([input(1, 0, "", 0xffff_fffd), input(2, 0, push(KEY33), 0xffff_fffd), input(3, 0, B.join(["\00", push(multisig(2, 3))]), 0xffff_fffd)], [OUT]);
        let t2 = { t with witnesses = [[B.fill(71, 1), KEY33], [], []]; segwit = true };
        assert Policy.sigopCost(t2, [P2WPKH, P2PKH, Script.p2sh(B.fill(20, 9))]) == 1 + 0 + 12;
        assert Policy.sigopCost({ t2 with outputs = [{ value = 10_000; script = P2PKH }] }, [P2WPKH, P2PKH, Script.p2sh(B.fill(20, 9))]) == 1 + 12 + 4;
      },
    );
    test(
      "CheckTransaction",
      func() {
        assert Policy.checkTx(plain([], [OUT])) == ?"bad-txns-vin-empty";
        assert Policy.checkTx(plain([input(1, 0, "", 0)], [])) == ?"bad-txns-vout-empty";
        assert Policy.checkTx(plain([input(1, 0, "", 0), input(1, 0, "", 0)], [OUT])) == ?"bad-txns-inputs-duplicate";
        assert Policy.checkTx(plain([input(1, 0, "", 0)], [{ value = 2_100_000_000_000_001 : Nat64; script = P2WPKH }])) == ?"bad-txns-vout-toolarge";
        assert Policy.checkTx(plain([input(1, 0, "", 0), input(1, 1, "", 0)], [OUT])) == null;
      },
    );
    test(
      "outpoint: the txid, then the vout's 4 bytes little-endian",
      func() {
        // As the 2c version built it, a tabulate with a power of 256 a byte.
        func slow(txid : Blob, vout : Nat32) : Blob {
          let v = vout.toNat();
          let a = txid.toArray();
          Array.tabulate<Nat8>(36, func(i) = if (i < 32) a[i] else ((v / (256 ** (i - 32 : Nat))) % 256).toNat8()).toBlob();
        };
        let txid = B.fill(32, 7);
        assert Policy.outpoint(txid, 0x1234_5678) == B.join([txid, "\78\56\34\12"]);
        let vouts : [Nat32] = [0, 1, 0xff, 0x100, 0xffff, 0x1_0000, 0x7fff_ffff, 0x8000_0000, 0xffff_fffe, 0xffff_ffff];
        for (v in vouts.values()) {
          assert Policy.outpoint(txid, v) == slow(txid, v);
        };
        let t = plain([input(1, 0, "", 0), input(2, 0xffff_ffff, "", 0), input(3, 300, "", 0)], [OUT]);
        assert Policy.outpoints(t) == t.inputs.map<BitcoinTx.Input, Blob>(func(i) = slow(i.prevTxid, i.prevVout));
        assert Policy.checkTxWith(t, Policy.outpoints(t)) == Policy.checkTx(t);
      },
    );
    test(
      "IsStandardTx",
      func() {
        let i = input(1, 0, "", 0xffff_fffd);
        assert Policy.standardTx(plain([i], [OUT])) == #ok false;
        assert Policy.standardTx({ plain([i], [OUT]) with version = 4 }) == #err "version";
        assert Policy.standardTx(plain([input(1, 0, "\ac", 0)], [OUT])) == #err "scriptsig-not-pushonly";
        assert Policy.standardTx(plain([i], [{ value = 10_000; script = multisig(1, 4) }])) == #err "scriptpubkey";
        assert Policy.standardTx(plain([i], [{ value = 10_000; script = multisig(1, 3) }])) == #ok false;
        assert Policy.standardTx(plain([i], [{ value = 10_000; script = multisig(1, 17) }])) == #err "scriptpubkey";
        // One dust output, which the fee decides on (Mempool.mo); not two.
        assert Policy.standardTx(plain([i], [{ value = 100; script = P2WPKH }])) == #ok true;
        assert Policy.standardTx(plain([i], [{ value = 100; script = P2WPKH }, OUT, { value = 0; script = P2WPKH }])) == #err "dust";
        assert Policy.standardTx(plain([i], [{ value = 0; script = B.join(["\6a", push(B.fill(80, 8))]) }, OUT])) == #ok false;
        assert Policy.standardTx(txOf(2, [i], [OUT], [], 0, 64, 64)) == #err "tx-size-small";
        assert Policy.standardTx(txOf(2, [i], [OUT], [], 0, 100_001, 100_001)) == #err "tx-size";
      },
    );
    test(
      "AreInputsStandard, IsWitnessStandard",
      func() {
        let t = plain([input(1, 0, "", 0)], [OUT]);
        assert Policy.standardInputs(t, ["\51"]) == ?"bad-txns-nonstandard-inputs";
        assert Policy.standardInputs(t, [Script.witness(2, B.fill(32, 1))]) == ?"bad-txns-nonstandard-inputs";
        assert Policy.standardInputs(t, [P2WPKH]) == null;
        // A mined 1-of-17 bare multisig is a standard input.
        assert Policy.standardInputs(plain([input(1, 0, B.join(["\00", push(B.fill(71, 1))]), 0)], [OUT]), [multisig(1, 17)]) == null;
        // BIP54: 167 P2SH inputs of 15 sigops each is 2,505 legacy sigops,
        // over 2,500; 166 is 2,490.
        let fifteen = B.join(Array.tabulate<Blob>(15, func(_) = "\ac"));
        let p2shIn = func(k : Nat) : BitcoinTx.Input = input(k + 1, 0, push(fifteen), 0);
        assert Policy.standardInputs(plain(Array.tabulate<BitcoinTx.Input>(167, p2shIn), [OUT]), Array.tabulate<Blob>(167, func(_) = P2SH)) == ?"bad-txns-nonstandard-inputs";
        assert Policy.standardInputs(plain(Array.tabulate<BitcoinTx.Input>(166, p2shIn), [OUT]), Array.tabulate<Blob>(166, func(_) = P2SH)) == null;
        // P2SH: a redeem script of over 15 sigops.
        let many = B.join(Array.tabulate<Blob>(16, func(_) = "\ac"));
        assert Policy.standardInputs(plain([input(1, 0, push(many), 0)], [OUT]), [P2SH]) == ?"bad-txns-nonstandard-inputs";
        // P2WSH: a stack item over 80 bytes.
        let w = { t with witnesses = [[B.fill(81, 1), "\51" : Blob]]; segwit = true };
        assert Policy.standardInputs(w, [P2WSH]) == ?"bad-witness-nonstandard";
        // Taproot: an annex.
        let a = { t with witnesses = [[B.fill(64, 1), "\50\01" : Blob]]; segwit = true };
        assert Policy.standardInputs(a, [P2TR]) == ?"bad-witness-nonstandard";
      },
    );
    test(
      "TRUC's size",
      func() {
        assert Policy.trucSize(3, 10_000) == null;
        assert Policy.trucSize(3, 10_001) == ?"TRUC-violation: version=3 tx is too big: 10001 > 10000 virtual bytes";
        assert Policy.trucSize(2, 100_000) == null;
      },
    );
    test(
      "IsFinalTx and BIP68",
      func() {
        let fin = input(1, 0, "", 0xffff_ffff);
        let rbf = input(1, 0, "", 0xffff_fffd);
        assert Policy.final(txOf(2, [rbf], [OUT], [], 100, 200, 200), 101, 0);
        assert not Policy.final(txOf(2, [rbf], [OUT], [], 101, 200, 200), 101, 0);
        assert Policy.final(txOf(2, [fin], [OUT], [], 101, 200, 200), 101, 0);
        assert not Policy.final(txOf(2, [rbf], [OUT], [], 1_600_000_000, 200, 200), 101, 1_600_000_000);
        // Ten blocks after a coin at 100: final from 110 on.
        let rel = txOf(2, [input(1, 0, "", 10)], [OUT], [], 0, 200, 200);
        assert not Policy.sequenceLocks(rel, [(100, 0)], 109, 0);
        assert Policy.sequenceLocks(rel, [(100, 0)], 110, 0);
        assert Policy.sequenceLocks({ rel with version = 1 }, [(100, 0)], 101, 0);
        // 512 seconds after the median time past before the coin.
        let time = txOf(2, [input(1, 0, "", 0x40_0001)], [OUT], [], 0, 200, 200);
        assert not Policy.sequenceLocks(time, [(100, 1_000)], 200, 1_511);
        assert Policy.sequenceLocks(time, [(100, 1_000)], 200, 1_512);
      },
    );
  },
);
