// Bitcoin Core's policy for the mempool (step 2c of docs/utxo-set-spec.md):
// what a transaction must be to enter the explorer's mempool besides its
// scripts, which the interpreter runs (Mempool.mo). Pure: no state.
//
// The reference is Bitcoin Core v31.3 (policy/policy.cpp, validation.cpp's
// MemPoolAccept::PreChecks, consensus/tx_check.cpp), as for the
// interpreter (spec, 2a's "Done": "Core's standardness rules beyond
// NULLFAIL"):
//   - `checkTx`: consensus's CheckTransaction (inputs and outputs present,
//     amounts in range, no input twice, no null prevout), and that it
//     isn't a coinbase;
//   - `standardTx`: IsStandardTx (version 1 to 3, weight at most 400,000,
//     scriptSigs push-only and at most 1,650 bytes, standard outputs, bare
//     multisig of at most 3 keys, OP_RETURN outputs of at most 100,000
//     bytes together, at most one dust output) and the non-witness size of
//     at least 65 bytes;
//   - `standardInputs`: AreInputsStandard (spent outputs of a known type,
//     not a witness program Core doesn't define; at most 15 sigops in a
//     P2SH redeem script) and IsWitnessStandard (no witness on a non-witness
//     spend or a pay-to-anchor; a P2WSH witness of at most 100 items of 80
//     bytes and a script of 3,600; tapscript items of 80 bytes; no annex);
//   - `sigopCost`: GetTransactionSigOpCost, at most 16,000;
//   - `isDust`: IsDust at Core's dust relay fee, 3,000 sat/kvB. A
//     transaction with a dust output must pay no fee, and a child must
//     spend that output (Core's ephemeral dust): Mempool.mo's;
//   - `final` and `sequenceLocks`: IsFinalTx and BIP68 at the next block.
//
//   - `trucSize`: a version 3 (TRUC) transaction's 10,000 virtual bytes.
//
// What Core does that isn't here: TRUC's topology (one unconfirmed parent
// and one child, a child of 1,000 virtual bytes, no mixing with other
// versions). The cluster limits, and the parent that its child pays for,
// are Mempool.mo's.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int "mo:core/Int";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import VarArray "mo:core/VarArray";

import BitcoinTx "mo:bitcoin-primitives/Tx";
import Interpreter "mo:bitcoin-primitives/Interpreter";
import Script "mo:bitcoin-primitives/Script";

module {

  // ---------------------------------------------------------------------
  // Core's constants.
  // ---------------------------------------------------------------------

  public let MAX_MONEY : Nat = 2_100_000_000_000_000;
  public let MIN_STANDARD_VERSION : Nat32 = 1;
  public let MAX_STANDARD_VERSION : Nat32 = 3; // TRUC (v28)
  public let MAX_STANDARD_TX_WEIGHT : Nat = 400_000;
  public let MIN_STANDARD_TX_NONWITNESS_SIZE : Nat = 65;
  public let MAX_STANDARD_SCRIPTSIG_SIZE : Nat = 1_650;
  public let MAX_OP_RETURN_RELAY : Nat = 100_000; // v30: the whole transaction
  public let MAX_DUST_OUTPUTS_PER_TX : Nat = 1; // v29: ephemeral dust
  public let MAX_P2SH_SIGOPS : Nat = 15;
  public let MAX_STANDARD_TX_SIGOPS_COST : Nat = 16_000;
  public let MAX_TX_LEGACY_SIGOPS : Nat = 2_500; // BIP54, v30
  public let TRUC_MAX_VSIZE : Nat = 10_000;
  public let MAX_STANDARD_P2WSH_SCRIPT_SIZE : Nat = 3_600;
  public let MAX_STANDARD_P2WSH_STACK_ITEMS : Nat = 100;
  public let MAX_STANDARD_P2WSH_STACK_ITEM_SIZE : Nat = 80;
  public let MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE : Nat = 80;
  public let DUST_RELAY_FEE : Nat = 3_000; // sat/kvB
  public let BYTES_PER_SIGOP : Nat = 20;
  public let WITNESS_SCALE_FACTOR : Nat = 4;
  public let COINBASE_MATURITY : Nat = 100;
  public let LOCKTIME_THRESHOLD : Nat = 500_000_000;
  public let SEQUENCE_FINAL : Nat32 = 0xffff_ffff;

  // ---------------------------------------------------------------------
  // Output types (Core's Solver).
  // ---------------------------------------------------------------------

  public type OutputType = {
    #p2pk;
    #p2pkh;
    #p2sh;
    #multisig : (Nat, Nat); // m of n
    #nullData;
    #p2wpkh;
    #p2wsh;
    #p2tr;
    #anchor;
    #witnessUnknown;
    #nonstandard;
  };

  // CPubKey::ValidSize: 33 bytes with prefix 02 or 03, 65 with 04, 06
  // or 07.
  // CPubKey::ValidSize of the `n` bytes at `from` in `s`, read in place.
  func validKeyAt(s : Blob, from : Nat, n : Nat) : Bool {
    if (n == 0) return false;
    let p = s[from];
    (n == 33 and (p == 0x02 or p == 0x03)) or (n == 65 and (p == 0x04 or p == 0x06 or p == 0x07));
  };

  // Core's CScript::GetOp: (opcode, data start, data length, next), or
  // null at a push past the end.
  func getOp(s : Blob, pc : Nat) : ?(Nat8, Nat, Nat, Nat) {
    let n = s.size();
    if (pc >= n) return null;
    let op = s[pc];
    var i = pc + 1;
    if (op > 0x4e) return ?(op, i, 0, i);
    var len = 0;
    if (op <= 0x4b) {
      len := op.toNat();
    } else {
      let k : Nat = if (op == 0x4c) 1 else if (op == 0x4d) 2 else 4;
      if ((n - i : Nat) < k) return null;
      var j = k;
      while (j > 0) { j -= 1; len := len * 256 + s[i + j].toNat() };
      i += k;
    };
    if (len > (n - i : Nat)) return null;
    ?(op, i, len, i + len);
  };

  // MAX_PUBKEYS_PER_MULTISIG.
  let MAX_MULTISIG_KEYS = 20;

  // Core's GetScriptNumber for a multisig's counts, 1 to 20: OP_1..OP_16,
  // or a minimal push of a minimally encoded number (17 to 20 are a push
  // of one byte; a push of 1 to 16 isn't minimal, OP_N is).
  func scriptNumber(s : Blob, op : Nat8, from : Nat, len : Nat) : ?Nat {
    let v = if (op >= 0x51 and op <= 0x60) (op - 0x50 : Nat8).toNat() else if (op >= 0x01 and op <= 0x4b and len == 1) {
      // A push of one byte; minimal only for 17 to 127 (a sign bit makes
      // it negative, and 1 to 16 have OP_N).
      let b = s[from];
      if (b <= 0x10 or b >= 0x80) return null;
      b.toNat();
    } else return null;
    if (v < 1 or v > MAX_MULTISIG_KEYS) null else ?v;
  };

  // Core's MatchMultisig: m <keys> n OP_CHECKMULTISIG, with m <= n <= 20.
  // Each key is checked where it is in the script; the scan stops past
  // 20 keys, which no count matches.
  func matchMultisig(s : Blob) : ?(Nat, Nat) {
    let n = s.size();
    if (n < 1 or s[n - 1 : Nat] != 0xae) return null;
    let ?(op0, from0, len0, after0) = getOp(s, 0) else return null;
    let ?m = scriptNumber(s, op0, from0, len0) else return null;
    var pc = after0;
    var keys = 0;
    var last : ?(Nat8, Nat, Nat, Nat) = null;
    label scan loop {
      switch (getOp(s, pc)) {
        case null { last := null; break scan };
        case (?(op, from, len, next)) {
          if (op <= 0x4e and validKeyAt(s, from, len)) {
            keys += 1;
            if (keys > MAX_MULTISIG_KEYS) return null;
            pc := next;
          } else {
            last := ?(op, from, len, next);
            break scan;
          };
        };
      };
    };
    let ?(opN, fromN, lenN, afterN) = last else return null;
    let ?k = scriptNumber(s, opN, fromN, lenN) else return null;
    if (k < m or k != keys) return null;
    if (afterN + 1 != n) return null;
    ?(m, k);
  };

  public func isPayToAnchor(s : Blob) : Bool = s.size() == 4 and s[0] == 0x51 and s[1] == 0x02 and s[2] == 0x4e and s[3] == 0x73;

  // Core's Solver, by type.
  public func outputType(s : Blob) : OutputType {
    if (Script.isP2sh(s)) return #p2sh;
    switch (Script.witnessVersion(s)) {
      case (?v) {
        let len = s.size() - 2 : Nat;
        if (v == 0 and len == 20) return #p2wpkh;
        if (v == 0 and len == 32) return #p2wsh;
        if (v == 1 and len == 32) return #p2tr;
        if (isPayToAnchor(s)) return #anchor;
        if (v != 0) return #witnessUnknown;
        return #nonstandard;
      };
      case null {};
    };
    let n = s.size();
    if (n >= 1 and s[0] == 0x6a) {
      return if (pushOnlyFrom(s, 1)) #nullData else #nonstandard;
    };
    if (((n == 35 and s[0] == 0x21) or (n == 67 and s[0] == 0x41)) and s[n - 1 : Nat] == 0xac and validKeyAt(s, 1, n - 2 : Nat)) return #p2pk;
    if (Script.isP2pkh(s)) return #p2pkh;
    switch (matchMultisig(s)) {
      case (?(m, k)) return #multisig(m, k);
      case null {};
    };
    #nonstandard;
  };

  // Core's IsPushOnly from `pc`: every op a push or OP_1NEGATE..OP_16, and
  // no push past the end.
  func pushOnlyFrom(s : Blob, pc0 : Nat) : Bool {
    var pc = pc0;
    while (pc < s.size()) {
      switch (getOp(s, pc)) {
        case null return false;
        case (?(op, _, _, next)) {
          if (op > 0x60) return false;
          pc := next;
        };
      };
    };
    true;
  };

  // ---------------------------------------------------------------------
  // Sigops.
  // ---------------------------------------------------------------------

  // Core's CScript::GetSigOpCount(fAccurate): CHECKSIG(VERIFY) 1;
  // CHECKMULTISIG(VERIFY) the key count before it (OP_1..OP_16) when
  // accurate, else 20. It stops at a push past the end.
  public func sigops(s : Blob, accurate : Bool) : Nat {
    var n = 0;
    var pc = 0;
    var last : Nat8 = 0xff;
    label scan while (pc < s.size()) {
      switch (getOp(s, pc)) {
        case null break scan;
        case (?(op, _, _, next)) {
          if (op == 0xac or op == 0xad) n += 1;
          if (op == 0xae or op == 0xaf) {
            n += if (accurate and last >= 0x51 and last <= 0x60) (last - 0x50 : Nat8).toNat() else 20;
          };
          last := op;
          pc := next;
        };
      };
    };
    n;
  };

  // Core's CountWitnessSigOps of a witness program's spend.
  func witnessSigops(version : Nat8, program : Blob, witness : [Blob]) : Nat {
    if (version != 0) return 0;
    if (program.size() == 20) return 1;
    if (program.size() == 32 and witness.size() > 0) return sigops(witness[witness.size() - 1 : Nat], true);
    0;
  };

  // Core's GetTransactionSigOpCost under P2SH and WITNESS: the legacy
  // sigops (scriptSigs and outputs, inaccurate) and the P2SH redeem
  // scripts' (accurate) times 4, plus the witness sigops. `prevs` holds
  // the script each input spends.
  public func sigopCost(tx : BitcoinTx.Tx, prevs : [Blob]) : Nat {
    var legacy = 0;
    for (i in tx.inputs.values()) legacy += sigops(i.scriptSig, false);
    for (o in tx.outputs.values()) legacy += sigops(o.script, false);
    var cost = legacy * WITNESS_SCALE_FACTOR;
    for (k in tx.inputs.keys()) {
      let scriptSig = tx.inputs[k].scriptSig;
      let prev = prevs[k];
      let witness = if (k < tx.witnesses.size()) tx.witnesses[k] else [];
      var program = Interpreter.witnessProgram(prev);
      if (Script.isP2sh(prev) and Interpreter.isPushOnly(scriptSig)) {
        switch (Script.lastPush(scriptSig)) {
          case (?redeem) {
            cost += sigops(redeem, true) * WITNESS_SCALE_FACTOR;
            program := Interpreter.witnessProgram(redeem);
          };
          case null {};
        };
      };
      switch program {
        case (?(v, p)) cost += witnessSigops(v, p, witness);
        case null {};
      };
    };
    cost;
  };

  // Core's GetVirtualTransactionSize: the larger of the weight and the
  // sigop cost at 20 bytes a sigop, a quarter, rounded up.
  public func sigopVsize(weight : Nat, sigopCost_ : Nat) : Nat = (Nat.max(weight, sigopCost_ * BYTES_PER_SIGOP) + 3) / 4;

  // Core's SingleTRUCChecks, its size: a version 3 transaction of at most
  // TRUC_MAX_VSIZE virtual bytes (`sigopVsize`), with or without an
  // unconfirmed parent.
  public func trucSize(version : Nat32, vsize : Nat) : ?Text {
    if (version == 3 and vsize > TRUC_MAX_VSIZE) ?("TRUC-violation: version=3 tx is too big: " # vsize.toText() # " > " # TRUC_MAX_VSIZE.toText() # " virtual bytes") else null;
  };

  // CFeeRate::GetFee: `rate` sat/kvB for `bytes`, rounded up, at least 1
  // for a positive rate.
  public func feeAt(rate : Nat, bytes : Nat) : Nat {
    if (bytes == 0 or rate == 0) return 0;
    Nat.max(1, (rate * bytes + 999) / 1000);
  };

  // ---------------------------------------------------------------------
  // Dust.
  // ---------------------------------------------------------------------

  // Core's GetDustThreshold at DUST_RELAY_FEE: the output's size plus an
  // input spending it (a P2WPKH input's for a witness program, 67 bytes
  // with the witness discounted; 148 otherwise). 0 for an unspendable one.
  public func dustThreshold(script : Blob) : Nat {
    if (Script.isUnspendable(script)) return 0;
    let size = 8 + BitcoinTx.compactSizeBytes(script.size()).size() + script.size();
    let spend = if (Script.witnessVersion(script) != null) 32 + 4 + 1 + 107 / WITNESS_SCALE_FACTOR + 4 else 32 + 4 + 1 + 107 + 4;
    feeAt(DUST_RELAY_FEE, size + spend);
  };

  public func isDust(value : Nat, script : Blob) : Bool = value < dustThreshold(script);

  // ---------------------------------------------------------------------
  // The checks.
  // ---------------------------------------------------------------------

  // Consensus's CheckTransaction, and not a coinbase. Its errors are
  // Core's reject reasons.
  public func checkTx(tx : BitcoinTx.Tx) : ?Text = checkTxWith(tx, outpoints(tx));

  // `checkTx` given the inputs' outpoints (`outpoints(tx)`): for the
  // mempool's filter, which keys its reads by them too and so builds them
  // once.
  public func checkTxWith(tx : BitcoinTx.Tx, keys : [Blob]) : ?Text {
    if (tx.inputs.size() == 0) return ?"bad-txns-vin-empty";
    if (tx.outputs.size() == 0) return ?"bad-txns-vout-empty";
    if (tx.strippedSize * WITNESS_SCALE_FACTOR > 4_000_000) return ?"bad-txns-oversize";
    var total = 0;
    for (o in tx.outputs.values()) {
      let v = o.value.toNat();
      if (v > MAX_MONEY) return ?"bad-txns-vout-toolarge";
      total += v;
      if (total > MAX_MONEY) return ?"bad-txns-txouttotal-toolarge";
    };
    if (BitcoinTx.isCoinbase(tx)) return ?"coinbase";
    // Duplicate inputs, by sorting the outpoints.
    let sorted = keys.sort(Blob.compare);
    var k = 1;
    while (k < sorted.size()) {
      if (sorted[k] == sorted[k - 1 : Nat]) return ?"bad-txns-inputs-duplicate";
      k += 1;
    };
    for (i in tx.inputs.values()) {
      if (i.prevVout == 0xffff_ffff and isZero(i.prevTxid)) return ?"bad-txns-prevout-null";
    };
    null;
  };

  func isZero(b : Blob) : Bool {
    for (x in b.values()) if (x != 0) return false;
    true;
  };

  // An outpoint as a key: the txid (internal order) and the vout, 4
  // bytes little-endian. Its bytes are written into an array in a loop,
  // the vout's by shifts: a tabulate with a power of 256 for each byte took
  // 22K (spec, Appendix A, "Calibration, a large transaction").
  public func outpoint(txid : Blob, vout : Nat32) : Blob {
    let a = txid.toArray();
    let b = VarArray.repeat<Nat8>(0, 36);
    var i = 0;
    while (i < 32) {
      b[i] := a[i];
      i += 1;
    };
    b[32] := (vout & 0xff).toNat8();
    b[33] := ((vout >> 8) & 0xff).toNat8();
    b[34] := ((vout >> 16) & 0xff).toNat8();
    b[35] := (vout >> 24).toNat8();
    b.toBlob();
  };

  // Each input's outpoint (`outpoint`), in input order.
  public func outpoints(tx : BitcoinTx.Tx) : [Blob] = tx.inputs.map<BitcoinTx.Input, Blob>(func(i) = outpoint(i.prevTxid, i.prevVout));

  // IsStandardTx, and the non-witness size of at least 65 bytes
  // ("tx-size-small"). #ok: whether it has a dust output, which Core allows
  // only to one that pays no fee. Core's reasons.
  public func standardTx(tx : BitcoinTx.Tx) : { #ok : Bool; #err : Text } {
    if (tx.version < MIN_STANDARD_VERSION or tx.version > MAX_STANDARD_VERSION) return #err "version";
    if (tx.weight > MAX_STANDARD_TX_WEIGHT) return #err "tx-size";
    for (i in tx.inputs.values()) {
      if (i.scriptSig.size() > MAX_STANDARD_SCRIPTSIG_SIZE) return #err "scriptsig-size";
      if (not Interpreter.isPushOnly(i.scriptSig)) return #err "scriptsig-not-pushonly";
    };
    var dataLeft = MAX_OP_RETURN_RELAY;
    var dust = 0;
    for (o in tx.outputs.values()) {
      switch (outputType(o.script)) {
        case (#nonstandard) return #err "scriptpubkey";
        case (#multisig(m, n)) if (n < 1 or n > 3 or m < 1 or m > n) return #err "scriptpubkey";
        case (#nullData) {
          if (o.script.size() > dataLeft) return #err "datacarrier";
          dataLeft -= o.script.size();
        };
        case _ {};
      };
      if (isDust(o.value.toNat(), o.script)) {
        dust += 1;
        if (dust > MAX_DUST_OUTPUTS_PER_TX) return #err "dust";
      };
    };
    if (tx.strippedSize < MIN_STANDARD_TX_NONWITNESS_SIZE) return #err "tx-size-small";
    #ok(dust > 0);
  };

  // AreInputsStandard and IsWitnessStandard, `prevs` the scripts the
  // inputs spend. Core's reasons.
  public func standardInputs(tx : BitcoinTx.Tx, prevs : [Blob]) : ?Text {
    for (k in tx.inputs.keys()) {
      let scriptSig = tx.inputs[k].scriptSig;
      let prev = prevs[k];
      switch (outputType(prev)) {
        case (#nonstandard or #witnessUnknown) return ?"bad-txns-nonstandard-inputs";
        case (#p2sh) {
          // The scriptSig is push-only (standardTx): its last push is the
          // top of the stack it leaves.
          let ?redeem = Script.lastPush(scriptSig) else return ?"bad-txns-nonstandard-inputs";
          if (redeem.size() > Interpreter.MAX_SCRIPT_ELEMENT_SIZE) return ?"bad-txns-nonstandard-inputs";
          if (sigops(redeem, true) > MAX_P2SH_SIGOPS) return ?"bad-txns-nonstandard-inputs";
        };
        case _ {};
      };
    };
    // BIP54's limit on the legacy sigops a transaction may execute (Core's
    // CheckSigopsBIP54): each input's scriptSig, and the script it spends
    // or, for a P2SH, its redeem script, counted accurately.
    var legacy = 0;
    for (k in tx.inputs.keys()) {
      let scriptSig = tx.inputs[k].scriptSig;
      legacy += sigops(scriptSig, true);
      legacy += if (Script.isP2sh(prevs[k])) switch (Script.lastPush(scriptSig)) {
        case (?redeem) sigops(redeem, true);
        case null 0;
      } else sigops(prevs[k], true);
      if (legacy > MAX_TX_LEGACY_SIGOPS) return ?"bad-txns-nonstandard-inputs";
    };
    for (k in tx.inputs.keys()) {
      let witness = if (k < tx.witnesses.size()) tx.witnesses[k] else [];
      if (witness.size() > 0) {
        var spent = prevs[k];
        if (isPayToAnchor(spent)) return ?"bad-witness-nonstandard";
        var p2sh = false;
        if (Script.isP2sh(spent)) {
          let ?redeem = Script.lastPush(tx.inputs[k].scriptSig) else return ?"bad-witness-nonstandard";
          spent := redeem;
          p2sh := true;
        };
        let ?(v, program) = Interpreter.witnessProgram(spent) else return ?"bad-witness-nonstandard";
        let n = witness.size();
        if (v == 0 and program.size() == 32) {
          if (witness[n - 1 : Nat].size() > MAX_STANDARD_P2WSH_SCRIPT_SIZE) return ?"bad-witness-nonstandard";
          if (n - 1 : Nat > MAX_STANDARD_P2WSH_STACK_ITEMS) return ?"bad-witness-nonstandard";
          var j = 0;
          while (j + 1 < n) {
            if (witness[j].size() > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE) return ?"bad-witness-nonstandard";
            j += 1;
          };
        };
        if (v == 1 and program.size() == 32 and not p2sh) {
          if (n >= 2 and witness[n - 1 : Nat].size() > 0 and witness[n - 1 : Nat][0] == 0x50) return ?"bad-witness-nonstandard";
          if (n >= 2) {
            let control = witness[n - 1 : Nat];
            if (control.size() == 0) return ?"bad-witness-nonstandard";
            if (control[0] & 0xfe == 0xc0) {
              var j = 0;
              while (j + 2 < n) {
                if (witness[j].size() > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE) return ?"bad-witness-nonstandard";
                j += 1;
              };
            };
          };
        };
      };
    };
    null;
  };

  // IsFinalTx for the next block: its height and the median time past of
  // the tip.
  public func final(tx : BitcoinTx.Tx, nextHeight : Nat, mtp : Nat) : Bool {
    let lock = tx.locktime.toNat();
    if (lock == 0) return true;
    if (lock < (if (lock < LOCKTIME_THRESHOLD) nextHeight else mtp)) return true;
    for (i in tx.inputs.values()) if (i.sequence != SEQUENCE_FINAL) return false;
    true;
  };

  // BIP68 for the next block (Core's CalculateSequenceLocks and
  // EvaluateSequenceLocks): `coins[k]` is input k's coin's height (the
  // next block's for a mempool parent) and the median time past of the
  // block before it.
  public func sequenceLocks(tx : BitcoinTx.Tx, coins : [(Nat, Nat)], nextHeight : Nat, mtp : Nat) : Bool {
    if (tx.version < 2) return true;
    var minHeight : Int = -1;
    var minTime : Int = -1;
    for (k in tx.inputs.keys()) {
      let s = tx.inputs[k].sequence;
      if (s & 0x8000_0000 == 0) {
        let (h, t) = coins[k];
        let value = (s & 0xffff).toNat();
        if (s & 0x40_0000 != 0) {
          minTime := Int.max(minTime, t + value * 512 - 1);
        } else {
          minHeight := Int.max(minHeight, h + value - 1);
        };
      };
    };
    minHeight < nextHeight and minTime < mtp;
  };

};
