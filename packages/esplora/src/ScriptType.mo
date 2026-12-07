// Esplora's names for output script types (`scriptpubkey_type`).
//
// The reference is electrs (Blockstream/electrs, branch new-index,
// src/rest.rs, `TxOutValue::new`) as blockstream.info serves it. The
// templates are bitcoin-primitives' `Script` predicates (byte patterns, no
// key checks).

import Blob "mo:core/Blob";

import Script "mo:bitcoin-primitives/Script";

module {

  // Esplora's `scriptpubkey_type` of an output script, the first that
  // applies:
  //   "empty"       the empty script;
  //   "op_return"   OP_RETURN first, any length;
  //   "p2pk"        `Script.isP2pk` (the key isn't checked);
  //   "p2pkh", "p2sh", "v0_p2wpkh", "v0_p2wsh", "v1_p2tr"  the templates;
  //   "unknown"     everything else: bare multisig, P2A, other witness
  //                 programs, scripts over 10,000 bytes.
  // electrs also names "provably_unspendable", behind a second OP_RETURN
  // test that never fires, and "fee", for Liquid only; neither occurs.
  public func of(script : Blob) : Text {
    let n = script.size();
    if (n == 0) return "empty";
    if (script[0] == Script.OP_RETURN) return "op_return";
    if (Script.isP2pk(script)) return "p2pk";
    if (Script.isP2pkh(script)) return "p2pkh";
    if (Script.isP2sh(script)) return "p2sh";
    if (Script.isP2wpkh(script)) return "v0_p2wpkh";
    if (Script.isP2wsh(script)) return "v0_p2wsh";
    if (Script.isP2tr(script)) return "v1_p2tr";
    "unknown";
  };

};
