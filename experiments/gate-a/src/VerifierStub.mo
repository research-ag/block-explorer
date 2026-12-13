// Gate A: a verifier that says yes to every check, with the verifier's
// Candid (`verify_paid : [Check] -> [Bool]`). The replay's transactions
// are bitcoind's mempool's, so their signatures are good; the real
// verifier's cost is counted apart (docs/mempool-canister-plan.md).
import Check "mo:bitcoin-primitives/Check";
import Prim "mo:⛔";

persistent actor {
  public func verify_paid(checks : [Check.Check]) : async [Bool] {
    Prim.Array_tabulate<Bool>(checks.size(), func _ = true);
  };
};
