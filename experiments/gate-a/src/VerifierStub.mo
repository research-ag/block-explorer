// Gate A: a verifier that says yes to every check, with the verifier's
// Candid (`verify_paid : [Check] -> [Bool]`). The replay's transactions
// are bitcoind's mempool's, so their signatures are good; the real
// verifier's cost is counted apart (docs/mempool-canister-plan.md).
// `set_mode`, for fill_test: a no to the last check, a verdict too few or
// too many, or no answer.
import Check "mo:bitcoin-primitives/Check";
import Prim "mo:⛔";

persistent actor {
  public type Mode = { #yes; #last_no; #short; #long; #reject };
  var mode : Mode = #yes;
  public func set_mode(m : Mode) : async () { mode := m };

  public func verify_paid(checks : [Check.Check]) : async [Bool] {
    let n = checks.size();
    let answers = switch mode {
      case (#yes or #last_no) n;
      case (#short) if (n > 0) n - 1 : Nat else 0;
      case (#long) n + 1;
      case (#reject) Prim.trap("the stub answers nothing");
    };
    Prim.Array_tabulate<Bool>(answers, func i = mode != #last_no or i + 1 < n);
  };
};
