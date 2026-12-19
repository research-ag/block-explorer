// @testmode wasi
// The signature checks switched off (main.mo's `set_signature_checks`, a
// controller's switch): an upload's checks go to no verifier, and each is
// taken to pass (Mempool.verification), so a bad signature is admitted as
// a good one would be. The scripts still run and the filter still
// decides. On, the checks go to the verifier as before. main.mo's
// `checkAndAdmit` and the harness's `uploadChecking` both take their
// calls and trusted verdicts from Mempool.verification. Who may switch it
// (a controller; `inspect` refuses anyone else, and so does the update)
// is main.mo's, and is checked on PocketIC, not here.
//
// On synthetic worlds (support/World) whose coins are P2WPKH outputs of
// one key, spent by transactions signed for real (support/Sign); three
// worlds, see support/MempoolHarness for why the mempool's tests are
// files of a few.

import { test; suite } "mo:test";
import Array "mo:core/Array";
import Runtime "mo:core/Runtime";
import Mempool "../src/block_explorer/Mempool";
import B "support/Blocks";
import Sign "support/Sign";
import H "support/MempoolHarness";

let {
  SHA;
  KEY;
  SCRIPT;
  AMOUNT;
  setup;
  inOf;
  pay;
  out0;
  uploadChecking;
  expectOutcomes;
  outcomes;
  has;
  inspect;
  base;
} = H.Harness();

// A spend of `ins` to SCRIPT, `fee` left over, whose signatures are made
// for another hash: well-formed, and failing their checks.
func badSig(ins : [(Blob, Nat, Nat)], fee : Nat) : B.Tx {
  var sum = 0;
  for ((_, _, a) in ins.values()) sum += a;
  Sign.spendP2wpkhBadSig(SHA, KEY, ins, [(sum - fee : Nat, SCRIPT)]);
};

func raws(ts : [B.Tx]) : [Blob] = ts.map<B.Tx, Blob>(func t = t.full);

suite(
  "the signature checks",
  func() {
    test(
      "off: no verifier call, and every check passes, a bad signature's too; the scripts and the filter still decide",
      func() {
        let s = setup(4);
        let bad = badSig([inOf(s.coins[0])], 1_000);
        let good = pay([inOf(s.coins[1])], 1_000);
        // Another key's signature on a coin of KEY: its script fails
        // (the witness's key isn't the one the output pays), with no
        // check to verify.
        let wrongKey = Sign.spendP2wpkh(SHA, KEY + 1, [inOf(s.coins[2])], [(AMOUNT - 1_000 : Nat, SCRIPT)]);
        // The bad one's child, signed for real.
        let child = pay([out0(bad, AMOUNT - 1_000)], 1_000);
        assert inspect(s, raws([bad, good, child]));
        let r = uploadChecking(s, raws([bad, good, wrongKey, child]), 0, false);
        expectOutcomes(r.verdicts, ["admitted", "admitted", "mandatory-script-verify-flag-failed", "admitted"]);
        // One check each for the three whose scripts ran through.
        if (r.calls != 0 or r.trusted != 3) Runtime.trap("calls " # debug_show r.calls # ", trusted " # debug_show r.trusted);
        assert has(s, bad.txid) and has(s, good.txid) and has(s, child.txid) and not has(s, wrongKey.txid);
        assert s.pool.status().count == 3;
        // The filter: a spend that pays no fee, alone, is refused whatever
        // its signature, and so is one of a coin the world doesn't have.
        let free = badSig([inOf(s.coins[3])], 0);
        let missing = badSig([(bad.txid, 7, AMOUNT)], 1_000);
        let r2 = uploadChecking(s, raws([free]), 0, false);
        let r3 = uploadChecking(s, raws([missing]), 0, false);
        for (v in [r2, r3].values()) {
          switch (v.verdicts[0].outcome) {
            case (#rejected _) {};
            case _ Runtime.trap("not refused: " # outcomes(v.verdicts));
          };
          assert v.calls == 0 and v.trusted == 0;
        };
        assert s.pool.status().count == 3 and has(s, good.txid);
        // An upload that is known already takes no check.
        let r4 = uploadChecking(s, raws([good]), 0, false);
        expectOutcomes(r4.verdicts, ["known"]);
        assert r4.calls == 0 and r4.trusted == 0;
      },
    );
    test(
      "on: the checks go to the verifier, and a bad signature is rejected",
      func() {
        let s = setup(3);
        let bad = badSig([inOf(s.coins[0])], 1_000);
        let good = pay([inOf(s.coins[1])], 1_000);
        let child = pay([out0(bad, AMOUNT - 1_000)], 1_000);
        let r = uploadChecking(s, raws([bad, good, child]), 0, true);
        expectOutcomes(r.verdicts, ["a signature check failed", "admitted", "bad-txns-inputs-missingorspent"]);
        if (r.calls != 1 or r.trusted != 0) Runtime.trap("calls " # debug_show r.calls # ", trusted " # debug_show r.trusted);
        assert not has(s, bad.txid) and has(s, good.txid) and not has(s, child.txid);
        // Mempool.verification: on, `groups`' calls and no verdict taken;
        // off, no call and a `true` per check.
        let checks = Mempool.collect(s.pool.filter(base(s.w), SHA, raws([pay([inOf(s.coins[2])], 1_000)]), true, func() = false)).checks;
        assert checks.size() == 1;
        let on = Mempool.verification(checks, true);
        let off = Mempool.verification(checks, false);
        assert on.groups.size() == 1 and on.groups[0].size() == 1 and on.trusted.size() == 0;
        assert off.groups.size() == 0 and off.trusted == [true];
      },
    );
    test(
      "off, then on again: what came in on trust stays, and the next upload's checks are verified",
      func() {
        let s = setup(3);
        let bad = badSig([inOf(s.coins[0])], 1_000);
        expectOutcomes(uploadChecking(s, raws([bad]), 0, false).verdicts, ["admitted"]);
        // On again: another bad signature is rejected, and the trusted
        // one's child, signed for real, comes in with one call.
        let bad2 = badSig([inOf(s.coins[1])], 1_000);
        let child = pay([out0(bad, AMOUNT - 1_000)], 1_000);
        let r = uploadChecking(s, raws([bad2, child]), 0, true);
        expectOutcomes(r.verdicts, ["a signature check failed", "admitted"]);
        assert r.calls == 1 and r.trusted == 0;
        assert has(s, bad.txid) and has(s, child.txid) and not has(s, bad2.txid);
        // Its bad child, on: rejected.
        let badChild = badSig([out0(child, AMOUNT - 2_000)], 1_000);
        expectOutcomes(uploadChecking(s, raws([badChild]), 0, true).verdicts, ["a signature check failed"]);
        assert s.pool.status().count == 2;
      },
    );
  },
);
