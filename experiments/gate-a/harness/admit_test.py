#!/usr/bin/env python3
"""A large legacy transaction alone: admitted with the signature checks off as on.

  python3 admit_test.py URL

On a fresh Gate (few buckets, no fill, its coins from `add_coins`): a
version-1 transaction of 675 P2PKH inputs and one output, under 100,000
bytes (the standard limit), pushed alone with the switch off, and another
with it on. Its scripts compute each input's legacy sighash over some 28
kB: about 5B instructions before admission, past ADMIT_LIMIT (1.8B). Off,
admission runs in the push's own message and must count only its own
instructions; on, it runs in the verifier's reply. Both must come in, the
first message must have passed ADMIT_LIMIT (else the test shows nothing),
and off, no verifier is called. The stub verifies nothing: every input
has the same signature, of a valid encoding (the interpreter checks the
DER, low S, the key and its hash, and computes every sighash: the cost
under test). Under 0.5 GB of memory, server included.
"""
import hashlib, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from replay import COIN, GATE, H, OUTCOMES, STUB, Gate, dsha, install, started  # noqa: E402
import easychain  # noqa: E402
import pic  # noqa: E402

ADMIT_LIMIT = 1_800_000_000
# The compressed key of the private key 1, its hash160, and a signature of
# that key (DER, low S) with SIGHASH_ALL.
PUB = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
SCRIPT = bytes.fromhex("76a914" "751e76e8199196d454941c45d1b3a323f1433bd6" "88ac")
SIG = bytes.fromhex("3045022100e8901aec51f74e698974d4a80ca8b57d4b48c5529fce14b6e7c15e12c005be4b"
                    "0220586bcdfa74c37e29ed1d6c35d3d8fde05f5487b88635706a91156264c1b0bf59") + b"\x01"
INPUTS, VALUE, TIP = 675, 100_000, 980_000


def compact(n):
    return bytes([n]) if n < 0xfd else b"\xfd" + struct.pack("<H", n)


def legacy(seed):
    """A transaction of INPUTS made-up P2PKH coins to one P2PKH output, and
    those coins (txid, vout, value, script, height, coinbase)."""
    coins = [(hashlib.sha256(b"%s %d" % (seed, i)).digest(), 0, VALUE, SCRIPT, TIP - 10, False) for i in range(INPUTS)]
    script_sig = bytes([len(SIG)]) + SIG + bytes([len(PUB)]) + PUB
    ins = b"".join(t + struct.pack("<I", v) + compact(len(script_sig)) + script_sig + b"\xff" * 4 for t, v, *_ in coins)
    size = 4 + 3 + len(ins) + 1 + 8 + 1 + 25 + 4
    out = struct.pack("<Q", INPUTS * VALUE - 2 * size) + compact(25) + SCRIPT
    raw = struct.pack("<I", 1) + compact(INPUTS) + ins + b"\x01" + out + b"\0" * 4
    assert len(raw) == size <= 100_000, len(raw)
    return raw, dsha(raw), coins


def main():
    p = pic.PocketIC(url=sys.argv[1])
    stub = p.create_canister()
    install(p, stub, open(STUB, "rb").read(), pic.encode([], []))
    c = p.create_canister()
    init = pic.encode([("record", [("salt", "blob"), ("buckets", "nat"), ("verifier", "principal")])],
                      [{"salt": b"\x01" * 16, "buckets": 64, "verifier": stub}])
    install(p, c, open(GATE, "rb").read(), init)
    started(p)
    g = Gate(p, c)
    # A made-up tip, and its header window's seed (easychain.py): Gate serves
    # only with both.
    times = [1_765_000_000 + 600 * i for i in range(11)]
    raws, tip_hash = easychain.Chain().seed(TIP, times, easy=False)
    g.call("set_tip", ["nat", "blob", ("vec", "nat32")], [TIP, tip_hash, times], "setup")
    g.call("set_raw_headers", [("vec", "blob")], [raws], "setup")
    txs = {on: legacy(b"on" if on else b"off") for on in (False, True)}
    g.call("add_coins", [("vec", COIN)], [[c for _, _, cs in txs.values() for c in cs]], "setup")
    bad = []
    for on in (False, True):
        raw, txid, _ = txs[on]
        g.call("set_signature_checks", ["bool"], [on], "setup")
        s0 = g.stats()
        (res,), _ = g.call("push_mempool", [("vec", "blob")], [[raw]], "push")
        s1 = g.stats()
        if res[0] != H("ok"):
            verdict = ("err", res[1])
        else:
            o = res[1][0][H("outcome")]
            verdict = (OUTCOMES[o[0]], o[1] if OUTCOMES[o[0]] == "rejected" else None)
        calls = s1["verifier_calls"] - s0["verifier_calls"]
        trusted = s1["checks_trusted"] - s0["checks_trusted"]
        print("signature checks %s: %d bytes, %d inputs: %r; %.2fB instructions before admission, %.3fB admission; "
              "%d verifier calls, %d checks trusted" % ("on" if on else "off", len(raw), INPUTS, verdict,
                                                         s1["last_first"] / 1e9, s1["last_callback"] / 1e9, calls, trusted), flush=True)
        if verdict[0] != "admitted" or s1["mempool_txs"] != s0["mempool_txs"] + 1:
            bad.append("%s: not admitted" % ("on" if on else "off"))
        if s1["last_first"] <= ADMIT_LIMIT:
            bad.append("%s: only %d instructions before admission, not past ADMIT_LIMIT" % ("on" if on else "off", s1["last_first"]))
        if (calls, trusted) != ((1, 0) if on else (0, INPUTS)):
            bad.append("%s: %d verifier calls, %d checks trusted" % ("on" if on else "off", calls, trusted))
    if bad:
        raise SystemExit("; ".join(bad))
    print("ok", flush=True)


if __name__ == "__main__":
    main()
