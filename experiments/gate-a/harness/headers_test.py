#!/usr/bin/env python3
"""Gate's headers (HeaderChain.mo) and its own undos, on a PocketIC server.

  python3 headers_test.py URL [--real HEADERS.json BLOCKS.json] [--reorg HEADERS.json REORG.json] [--window HEADERS.json]

1. On out/gate-easy (regtest's difficulty, easychain.py's made-up headers),
   with blocks of a coinbase alone:
   - the seed (`set_raw_headers`), headers and blocks on it, and what
     `chain_state` asks for next;
   - a competitor at the tip's height doesn't switch the chain (the first
     seen keeps a tie); the header on top of it does, and Gate undoes the
     old tip by itself, then takes the new branch's blocks;
   - a branch that comes back while Gate undoes (A, B, A): the undo stops
     where the tip is on the heaviest chain again, between two blocks (B's
     headers sent by out/relaytest, a canister beside Gate, once Gate has
     undone one of B's blocks: an ingress message can't land there, since
     PocketIC runs a short undo whole in one round), and in one round;
   - headers refused: an unknown parent, proof of work, bits, the median
     time, the future, the year before the tip, the version; a refusal in
     a batch keeps the headers before it; over 2,000 in a call;
   - blocks refused: one whose header isn't the heaviest chain's next, one
     whose transactions don't match the merkle root, one on another tip;
   - headers ahead of the blocks, to 2,016 above the tip and no further;
     the window trimmed to 6,144, and a header below it refused; competing
     headers kept 2,000 below Gate's blocks, not the header tip (a fork at
     the tip and its child taken), and one lower refused, as Gate would
     prune it at once: by the call, by `inspect` to a stranger each time,
     and by the call to a canister that isn't a feeder; `headers_held`
     says which headers Gate holds;
   - an upgrade keeps the headers;
   - the shortest seed (HeaderChain.seedFrom): a branch that forks 100
     below its tip is checked, a deeper one refused; that branch replaces
     the seed's block, and Gate, with no undo record for it, goes out of
     service.
   The undo ring (`set_undo_ring`, made smaller): at most so many records,
   a reorg as deep as they are undone and one deeper out of service until
   its branch comes back; records in a ring of bytes, written over from
   the oldest, undone across the ring's end; an upgrade's limits back to
   100 blocks; the setter refused to a stranger.
   A stranger's headers (`push_headers` is open): taken when the first is
   new and passes every check, refused by `inspect` otherwise (known,
   proof of work, unknown parent, not 80 bytes, none, over 100); a junk
   header after a good one refused by the call; a stranger's heavier
   branch, which Gate undoes its blocks for; `set_raw_headers` and
   `push_block` still refused to a stranger. A stranger's call from a
   canister (out/relaytest, not a feeder), which `inspect` doesn't see:
   the call itself refuses it (known, unknown parent, over 100), and takes
   100.
2. --real: on out/gate (Bitcoin's own checks), real mainnet headers
   (fetch_headers.py; HEADERS.json from 977760 on), the seed from the
   difficulty period's first block, the headers through the retarget at
   979776, and the first block of blocks-979189.json (capture.py) applied
   under its verified header. Real headers with their bits or nonce
   changed, and a made-up easy one, are refused.
3. --reorg: on out/gate, a real one-block reorg (capture.py's `reorg` of the
   stale block 974400; HEADERS.json from 973728 to 974401), the seed as
   deep as HeaderChain.seedFrom asks: the stale block first, applied; the
   winner at its height beside it doesn't switch; the winner's child does,
   Gate undoes the stale block by itself, and the two winners apply.
4. --window: on out/gate, real headers from 973728 to 977824 (or further):
   the window holds what a kept branch's checks read. The seed from 973728
   to Gate's tip 975808, the headers 2,016 ahead of it (4,097 heights in
   all); a branch header at the retarget 975744, beside the chain and 64
   below Gate's tip, reads the time of 973728, the window's lowest: its
   bits are checked, and only its proof of work fails. A window of 4,096
   had dropped that header: with the headers 2,016 ahead, no branch header
   at a retarget more than 63 below Gate's tip could be checked.

Each part's costs are printed: cycles per header pushed, the undos'
instructions.
"""
import argparse, hashlib, json, os, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
sys.path.insert(0, HERE)
import pic  # noqa: E402
import easychain  # noqa: E402
from easychain import EASY_BITS, dsha  # noqa: E402
from replay import COIN, GATE, GATE_EASY, STUB, Gate, built, install, parse_block, set_time_now, started, unhex_id  # noqa: E402

H = pic.field_hash
RELAY = built("relaytest")
TIP_TYPES = ["nat", "blob", ("vec", "nat32")]


def refused(want, f):
    """`f()` must be refused by the canister, for the reason `want`."""
    try:
        f()
    except pic.Rejected as e:
        if want not in str(e):
            raise SystemExit("refused, but not for %r: %s" % (want, e))
        print("  refused: " + want, flush=True)
        return
    raise SystemExit("not refused: " + want)


def header_refused(g, raws, want, taken=0):
    """`push_headers` refuses the last of `raws` for `want`, after taking
    `taken` of those before it."""
    (r,), _ = g.call("push_headers", [("vec", "blob")], [raws], "refused")
    ref = r[H("refused")]
    if not ref or ref[0][H("index")] != len(raws) - 1 or want not in ref[0][H("why")] or r[H("taken")] != taken:
        raise SystemExit("a header that should be refused for %r: %r" % (want, r))
    print("  header refused: " + ref[0][H("why")], flush=True)


def new_gate(p, stub, wasm):
    c = p.create_canister()
    init = pic.encode([("record", [("salt", "blob"), ("buckets", "nat"), ("verifier", "principal")])],
                      [{"salt": b"\x05" * 16, "buckets": 64, "verifier": stub}])
    install(p, c, open(wasm, "rb").read(), init)
    started(p)
    return Gate(p, c), init


def apply(g, raw_block, label="block"):
    hdr, txs = parse_block(raw_block)
    (r,), rec = g.call("push_block", ["blob", ("vec", "blob")], [hdr, [t.stripped for t in txs]], label)
    return r, rec


def catch_up(g, bodies):
    """The blocks Gate asks for (chain_state's next), from `bodies`, while
    it has them: how many."""
    n = 0
    while True:
        nxt = g.chain_state()["next"]
        if not nxt or nxt[0][H("hash")] not in bodies:
            return n
        apply(g, bodies[nxt[0][H("hash")]])
        n += 1


def now_secs(g):
    """The canister's clock (get's state_time)."""
    (r,) = g.query("get", [("record", [])], [{}])
    return r[H("state_time")] // 1_000_000_000


def part_easy(p, stub):
    print("1. made-up headers on gate-easy", flush=True)
    g, init = new_gate(p, stub, GATE_EASY)
    chain = easychain.Chain(b"headers")
    T = 900_000
    times = [int(time.time()) - 30 * 86400 + 600 * i for i in range(11)]
    # 4,200 seed headers: the window trims (past 6,144) once the headers
    # run 2,016 ahead.
    raws, base = chain.seed(T, times, n=4200)
    g.call("set_tip", TIP_TYPES, [T, base, times], "setup")
    refused("Gate has no headers yet", lambda: g.call("push_headers", [("vec", "blob")], [[]], "setup"))
    g.call("set_raw_headers", [("vec", "blob")], [raws], "seed")
    s = g.stats()
    if (s["header_tip"], s["header_low"]) != (T, T - 4199):
        raise SystemExit("the seed: %r" % ((s["header_tip"], s["header_low"]),))
    bodies = {}

    def blocks_on(parent, n, tag):
        out = []
        for i in range(n):
            parent, bodies[parent] = easychain.coinbase_block(chain, parent, b"%s %d" % (tag, i))
            out.append(parent)
        return out

    # Headers, then the blocks Gate asks for.
    A = blocks_on(base, 5, b"A")
    g.push_headers([chain.raw(h) for h in A], "A")
    st = g.chain_state()
    if st["header_tip"] != (T + 5, A[-1]) or st["next"][0][H("hash")] != A[0] or st["tip"] != (T, base):
        raise SystemExit("after A's headers: %r" % (st,))
    if catch_up(g, bodies) != 5 or g.chain_state()["tip"] != (T + 5, A[-1]):
        raise SystemExit("A's blocks: %r" % (g.chain_state(),))
    print("  seed of 4,200; 5 headers, then their blocks", flush=True)

    # A competitor at the tip's height: a fork, no switch.
    B = blocks_on(A[3], 1, b"B")
    r, _ = g.push_headers([chain.raw(B[0])], "B5")
    st = g.chain_state()
    if r[H("switched")] or st["header_tip"] != (T + 5, A[-1]) or st["undo_to"] is not None or g.stats()["header_forks"] != 1:
        raise SystemExit("a competitor at the tip's height switched: %r %r" % (r, st))
    print("  a competitor at the tip's height: held beside it, no switch", flush=True)
    # The header on top of it switches, and Gate undoes A5 by itself.
    B += blocks_on(B[0], 1, b"B")
    r, _ = g.push_headers([chain.raw(B[1])], "B6")
    seen = g.chain_state()["undo_to"]
    serving = g.query("is_serving", [], [])[0]
    s = g.wait_undos()
    st = g.chain_state()
    if r[H("switched")] != 1 or s["undos"] != 1 or st["tip"] != (T + 4, A[3]) or st["next"][0][H("hash")] != B[0]:
        raise SystemExit("the switch to B: %r %r" % (r, st))
    print("  its child: the switch; Gate undid A5 by itself%s" % (
        " (seen marked, out of service, undoing down to %d)" % seen[0] if seen and not serving else ""), flush=True)
    if catch_up(g, bodies) != 2 or g.chain_state()["tip"] != (T + 6, B[1]):
        raise SystemExit("B's blocks: %r" % (g.chain_state(),))

    # A, B, A: B deeper, then A's branch heavier (Gate undoes B's four),
    # and B's heavier again while it undoes: the relay sends B's headers
    # once Gate's tip has gone down by one at least, and Gate must have
    # undone fewer than four when they come.
    B += blocks_on(B[1], 2, b"B")
    g.push_headers([chain.raw(h) for h in B[2:]], "B7-8")
    catch_up(g, bodies)
    A += blocks_on(A[4], 4, b"A")  # A5..A9 above A4: 5 against B's 4
    B += blocks_on(B[-1], 2, b"B")  # B5..B10: 6 against A's 5
    relay = p.create_canister()
    install(p, relay, open(RELAY, "rb").read(), pic.encode([], []))
    g.call("set_feeders", [("vec", "principal")], [[relay]], "setup")
    undos = g.stats()["undos"]
    (r,) = pic.decode(p.update(relay, "two", pic.encode(["principal", ("vec", "blob"), ("vec", "blob")],
                                                        [g.c, [chain.raw(h) for h in A[5:]], [chain.raw(h) for h in B[4:]]])))
    mid = r[H("before")] - r[H("sent")]
    switched = tuple(r[H("switched")][i] for i in (0, 1))
    # B is the heaviest again: no undo after those before it came.
    at_switch = g.stats()["undos"] - undos
    s = g.wait_undos()
    k = s["undos"] - undos
    st = g.chain_state()
    if (switched != (1, 1) or not 1 <= mid <= at_switch < 4 or k != at_switch
            or st["undo_to"] is not None or st["tip"][0] != T + 8 - k):
        raise SystemExit("A, B, A: switched %r, %d undone when B was sent, %d when it came, %d in all, %r" % (switched, mid, at_switch, k, st))
    catch_up(g, bodies)
    if g.chain_state()["tip"] != (T + 10, B[-1]):
        raise SystemExit("B's blocks again: %r" % (g.chain_state(),))
    print("  A, B, A: B's headers back with %d of its 4 blocks undone (sent after %d), the rest kept, then B's blocks to %d" % (k, mid, T + 10), flush=True)
    # Again, the two pushes in one round: A heavier (Gate starts undoing
    # B's 6), B heavier again right after, before or between the undos.
    A += blocks_on(A[-1], 2, b"A")  # A5..A11: 7 against B's 6
    B += blocks_on(B[-1], 2, b"B")  # B5..B12: 8 against A's 7
    undos = g.stats()["undos"]
    pa = p.submit(g.c, "push_headers", pic.encode([("vec", "blob")], [[chain.raw(h) for h in A[-2:]]]), effective=g.c)
    pb = p.submit(g.c, "push_headers", pic.encode([("vec", "blob")], [[chain.raw(h) for h in B[-2:]]]), effective=g.c)
    (ra,), (rb,) = pic.decode(p.wait(pa)), pic.decode(p.wait(pb))
    s = g.wait_undos()
    k = s["undos"] - undos
    st = g.chain_state()
    # The round may run them in either order: A then B (each switches),
    # or B then A (B extends the chain, A stays beside it).
    order = {(1, 1): "A then B", (0, 0): "B then A"}.get((ra[H("switched")], rb[H("switched")]))
    if order is None or st["undo_to"] is not None or st["tip"][0] != T + 10 - k or (order == "B then A" and k != 0):
        raise SystemExit("A, B, A in one round: switched %d and %d, %d undone, %r" % (ra[H("switched")], rb[H("switched")], k, st))
    catch_up(g, bodies)
    if g.chain_state()["tip"] != (T + 12, B[-1]):
        raise SystemExit("B's blocks after one round: %r" % (g.chain_state(),))
    print("  A, B, A in one round (%s): %d of B's 6 blocks undone, then B's blocks to %d" % (order, k, T + 12), flush=True)

    # Headers refused.
    T += 2
    tip = B[-1]
    t = chain.next_time(tip)
    bad = lambda **kw: easychain.header(kw.get("version", 0x20000000), kw.get("prev", tip), dsha(b"bad"),
                                        kw.get("time", t), kw.get("bits", EASY_BITS), kw.get("nonce", 0))
    header_refused(g, [bad(prev=dsha(b"nowhere"))], "unknown parent")
    nonce = 0
    while int.from_bytes(dsha(bad(nonce=nonce)), "little") <= easychain.EASY_TARGET:
        nonce += 1
    header_refused(g, [bad(nonce=nonce)], "proof-of-work failed")
    header_refused(g, [bad(bits=0x1D00FFFF)], "nBits mismatch")

    def mined(**kw):
        raw, _ = easychain.mine(kw.get("version", 0x20000000), tip, dsha(b"mined"), kw["time"])
        return raw
    header_refused(g, [mined(time=chain.mtp(tip))], "timestamp <= median-time-past")
    header_refused(g, [mined(time=now_secs(g) + 3 * 3600)], "timestamp too far in the future")
    header_refused(g, [mined(time=t - 400 * 86400)], "more than a year before the tip's")
    raw3, _ = easychain.mine(3, tip, dsha(b"v3"), t)
    header_refused(g, [raw3], "bad-version")
    good = chain.child(tip)
    header_refused(g, [chain.raw(good), bad(prev=dsha(b"nowhere"))], "unknown parent", taken=1)
    refused("over 2000 headers", lambda: g.call("push_headers", [("vec", "blob")], [[b""] * 2001], "setup"))

    # Blocks refused.
    stray, stray_body = easychain.coinbase_block(chain, B[-1], b"stray")
    refused("the block isn't the heaviest chain's next", lambda: apply(g, stray_body))
    other, other_body = easychain.coinbase_block(chain, B[-1], b"other")
    refused("the merkle root doesn't match", lambda: apply(g, chain.raw(good) + other_body[80:]))
    refused("the block's parent isn't the tip", lambda: apply(g, bodies[A[-1]]))

    # Headers ahead of the blocks: to 2,016 above the tip; the window
    # trims to 6,144; a header below it is refused. Competing ones stay
    # 2,000 below Gate's blocks, however far the headers run ahead: a
    # branch that replaces Gate's tip can still take over.
    forks = g.stats()["header_forks"]
    run = chain.branch(good, T + 10 + 2016 - (T + 11))
    s0 = g.stats()
    for i in range(0, len(run), 1000):
        g.push_headers([chain.raw(h) for h in run[i:i + 1000]], "ahead")
    s = g.stats()
    per = (s["headers_instructions"] - s0["headers_instructions"]) / (s["headers_seen"] - s0["headers_seen"])
    if s["header_tip"] != T + 10 + 2016 or s["header_low"] != s["header_tip"] - 6143 or s["header_forks"] != forks or forks == 0:
        raise SystemExit("2,016 ahead: %r, forks %d before" % ({k: s[k] for k in ("header_tip", "header_low", "header_forks")}, forks))
    header_refused(g, [chain.raw(chain.child(run[-1]))], "ahead of Gate's blocks")
    below = chain.path(base, T - 4150)[0]
    header_refused(g, [chain.raw(chain.child(below))], "unknown parent")
    # A header beside Gate's tip (T + 10), and its child: both held.
    rival = chain.branch(B[-2], 2)
    r, _ = g.push_headers([chain.raw(h) for h in rival], "beside the tip")
    if r[H("taken")] != 2 or r[H("refused")] or g.stats()["header_forks"] != forks + 2:
        raise SystemExit("a fork at Gate's tip, 2,016 headers behind the header tip: %r, forks %d" % (r, g.stats()["header_forks"]))
    # 2,000 below Gate's tip a competing header stays. One lower Gate would
    # prune at once: refused, by the call, by `inspect` to a stranger each
    # time it comes, and by the call to a canister that isn't a feeder
    # (`inspect` doesn't see a canister's call). Its child finds no parent.
    at = lambda h: chain.path(run[-1], h)[0]
    kept, gone = chain.child(at(T + 10 - 2001)), chain.child(at(T + 10 - 2002))
    r, _ = g.push_headers([chain.raw(kept)], "2,000 below the tip")
    if r[H("taken")] != 1 or g.stats()["header_forks"] != forks + 3:
        raise SystemExit("a competing header 2,000 below Gate's tip: %r, forks %d" % (r, g.stats()["header_forks"]))
    floor = "below height %d, the lowest Gate keeps a branch at" % (T + 10 - 2000)
    header_refused(g, [chain.raw(gone)], floor)
    stranger = hashlib.sha256(b"stranger").digest()[:28] + b"\x02"
    for _ in range(2):
        refused("canister_inspect_message explicitly refused message",
                lambda: p.wait(p.submit(g.c, "push_headers", pic.encode([("vec", "blob")], [[chain.raw(gone)]]), effective=g.c, sender=stranger)))
    g.call("set_feeders", [("vec", "principal")], [[]], "setup")
    (r,) = pic.decode(p.update(relay, "one", pic.encode(["principal", ("vec", "blob")], [g.c, [chain.raw(gone)]])))
    if r[0] != H("err") or floor not in r[1] or g.stats()["header_forks"] != forks + 3:
        raise SystemExit("a header 2,001 below Gate's tip from a canister that isn't a feeder: %r, forks %d" % (r, g.stats()["header_forks"]))
    header_refused(g, [chain.raw(chain.child(gone))], "unknown parent")
    # What Gate holds (`headers_held`, for the feeder): the kept header and
    # the header tip, not the refused one nor one never sent; no count limit.
    (held,) = g.query("headers_held", [("vec", "blob")], [[kept, gone, run[-1], chain.child(run[-1])]])
    if list(held) != [True, False, True, False]:
        raise SystemExit("headers_held: %r" % (held,))
    (held,) = g.query("headers_held", [("vec", "blob")], [[kept, gone] * 25000])
    if list(held) != [True, False] * 25000:
        raise SystemExit("headers_held, 50,000 hashes: %d answers" % (len(held),))
    print("  2,016 headers ahead of the blocks, %.2fM instructions each; the window from %d (6,144); the %d competing headers below Gate's tip kept, "
          "a fork at its tip and its child taken; one 2,000 below it kept, one 2,001 below refused by the call, by inspect to a stranger twice, "
          "and by the call to a canister that isn't a feeder"
          % (per / 1e6, s["header_low"], forks), flush=True)

    # A tie at the lead: another branch from Gate's tip (T + 10), as long
    # as the heaviest chain's 2,016 ahead, doesn't switch (the first seen
    # keeps a tie); its next header, one above the lead, makes it the
    # heaviest, and Gate takes it. The old branch's next ties it there, and
    # the new one's next would extend the heaviest chain: both refused.
    lead = chain.branch(B[-1], 2016)
    for i in range(0, len(lead), 1000):
        r, _ = g.push_headers([chain.raw(h) for h in lead[i:i + 1000]], "a tie at the lead")
        if r[H("switched")] or r[H("refused")]:
            raise SystemExit("the tie at the lead: %r" % (r,))
    if g.chain_state()["header_tip"] != (T + 2026, run[-1]):
        raise SystemExit("the tie at the lead switched: %r" % (g.chain_state(),))
    over = chain.child(lead[-1])
    r, _ = g.push_headers([chain.raw(over)], "one above the lead")
    st = g.chain_state()
    if (r[H("switched")] != 1 or st["header_tip"] != (T + 2027, over) or st["undo_to"] is not None
            or st["tip"] != (T + 10, B[-1]) or st["next"][0][H("hash")] != lead[0]):
        raise SystemExit("one above the lead, beside the heaviest chain: %r, %r" % (r, st))
    header_refused(g, [chain.raw(chain.child(run[-1]))], "ahead of Gate's blocks")
    header_refused(g, [chain.raw(chain.child(over))], "ahead of Gate's blocks")
    s = g.stats()
    if s["header_low"] != s["header_tip"] - 6143:
        raise SystemExit("the window after the lead's switch: %r" % ({k: s[k] for k in ("header_tip", "header_low")},))
    print("  a branch tying the heaviest chain at the lead (2,016 ahead): no switch; its next header, one above the lead, "
          "made it the heaviest; the old branch's next and the new tip's child refused", flush=True)

    # An upgrade keeps the headers.
    before = g.chain_state()
    install(p, g.c, open(GATE_EASY, "rb").read(), init, mode="upgrade")
    started(p)
    if g.chain_state() != before:
        raise SystemExit("the upgrade changed the headers: %r, %r" % (g.chain_state(), before))
    print("  an upgrade keeps the headers", flush=True)

    # The shortest seed: from the median times of a parent 100 below the
    # tip. A branch from there is checked, and replaces the seed's block,
    # which Gate can't undo: out of service. One from 101 below is refused.
    g, _ = new_gate(p, stub, GATE_EASY)
    chain = easychain.Chain(b"shortest seed")
    T = 900_000
    raws, base = chain.seed(T, times)
    g.call("set_tip", TIP_TYPES, [T, base, times], "setup")
    g.call("set_raw_headers", [("vec", "blob")], [raws], "seed")
    deep = easychain.SEED_FORK_DEPTH
    if len(raws) != deep + 11 or g.stats()["header_low"] != T - deep - 10:
        raise SystemExit("the shortest seed: %d headers, from %d" % (len(raws), g.stats()["header_low"]))
    at = lambda h: chain.path(base, h)[0]
    header_refused(g, [chain.raw(chain.child(at(T - deep - 1)))], "its median time reads headers below the window")
    branch = chain.branch(at(T - deep), deep + 1)
    r, _ = g.push_headers([chain.raw(h) for h in branch], "a branch from %d below" % deep)
    st = g.chain_state()
    (off,) = g.query("out_of_service", [], [])
    if r[H("switched")] != 1 or st["header_tip"] != (T + 1, branch[-1]) or not off or "holds no undo record" not in off[0][H("why")]:
        raise SystemExit("a branch from %d below the seed's tip: %r %r %r" % (deep, r, st, off))
    print("  the shortest seed, %d headers: a branch from %d below its tip replaces the seed's block, and Gate is out of service; from %d below, refused"
          % (len(raws), deep, deep + 1), flush=True)


def part_ring(p, stub):
    print("1b. the undo ring on gate-easy", flush=True)
    g, init = new_gate(p, stub, GATE_EASY)
    chain = easychain.Chain(b"ring")
    T = 800_000
    raws, base = chain.seed(T, [int(time.time()) - 30 * 86400 + 600 * i for i in range(11)])
    g.call("set_tip", TIP_TYPES, [T, base, [int(time.time()) - 30 * 86400 + 600 * i for i in range(11)]], "setup")
    g.call("set_raw_headers", [("vec", "blob")], [raws], "seed")
    bodies = {}
    coinbase = {}

    def blocks_on(parent, n, tag):
        out = []
        for i in range(n):
            parent, bodies[parent] = easychain.coinbase_block(chain, parent, b"%s %d" % (tag, i))
            coinbase[parent] = parse_block(bodies[parent])[1][0].txid
            out.append(parent)
        return out

    def extend(blocks):
        g.push_headers([chain.raw(h) for h in blocks], "headers")
        catch_up(g, bodies)

    # Refused to a stranger (by inspect) and to a feeder (by the call).
    stranger = hashlib.sha256(b"stranger").digest()[:28] + b"\x02"
    as_stranger = lambda: p.wait(p.submit(g.c, "set_undo_ring", pic.encode(["nat", "nat64"], [5, 1 << 40]), effective=g.c, sender=stranger))
    refused("canister_inspect_message explicitly refused message", as_stranger)
    g.call("set_feeders", [("vec", "principal")], [[stranger]], "setup")
    refused("only a controller may change the undo ring", as_stranger)
    g.call("set_feeders", [("vec", "principal")], [[]], "setup")

    # At most 5 records.
    g.call("set_undo_ring", ["nat", "nat64"], [5, 1 << 40], "setup")
    A = blocks_on(base, 8, b"A")
    extend(A)
    s = g.stats()
    if (s["undo_records"], s["undo_low"]) != (5, T + 4):
        raise SystemExit("5 records: %r" % ((s["undo_records"], s["undo_low"]),))
    # A reorg 5 deep: undone, by Gate.
    B = blocks_on(A[2], 6, b"B")
    undos = s["undos"]
    g.push_headers([chain.raw(h) for h in B], "B")
    s = g.wait_undos()
    if s["undos"] - undos != 5 or g.chain_state()["tip"] != (T + 3, A[2]) or g.query("is_serving", [], [])[0] is not True:
        raise SystemExit("a reorg 5 deep: %d undone, %r" % (s["undos"] - undos, g.chain_state()))
    gone = sum(g.coin(coinbase[h], 0) is None for h in A[3:])
    catch_up(g, bodies)
    if g.chain_state()["tip"] != (T + 9, B[-1]) or gone != 5:
        raise SystemExit("B's blocks: %r, %d of A's 5 coinbases gone" % (g.chain_state(), gone))
    print("  at most 5 records; a reorg 5 deep undone by Gate (A's coinbases gone), B's blocks applied", flush=True)
    # One 6 deep: 5 undone, then out of service until B comes back.
    C = blocks_on(A[2], 7, b"C")
    undos = g.stats()["undos"]
    g.push_headers([chain.raw(h) for h in C], "C")
    s = g.wait_undos()
    (why,) = g.query("out_of_service", [], [])
    if s["undos"] - undos != 5 or not why or "a reorg deeper than its undo records, at most 5 blocks" not in why[0][H("why")]:
        raise SystemExit("a reorg 6 deep: %d undone, %r" % (s["undos"] - undos, why))
    B += blocks_on(B[-1], 2, b"B")
    g.push_headers([chain.raw(h) for h in B[-2:]], "B back")
    if g.query("is_serving", [], [])[0] is not True:
        raise SystemExit("B back: %r" % (g.query("out_of_service", [], []),))
    catch_up(g, bodies)
    if g.chain_state()["tip"] != (T + 11, B[-1]):
        raise SystemExit("B's blocks again: %r" % (g.chain_state(),))
    print("  a reorg 6 deep: 5 undone, then out of service (no record); in service when its branch came back, and B's blocks again", flush=True)

    # A ring of 3 records' bytes: written over from the oldest.
    s0 = g.stats()
    D = blocks_on(B[-1], 1, b"D")
    extend(D)
    s1 = g.stats()
    rec = s1["undo_end"] - s0["undo_end"]
    g.call("set_undo_ring", ["nat", "nat64"], [100, 3 * rec], "setup")
    D += blocks_on(D[-1], 10, b"D")
    ends = []
    for h in D[1:]:
        extend([h])
        ends.append(g.stats()["undo_end"])
    s = g.stats()
    if not (3 <= s["undo_records"] <= 4) or max(ends) > 4 * rec or s["undo_low"] != T + 23 - s["undo_records"]:
        raise SystemExit("the ring of %d bytes: %r, ends %r" % (3 * rec, {k: s[k] for k in ("undo_records", "undo_low", "undo_end", "undo_bytes", "undo_region")}, ends))
    held = s["undo_records"]
    # Undone across the ring's end: all it holds.
    E = blocks_on(D[-1 - held], held + 1, b"E")
    undos = s["undos"]
    g.push_headers([chain.raw(h) for h in E], "E")
    s = g.wait_undos()
    gone = sum(g.coin(coinbase[h], 0) is None for h in D[-held:])
    kept = sum(g.coin(coinbase[h], 0) is not None for h in D[:-held])
    if s["undos"] - undos != held or gone != held or kept != len(D) - held or g.chain_state()["tip"] != (T + 22 - held, D[-1 - held]):
        raise SystemExit("across the ring's end: %d undone, %d gone, %d kept, %r" % (s["undos"] - undos, gone, kept, g.chain_state()))
    catch_up(g, bodies)
    print("  a ring of 3 records' bytes (%d): %d held, ends %s; all %d undone across its end, then E's blocks"
          % (3 * rec, held, ends, held), flush=True)

    # An upgrade: 100 records again.
    install(p, g.c, open(GATE_EASY, "rb").read(), init, mode="upgrade")
    started(p)
    F = blocks_on(E[-1], 12, b"F")
    n = g.stats()["undo_records"]
    extend(F)
    # (The first may write over the oldest record: the cursor is in the
    # small ring's bytes.)
    if g.stats()["undo_records"] < 12:
        raise SystemExit("after the upgrade: %d records, %d before 12 blocks" % (g.stats()["undo_records"], n))
    print("  after an upgrade, 100 records and 256 MiB again: %d records after 12 blocks (%d before)" % (g.stats()["undo_records"], n), flush=True)


def part_open(p, stub):
    print("1c. a stranger's headers on gate-easy", flush=True)
    g, _ = new_gate(p, stub, GATE_EASY)
    chain = easychain.Chain(b"open")
    T = 700_000
    times = [int(time.time()) - 30 * 86400 + 600 * i for i in range(11)]
    raws, base = chain.seed(T, times)
    g.call("set_tip", TIP_TYPES, [T, base, times], "setup")
    g.call("set_raw_headers", [("vec", "blob")], [raws], "seed")
    stranger = hashlib.sha256(b"stranger").digest()[:28] + b"\x02"

    def as_stranger(method, types, values):
        return pic.decode(p.wait(p.submit(g.c, method, pic.encode(types, values), effective=g.c, sender=stranger)))

    def push(raws):
        (r,) = as_stranger("push_headers", [("vec", "blob")], [raws])
        return r

    INSPECT = "canister_inspect_message explicitly refused message"
    bodies = {}
    A, h = [], base
    for i in range(3):
        h, bodies[h] = easychain.coinbase_block(chain, h, b"A %d" % i)
        A.append(h)
    r = push([chain.raw(x) for x in A])
    if r[H("taken")] != 3 or g.chain_state()["header_tip"] != (T + 3, A[-1]):
        raise SystemExit("a stranger's headers: %r" % (r,))
    print("  a stranger's 3 headers taken", flush=True)
    refused(INSPECT, lambda: push([chain.raw(A[0])]))
    t = chain.next_time(A[-1])
    nonce = 0
    while int.from_bytes(dsha(easychain.header(0x20000000, A[-1], dsha(b"x"), t, EASY_BITS, nonce)), "little") <= easychain.EASY_TARGET:
        nonce += 1
    refused(INSPECT, lambda: push([easychain.header(0x20000000, A[-1], dsha(b"x"), t, EASY_BITS, nonce)]))
    refused(INSPECT, lambda: push([easychain.mine(0x20000000, dsha(b"nowhere"), dsha(b"y"), t)[0]]))
    refused(INSPECT, lambda: push([chain.raw(chain.child(A[-1]))[:79]]))
    refused(INSPECT, lambda: push([]))
    run = chain.branch(A[-1], 101)
    refused(INSPECT, lambda: push([chain.raw(x) for x in run]))
    r = push([chain.raw(x) for x in run[:100]])
    if r[H("taken")] != 100:
        raise SystemExit("a stranger's 100 headers: %r" % (r,))
    print("  inspect refuses a stranger's call whose first header is known, fails proof of work, has an unknown parent, isn't 80 bytes; none, or 101; 100 taken", flush=True)
    junk = easychain.header(0x20000000, dsha(b"nowhere"), dsha(b"x"), t, EASY_BITS, 0)
    r = push([chain.raw(run[100]), junk])
    if r[H("taken")] != 1 or not r[H("refused")] or r[H("refused")][0][H("index")] != 1:
        raise SystemExit("a good header, then junk: %r" % (r,))
    print("  a good header, then junk: the first taken, the call refused the second (%s)" % r[H("refused")][0][H("why")], flush=True)
    refused(INSPECT, lambda: as_stranger("set_raw_headers", [("vec", "blob")], [raws]))
    refused(INSPECT, lambda: as_stranger("push_block", ["blob", ("vec", "blob")], [bodies[A[0]][:80], []]))
    # A stranger's heavier branch: Gate undoes its blocks for it.
    catch_up(g, bodies)
    if g.chain_state()["tip"] != (T + 3, A[-1]):
        raise SystemExit("A's blocks: %r" % (g.chain_state(),))
    B = chain.branch(A[0], 104)
    undos = g.stats()["undos"]
    r = push([chain.raw(x) for x in B[:100]])
    r2 = push([chain.raw(x) for x in B[100:]])
    s = g.wait_undos()
    if r2[H("switched")] != 1 or s["undos"] - undos != 2 or g.chain_state()["tip"] != (T + 1, A[0]):
        raise SystemExit("a stranger's heavier branch: %r, %d undone, %r" % (r2, s["undos"] - undos, g.chain_state()))
    print("  a stranger's heavier branch (104 on A's first): Gate undid A's 2 blocks above it by itself", flush=True)
    # A stranger's call from a canister (not a feeder): `inspect` doesn't
    # see it, the call checks it first.
    relay = p.create_canister()
    install(p, relay, open(RELAY, "rb").read(), pic.encode([], []))

    def from_canister(raws):
        (r,) = pic.decode(p.update(relay, "one", pic.encode(["principal", ("vec", "blob")], [g.c, raws])))
        return r
    more = chain.branch(B[-1], 101)
    for raws, want in (([chain.raw(B[0])], "must be new"),
                       ([easychain.mine(0x20000000, dsha(b"nowhere"), dsha(b"z"), t)[0]], "unknown parent"),
                       ([chain.raw(x) for x in more], "1 to 100 headers")):
        r = from_canister(raws)
        if r[0] != H("err") or want not in r[1]:
            raise SystemExit("a stranger canister's call that should fail for %r: %r" % (want, r))
    r = from_canister([chain.raw(x) for x in more[:100]])
    if r != (H("ok"), 100) or g.chain_state()["header_tip"] != (T + 205, more[99]):
        raise SystemExit("a stranger canister's 100 headers: %r, %r" % (r, g.chain_state()))
    print("  a stranger's call from a canister: refused by the call (known, unknown parent, 101 headers); 100 taken", flush=True)


def coins_of(blocks, below):
    """The coins `blocks` spend that were made below height `below`."""
    return [(unhex_id(t), v, val, bytes.fromhex(s), h, cb) for b in blocks
            for t, v, val, s, h, cb in b["prevouts"] if h < below]


def part_real(p, stub, headers_file, blocks_file):
    print("2. real headers on gate (from 977760, through the retarget at 979776)", flush=True)
    hd = json.load(open(headers_file))
    lo, hs = hd["from"], [bytes.fromhex(x) for x in hd["headers"]]
    at = lambda h: hs[h - lo]
    B = json.load(open(blocks_file))
    tip = B["tip"]
    g, _ = new_gate(p, stub, GATE)
    g.call("set_tip", TIP_TYPES, [tip, unhex_id(B["tip_hash"]), B["times"]], "setup")
    period = tip - tip % 2016
    refused("the headers must reach down to height %d" % period,
            lambda: g.call("set_raw_headers", [("vec", "blob")], [[at(h) for h in range(period + 1, tip + 1)]], "setup"))
    g.call("set_raw_headers", [("vec", "blob")], [[at(h) for h in range(period, tip + 1)]], "seed")
    part = range(tip + 1, 979776)
    _, rec = g.push_headers([at(h) for h in part], "to the retarget")
    s = g.stats()
    per = s["headers_instructions"] / s["headers_seen"]
    # The retarget: the old period's bits refused, then the real header.
    old = bytearray(at(979776))
    struct.pack_into("<I", old, 72, struct.unpack_from("<I", at(979775), 72)[0])
    header_refused(g, [bytes(old)], "nBits mismatch")
    g.push_headers([at(979776)], "the retarget")
    nonce = bytearray(at(979777))
    struct.pack_into("<I", nonce, 76, struct.unpack_from("<I", nonce, 76)[0] ^ 1)
    header_refused(g, [bytes(nonce)], "proof-of-work failed")
    easy, _ = easychain.mine(0x20000000, dsha(at(979776)), dsha(b"easy"), struct.unpack_from("<I", at(979776), 68)[0] + 1)
    header_refused(g, [easy], "nBits mismatch")
    g.push_headers([at(h) for h in range(979777, lo + len(hs))], "after the retarget")
    if g.stats()["header_tip"] != lo + len(hs) - 1:
        raise SystemExit("the real headers: header tip %d" % g.stats()["header_tip"])
    print("  %d real headers, %.2fM instructions each (%.2fM cycles a header in a call of %d); the retarget's bits checked; bits, nonce and easy headers refused"
          % (lo + len(hs) - 1 - tip, per / 1e6, rec["cycles"] / len(part) / 1e6, len(part)), flush=True)
    # The first block, under its verified header.
    blk = B["blocks"][0]
    coins = coins_of([blk], blk["height"])
    for i in range(0, len(coins), 3000):
        g.call("add_coins", [("vec", COIN)], [coins[i:i + 3000]], "coins")
    refused("the block's parent isn't the tip", lambda: apply(g, bytes.fromhex(B["blocks"][1]["raw"])))
    r, _ = apply(g, bytes.fromhex(blk["raw"]))
    if g.chain_state()["tip"] != (blk["height"], unhex_id(blk["hash"])):
        raise SystemExit("the real block: %r" % (g.chain_state(),))
    print("  block %d applied under its verified header: %d inputs, %d outputs" % (blk["height"], r[H("inputs")], r[H("outputs")]), flush=True)


def part_reorg(p, stub, headers_file, reorg_file):
    R = json.load(open(reorg_file))
    S, W, W1 = R["stale"][0], R["blocks"][0], R["blocks"][1]
    print("3. the real reorg at %d on gate: stale %s, then %s and %s" % (S["height"], S["hash"][:20], W["hash"][:20], W1["hash"][:20]), flush=True)
    hd = json.load(open(headers_file))
    lo, hs = hd["from"], [bytes.fromhex(x) for x in hd["headers"]]
    tip = R["tip"]
    g, _ = new_gate(p, stub, GATE)
    g.call("set_tip", TIP_TYPES, [tip, unhex_id(R["tip_hash"]), R["times"]], "setup")
    first = easychain.seed_from(tip, False)
    if first < lo or tip >= lo + len(hs):
        raise SystemExit("%s holds %d..%d: the seed at %d needs %d..%d" % (headers_file, lo, lo + len(hs) - 1, tip, first, tip))
    g.call("set_raw_headers", [("vec", "blob")], [hs[first - lo:tip + 1 - lo]], "seed")
    seen = set()
    coins = []
    for c in coins_of([S, W, W1], S["height"]):
        if c[:2] not in seen:
            seen.add(c[:2])
            coins.append(c)
    for i in range(0, len(coins), 3000):
        g.call("add_coins", [("vec", COIN)], [coins[i:i + 3000]], "coins")
    raw = {b["hash"]: bytes.fromhex(b["raw"]) for b in (S, W, W1)}
    g.push_headers([raw[S["hash"]][:80]], "the stale block's header")
    r, _ = apply(g, raw[S["hash"]], "the stale block")
    print("  the stale block applied: %d inputs, %d outputs" % (r[H("inputs")], r[H("outputs")]), flush=True)
    r, _ = g.push_headers([raw[W["hash"]][:80]], "the winner")
    if r[H("switched")] or g.chain_state()["tip"][1] != unhex_id(S["hash"]):
        raise SystemExit("the winner at the same height switched: %r" % (r,))
    r, _ = g.push_headers([raw[W1["hash"]][:80]], "the winner's child")
    s = g.wait_undos()
    st = g.chain_state()
    if r[H("switched")] != 1 or s["undos"] != 1 or st["tip"] != (tip, unhex_id(R["tip_hash"])) or st["next"][0][H("hash")] != unhex_id(W["hash"]):
        raise SystemExit("the reorg: %r, %r" % (r, st))
    (lu,) = g.query("last_undo", [], [])
    u = lu[0]
    apply(g, raw[W["hash"]], "the winner")
    apply(g, raw[W1["hash"]], "the winner's child")
    st = g.chain_state()
    if st["tip"] != (W1["height"], unhex_id(W1["hash"])):
        raise SystemExit("after the reorg: %r" % (st,))
    # What only the stale block made is gone; the winners' outputs are in.
    _, stxs = parse_block(raw[S["hash"]])
    _, wtxs = parse_block(raw[W["hash"]])
    _, w1txs = parse_block(raw[W1["hash"]])
    wids = {t.txid for t in wtxs + w1txs}
    only = [t for t in stxs[1:] if t.txid not in wids][:20]
    gone = sum(g.coin(t.txid, 0) is None for t in only)
    have = sum(g.coin(t.txid, 0) is not None for t in wtxs[:20])
    print("  the winner's child switched the chain; Gate undid the stale block by itself (%.2fG instructions, %d evicted), then took both winners; "
          "of the stale block's transactions in neither winner, %d of %d gone" % (u[H("instructions")] / 1e9, u[H("evicted")], gone, len(only)), flush=True)
    if gone != len(only) or have == 0:
        raise SystemExit("after the reorg: %d of %d stale-only outputs gone, %d winner outputs" % (gone, len(only), have))


def part_window(p, stub, headers_file):
    # K, a retarget; Gate's tip T 64 above it; its headers 2,016 ahead.
    K, T = 975744, 975808
    print("4. the window on gate: a branch at the retarget %d, %d below Gate's tip %d, with headers to %d" % (K, T - K, T, T + 2016), flush=True)
    hd = json.load(open(headers_file))
    lo, hs = hd["from"], [bytes.fromhex(x) for x in hd["headers"]]
    if lo > K - 2016 or lo + len(hs) <= T + 2016:
        raise SystemExit("%s holds %d..%d, not %d..%d" % (headers_file, lo, lo + len(hs) - 1, K - 2016, T + 2016))
    at = lambda h: hs[h - lo]
    g, _ = new_gate(p, stub, GATE)
    g.call("set_tip", TIP_TYPES, [T, dsha(at(T)), [struct.unpack_from("<I", at(h), 68)[0] for h in range(T - 10, T + 1)]], "setup")
    first = easychain.seed_from(T, False)
    if first != K - 2016:
        raise SystemExit("the seed at %d from %d, not %d" % (T, first, K - 2016))
    g.call("set_raw_headers", [("vec", "blob")], [[at(h) for h in range(first, T + 1)]], "seed")
    for a in range(T + 1, T + 2017, 2000):
        g.push_headers([at(h) for h in range(a, min(a + 2000, T + 2017))], "2,016 ahead")
    s = g.stats()
    if (s["header_tip"], s["header_low"]) != (T + 2016, K - 2016):
        raise SystemExit("the window: %r" % ({k: s[k] for k in ("header_tip", "header_low")},))
    # The real header at K, its nonce changed: beside the chain (its parent
    # K - 1 is Gate's), kept if it were mined (K >= T - 2,000), and its
    # retarget reads K - 2016, held: the bits pass, the proof of work fails.
    fork = bytearray(at(K))
    struct.pack_into("<I", fork, 76, struct.unpack_from("<I", fork, 76)[0] ^ 1)
    header_refused(g, [bytes(fork)], "proof-of-work failed")
    print("  %d heights held, from %d: the branch header's retarget read %d's time, its bits passed, its proof of work failed"
          % (T + 2016 - (K - 2016) + 1, K - 2016, K - 2016), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--real", nargs=2, metavar=("HEADERS", "BLOCKS"))
    ap.add_argument("--reorg", nargs=2, metavar=("HEADERS", "REORG"))
    ap.add_argument("--window", metavar="HEADERS")
    a = ap.parse_args()
    p = pic.PocketIC(url=a.url)
    try:
        set_time_now(p)
        stub = p.create_canister()
        install(p, stub, open(STUB, "rb").read(), pic.encode([], []))
        part_easy(p, stub)
        part_ring(p, stub)
        part_open(p, stub)
        if a.real:
            part_real(p, stub, *a.real)
        if a.reorg:
            part_reorg(p, stub, *a.reorg)
        if a.window:
            part_window(p, stub, a.window)
        missing = [x for x, y in (("--real", a.real), ("--reorg", a.reorg), ("--window", a.window)) if not y]
        print("ok" + (", without " + " and ".join(missing) if missing else ""))
    finally:
        p.close()


if __name__ == "__main__":
    main()
