#!/usr/bin/env python3
"""Gate B's fill, end to end on a PocketIC server.

  python3 fill_test.py URL BLOCKS.json WORK_DIR [BUCKETS [v2]]

Writes a `dumptxoutset` file (Core 26's format, or with `v2` the version 2
of Core 28 and later) of the coins BLOCKS.json's blocks
spend (made before its first block) plus made-up edge cases (a 130-output
transaction, long scripts, uncompressed P2PK, scripts that only look
standard), converts it with scripts/body-uploader's gate-fill, sends it to
a fresh Gate through PocketIC's HTTP gateway, and checks a sample and the
totals. The canister then says what's left (`fill_begin`): a restart and
a conversion at another call size send nothing, a reinstalled canister
gets every call again, and a conversion of another dump, for another salt
or for another number of buckets is refused. So is a directory converted
again while the upload opens it, or one without a summary (an interrupted
conversion). The seed takes only the whole fill of its own conversion and
closes it, and Gate serves from the first block after it, once it holds the
window of headers (`set_raw_headers`, by the feeder's seed: refused unless
each hashes to the header Gate holds at its height, and a second time from
a feeder). The blocks are BLOCKS.json's under made-up headers at regtest's
difficulty (easychain.py, on out/gate-easy), so that the test can mine the
branches that make Gate undo blocks by itself: a branch beside the seed's
block puts Gate out of service (nothing can undo that block) until the
block comes back; the first block undone, and blocks refused off the
heaviest chain or on another tip; a branch that comes while a push is
admitted, so that nothing of the push is left. A verifier that
answers a verdict too few or too many, or not at all, admits nothing. The
mempool's cap (`set_mempool_cap`) is refused to a stranger and to a feeder,
and takes any value (0, 1, 2^80); a reinstall starts from the default, and an upgrade and
the mempool that an undo makes anew keep what was set. Then
the first block's transactions go in as the
mempool, and `get` (the typed query's mempool parts) must count them; then
the blocks apply on the filled set (each of their inputs must find its
coin), with the last block's transactions in the mempool while the one
before it is undone and applied again: the undo must evict exactly the
ones that spend the undone block's outputs, and their descendants, and
they must come back after. `get` must then show the new tip and an empty
mempool. Last, a parent that pays no fee and the child that pays for it:
both come in, in one push in that order, or neither does. And the
signature checks (`set_signature_checks`), the controllers' switch: off,
a push calls no verifier and its checks pass; an upgrade keeps it. Then
`gate-feeder run` on a Gate of its own, from a made-up bitcoind, one
new header a call: it seeds the headers' window, sends headers and blocks to
the tip, and after bitcoind's reorg the new branch's headers, past those
Gate holds beside its heaviest chain (a tie); Gate undoes 2 blocks by
itself, the feeder sends the branch's blocks, and waits for one bitcoind
lacks. Then a branch bitcoind doesn't know, which someone else sends to
Gate: the feeder goes on from Gate's tip instead of its header tip, and
sends bitcoind's chain and blocks once that chain outweighs the branch;
a lighter branch beside bitcoind's chain (`getchaintips`), there since
the feeder waited, goes to Gate once the feeder is at the tip, and stays
beside its chain.
Then a controller seeds Gate's header window again while the feeder has
sent headers above Gate's blocks (bitcoind withholding those): the feeder
sends them again, and the blocks once bitcoind has them. Then bitcoind's
chain leaves Gate's at the window's lowest header, below where Gate weighs
a branch: the feeder says so and sends nothing, and Gate serves on. Last,
a tie at the lead: a branch bitcoind doesn't know, 2,016 ahead of Gate's
blocks, and bitcoind's chain beside it, as long and one further; a new
feeder sends the header above the lead, Gate switches, and takes
bitcoind's next block. Then, with the undo ring made one block, a reorg
two blocks deep: Gate undoes its tip, holds no undo record for the next
and stays out of service, and the feeder says why. The seed (`gate-feeder seed`) cut short after
`set_tip`, run again, sends the header window's seed alone.

  OLD_GATE=path/to/live.wasm python3 fill_test.py ...

fills that wasm first and upgrades it to out/gate-easy.opt.wasm, before
the rest on a reinstalled canister: the upgrade must keep the set's
counters and every made-up coin, and the same mempool must project the same
blocks on both wasms (the old one gets it before the upgrade, which empties
the mempool). The old wasm is stopped first (an undo with no record, as
when its seed's block left the chain). The upgraded Gate is out of
service until the window's seed, which must reach down far enough, match
the blocks Gate holds and link up, and then, stopped, until its next
block on the heaviest chain (which a branch beside it then undoes).
The reinstall after out/gate-easy.opt.wasm's own whole fill is then
left out: to test everything, run it with OLD_GATE and without. What a run
leaves out is named in its last line.

Needs `npm run build` in scripts/body-uploader first.
"""
import errno, hashlib, http.server, json, os, random, re, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
sys.path.insert(0, HERE)
import pic  # noqa: E402
from replay import COIN, GATE_EASY as GATE, HEADERS, KEY, OUTCOMES, STUB, Gate, dsha, install, parse_block, push_mempool, set_time_now, unhex_id  # noqa: E402
import easychain  # noqa: E402

TOOLS = os.path.join(HERE, "..", "..", "..", "scripts", "body-uploader", "dist")
# The mempool's cap: Mempool.CAP_BYTES until `set_mempool_cap`, and the
# value set here.
CAP_DEFAULT, CAP = 100_000_000, 200_000_000
SECP_P = 2**256 - 2**32 - 977
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def varint(n):
    out = bytearray()
    while True:
        out.append((n & 0x7F) | (0x80 if out else 0))
        if n <= 0x7F:
            break
        n = (n >> 7) - 1
    return bytes(reversed(out))


def compress_amount(n):
    if n == 0:
        return 0
    e = 0
    while n % 10 == 0 and e < 9:
        n //= 10
        e += 1
    if e < 9:
        d = n % 10
        n //= 10
        return 1 + (n * 9 + d - 1) * 10 + e
    return 1 + (n - 1) * 10 + 9


def on_curve(x, y):
    return (y * y - x * x * x - 7) % SECP_P == 0


def compress_script(s):
    """Core's ScriptCompression: (nSize, bytes)."""
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return 0, s[3:23]
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87:
        return 1, s[2:22]
    if len(s) == 35 and s[0] == 33 and s[34] == 0xAC and s[1] in (2, 3):
        return s[1], s[2:34]
    if len(s) == 67 and s[0] == 65 and s[66] == 0xAC and s[1] == 4:
        x, y = int.from_bytes(s[2:34], "big"), int.from_bytes(s[34:66], "big")
        if on_curve(x, y):
            return 4 | (y & 1), s[2:34]
    return len(s) + 6, s


def edge_coins(rng):
    """(txid, vout, value, script, height, coinbase) made up."""
    out = []
    t = rng.randbytes(32)
    for v in range(130):  # three chunks
        out.append((t, v, rng.randrange(1, 10**10), b"\x00\x14" + rng.randbytes(20), 900_000, False))
    g = b"\x41\x04" + GX.to_bytes(32, "big") + GY.to_bytes(32, "big") + b"\xac"
    gneg = b"\x41\x04" + GX.to_bytes(32, "big") + (SECP_P - GY).to_bytes(32, "big") + b"\xac"
    fake = b"\x41\x04" + (5).to_bytes(32, "big") + (7).to_bytes(32, "big") + b"\xac"
    t2 = rng.randbytes(32)
    scripts = [
        g, gneg, fake,  # uncompressed P2PK (even y, odd y), one off the curve
        b"\x51",  # OP_TRUE
        b"",  # empty
        rng.randbytes(129), rng.randbytes(200), rng.randbytes(5000),  # long: the arena
        rng.randbytes(128),  # the longest inline
        b"\x21\x02" + rng.randbytes(32) + b"\xac",  # compressed P2PK
        b"\x00\x20" + rng.randbytes(32), b"\x51\x20" + rng.randbytes(32),
        b"\x00\x14" + rng.randbytes(19),  # not quite P2WPKH
        b"\x76\xa9\x14" + rng.randbytes(20) + b"\x88\xad",  # not quite P2PKH
    ]
    for v, s in enumerate(scripts):  # one output each of t2, and one of its own tx
        values = [0, 1, 546, 2_100_000_000_000_000, 123_456_789]
        out.append((t2, v * 7, values[v % 5], s, 800_000, False))
        out.append((rng.randbytes(32), v, values[(v + 2) % 5], s, 1 + v, v % 3 == 0))
    out.append((rng.randbytes(32), 0xFFFF, 5_000_000_000, b"\x76\xa9\x14" + rng.randbytes(20) + b"\x88\xac", 170, True))
    return out


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def write_dump(path, base, coins, v2=False):
    def coin(val, s, h, cb):
        n, data = compress_script(s)
        return varint(h * 2 + (1 if cb else 0)) + varint(compress_amount(val)) + varint(n) + data

    coins = sorted(coins, key=lambda c: (c[0], varint(c[1])))
    with open(path, "wb") as f:
        if not v2:
            f.write(base + struct.pack("<Q", len(coins)))
            for t, v, val, s, h, cb in coins:
                f.write(t + struct.pack("<I", v) + coin(val, s, h, cb))
            return
        # Core 28 and later: the header, then per txid its coins.
        f.write(b"utxo\xff" + struct.pack("<H", 2) + bytes.fromhex("f9beb4d9") + base + struct.pack("<Q", len(coins)))
        i = 0
        while i < len(coins):
            j = i
            while j < len(coins) and coins[j][0] == coins[i][0]:
                j += 1
            f.write(coins[i][0] + compact_size(j - i))
            for t, v, val, s, h, cb in coins[i:j]:
                f.write(compact_size(v) + coin(val, s, h, cb))
            i = j


def node(args, env, fails=False):
    """Runs a tool: what it printed. It must end well, or with `fails` in
    an error."""
    print("$ node", " ".join(args), flush=True)
    r = subprocess.run(["node", *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(r.stdout, end="", flush=True)
    if bool(r.returncode) != fails:
        raise SystemExit("node exited with %d%s" % (r.returncode, ", not in an error" if fails else ""))
    return r.stdout


H = pic.field_hash


class FakeNode:
    """A bitcoind for gate-feeder, over a made-up chain (easychain.Chain):
    `getblockcount`, `getblockhash`, `getblockheader` (verbose, with the
    confirmations of its active chain, or raw), `getblock` (raw) for the
    blocks in `bodies`, and `getchaintips` (every header without a child:
    the active tip, and the others as valid forks, or headers only where a
    body is missing). Its active chain ends at `active` (`set_active`).
    It doesn't know the headers in `hidden`, and doesn't give those in
    `raw_hidden` raw."""

    def __init__(self, chain, active, bodies=None):
        node = self
        self.chain, self.bodies, self.hidden, self.raw_hidden = chain, dict(bodies or {}), set(), set()
        self.set_active(active)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                q = json.loads(self.rfile.read(int(self.headers["content-length"])))
                try:
                    body = {"error": None, "result": node.answer(q["method"], q["params"])}
                except KeyError as e:
                    body = {"result": None, "error": {"code": -5, "message": "not found: %s" % e}}
                body = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def set_active(self, tip):
        chain, by_height, h = self.chain, {}, tip
        while h in chain.by_hash:
            by_height[chain.height(h)] = h
            h = easychain.prev_of(chain.raw(h))
        self.tip, self.by_height = tip, by_height

    def answer(self, method, params):
        chain = self.chain
        if method == "getblockcount":
            return chain.height(self.tip)
        if method == "getblockhash":
            return easychain.display(self.by_height[params[0]])
        if method == "getchaintips":
            parents = {easychain.prev_of(r) for r, _ in chain.by_hash.values()}
            active = set(self.by_height.values())
            tips = []
            for h, (raw, height) in chain.by_hash.items():
                if h in parents or h in self.hidden:
                    continue
                n, x, bodied = 0, h, True
                while x not in active and x in chain.by_hash:
                    bodied = bodied and x in self.bodies
                    n, x = n + 1, easychain.prev_of(chain.raw(x))
                status = "active" if h == self.tip else "valid-fork" if bodied else "headers-only"
                tips.append({"height": height, "hash": easychain.display(h), "branchlen": n, "status": status})
            return tips
        h = bytes.fromhex(params[0])[::-1]
        if h in self.hidden:
            raise KeyError(params[0])
        if method == "getblock":
            return self.bodies[h].hex()
        if method != "getblockheader":
            raise KeyError(method)
        raw, height = chain.by_hash[h]
        if len(params) > 1 and params[1] is False:
            if h in self.raw_hidden:
                raise KeyError(params[0])
            return raw.hex()
        return {"hash": params[0], "height": height, "time": easychain.time_of(raw), "mediantime": chain.mtp(h),
                "confirmations": chain.height(self.tip) - height + 1 if self.by_height.get(height) == h else -1,
                "previousblockhash": easychain.display(easychain.prev_of(raw))}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def buckets_filled(g, out_dir):
    """The canister counts every bucket of the conversion that has groups."""
    summary = json.load(open(os.path.join(out_dir, "summary.json")))
    _, filled = g.query("fill_state", ["nat"], [0])
    want = summary["buckets"] - summary["empty_buckets"]
    print("buckets filled: %d of %d, %d empty" % (filled, summary["buckets"], summary["empty_buckets"]), flush=True)
    if filled != want:
        raise SystemExit("the canister counts %d buckets, not %d" % (filled, want))


def mempool_set(g):
    """Gate's mempool: its txids, every page."""
    out, start = set(), None
    while True:
        (r,) = g.query("mempool_txids", [("opt", "blob"), "nat"], [start, 5000])
        out.update(r[H("txids")])
        start = r[H("next")]
        if start is None:
            return out

SORT = ("variant", [("first_seen", "null"), ("fee_rate", "null"), ("vsize", "null")])
GET_REQUEST = [("record", [
    ("mempool", ("opt", "null")),
    ("mempool_summary", ("opt", "null")),
    ("mempool_page", ("opt", ("record", [("sort", SORT), ("descending", "bool"), ("offset", "nat"), ("limit", "nat")]))),
    ("mempool_blocks", ("opt", "null")),
    ("double_spends", ("opt", ("record", [("after", ("opt", "blob"))]))),
    # A part block_explorer answers and Gate doesn't: sent as the frontend
    # sends it, and left out of the reply.
    ("chain", ("opt", "null")),
])]


def ask_get(g):
    """Gate's typed query, every mempool part: its reply's parts, None
    where one is null."""
    (r,) = g.query("get", GET_REQUEST, [{
        "mempool": [None], "mempool_summary": [None],
        "mempool_page": [{"sort": ("fee_rate", None), "descending": True, "offset": 0, "limit": 25}],
        "mempool_blocks": [None], "double_spends": [{"after": None}], "chain": [None],
    }])
    part = lambda k: None if r.get(H(k)) is None else r[H(k)][0]
    if H("chain") in r:
        raise SystemExit("get answered a part it doesn't hold")
    return {"tip": r[H("tip")][H("height")], "mempool": part("mempool"), "summary": part("mempool_summary"),
            "page": part("mempool_page"), "blocks": part("mempool_blocks"), "double_spends": part("double_spends")}


def serves(g):
    """Whether Gate's typed query answers."""
    try:
        ask_get(g)
        return True
    except pic.Rejected:
        return False


FILL = ("record", [("sha256", "blob"), ("base", "blob"), ("buckets", "nat"), ("salt_check", "blob"), ("filled", "nat")])


def fill_record(out_dir):
    """The conversion as `fill_begin` takes it (gate-b.ts's fillOf)."""
    s = json.load(open(os.path.join(out_dir, "summary.json")))
    return {"sha256": bytes.fromhex(s["sha256"]), "base": unhex_id(s["base"]), "buckets": s["buckets"],
            "salt_check": bytes.fromhex(s["salt_check"]), "filled": s["buckets"] - s["empty_buckets"]}


def refused(want, f):
    """`f()` must be refused by the canister, for the reason `want`."""
    try:
        f()
    except pic.Rejected as e:
        if want not in str(e):
            raise SystemExit("refused, but not for %r: %s" % (want, e))
        print("refused: " + want, flush=True)
        return
    raise SystemExit("not refused: " + want)


def stable_bytes(g):
    """The canister's stable memory: what its Regions ever took."""
    arg = pic.encode([("record", [("canister_id", "principal")])], [{"canister_id": g.c}])
    (r,) = pic.decode(g.p.update(pic.MGMT, "canister_status", arg, effective=g.c))
    return r[H("memory_metrics")][H("stable_memory_size")]


def main():
    url, blocks_file, work = sys.argv[1:4]
    work = os.path.abspath(work)
    buckets = int(sys.argv[4]) if len(sys.argv) > 4 else 64
    v2 = len(sys.argv) > 5 and sys.argv[5] == "v2"
    os.makedirs(work, exist_ok=True)
    rng = random.Random(7)
    B = json.load(open(blocks_file))
    first = B["blocks"][0]["height"]
    # Gate verifies every header (HeaderChain.mo): the blocks go under
    # made-up headers at regtest's difficulty (out/gate-easy), on a made-up
    # ancestry whose last 11 have the real times; 5,700 of them, 6,000 s
    # apart, reach past the feeder's BIP68 walk (~5,600).
    chain = easychain.Chain(b"fill")
    _, tip_hash = chain.seed(first - 1, B["times"], n=5700, spacing=6000)
    made = []
    parent = tip_hash
    for blk in B["blocks"]:
        parent = chain.reheader(parent, bytes.fromhex(blk["raw"])[:80])
        made.append(parent)
    # The seed's parent: a branch on it leaves the seed's block, which
    # nothing can undo.
    seed_parent = chain.path(tip_hash, first - 2)[0]
    seed_raws = [chain.raw(h) for h in chain.path(tip_hash, easychain.seed_from(first - 1, True))]
    coins = {}
    for blk in B["blocks"]:
        for t, v, val, script, h, cb in blk["prevouts"]:
            if h < first:
                coins[(unhex_id(t), v)] = (val, bytes.fromhex(script), h, cb)
    edges = edge_coins(rng)
    for t, v, val, s, h, cb in edges:
        coins[(t, v)] = (val, s, h, cb)
    items = [(t, v, val, s, h, cb) for (t, v), (val, s, h, cb) in coins.items()]
    dump = os.path.join(work, "test.dump")
    write_dump(dump, tip_hash, items, v2)
    salt = rng.randbytes(16)
    with open(os.path.join(work, "salt.hex"), "w") as f:
        f.write(salt.hex())
    print("%d coins (%d made up) in %s" % (len(items), len(edges), dump), flush=True)

    p = pic.PocketIC(url=url)
    try:
        set_time_now(p)
        stub = p.create_canister()
        install(p, stub, open(STUB, "rb").read(), pic.encode([], []))
        c = p.create_canister()
        init = pic.encode([("record", [("salt", "blob"), ("buckets", "nat"), ("verifier", "principal")])],
                          [{"salt": salt, "buckets": buckets, "verifier": stub}])
        # OLD_GATE: fill that wasm first (the one live on mainnet), and
        # upgrade it to GATE.
        old = os.environ.get("OLD_GATE")
        # What the capture, or the environment, leaves untested: named at
        # the end.
        skipped = ["the reinstall after this wasm's own whole fill (OLD_GATE is set)" if old
                   else "the upgrade from another wasm (no OLD_GATE)"]
        wasm = open(old or GATE, "rb").read()
        install(p, c, wasm, init)
        g = Gate(p, c)

        # The fill's identity: a fresh key, a feeder.
        ident = os.path.join(work, "identity.json")
        env = dict(os.environ)
        subprocess.run(["node", "--input-type=module", "-e",
                        "import {Ed25519KeyIdentity} from '@icp-sdk/core/identity'; import fs from 'node:fs';"
                        "const i = Ed25519KeyIdentity.generate(); fs.writeFileSync(process.argv[1], JSON.stringify(i.toJSON()));"
                        "console.log(i.getPrincipal().toText())", ident],
                       cwd=TOOLS, check=True, capture_output=True)
        out = subprocess.run(["node", "--input-type=module", "-e",
                              "import {Ed25519KeyIdentity} from '@icp-sdk/core/identity'; import fs from 'node:fs';"
                              "console.log(Ed25519KeyIdentity.fromJSON(fs.readFileSync(process.argv[1], 'utf8')).getPrincipal().toUint8Array().join(','))",
                              ident], cwd=TOOLS, check=True, capture_output=True, text=True).stdout.strip()
        feeder = bytes(int(x) for x in out.split(","))
        name_feeder = lambda: g.call("set_feeders", [("vec", "principal")], [[feeder]], "setup")
        name_feeder()

        # The agent's way in: the HTTP gateway, rounds on their own.
        inst = int(p.instance.rsplit("/", 1)[1])
        p.post("/auto_progress", {"artificial_delay_ms": None})
        gw = p._http("POST", "/http_gateway", {"ip_addr": None, "port": None, "forward_to": {"PocketIcInstance": inst},
                                                "domains": None, "https_config": None})
        port = gw["Created"]["port"]
        env.update(CANISTER_ID=pic.principal_text(c), IDENTITY_JSON=ident, IC_URL="http://127.0.0.1:%d" % port,
                   FILL_CALL_BYTES="200000", CONCURRENCY="3")
        out_dir = os.path.join(work, "fill")
        fill = lambda *args, **kw: node([os.path.join(TOOLS, "gate-fill.js")] + list(args), kw.get("env", env))
        salt_file = os.path.join(work, "salt.hex")
        fill("convert", dump, salt_file, str(buckets), out_dir)
        set_tip = lambda tip: g.call("set_tip", ["nat", "blob", ("vec", "nat32")], [first - 1, tip, B["times"]], "setup")

        def why_out():
            """Why Gate doesn't serve ("" when it does)."""
            (off,) = g.query("out_of_service", [], [])
            return off[0][H("why")] if off else ""

        def leave_seed(label):
            """A branch beside the seed's block that outweighs Gate's header
            tip: the tip, the seed's block, leaves the heaviest chain, and
            nothing can undo it."""
            branch = easychain.lift(chain, seed_parent, g.chain_state()["header_tip"][1])
            return g.push_headers([chain.raw(h) for h in branch], label)

        def back(label="the blocks' branch back"):
            """Headers on the blocks' last that make their branch the heaviest
            again: the last undo, if Gate made one."""
            return g.reorg(chain, made[-1], label)[0]

        # What only a table without a conversion takes, and the headers.
        add_coin = lambda to: to.call("add_coins", [("vec", COIN)], [[(b"\x04" * 32, 0, 1, b"\x51", 1, False)]], "setup")
        synthetic = lambda to: to.call("fill_synthetic", [("vec", KEY), "nat", "nat64"], [[(b"\x04" * 32, 0)], 1, 7], "setup")
        set_headers = lambda sha: g.call("set_headers", ["blob", HEADERS], [sha, [(first - 2, b"\x02" * 32, 1)]], "setup")
        parsed = [(chain.raw(made[i]), parse_block(bytes.fromhex(blk["raw"]))[1]) for i, blk in enumerate(B["blocks"])]
        txs0 = parsed[0][1]
        if old:
            if b"fill_begin" in wasm:
                fill("upload", out_dir)
            else:
                # A wasm from before the fill had a name: its calls, as the
                # upload of that time sent them.
                with open(os.path.join(out_dir, "fill.bin"), "rb") as f:
                    for at, n, _, _ in json.load(open(os.path.join(out_dir, "fill.idx.json"))):
                        f.seek(at)
                        g.call("fill_groups", ["blob"], [f.read(n)], "fill (old wasm)")
            fill("check", out_dir)
            buckets_filled(g, out_dir)
            p.post("/stop_progress")
            s = g.stats()
            # The old wasm's projected blocks of the mempool below, for the
            # new one to match.
            set_tip(tip_hash)
            # In service from the feeder's first block on, where it waits for it.
            g.call("push_block", ["blob", ("vec", "blob")], [parsed[0][0], [t.stripped for t in txs0]], "block (old wasm)")
            g.call("undo_block", ["blob"], [made[0]], "undo (old wasm)")
            push_mempool(g, txs0[1:], 100, "mempool (old wasm)", lambda line: print(line, flush=True))
            old_blocks = ask_get(g)["blocks"]
            # Stopped, as the old wasm stops when its seed's block leaves the
            # chain: an undo of the tip that finds no record.
            (r,), _ = g.call("undo_block", ["blob"], [tip_hash], "stop (old wasm)")
            if r[0] != H("exhausted"):
                raise SystemExit("the old wasm's undo of its seed's block: %r" % (r,))
            # The upgrade keeps the set: its counters and every made-up coin.
            install(p, c, open(GATE, "rb").read(), init, mode="upgrade")
            s2 = g.stats()
            again = sum(g.coin(t, v) == (val, sc, h, cb) for t, v, val, sc, h, cb in edges)
            if (s2["groups"], s2["outputs"]) != (s["groups"], s["outputs"]) or again != len(edges):
                raise SystemExit("the upgrade lost part of the set: %r, %d of %d made-up coins" % (s2, again, len(edges)))
            # Its service: it had its feeder's first block already, but no
            # headers. Their window's seed, from its tip's ancestry, brings
            # the service back; another tip's is refused.
            if "it has no headers yet" not in why_out():
                raise SystemExit("the upgrade from a Gate without headers: %r" % why_out())
            refused("the headers must reach down to height", lambda: g.call("set_raw_headers", [("vec", "blob")], [seed_raws[1:]], "setup"))
            refused("isn't Gate's block at height %d" % (first - 1), lambda: g.call(
                "set_raw_headers", [("vec", "blob")], [[chain.raw(h) for h in chain.path(made[0], easychain.seed_from(first - 1, True) + 1)]], "setup"))
            refused("isn't the child of the one before", lambda: g.call("set_raw_headers", [("vec", "blob")], [seed_raws[:5] + seed_raws[6:] + seed_raws[-1:]], "setup"))
            g.call("set_raw_headers", [("vec", "blob")], [seed_raws], "setup")
            # The old wasm's stop holds: its tip may be off a chain that the
            # seed doesn't show. Its next block on the heaviest chain ends
            # it; a branch beside that block then takes Gate back to the
            # old wasm's tip, which Gate undoes by itself.
            if "an earlier version stopped it" not in why_out():
                raise SystemExit("the headers' seed after the upgrade of a stopped Gate: %r" % why_out())
            g.push_headers([chain.raw(made[0])], "the first block's header")
            g.call("push_block", ["blob", ("vec", "blob")], [parsed[0][0], [t.stripped for t in txs0]], "block (upgraded)")
            if why_out():
                raise SystemExit("the stopped Gate after its next block: %r" % why_out())
            g.reorg(chain, tip_hash, "a branch beside the first block")
            if g.chain_state()["tip"] != (first - 1, tip_hash) or why_out():
                raise SystemExit("after the undo of the first block: %r, %r" % (g.chain_state()["tip"], why_out()))
            print("upgraded: groups %d, outputs %d, %d of %d made-up coins read back; out of service until its headers' seed and, "
                  "stopped by the old wasm, its next block; then serving" % (s2["groups"], s2["outputs"], again, len(edges)), flush=True)
            # The mempool's cap, which the old wasm had no setting for: the
            # default.
            if s2["mempool_cap"] != CAP_DEFAULT:
                raise SystemExit("the mempool's cap after the upgrade: %r" % s2["mempool_cap"])
            # Nor a switch for the signature checks: on.
            if s2["signature_checks"] is not True:
                raise SystemExit("the signature checks after the upgrade: %r" % s2["signature_checks"])
            # The same mempool again, which the upgrade emptied.
            m = push_mempool(g, txs0[1:], 100, "mempool (upgraded)", lambda line: print(line, flush=True))
            blocks = ask_get(g)["blocks"]
            if not blocks or (m["counts"]["admitted"] and not blocks[H("blocks")]) or blocks != old_blocks:
                raise SystemExit("the same mempool projects other blocks after the upgrade")
            print("projected blocks: the same as the old wasm's", flush=True)
            # The set is as closed as a new seed's, also where the old wasm
            # kept no name of its conversion.
            refused("a conversion fills this table", lambda: add_coin(g))
            refused("a conversion fills this table", lambda: synthetic(g))
            refused("the fill is closed", lambda: set_headers(b""))
            refused("Gate is seeded already", lambda: set_tip(b"\x01" * 32))
            p.post("/auto_progress", {"artificial_delay_ms": None})
            install(p, c, open(GATE, "rb").read(), init, mode="reinstall")
            name_feeder()

        # Anyone but the feeder and the controllers is refused.
        stranger = hashlib.sha256(b"stranger").digest()[:28] + b"\x02"
        as_stranger = lambda method, types, values: p.wait(p.submit(c, method, pic.encode(types, values), effective=c, sender=stranger))
        # (by `inspect`, so at no cost to Gate.)
        NOT_TAKEN = "canister_inspect_message explicitly refused"
        refused(NOT_TAKEN, lambda: as_stranger("fill_groups", ["blob", "blob"], [b"", b""]))
        refused(NOT_TAKEN, lambda: as_stranger("fill_begin", [FILL], [fill_record(out_dir)]))
        refused(NOT_TAKEN, lambda: as_stranger("push_block", ["blob", ("vec", "blob")], [b"", []]))
        refused(NOT_TAKEN, lambda: as_stranger("push_headers", [("vec", "blob")], [[]]))
        refused(NOT_TAKEN, lambda: as_stranger("set_raw_headers", [("vec", "blob")], [[]]))
        as_stranger("chain_state", [], [])
        as_stranger("is_serving", [], [])
        # Nor do the bench's queries, which read the whole mempool, answer
        # anyone else.
        for method, types, values in (("mempool_digest", [], []), ("page_bench", ["bool", "nat", "bool", "nat", "nat"], [True, 1, True, 0, 1])):
            g.query(method, types, values)
            refused(NOT_TAKEN, lambda: as_stranger(method, types, values))
            refused("only a controller or a feeder", lambda: p.query(c, method, pic.encode(types, values), sender=stranger))
        # The mempool's cap: the controllers' alone (a feeder's call passes
        # `inspect`, and the update refuses it), any value.
        set_cap = lambda n: g.call("set_mempool_cap", ["nat"], [n], "setup")
        refused(NOT_TAKEN, lambda: as_stranger("set_mempool_cap", ["nat"], [CAP]))
        refused("only a controller may set the mempool's cap",
                lambda: p.wait(p.submit(c, "set_mempool_cap", pic.encode(["nat"], [CAP]), effective=c, sender=feeder)))
        if g.stats()["mempool_cap"] != CAP_DEFAULT:
            raise SystemExit("the mempool's cap before it was set: %r" % g.stats()["mempool_cap"])
        for n in (0, 1, 2**80, CAP):
            set_cap(n)
            if g.stats()["mempool_cap"] != n:
                raise SystemExit("the mempool's cap set to %d reads %r" % (n, g.stats()["mempool_cap"]))
        print("the mempool's cap: refused to a stranger and a feeder; 0, 1 and 2^80 taken; set to %d" % CAP, flush=True)
        # A call of an upload that began before a reinstall.
        refused("no fill has begun", lambda: g.call("fill_groups", ["blob", "blob"], [b"", b""], "setup"))
        # Nor the headers of its seed, or a block of its feeder.
        sha_of = lambda: fill_record(out_dir)["sha256"]
        refused("no fill has begun", lambda: set_headers(sha_of()))
        push_first = lambda: g.call("push_block", ["blob", ("vec", "blob")], [parsed[0][0], [t.stripped for t in txs0]], "setup")
        refused("Gate has no tip", push_first)
        # The seed (gate-feeder), from a made-up bitcoind: refused before
        # the fill, whole after it.
        rpc = FakeNode(chain, tip_hash)
        seed_env = dict(env, BTC_RPC_HOST="127.0.0.1", BTC_RPC_PORT=str(rpc.port), BTC_RPC_USER="test", BTC_RPC_PASSWORD="test")
        seed = lambda fails=False: node([os.path.join(TOOLS, "gate-feeder.js"), "seed", os.path.join(out_dir, "summary.json")], seed_env, fails=fails)
        if "upload first" not in seed(fails=True):
            raise SystemExit("the seed took an empty canister")

        def out_of_service(when):
            (on,) = g.query("is_serving", [], [])
            (res,), _ = g.call("push_mempool", [("vec", "blob")], [[txs0[-1].raw]], "push " + when)
            if on or serves(g) or res[0] != H("err"):
                raise SystemExit("it serves %s: serving %r, push %r" % (when, on, res))
            refused(NOT_TAKEN, lambda: as_stranger("push_mempool", [("vec", "blob")], [[txs0[-1].raw]]))
            print("%s: out of service" % when, flush=True)

        # Without a tip it doesn't serve: an empty mempool is no answer.
        out_of_service("before the seed")
        # A fill that has begun, with nothing in it yet: no seed, no block,
        # no other conversion's headers.
        g.call("fill_begin", [FILL], [fill_record(out_dir)], "setup")
        refused("the fill isn't whole: 0 of", lambda: set_tip(tip_hash))
        refused("another conversion fills this table", lambda: set_headers(b"\x03" * 32))
        refused("another conversion fills this table", lambda: set_headers(b""))
        # Nor the bench's made-up groups and coins.
        refused("a conversion fills this table", lambda: add_coin(g))
        refused("a conversion fills this table", lambda: synthetic(g))
        # And no conversion into a table that holds them.
        for write in (add_coin, synthetic):
            c2 = p.create_canister()
            install(p, c2, open(GATE, "rb").read(), init)
            g2 = Gate(p, c2)
            write(g2)
            refused("the table holds the bench's groups or coins", lambda: g2.call("fill_begin", [FILL], [fill_record(out_dir)], "setup"))
        # A payload that isn't what was converted, by one byte: nothing goes.
        bin_file = os.path.join(out_dir, "fill.bin")
        def flip():
            with open(bin_file, "r+b") as f:
                f.seek(-1, os.SEEK_END)
                last = f.read(1)[0]
                f.seek(-1, os.SEEK_END)
                f.write(bytes([last ^ 1]))
        flip()
        if "fill.bin isn't what was converted" not in node([os.path.join(TOOLS, "gate-fill.js"), "upload", out_dir], env, fails=True):
            raise SystemExit("the upload took a payload that changed since the conversion")
        flip()
        print("a changed payload: refused", flush=True)
        if not re.search(r" 0 in the canister already", fill("upload", out_dir)):
            raise SystemExit("the upload skipped calls the empty canister lacks")
        fill("check", out_dir)
        buckets_filled(g, out_dir)
        refused("Gate has no tip", push_first)
        # The canister says what's left (fill_begin): a restart sends
        # nothing, nor does the same payload cut into other calls.
        if not re.search(r" 0 to send", fill("upload", out_dir)):
            raise SystemExit("the restart sent calls the canister has")
        sha = json.load(open(os.path.join(out_dir, "summary.json")))["sha256"]
        fill("convert", dump, salt_file, str(buckets), out_dir, env=dict(env, FILL_CALL_BYTES="120000"))
        if json.load(open(os.path.join(out_dir, "summary.json")))["sha256"] != sha:
            raise SystemExit("the payload changed with the call size")
        if not re.search(r" 0 to send", fill("upload", out_dir)):
            raise SystemExit("another cut of the calls sent buckets the canister has")
        # Conversions that aren't this table's: another dump's, one for
        # another salt, one for another number of buckets.
        other, dump2, salt2 = (os.path.join(work, name) for name in ("other", "other.dump", "other.hex"))
        write_dump(dump2, tip_hash, items[1:], v2)
        with open(salt2, "w") as f:
            f.write(rng.randbytes(16).hex())
        for a_dump, a_salt, n, want in ((dump2, salt_file, buckets, "another conversion fills this table"),
                                        (dump, salt2, buckets, "the conversion is for another salt"),
                                        (dump, salt_file, buckets + 1, "the conversion is for %d buckets" % (buckets + 1))):
            fill("convert", a_dump, a_salt, str(n), other)
            if want not in node([os.path.join(TOOLS, "gate-fill.js"), "upload", other], env, fails=True):
                raise SystemExit("the upload went, not refused with: " + want)
        refused("another conversion fills this table", lambda: g.call("fill_groups", ["blob", "blob"], [b"", b""], "setup"))
        if not old:
            # A reinstall: the same canister, empty, and the same payload:
            # every call goes again.
            install(p, c, open(GATE, "rb").read(), init, mode="reinstall")
            name_feeder()
            # It starts from the default cap, which is set again.
            if g.stats()["mempool_cap"] != CAP_DEFAULT:
                raise SystemExit("the mempool's cap after a reinstall: %r" % g.stats()["mempool_cap"])
            set_cap(CAP)
            if not re.search(r" 0 in the canister already", fill("upload", out_dir)):
                raise SystemExit("the upload skipped calls the reinstalled canister lacks")
            fill("check", out_dir)
            buckets_filled(g, out_dir)
        refused("the tip isn't the block of the snapshot", lambda: set_tip(b"\x01" * 32))
        # A seed cut short after `set_tip` (bitcoind doesn't give the tip's
        # raw header): run again, it sends the header window's seed alone.
        rpc.raw_hidden.add(tip_hash)
        cut = seed(fails=True)
        rpc.raw_hidden.clear()
        if "set_tip %d" % (first - 1) not in cut or "set_raw_headers" in cut:
            raise SystemExit("the seed wasn't cut short after set_tip: %s" % cut[-400:])
        refused("Gate has no headers yet", lambda: g.call("push_headers", [("vec", "blob")], [[]], "setup"))
        again = seed()
        if "but for the header window" not in again or "set_raw_headers" not in again or "seeded already at" not in seed():
            raise SystemExit("the seed didn't send the header window's after a seed cut short: %s" % again[-400:])
        print("the seed: cut short after set_tip, run again, it sent the header window's seed alone", flush=True)
        refused("Gate is seeded already", lambda: set_tip(tip_hash))
        refused("the headers are seeded already", lambda: p.wait(p.submit(c, "set_raw_headers", pic.encode([("vec", "blob")], [seed_raws]), effective=c, sender=feeder)))
        if "the fill is closed" not in node([os.path.join(TOOLS, "gate-fill.js"), "upload", out_dir], env, fails=True):
            raise SystemExit("the seed left the fill open")
        # A call of it that comes after the seed.
        refused("the fill is closed", lambda: g.call("fill_groups", ["blob", "blob"], [sha_of(), b""], "setup"))
        refused("the fill is closed", lambda: set_headers(sha_of()))
        out_of_service("after the seed, before the feeder's first block")
        # The blocks' headers: Gate holds them, and asks for the first block,
        # but they don't stand in for it.
        g.push_headers([chain.raw(h) for h in made], "the blocks' headers")
        nxt = g.chain_state()["next"]
        if not nxt or nxt[0][H("hash")] != made[0]:
            raise SystemExit("Gate doesn't ask for the first block: %r" % (nxt,))
        out_of_service("with the blocks' headers, before the first block")
        # Nor does a branch beside the seed's block that leaves and comes
        # back.
        leave_seed("a branch beside the seed's block, before the first block")
        if "holds no undo record" not in why_out():
            raise SystemExit("a branch beside the seed's block: %r" % why_out())
        back()
        if "waits for the first block after its seed" not in why_out():
            raise SystemExit("after the seed's block came back: %r" % why_out())
        out_of_service("after the seed's block left and came back")
        # A conversion that replaces the files while an upload opens them:
        # the index is a pipe, so the upload waits in its middle until the
        # summary is another's, and must refuse to mix the two.
        idx_file, sum_file = os.path.join(out_dir, "fill.idx.json"), os.path.join(out_dir, "summary.json")
        idx_text, sum_text = open(idx_file).read(), open(sum_file).read()
        os.remove(idx_file)
        os.mkfifo(idx_file)
        up = subprocess.Popen(["node", os.path.join(TOOLS, "gate-fill.js"), "upload", out_dir], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        while True:
            try:
                pipe = os.open(idx_file, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError as e:
                if e.errno != errno.ENXIO:
                    raise
                if up.poll() is not None:
                    raise SystemExit("the upload ended before its index: " + up.stdout.read())
                time.sleep(0.02)
        os.set_blocking(pipe, True)
        with open(sum_file, "w") as f:
            f.write(json.dumps(dict(json.loads(sum_text), base="00" * 32)))
        with os.fdopen(pipe, "w") as f:
            f.write(idx_text)
        said = up.communicate()[0]
        if up.returncode == 0 or "was converted again meanwhile" not in said:
            raise SystemExit("the upload mixed two conversions: exit %d, %s" % (up.returncode, said))
        print("converted again under an upload: refused", flush=True)
        os.remove(idx_file)
        for name, text in ((idx_file, idx_text), (sum_file, sum_text)):
            with open(name, "w") as f:
                f.write(text)
        # A second conversion into the directory while one runs (its lock is
        # there) is refused, and touches nothing.
        lock = os.path.join(out_dir, "convert.lock")
        if os.path.exists(lock):
            raise SystemExit("a conversion that ended left its lock")
        state = lambda: sorted((f, os.stat(os.path.join(out_dir, f)).st_ino, os.stat(os.path.join(out_dir, f)).st_mtime_ns)
                               for f in os.listdir(out_dir))
        with open(lock, "w") as f:
            f.write("1\n")
        convert = [os.path.join(TOOLS, "gate-fill.js"), "convert", dump, salt_file, str(buckets), out_dir]
        try:
            before = state()
            if "another conversion into" not in node(convert, env, fails=True) or state() != before:
                raise SystemExit("a second conversion ran into the same directory")
        finally:
            # This test's own, also when it fails: the next run converts
            # into the same directory.
            os.remove(lock)
        print("a second conversion into the directory: refused", flush=True)
        # Calls over the ingress limit: refused before anything goes.
        before = {f for f, *_ in state()}
        if "FILL_CALL_BYTES is from 1" not in node(convert, dict(env, FILL_CALL_BYTES="3000000"), fails=True) or {f for f, *_ in state()} != before:
            raise SystemExit("a conversion into calls of 3 MB")
        # A conversion that fails leaves no summary and no lock, and the
        # upload refuses.
        node(convert[:2] + [dump + ".missing"] + convert[3:], env, fails=True)
        if os.path.exists(lock) or os.path.exists(os.path.join(out_dir, "summary.json")):
            raise SystemExit("a failed conversion left its lock or a summary")
        if "has no summary.json" not in node([os.path.join(TOOLS, "gate-fill.js"), "upload", out_dir], env, fails=True):
            raise SystemExit("the upload didn't refuse for want of a summary")
        print("without a summary, the upload refuses", flush=True)
        p.post("/stop_progress")

        # Every made-up coin reads back.
        bad = 0
        for t, v, val, s, h, cb in edges:
            got = g.coin(t, v)
            if got != (val, s, h, cb):
                bad += 1
                print("made-up coin %s:%d differs: %r" % (t[::-1].hex(), v, got))
        print("made-up coins: %d of %d read back" % (len(edges) - bad, len(edges)), flush=True)
        s = g.stats()
        print("after the fill: groups %d, outputs %d, pages %d, overflow %d, collisions %d"
              % (s["groups"], s["outputs"], s["pages"], s["overflow_pages"], s["collisions"]), flush=True)

        def apply(i, label="block"):
            hdr, txs = parsed[i]
            (r,), _ = g.call("push_block", ["blob", ("vec", "blob")], [hdr, [t.stripped for t in txs]], label)
            print("%s %d: %d inputs, %d outputs, %d out of the mempool"
                  % (label, B["blocks"][i]["height"], r[H("inputs")], r[H("outputs")], r[H("mempool_removed")]), flush=True)

        # The first block after the seed starts the service, and its undo
        # (Gate's own, for a heavier branch beside it) leaves it on.
        apply(0, "first block after the seed")
        on = [g.query("is_serving", [], [])[0]]
        u, _, _ = g.reorg(chain, tip_hash, "a branch beside the first block")
        on.append(g.query("is_serving", [], [])[0])
        if on != [True, True] or not serves(g) or u is None or u["height"] != first - 1:
            raise SystemExit("the first block after the seed: serving %r, undone to %r" % (on, u))
        print("the first block after the seed: in service, also after Gate undid it", flush=True)
        # Only the heaviest chain's next block goes in: not the first block
        # while the branch beside it is the heaviest, nor a block on a tip
        # that isn't Gate's.
        refused("the block isn't the heaviest chain's next", lambda: apply(0, "the first block, off the heaviest chain"))
        refused("the block's parent isn't the tip", lambda: apply(1, "the second block, on another tip"))

        # A branch beside the seed's block: nothing can undo that block, and
        # Gate is out of service until its branch comes back (which a block
        # can't bring about: only headers).
        back()
        undos = g.stats()["undos"]
        leave_seed("a branch beside the seed's block")
        (on,) = g.query("is_serving", [], [])
        (res,), _ = g.call("push_mempool", [("vec", "blob")], [[txs0[-1].raw]], "push out of service")
        if on or res[0] != H("err") or serves(g) or g.stats()["undos"] != undos or "holds no undo record" not in why_out():
            raise SystemExit("the seed's block left the heaviest chain: serving %r, push %r, get answers %r, %r"
                             % (on, res, serves(g), why_out()))
        refused("the block's parent isn't the tip", lambda: apply(1, "a block on a tip off the heaviest chain"))
        print("the seed's block off the heaviest chain: out of service, nothing undone", flush=True)
        back()
        if why_out() or not serves(g):
            raise SystemExit("the seed's block back on the heaviest chain: %r" % why_out())
        print("the seed's block back on the heaviest chain: in service", flush=True)

        # The seed's block leaving while a push waits for the verifier: the
        # push and the headers come in one round, so the headers go in
        # before the verifier's answer. The push began in service, and must
        # admit nothing after them. Which of the two runs first isn't ours to
        # say: again until it's the push (it called the verifier).
        # Of the block's transactions, those the filter passes: the others
        # (with dust, say) never reach the verifier.
        part = []
        for i in range(1, len(txs0), 100):
            (res,) = g.query("mempool_precheck", [("vec", "blob")], [[t.raw for t in txs0[i:i + 100]]])
            part += [t.raw for t, v in zip(txs0[i:i + 100], res[1]) if OUTCOMES[v[H("outcome")][0]] == "ok"]
            if len(part) >= 20:
                break
        part = part[:20]
        # And those may hold no signature (a bare OP_TRUE behind a P2SH,
        # say): only a push the verifier's failure fails has called it.
        MODE = ("variant", [("yes", "null"), ("last_no", "null"), ("short", "null"), ("long", "null"), ("reject", "null")])
        verifier = lambda mode: p.update(stub, "set_mode", pic.encode([MODE], [(mode, None)]))
        # One over the batch limit has called nothing yet: its halves, then.
        verifier("reject")
        batches, part, admitted = [part] if part else [], [], False
        while batches and not part:
            batch = batches.pop(0)
            (res,), _ = g.call("push_mempool", [("vec", "blob")], [batch], "push, to see whether it calls the verifier")
            if res[0] == H("ok"):
                admitted = True
            elif "over the batch limit" in res[1] and len(batch) > 1:
                batches = [batch[:len(batch) // 2], batch[len(batch) // 2:]] + batches
            elif "the verifier call failed" in res[1]:
                part = batch
            else:
                raise SystemExit("a push with the verifier failing: " + res[1])
        verifier("yes")
        if admitted:
            # What it admitted goes with the block that holds it.
            apply(0, "to empty the mempool")
            g.reorg(chain, tip_hash, "undo of it")
            back()
            if mempool_set(g):
                raise SystemExit("the block left its own transactions in the mempool")
        if part:
            calls = g.stats()["verifier_calls"]
            for _ in range(30):
                branch = easychain.lift(chain, seed_parent, g.chain_state()["header_tip"][1])
                push = p.submit(c, "push_mempool", pic.encode([("vec", "blob")], [part]), effective=c)
                hdrs = p.submit(c, "push_headers", pic.encode([("vec", "blob")], [[chain.raw(h) for h in branch]]), effective=c)
                (r,), (res,) = pic.decode(p.wait(hdrs)), pic.decode(p.wait(push))
                left = "holds no undo record" in why_out()
                back()
                if g.stats()["verifier_calls"] > calls:
                    break
            else:
                raise SystemExit("the headers went in before the push 30 times: nothing was tested")
            if r[H("switched")] < 1 or not left or res[0] != H("err") or mempool_set(g):
                raise SystemExit("a push while the seed's block left: %r, %d in the mempool" % (res[0] == H("ok"), len(mempool_set(g))))
            print("the seed's block leaving under a push: nothing admitted", flush=True)
            # A verifier that answers wrong, or not at all: an error, and
            # nothing admitted.
            for mode, want in (("short", "the verifier answered"), ("long", "the verifier answered"), ("reject", "the verifier call failed")):
                verifier(mode)
                (res,), _ = g.call("push_mempool", [("vec", "blob")], [part], "push, verifier " + mode)
                if res[0] != H("err") or want not in res[1] or mempool_set(g):
                    raise SystemExit("a push with the verifier's answer %s: %r, %d in the mempool" % (mode, res, len(mempool_set(g))))
                print("the verifier's answer %s: %s" % (mode, res[1][:120]), flush=True)
            verifier("yes")
        else:
            skipped.append("the undo under a push, and a verifier that fails (none of the first block's transactions that the filter passes calls the verifier)")

        # A stranger's push: what the filter passes is taken, what it
        # rejects isn't, nor a batch with any such, nor one with nothing
        # new. The bytes are the update's to check, for a canister's call.
        def stranger_push(raws):
            before = p.cycles(c)
            try:
                return pic.decode(as_stranger("push_mempool", [("vec", "blob")], [raws]))[0]
            finally:
                spent.append(before - p.cycles(c))
        spent = []
        (pre,) = g.query("mempool_precheck", [("vec", "blob")], [[t.raw for t in txs0[1:101]]])
        passed = [t.raw for t, v in zip(txs0[1:101], pre[1]) if OUTCOMES[v[H("outcome")][0]] == "ok"]
        for raws in [[b"\x00" * 100], []] + ([[passed[0], txs0[0].raw]] if passed else []):
            refused(NOT_TAKEN, lambda: stranger_push(raws))
        if passed:
            res = stranger_push(passed[:1])
            if res[0] != H("ok") or OUTCOMES[res[1][0][H("outcome")][0]] != "admitted":
                raise SystemExit("a stranger's push: %r" % (res,))
            taken = spent.pop()
            refused(NOT_TAKEN, lambda: stranger_push(passed[:1]))
            print("a stranger's push: admitted, for %d cycles" % taken, flush=True)
        else:
            skipped.append("a stranger's push taken, and refused with a coinbase or when known (the filter passes none of the first block's first 100 transactions)")
        if max(spent) > 0:
            raise SystemExit("a refused push cost Gate %r cycles" % spent)
        (res,), _ = g.call("push_mempool", [("vec", "blob")], [[b"\x00" * 950_001] * 2], "push of too many bytes")
        if res[0] != H("err") or "over 1900000 bytes" not in res[1]:
            raise SystemExit("a push of 1,900,002 bytes: %r" % (res,))
        print("strangers' pushes refused at no cost: %d" % len(spent), flush=True)

        # The first block's transactions as the mempool, then the typed
        # query's mempool parts.
        m = push_mempool(g, txs0[1:], 100, "mempool", lambda line: print(line, flush=True))
        q = ask_get(g)
        page, blocks = q["page"], q["blocks"]
        print("get: tip %d; mempool %d, %d recent; summary %d txs, %d vsize; page %d of %d; %s projected blocks, %s estimates; double-spends %s"
              % (q["tip"], q["mempool"][H("count")], len(q["mempool"][H("recent")]), q["summary"][H("count")],
                 q["summary"][H("vsize")], len(page[H("rows")]), page[H("total")],
                 len(blocks[H("blocks")]) if blocks else "no", len(blocks[H("estimates")]) if blocks else "no",
                 q["double_spends"]), flush=True)
        admitted = m["counts"]["admitted"] + m["counts"]["known"]  # known: the stranger's
        if (q["tip"] != first - 1 or q["mempool"][H("count")] != admitted or q["summary"][H("count")] != admitted
                or page[H("total")] != admitted or len(page[H("rows")]) != min(25, admitted) or not blocks
                or (admitted and not blocks[H("blocks")])):
            raise SystemExit("get's mempool parts don't match the %d admitted" % admitted)

        # The blocks, on the filled set: the first takes its transactions
        # out of the mempool.
        for i in range(len(parsed) - 1):
            apply(i)
        if len(parsed) < 3:
            skipped.append("the undos of blocks (a capture of 3 blocks or more)")
        else:
            # The last block's transactions as the mempool; then the one
            # before it undone. Those spending its outputs lost an input,
            # and go with their descendants; the rest stay.
            last = parsed[-1][1][1:]
            push_mempool(g, last, 100, "mempool (last block)", lambda line: print(line, flush=True))
            held = mempool_set(g)
            undone = {t.txid for t in parsed[-2][1]}
            gone = {t.txid for t in last if t.txid in held and any(prev in undone for prev, *_ in t.inputs)}
            grew = True
            while grew:
                more = {t.txid for t in last if t.txid in held and t.txid not in gone and any(prev in gone for prev, *_ in t.inputs)}
                grew = bool(more)
                gone |= more
            # (A heavier branch on the block before it: Gate undoes it.)
            u, _, _ = g.reorg(chain, made[-3], "undo")
            after = mempool_set(g)
            print("undo of %d: tip %d, %d evicted (%d expected) of %d in the mempool, %d left"
                  % (B["blocks"][-2]["height"], u["height"], u["evicted"], len(gone), len(held), len(after)), flush=True)
            if u["evicted"] != len(gone) or after != held - gone or u["height"] != B["blocks"][-3]["height"]:
                raise SystemExit("the undo didn't evict exactly the spenders of the undone block's outputs")
            if not gone:
                skipped.append("the evictions and their limit (none of the last block's transactions admitted to the mempool spends the undone block's outputs)")
            # Applied again, the block's outputs are back: so are they.
            back()
            apply(len(parsed) - 2, "redo")
            m = push_mempool(g, last, 100, "mempool (again)", lambda line: print(line, flush=True))
            if mempool_set(g) != held:
                raise SystemExit("the evicted transactions didn't come back: %d of %d" % (len(mempool_set(g)), len(held)))
            print("after the redo: the %d evicted are back (%d admitted)" % (len(gone), m["counts"]["admitted"]), flush=True)
            if gone:
                # Past the evictions' limit the undo still holds, and the
                # whole mempool goes; it fills again like after an upgrade.
                stable = stable_bytes(g)
                g.call("set_evict_limit", ["nat64"], [0], "setup")
                u, _, _ = g.reorg(chain, made[-3], "undo past the limit")
                if u["evicted"] != len(held) or mempool_set(g) or u["height"] != B["blocks"][-3]["height"]:
                    raise SystemExit("an undo past the evictions' limit: %r, %d left" % (u, len(mempool_set(g))))
                g.call("set_evict_limit", ["nat64"], [20_000_000_000], "setup")
                back()
                apply(len(parsed) - 2, "redo 2")
                push_mempool(g, last, 100, "mempool (refilled)", lambda line: print(line, flush=True))
                if mempool_set(g) != held:
                    raise SystemExit("the mempool didn't fill again: %d of %d" % (len(mempool_set(g)), len(held)))
                # The new mempool writes its records where the old one did.
                if stable_bytes(g) != stable:
                    raise SystemExit("the mempool's replacement took stable memory: %d bytes, %d before" % (stable_bytes(g), stable))
                # The new mempool takes the cap that was set.
                if g.stats()["mempool_cap"] != CAP:
                    raise SystemExit("the mempool's cap after its replacement: %r" % g.stats()["mempool_cap"])
                print("an undo past the evictions' limit: the tip undone, all %d out, and back after a refill; stable memory the same, the cap kept" % len(held), flush=True)
        apply(len(parsed) - 1)
        q = ask_get(g)
        print("get after the blocks: tip %d, mempool %d" % (q["tip"], q["mempool"][H("count")]), flush=True)
        if q["tip"] != first - 1 + len(B["blocks"]) or q["mempool"][H("count")] != 0:
            raise SystemExit("get after the blocks: tip %d, mempool %d" % (q["tip"], q["mempool"][H("count")]))
        # An upgrade keeps the records too: the last block undone and
        # applied again after it takes no stable memory (measured after the
        # upgrade, which saves the stable variables there).
        # The signature checks, switched off before it, stay off.
        switch = lambda on: g.call("set_signature_checks", ["bool"], [on], "setup")
        if g.stats()["signature_checks"] is not True:
            raise SystemExit("the signature checks before they were switched: %r" % g.stats()["signature_checks"])
        switch(False)
        install(p, c, open(GATE, "rb").read(), init, mode="upgrade")
        if g.stats()["mempool_cap"] != CAP:
            raise SystemExit("the mempool's cap after an upgrade: %r" % g.stats()["mempool_cap"])
        if g.stats()["signature_checks"] is not False:
            raise SystemExit("the signature checks after an upgrade: %r" % g.stats()["signature_checks"])
        switch(True)
        print("the mempool's cap kept by an upgrade: %d; the signature checks too (off)" % CAP, flush=True)
        stable = stable_bytes(g)
        u, _, _ = g.reorg(chain, made[-2], "undo after an upgrade")
        back()
        apply(len(parsed) - 1, "redo after an upgrade")
        q = ask_get(g)
        if u["height"] != first - 2 + len(B["blocks"]) or q["tip"] != first - 1 + len(B["blocks"]) or stable_bytes(g) != stable:
            raise SystemExit("an undo after an upgrade: to %d, redone to %d, stable memory %d bytes, %d before"
                             % (u["height"], q["tip"], stable_bytes(g), stable))
        print("the last block undone and redone after an upgrade: stable memory the same", flush=True)

        # A parent that pays no fee, and the child that pays for both, from a
        # made-up Taproot coin (the stub verifies no signature).
        def spend(txid, vout, amount):
            body = (b"\x01" + txid + struct.pack("<I", vout) + b"\x00" + b"\xff" * 4
                    + b"\x01" + struct.pack("<Q", amount) + b"\x22\x51\x20" + b"\x07" * 32)
            version, lock = struct.pack("<I", 3), b"\x00" * 4
            return version + b"\x00\x01" + body + b"\x01\x40" + b"\x09" * 64 + lock, dsha(version + body + lock)
        t, v, val = next((t, v, val) for t, v, val, s, h, cb in edges if s[:2] == b"\x51\x20" and val > 10**6 and not cb)
        parent, parent_id = spend(t, v, val)
        child, child_id = spend(parent_id, 0, val - 5_000)
        for raws in ([parent], [child, parent]):
            refused(NOT_TAKEN, lambda: stranger_push(raws))
        (res,), _ = g.call("push_mempool", [("vec", "blob")], [[parent]], "push of a parent alone")
        outcomes = lambda res: [(OUTCOMES[x[H("outcome")][0]], x[H("outcome")][1]) for x in res[1]]
        if [(o, "must come right after it" in r) for o, r in outcomes(res)] != [("rejected", True)]:
            raise SystemExit("a parent alone: %r" % (res,))
        verifier("last_no")
        failed = outcomes(stranger_push([parent, child]))
        verifier("yes")
        if [o for o, _ in failed] != ["rejected"] * 2 or "didn't come in" not in failed[0][1] or "a signature check failed" not in failed[1][1] or mempool_set(g):
            raise SystemExit("a pair, the child's signature failing: %r, %d in the mempool" % (failed, len(mempool_set(g))))
        both = outcomes(stranger_push([parent, child]))
        if [o for o, _ in both] != ["admitted"] * 2 or mempool_set(g) != {parent_id, child_id} or ask_get(g)["summary"][H("count")] != 2:
            raise SystemExit("a pair: %r" % both)
        print("a parent without a fee: refused alone, after its child, and when the child's signature fails; admitted with its child after it", flush=True)

        # The signature checks: the controllers' switch (a feeder's call
        # passes `inspect`, and the update refuses it). Off, a push calls no
        # verifier and its checks pass: the pair's grandchild goes in, from a
        # stranger, with the stub failing every call. On again, the call is
        # back, and the stub's failure fails the push.
        refused(NOT_TAKEN, lambda: as_stranger("set_signature_checks", ["bool"], [False]))
        refused("only a controller may switch the signature checks",
                lambda: p.wait(p.submit(c, "set_signature_checks", pic.encode(["bool"], [False]), effective=c, sender=feeder)))
        grand, grand_id = spend(child_id, 0, val - 10_000)
        great, great_id = spend(grand_id, 0, val - 15_000)
        s0 = g.stats()
        switch(False)
        verifier("reject")
        off = outcomes(stranger_push([grand]))
        s1 = g.stats()
        if ([o for o, _ in off] != ["admitted"] or grand_id not in mempool_set(g) or s1["signature_checks"] is not False
                or s1["verifier_calls"] != s0["verifier_calls"] or s1["checks_trusted"] != s0["checks_trusted"] + 1):
            raise SystemExit("a push with the signature checks off: %r, %r" % (off, s1))
        switch(True)
        on = stranger_push([great])
        s2 = g.stats()
        verifier("yes")
        if on[0] != H("err") or "the verifier call failed" not in on[1] or great_id in mempool_set(g) or s2["verifier_calls"] != s1["verifier_calls"] + 1:
            raise SystemExit("a push with the signature checks on again: %r, %r" % (on, s2))
        print("the signature checks: refused to a stranger and a feeder; off, a push calls no verifier and its checks pass; on, it calls it again", flush=True)
        rpc.close()

        # The feeder (gate-feeder run), end to end, on a Gate of its own
        # without a fill, from a made-up bitcoind of blocks of a coinbase
        # alone: the header window's seed, then headers and blocks. Then
        # bitcoind's active chain moves to a heavier branch beside the last
        # two: the feeder sends its headers, Gate undoes the two by itself,
        # and the feeder sends the branch's blocks, as far as bitcoind can
        # give them.
        feeder_js = os.path.join(TOOLS, "gate-feeder.js")
        c3 = p.create_canister()
        install(p, c3, open(GATE, "rb").read(), init)
        g3 = Gate(p, c3)
        g3.call("set_feeders", [("vec", "principal")], [[feeder]], "setup")
        chain3, tip3 = easychain.Chain(b"feeder"), 900_000
        times3 = [1_765_000_000 + 600 * i for i in range(11)]
        # From the difficulty period's first block, as the feeder seeds it.
        _, base3 = chain3.seed(tip3, times3, easy=False)
        bodies, ours, h = {}, [], base3
        for i in range(3):
            h, bodies[h] = easychain.coinbase_block(chain3, h, b"ours %d" % i)
            ours.append(h)
        g3.call("set_tip", ["nat", "blob", ("vec", "nat32")], [tip3, base3, times3], "setup")
        node3 = FakeNode(chain3, ours[-1], bodies)
        # One new header a call: bitcoind's branch takes more than one,
        # and its calls leave a fork, then a tie, each call's after the
        # first with the last header sent again first.
        env3 = dict(seed_env, CANISTER_ID=pic.principal_text(c3), BTC_RPC_PORT=str(node3.port), POLL_MS="200", PUSH_HEADERS="1")
        p.post("/auto_progress", {"artificial_delay_ms": None})
        run = subprocess.Popen(["node", feeder_js, "run"], env=env3, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        lines = []

        def until(want, seconds=120):
            """The feeder's output, printed and kept, up to a line with
            `want`."""
            late = threading.Timer(seconds, run.kill)
            late.start()
            try:
                for line in run.stdout:
                    lines.append(line)
                    print("  feeder: " + line.rstrip(), flush=True)
                    if want in line:
                        return line
            finally:
                late.cancel()
            raise SystemExit("the feeder didn't say %r" % want)
        try:
            until("set_raw_headers")
            until("at the tip %d" % (tip3 + 3))
            st = g3.chain_state()
            if st["tip"] != (tip3 + 3, ours[-1]) or g3.stats()["undos"] != 0:
                raise SystemExit("the feeder's blocks: %r" % (st,))
            theirs, h = [], ours[0]
            for i in range(3):
                h, bodies[h] = easychain.coinbase_block(chain3, h, b"theirs %d" % i)
                theirs.append(h)
            # One more on it, which bitcoind can't give.
            missing = chain3.child(theirs[-1])
            node3.bodies.update(bodies)
            node3.set_active(missing)
            until("the heaviest chain switched")
            until("which bitcoind can't give")
            st, s3 = g3.chain_state(), g3.stats()
            if st["tip"] != (tip3 + 4, theirs[-1]) or s3["undos"] != 2 or st["next"][0][H("hash")] != missing:
                raise SystemExit("after bitcoind's reorg: %r, %d undos" % (st, s3["undos"]))
            print("the feeder: seeded the headers, sent headers and blocks; after bitcoind's reorg its headers past a tie, and Gate undid 2 blocks by itself; then the branch's blocks", flush=True)
            # A branch bitcoind holds beside its active chain (getchaintips),
            # lighter. The feeder waits for a block bitcoind can't give, so
            # the branch waits too: side branches go only at the tip (below).
            stale = chain3.child(theirs[0])
            # A branch that bitcoind doesn't know, sent by someone else,
            # outweighs bitcoind's: the feeder can't walk down from Gate's
            # header tip, and goes on from Gate's tip. bitcoind's chain then
            # grows past that branch, and the feeder sends it.
            mark = len(lines)
            stray = chain3.branch(theirs[-1], 2)
            node3.hidden.update(stray)
            r, _ = g3.push_headers([chain3.raw(h) for h in stray], "a branch bitcoind doesn't know")
            if r[H("switched")] != 1:
                raise SystemExit("the branch bitcoind doesn't know: %r" % (r,))
            more, h = [], theirs[-1]
            for i in range(3):
                h, bodies[h] = easychain.coinbase_block(chain3, h, b"more %d" % i)
                more.append(h)
            node3.bodies.update(bodies)
            node3.set_active(more[-1])
            until("at the tip %d" % (tip3 + 7))
            st = g3.chain_state()
            failed = [line for line in lines[mark:] if "] error: " in line]
            if st["tip"] != (tip3 + 7, more[-1]) or g3.stats()["undos"] != 2 or failed:
                raise SystemExit("past a branch bitcoind doesn't know: %r, %d undos, %r" % (st, g3.stats()["undos"], failed))
            print("the feeder: past a header tip bitcoind doesn't know, from Gate's tip; bitcoind's heavier chain, then its blocks", flush=True)
            # The lighter branch: sent once, at the tip (after the last
            # block), and Gate holds it beside its chain.
            sent = [i for i in range(mark, len(lines)) if easychain.display(stale) in lines[i]]
            blocks = [i for i in range(mark, len(lines)) if "] block " in lines[i]]
            (held,) = g3.query("headers_held", [("vec", "blob")], [[stale]])
            if len(sent) != 1 or not blocks or sent[0] < blocks[-1] or "1 new" not in lines[sent[0]] or list(held) != [True]:
                raise SystemExit("bitcoind's other branch: sent at %r, blocks at %r, held %r" % (sent, blocks, held))
            stale_at = sent[0] + 1
            print("the feeder: a branch beside bitcoind's chain (getchaintips), not sent while the feeder waited for a block, sent once at the tip, held beside Gate's", flush=True)
            # A controller seeds the header window again while the feeder
            # has sent headers above Gate's blocks, which bitcoind withholds:
            # Gate holds those headers no more, and nothing above them is
            # left to send. The feeder sends them again, then the blocks
            # once bitcoind has them.
            late, late_bodies, h = [], {}, more[-1]
            for i in range(3):
                h, late_bodies[h] = easychain.coinbase_block(chain3, h, b"late %d" % i)
                late.append(h)
            node3.set_active(late[-1])
            until("which bitcoind can't give")
            if g3.stats()["header_tip"] != tip3 + 10:
                raise SystemExit("the headers above Gate's blocks: %r" % (g3.stats()["header_tip"],))
            reseed = chain3.path(more[-1], easychain.seed_from(tip3 + 7, False))
            mark = len(lines)
            # Meanwhile, while Gate held it, the feeder didn't send that
            # branch again (Gate's `headers_held` said so at every poll).
            if any(easychain.display(stale) in line for line in lines[stale_at:mark]):
                raise SystemExit("bitcoind's other branch sent again while Gate held it")
            g3.call("set_raw_headers", [("vec", "blob")], [[chain3.raw(x) for x in reseed]], "seed again")
            if g3.stats()["header_tip"] != tip3 + 7:
                raise SystemExit("seeded again: header tip %r" % (g3.stats()["header_tip"],))
            node3.bodies.update(late_bodies)
            until("at the tip %d" % (tip3 + 10))
            if g3.chain_state()["tip"] != (tip3 + 10, late[-1]):
                raise SystemExit("after the header window's seed again: %r" % (g3.chain_state(),))
            # The seed dropped the branches Gate held beside its chain: Gate
            # no longer holds the one beside theirs[0] (`headers_held`), and
            # the feeder sends it again.
            again = [line for line in lines[mark:] if easychain.display(stale) in line]
            if not again:
                again = [until(easychain.display(stale))]
            if "1 new" not in again[0]:
                raise SystemExit("bitcoind's other branch after the seed again: %r" % (again[0],))
            print("the feeder: a controller seeded the header window again under headers it had sent; it sent them again, then their blocks; bitcoind's branch beside its chain, not sent again while Gate held it, sent again once Gate dropped it", flush=True)
            # bitcoind's chain leaves Gate's at the window's lowest header,
            # below the lowest branch point Gate weighs: the feeder says so
            # and sends nothing; Gate keeps its chain and serves it.
            low = g3.stats()["header_low"]
            deep = chain3.branch(chain3.path(late[-1], low)[0], tip3 + 10 - low + 5)
            forks = g3.stats()["header_forks"]
            node3.set_active(deep[-1])
            until("below %d, the lowest branch point Gate weighs" % (low + 10))
            # A few of the feeder's polls (POLL_MS 200).
            time.sleep(3)
            st, s3 = g3.chain_state(), g3.stats()
            (on,) = g3.query("is_serving", [], [])
            if st["tip"] != (tip3 + 10, late[-1]) or st["undo_to"] is not None or s3["header_tip"] != tip3 + 10 or s3["header_forks"] != forks or not on:
                raise SystemExit("bitcoind's chain below Gate's window: %r, %r, serving %r" % (st, {k: s3[k] for k in ("header_tip", "header_forks")}, on))
            print("the feeder: bitcoind's chain leaves Gate's below where Gate weighs a branch: it said so and sent nothing; Gate serves its chain", flush=True)
            # A tie at the lead: someone else sends Gate a branch bitcoind
            # doesn't know, from Gate's tip to 2,016 ahead of its blocks;
            # bitcoind's chain from Gate's tip ties it there and goes one
            # further. A new feeder (500 headers a call) sends bitcoind's
            # branch to the tie and the header above the lead, which makes
            # it the heaviest: Gate switches, and asks for bitcoind's next
            # block, not the other branch's, which bitcoind can't give.
            run.kill()
            run.communicate()
            other = chain3.branch(late[-1], 2016)
            node3.hidden.update(other)
            for i in range(0, len(other), 1000):
                g3.push_headers([chain3.raw(h) for h in other[i:i + 1000]], "a branch bitcoind doesn't know, to the lead")
            if g3.chain_state()["header_tip"] != (tip3 + 2026, other[-1]):
                raise SystemExit("the branch to the lead: %r" % (g3.chain_state(),))
            first, body = easychain.coinbase_block(chain3, late[-1], b"lead 0")
            node3.bodies[first] = body
            ties = [first] + chain3.branch(first, 2016)
            node3.set_active(ties[-1])
            undos = g3.stats()["undos"]
            # One undo record from the next block on: for the last part.
            g3.call("set_undo_ring", ["nat", "nat64"], [1, 1 << 40], "setup")
            run = subprocess.Popen(["node", feeder_js, "run"], env=dict(env3, PUSH_HEADERS="500"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            until("the heaviest chain switched")
            # Its first block, then the next, which bitcoind can't give.
            until("which bitcoind can't give")
            st = g3.chain_state()
            if st["tip"] != (tip3 + 11, first) or st["header_tip"] != (tip3 + 2027, ties[-1]) or g3.stats()["undos"] != undos:
                raise SystemExit("bitcoind's chain past a tie at the lead: %r, %d undos" % (st, g3.stats()["undos"] - undos))
            print("the feeder: bitcoind's chain tied a branch it doesn't know at the lead (2,016 ahead); it sent the header above the lead, Gate switched, then the block", flush=True)
            # A reorg deeper than Gate's undo records: Gate holds the lead's
            # first block's record alone. bitcoind's chain leaves Gate's 2
            # below its tip and outweighs the lead by a header. Gate undoes
            # its tip, then holds no undo record for the next and stays out
            # of service until that branch comes back; the feeder says so in
            # Gate's words, not that Gate still undoes.
            deeper = chain3.branch(late[1], tip3 + 2028 - (tip3 + 9))
            node3.set_active(deeper[-1])
            until("holds no undo record")
            st, s3 = g3.chain_state(), g3.stats()
            (on,) = g3.query("is_serving", [], [])
            if st["tip"] != (tip3 + 10, late[-1]) or st["header_tip"] != (tip3 + 2028, deeper[-1]) or s3["undos"] != undos + 1 or on:
                raise SystemExit("a reorg deeper than the undo records: %r, %d undos, serving %r" % (st, s3["undos"] - undos, on))
            print("the feeder: a reorg deeper than Gate's undo records; Gate undid its tip and stopped, and the feeder said why", flush=True)
        finally:
            run.kill()
            run.communicate()
            p.post("/stop_progress")
            node3.close()
        if bad:
            raise SystemExit(1)
        print("ok, but not tested: " + "; ".join(skipped) if skipped else "ok, all of it")
    finally:
        p.close()


if __name__ == "__main__":
    main()
