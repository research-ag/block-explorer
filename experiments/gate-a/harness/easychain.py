"""Made-up header chains for Gate's tests.

Gate checks every header it's sent (HeaderChain.mo). Its test build,
gate-easy.wasm (Pow.mo's EASY), wants regtest's bits (EASY_BITS, about half
of all hashes pass) at every height and no retarget, so a test mines its own
headers here in a hash or two each: a seed for `set_raw_headers`, real
blocks' transactions under made-up headers on it (`reheader`), and branches
beside them (`branch`) that make Gate undo blocks by itself.

The seed needs no proof of work (Gate checks only that its headers link up
to the tip and match the blocks it holds), so `seed` serves gate.wasm too.
"""
import hashlib
import struct

EASY_BITS = 0x207FFFFF
EASY_TARGET = 0x7FFFFF << (8 * (0x20 - 3))
RETARGET = 2016


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


SEED_FORK_DEPTH = 100


def seed_from(tip, easy):
    """HeaderChain.seedFrom: the lowest height a seed at `tip` reaches."""
    fork = max(0, tip - SEED_FORK_DEPTH)
    mtp = max(0, fork - 10)
    if easy:
        return mtp
    period = tip // RETARGET * RETARGET
    low = min(mtp, period)
    return min(low, period - RETARGET) if period > fork and period >= RETARGET else low


def header(version, prev, merkle, time, bits=EASY_BITS, nonce=0):
    return struct.pack("<I", version) + prev + merkle + struct.pack("<III", time, bits, nonce)


def mine(version, prev, merkle, time, bits=EASY_BITS):
    """The first nonce whose header meets EASY_TARGET: (raw, hash)."""
    nonce = 0
    while True:
        raw = header(version, prev, merkle, time, bits, nonce)
        h = dsha(raw)
        if int.from_bytes(h, "little") <= EASY_TARGET:
            return raw, h
        nonce += 1


def time_of(raw):
    return struct.unpack_from("<I", raw, 68)[0]


def prev_of(raw):
    return raw[4:36]


class Chain:
    """Every header made, by hash: (raw, height)."""

    def __init__(self, name=b"easy"):
        self.name = name
        self.by_hash = {}
        self.count = 0

    def add(self, raw, height):
        h = dsha(raw)
        self.by_hash[h] = (raw, height)
        return h

    def height(self, h):
        return self.by_hash[h][1]

    def raw(self, h):
        return self.by_hash[h][0]

    def ancestry(self, h, n):
        """`h` and its ancestors, newest first, `n` at most (as far as known)."""
        out = []
        while h in self.by_hash and len(out) < n:
            out.append(h)
            h = prev_of(self.raw(h))
        return out

    def path(self, tip, down_to):
        """The hashes from height `down_to` up to `tip`, oldest first."""
        out = []
        h = tip
        while self.height(h) >= down_to:
            out.append(h)
            if self.height(h) == down_to:
                break
            h = prev_of(self.raw(h))
        return out[::-1]

    def mtp(self, h):
        ts = sorted(time_of(self.raw(x)) for x in self.ancestry(h, 11))
        return ts[len(ts) // 2]

    def next_time(self, parent):
        """A time a child of `parent` may have: above the median of its
        last 11, and above all of them (so later children pass too)."""
        return max(time_of(self.raw(x)) for x in self.ancestry(parent, 11)) + 1

    def child(self, parent, time=None, merkle=None, version=0x20000000, bits=EASY_BITS):
        """A mined header on `parent`: its hash. A made-up merkle root unless
        given (each child is then another header)."""
        self.count += 1
        if merkle is None:
            merkle = dsha(self.name + b" %d" % self.count)
        if time is None:
            time = self.next_time(parent)
        raw, h = mine(version, parent, merkle, time, bits)
        self.by_hash[h] = (raw, self.height(parent) + 1)
        return h

    def branch(self, parent, n, **kw):
        """`n` headers on `parent`, each on the one before: their hashes."""
        out = []
        for _ in range(n):
            parent = self.child(parent, **kw)
            out.append(parent)
        return out

    def seed(self, tip, times, easy=True, n=None, spacing=600):
        """Headers from `seed_from(tip, easy)` (or `n` of them) to `tip`,
        whose last len(times) have `times` (oldest first), the ones below
        `spacing` s apart: (raws, tip hash). The lowest's parent is made up."""
        n = n or tip - seed_from(tip, easy) + 1
        lo = tip - n + 1
        ts = [times[0] - spacing * (n - len(times) - i) for i in range(n - len(times))] + list(times[-n:])
        prev = dsha(self.name + b" below %d" % lo)
        raws = []
        for i in range(n):
            raw, prev = mine(0x20000000, prev, dsha(self.name + b" seed %d" % (lo + i)), ts[i])
            self.by_hash[prev] = (raw, lo + i)
            raws.append(raw)
        return raws, prev

    def reheader(self, parent, real_header):
        """A real block's header moved onto `parent`: its version, merkle root
        and time, with EASY_BITS and a mined nonce. Its hash."""
        version = struct.unpack_from("<I", real_header, 0)[0]
        raw, h = mine(version, parent, real_header[36:68], time_of(real_header))
        self.by_hash[h] = (raw, self.height(parent) + 1)
        return h




def common_height(chain, a, b):
    """The height of the highest header that `a` and `b` both descend from."""
    seen = set(chain.ancestry(a, 1 << 30))
    h = b
    while h not in seen:
        h = prev_of(chain.raw(h))
    return chain.height(h)


def lift(chain, onto, heavy):
    """Headers on `onto` until its branch outweighs `heavy`'s (at the same
    bits: one header more above their common ancestor): their hashes."""
    c = common_height(chain, onto, heavy)
    need = (chain.height(heavy) - c) + 1 - (chain.height(onto) - c)
    return chain.branch(onto, max(1, need))


def display(h):
    return h[::-1].hex()


def coinbase_block(chain, parent, tag):
    """A block of a coinbase alone (50 BTC to OP_TRUE) on `parent`, under a
    mined header: (hash, raw block)."""
    height = chain.height(parent) + 1
    script_sig = bytes([4]) + struct.pack("<I", height) + bytes([len(tag)]) + tag
    tx = (struct.pack("<I", 1) + b"\x01" + b"\x00" * 32 + b"\xff" * 4 + bytes([len(script_sig)]) + script_sig + b"\xff" * 4
          + b"\x01" + struct.pack("<Q", 50 * 10**8) + b"\x01\x51" + b"\x00" * 4)
    h = chain.child(parent, merkle=dsha(tx))
    return h, chain.raw(h) + b"\x01" + tx
