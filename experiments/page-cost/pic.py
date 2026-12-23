"""Minimal PocketIC client and Candid codec, standard library only.

Just enough for the calibration bench: start the server, create one
application subnet with production instruction limits, create and install a
canister, send ingress messages (through the ingress filter, so that
`canister_inspect_message` runs), and read the cycle balance.
"""

import base64
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# --------------------------------------------------------------------------
# Candid: the few types the bench uses.
# A type is a string ("nat", "nat64", "nat8", "bool", "text", "principal",
# "blob", "null", "reserved") or a tuple:
#   ("opt", T) ("vec", T) ("record", [(name, T), ...]) ("variant", [(name, T), ...])
# Values: int, bool, str, bytes, None / [x] for opt, list for vec,
# dict for record, (name, value) for variant.
# --------------------------------------------------------------------------

PRIM = {
    "null": -1, "bool": -2, "nat": -3, "int": -4, "nat8": -5, "nat16": -6,
    "nat32": -7, "nat64": -8, "text": -15, "reserved": -16, "principal": -24,
}
PRIM_BY_CODE = {v: k for k, v in PRIM.items()}


def leb(n):
    # Shifting a negative number never ends at 0.
    if n < 0:
        raise ValueError("an unsigned LEB128 can't hold %d" % n)
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and not b & 0x40) or (n == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def field_hash(name):
    """Candid field id: an int is the id itself (tuple fields 0, 1, ...)."""
    if isinstance(name, int):
        return name
    h = 0
    for c in name.encode():
        h = (h * 223 + c) % 2**32
    return h


def _norm(t):
    return ("vec", "nat8") if t == "blob" else t


class _Table:
    def __init__(self):
        self.entries = []
        self.index = {}

    def ref(self, t):
        t = _norm(t)
        if isinstance(t, str):
            return PRIM[t]
        key = repr(t)
        if key in self.index:
            return self.index[key]
        i = len(self.entries)
        self.index[key] = i
        self.entries.append(None)
        kind = t[0]
        if kind == "opt":
            body = sleb(-18) + sleb(self.ref(t[1]))
        elif kind == "vec":
            body = sleb(-19) + sleb(self.ref(t[1]))
        else:
            fields = sorted((field_hash(n), ft) for n, ft in t[1])
            body = sleb(-20 if kind == "record" else -21) + leb(len(fields))
            for h, ft in fields:
                body += leb(h) + sleb(self.ref(ft))
        self.entries[i] = body
        return i


def _enc_val(t, v):
    t = _norm(t)
    if t == "nat":
        return leb(v)
    if t == "int":
        return sleb(v)
    if t == "nat64":
        return v.to_bytes(8, "little")
    if t == "nat32":
        return v.to_bytes(4, "little")
    if t == "nat16":
        return v.to_bytes(2, "little")
    if t == "nat8":
        return bytes([v])
    if t == "bool":
        return b"\x01" if v else b"\x00"
    if t == "text":
        b = v.encode()
        return leb(len(b)) + b
    if t == "principal":
        return b"\x01" + leb(len(v)) + v
    if t in ("null", "reserved"):
        return b""
    kind = t[0]
    if kind == "opt":
        return b"\x00" if v is None else b"\x01" + _enc_val(t[1], v[0])
    if kind == "vec":
        if _norm(t[1]) == "nat8":
            return leb(len(v)) + bytes(v)
        return leb(len(v)) + b"".join(_enc_val(t[1], x) for x in v)
    if kind == "record":
        fields = sorted((field_hash(n), n, ft) for n, ft in t[1])
        return b"".join(_enc_val(ft, v[n]) for _, n, ft in fields)
    if kind == "variant":
        fields = sorted((field_hash(n), n, ft) for n, ft in t[1])
        for i, (_, n, ft) in enumerate(fields):
            if n == v[0]:
                return leb(i) + _enc_val(ft, v[1])
        raise ValueError("unknown variant case " + v[0])
    raise ValueError("unsupported type " + repr(t))


def encode(types, values):
    table = _Table()
    refs = [table.ref(t) for t in types]
    out = b"DIDL" + leb(len(table.entries)) + b"".join(table.entries)
    out += leb(len(refs)) + b"".join(sleb(r) for r in refs)
    return out + b"".join(_enc_val(t, v) for t, v in zip(types, values))


class _Reader:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def take(self, n):
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def leb(self):
        r, s = 0, 0
        while True:
            b = self.d[self.p]
            self.p += 1
            r |= (b & 0x7F) << s
            s += 7
            if not b & 0x80:
                return r

    def sleb(self):
        r, s = 0, 0
        while True:
            b = self.d[self.p]
            self.p += 1
            r |= (b & 0x7F) << s
            s += 7
            if not b & 0x80:
                if b & 0x40:
                    r -= 1 << s
                return r


def decode(data):
    """Decode a Candid message into a list of values. Record and variant
    fields are keyed by their numeric hash."""
    r = _Reader(data)
    assert r.take(4) == b"DIDL", data[:16]
    table = []
    for _ in range(r.leb()):
        code = r.sleb()
        if code in (-18, -19):
            table.append((code, r.sleb()))
        elif code in (-20, -21):
            table.append((code, [(r.leb(), r.sleb()) for _ in range(r.leb())]))
        else:
            raise ValueError("unsupported type code %d" % code)

    def val(t):
        if t < 0:
            name = PRIM_BY_CODE[t]
            if name == "nat":
                return r.leb()
            if name == "int":
                return r.sleb()
            if name in ("nat8", "nat16", "nat32", "nat64"):
                return int.from_bytes(r.take({"nat8": 1, "nat16": 2, "nat32": 4, "nat64": 8}[name]), "little")
            if name == "bool":
                return r.take(1) == b"\x01"
            if name == "text":
                return r.take(r.leb()).decode()
            if name == "principal":
                assert r.take(1) == b"\x01"
                return r.take(r.leb())
            return None
        code, arg = table[t]
        if code == -18:
            return [val(arg)] if r.take(1) == b"\x01" else None
        if code == -19:
            n = r.leb()
            if arg == -5:
                return r.take(n)
            return [val(arg) for _ in range(n)]
        if code == -20:
            return {h: val(ft) for h, ft in arg}
        i = r.leb()
        return (arg[i][0], val(arg[i][1]))

    types = [r.sleb() for _ in range(r.leb())]
    return [val(t) for t in types]


# --------------------------------------------------------------------------
# PocketIC
# --------------------------------------------------------------------------

def b64(b):
    return base64.b64encode(b).decode()


def unb64(s):
    return base64.b64decode(s)


def principal_text(b):
    import zlib
    data = zlib.crc32(b).to_bytes(4, "big") + b
    s = base64.b32encode(data).decode().lower().rstrip("=")
    return "-".join(s[i:i + 5] for i in range(0, len(s), 5))


ANONYMOUS = b"\x04"
MGMT = b""


class Rejected(Exception):
    """A call rejected by the ingress filter or by the canister."""

    def __init__(self, info):
        super().__init__(json.dumps(info)[:2000])
        self.info = info
        self.message = info.get("reject_message", "") if isinstance(info, dict) else str(info)


class PocketIC:
    """One PocketIC instance. Either starts `binary` locally, or uses a
    server already listening at `url` (e.g. a Linux server in a container)."""

    def __init__(self, binary=None, url=None, log=None):
        self.proc = None
        if url:
            self.url = url.rstrip("/")
        else:
            self.dir = tempfile.mkdtemp(prefix="calib-pic-")
            port_file = os.path.join(self.dir, "port")
            self.log = open(log or os.path.join(self.dir, "server.log"), "wb")
            self.proc = subprocess.Popen(
                [binary, "--port-file", port_file, "--ttl", "86400"],
                stdout=self.log, stderr=subprocess.STDOUT,
            )
            deadline = time.time() + 60
            while not (os.path.exists(port_file) and open(port_file).read().strip()):
                if time.time() > deadline or self.proc.poll() is not None:
                    raise RuntimeError("PocketIC server did not start")
                time.sleep(0.05)
            self.url = "http://127.0.0.1:" + open(port_file).read().strip()
        res = self._http("POST", "/instances", {
            "subnet_config_set": {
                "nns": None, "sns": None, "ii": None, "fiduciary": None, "bitcoin": None,
                "system": [], "verified_application": [],
                "application": [{"state_config": "New", "instruction_config": "Production", "dts_flag": "Enabled"}],
            },
            "state_dir": None, "nonmainnet_features": False, "log_level": None, "bitcoind_addr": None,
        })
        if "Created" not in res:
            raise RuntimeError("instance creation failed: %r" % res)
        self.instance = "/instances/%d" % res["Created"]["instance_id"]
        self.topology = res["Created"]["topology"]

    def close(self):
        try:
            self._http("DELETE", self.instance)
        except Exception:
            pass
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except Exception:
            self.proc.kill()

    # -- transport ---------------------------------------------------------

    def _raw(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("content-type", "application/json")
        req.add_header("processing-timeout-ms", "30000")
        try:
            with urllib.request.urlopen(req, timeout=3600) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def _http(self, method, path, body=None):
        deadline = None
        while True:
            status, raw = self._raw(method, path, body)
            if status == 409:  # instance busy
                time.sleep(0.02)
                continue
            # The poll below, before the operation has ended: 404. Also one
            # the server no longer knows, hence the deadline.
            if status == 404 and deadline is not None and time.time() < deadline:
                time.sleep(0.05)
                continue
            if status >= 400:
                raise RuntimeError("PocketIC %s %s: %d %s" % (method, path, status, raw[:500]))
            out = json.loads(raw) if raw else None
            if status == 202:  # started: poll for the result
                path, method, body = "/read_graph/%s/%s" % tuple(urllib.parse.quote(out[k], safe="") for k in ("state_label", "op_id")), "GET", None
                deadline = deadline or time.time() + 3600
                time.sleep(0.05)
                continue
            return out

    def post(self, path, body=None):
        return self._http("POST", self.instance + path, body)

    # -- operations --------------------------------------------------------

    def tick(self):
        return self.post("/update/tick", {"blockmakers": None})

    def cycles(self, canister):
        return self.post("/read/get_cycles", {"canister_id": b64(canister)})["cycles"]

    def submit(self, canister, method, arg, effective=None, sender=ANONYMOUS):
        """Send an ingress message. Raises Rejected if the ingress filter
        (canister_inspect_message) refuses it."""
        eff = "None" if effective is None else {"CanisterId": b64(effective)}
        res = self.post("/update/submit_ingress_message", {
            "sender": b64(sender), "canister_id": b64(canister),
            "effective_principal": eff, "method": method, "payload": b64(arg),
        })
        if "Ok" in res:
            return res["Ok"]
        raise Rejected(res.get("Err", res))

    def wait(self, msg):
        res = self.post("/update/await_ingress_message", msg)
        if "Ok" in res:
            return unb64(res["Ok"])
        raise Rejected(res.get("Err", res))

    def update(self, canister, method, arg, effective=None):
        return self.wait(self.submit(canister, method, arg, effective if effective is not None else canister))

    def query(self, canister, method, arg, sender=ANONYMOUS):
        res = self.post("/read/query", {
            "sender": b64(sender), "canister_id": b64(canister),
            "effective_principal": {"CanisterId": b64(canister)}, "method": method, "payload": b64(arg),
        })
        if "Ok" in res:
            return unb64(res["Ok"])
        raise Rejected(res.get("Err", res))

    def create_canister(self, cycles=10**18):
        arg = encode(
            [("record", [("amount", ("opt", "nat")), ("settings", ("opt", ("record", [
                ("wasm_memory_limit", ("opt", "nat")), ("freezing_threshold", ("opt", "nat"))])))])],
            [{"amount": [cycles], "settings": [{"wasm_memory_limit": [0], "freezing_threshold": [0]}]}],
        )
        msg = self.submit(MGMT, "provisional_create_canister_with_cycles", arg)
        (rec,) = decode(self.wait(msg))
        return rec[field_hash("canister_id")]

    def install(self, canister, wasm, mode="install"):
        arg = encode(
            [("record", [
                ("mode", ("variant", [("install", "null"), ("reinstall", "null")])),
                ("canister_id", "principal"), ("wasm_module", "blob"), ("arg", "blob"),
            ])],
            [{"mode": (mode, None), "canister_id": canister, "wasm_module": wasm, "arg": encode([], [])}],
        )
        self.wait(self.submit(MGMT, "install_code", arg, effective=canister))
