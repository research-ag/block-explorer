# Fetch a sample for the codec check from blockstream.info: per block, its
# raw bytes and pages of /block/:hash/txs: the first, one from the middle,
# and up to two holding each kind of unusual script scan.py finds (bare
# multisig, 33-byte P2PK, anchors, witness versions 2 to 16, malformed or
# other scripts). Cached in DATA; nothing else written.
import json, os, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scan import unusual
API = "https://blockstream.info/api"
DATA = sys.argv[1]
HEIGHTS = [int(h) for h in sys.argv[2].split(",")]

def get(path, binary=False):
    f = os.path.join(DATA, path.strip("/").replace("/", "_"))
    if os.path.exists(f):
        return open(f, "rb").read() if binary else open(f).read()
    for i in range(6):
        try:
            req = urllib.request.Request(API + path, headers={"User-Agent": "codec-check"})
            with urllib.request.urlopen(req, timeout=60) as r:
                v = r.read()
            open(f, "wb").write(v)
            time.sleep(0.25)
            return v if binary else v.decode()
        except Exception as e:
            print("retry", path, e, file=sys.stderr)
            time.sleep(2 * (i + 1))
    raise SystemExit("failed " + path)

for h in HEIGHTS:
    hsh = get(f"/block-height/{h}").strip()
    blk = json.loads(get(f"/block/{hsh}"))
    get(f"/block/{hsh}/raw", binary=True)
    n = blk["tx_count"]
    mid = (n // 2) // 25 * 25
    pages = {0, mid}
    for kind, idxs in unusual(get(f"/block/{hsh}/raw", binary=True)).items():
        pages |= set(sorted({i // 25 * 25 for i in idxs})[:2])
    for start in sorted(pages):
        get(f"/block/{hsh}/txs/{start}")
    print(h, hsh, n, file=sys.stderr)
