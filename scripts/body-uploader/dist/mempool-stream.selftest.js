/**
 * Offline self-test of the mempool uploader's stream (mempool-stream.ts)
 * and its ZMQ subscriber (zmq-sub.ts): the transaction parser on known
 * transactions, the ZMTP 3.0 handshake and frames against a publisher in
 * this process (and a reconnection), and the stream's rules against a
 * fake node and canister.
 */
import * as net from "node:net";
import { Stream, parseTx, passTodo, secondHalf } from "./mempool-stream.js";
import { FLAGS, ZmqSub, frame, greeting, readFrame, readyBody } from "./zmq-sub.js";
let failures = 0;
let passed = 0;
function check(name, ok, detail = "") {
    if (ok)
        passed++;
    else {
        failures++;
        console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
    }
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Until `cond` holds, up to `ms`: whether it did.
async function until(cond, ms = 2_000) {
    const end = Date.now() + ms;
    while (!cond()) {
        if (Date.now() > end)
            return false;
        await sleep(5);
    }
    return true;
}
// ---------------------------------------------------------------------------
// parseTx (test/fixtures/Txs.mo's ESPLORA entries)
// ---------------------------------------------------------------------------
{
    const genesis = Buffer.from("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000", "hex");
    const g = parseTx(genesis);
    check("genesis txid", g.txid === "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", g.txid);
    check("genesis is a coinbase", g.coinbase && g.parents.length === 0);
    const first = Buffer.from("0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000", "hex");
    const f = parseTx(first);
    check("block 170 txid", f.txid === "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16", f.txid);
    check("block 170 parent", eq(f.parents, ["0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9"]), String(f.parents));
    check("block 170 not a coinbase", !f.coinbase);
    // A segwit transaction (from Core's tx_valid.json): its txid is of the
    // bytes without the witness.
    const segwit = Buffer.from("0100000000010100010000000000000000000000000000000000000000000000000000000000000000000000ffffffff01e8030000000000001976a9144c9c3dfac4207d5d8cb89df5722cb3d712385e3f88ac02483045022100cfb07164b36ba64c1b1e8c7720a56ad64d96f6ef332d3d37f9cb3c96477dc44502200a464cd7a9cf94cd70f66ce4f4f0625ef650052c7afcfe29d7d7e01830ff91ed012103596d3451025c19dbbdeb932d6bf8bfb4ad499b95b6f88db8899efac102e5fc7100000000", "hex");
    const s = parseTx(segwit);
    check("segwit txid", s.txid === "b2ce556154e5ab22bec0a2f990b2b843f4f4085486c0d2cd82873685c0012004", s.txid);
    let threw = false;
    try {
        parseTx(first.subarray(0, first.length - 1));
    }
    catch {
        threw = true;
    }
    check("a truncated transaction throws", threw);
    threw = false;
    try {
        parseTx(Buffer.concat([first, Buffer.from([0])]));
    }
    catch {
        threw = true;
    }
    check("trailing bytes throw", threw);
}
// ---------------------------------------------------------------------------
// ZMTP frames, and a publisher in this process
// ---------------------------------------------------------------------------
{
    const short = frame(Buffer.from("abc"), FLAGS.MORE);
    check("short frame", eq([...short], [1, 3, 97, 98, 99]));
    const body = Buffer.alloc(300, 7);
    const long = frame(body, 0);
    check("long frame head", long[0] === FLAGS.LONG && long.readBigUInt64BE(1) === 300n && long.length === 309);
    const r = readFrame(Buffer.concat([long, short]));
    check("readFrame long", r !== null && r.body.length === 300 && r.length === 309);
    check("readFrame partial", readFrame(long.subarray(0, 100)) === null);
}
// A publisher: greets as ZMTP 3.0 NULL, sends READY (PUB), takes the
// subscriptions, then publishes `msgs` (each a multipart message) to a
// subscriber of "rawtx".
function publisher(onSubscribed) {
    return new Promise((resolve) => {
        const server = net.createServer((sock) => {
            let buf = Buffer.alloc(0);
            let greeted = false;
            const topics = [];
            sock.write(greeting());
            sock.on("data", (d) => {
                buf = Buffer.concat([buf, d]);
                if (!greeted) {
                    if (buf.length < 64)
                        return;
                    buf = buf.subarray(64);
                    greeted = true;
                    sock.write(frame(readyBody("PUB"), FLAGS.COMMAND));
                }
                for (;;) {
                    const f = readFrame(buf);
                    if (!f)
                        return;
                    buf = buf.subarray(f.length);
                    if (f.flags & FLAGS.COMMAND)
                        continue; // READY
                    if (f.body[0] === 1) {
                        topics.push(f.body.subarray(1).toString("latin1"));
                        onSubscribed(sock, topics);
                    }
                }
            });
            sock.on("error", () => { });
        });
        server.listen(0, "127.0.0.1", () => resolve(server));
    });
}
function publish(sock, parts) {
    parts.forEach((p, i) => sock.write(frame(p, i < parts.length - 1 ? FLAGS.MORE : 0)));
}
const seqLE = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
{
    const got = [];
    const statuses = [];
    let conns = 0;
    const server = await publisher((sock, topics) => {
        conns++;
        check("subscribed to rawtx", eq(topics, ["rawtx"]), String(topics));
        // A long body, split across writes by size.
        publish(sock, [Buffer.from("rawtx"), Buffer.alloc(1000, conns), seqLE(conns)]);
        publish(sock, [Buffer.from("rawtx"), Buffer.from([9, 9]), seqLE(conns + 1)]);
        if (conns === 1)
            setTimeout(() => sock.destroy(), 50); // then reconnect
    });
    const port = server.address().port;
    let resolves = 0;
    const sub = new ZmqSub(`tcp://127.0.0.1:${port}`, ["rawtx"], { message: (parts) => got.push(parts), status: (m) => statuses.push(m) }, async () => { resolves++; return `tcp://127.0.0.1:${port}`; }, 50);
    sub.start();
    for (let i = 0; i < 60 && got.length < 4; i++)
        await sleep(25);
    sub.stop();
    server.close();
    check("four messages over two connections", got.length === 4, String(got.length));
    check("multipart: topic, body, sequence", got[0]?.length === 3 && got[0][0].toString() === "rawtx" && got[0][1].length === 1000 && got[0][2].readUInt32LE(0) === 1);
    check("second message", got[1]?.[1] !== undefined && eq([...got[1][1]], [9, 9]));
    check("after reconnecting", got[2]?.[1]?.[0] === 2 && conns === 2, `conns ${conns}`);
    check("resolved before each connection", resolves === 2, String(resolves));
    check("connected twice", statuses.filter((m) => m.includes("subscribed")).length === 2, statuses.join(" | "));
}
// ---------------------------------------------------------------------------
// The stream, against a fake node and canister
// ---------------------------------------------------------------------------
// A transaction spending `parents` (output 0 of each), or a confirmed
// output if none (no inputs would read as segwit's marker), made unique by
// `salt`, and its txid. The stream takes parents from the node, not these.
function tx(parents, salt) {
    const spends = parents.length > 0 ? parents : [Buffer.alloc(32, salt).toString("hex")];
    const parts = [Buffer.from([1, 0, 0, 0]), Buffer.from([spends.length])];
    for (const p of spends)
        parts.push(Buffer.from(p, "hex").reverse(), Buffer.alloc(4), Buffer.from([0]), Buffer.from([0xff, 0xff, 0xff, 0xff]));
    const value = Buffer.alloc(8);
    value.writeUInt32LE(salt);
    parts.push(Buffer.from([1]), value, Buffer.from([0]), Buffer.alloc(4));
    const raw = Buffer.concat(parts);
    return { raw, txid: parseTx(raw).txid };
}
// A fake node (its mempool: txid → its parents there; its wtxid is the
// txid unless `wtxids` says otherwise, its fee enough unless `fees` says
// otherwise, at 100 vB) and canister (each call held until
// the test lands it).
// With `hold`, each mempool lookup waits until the test calls the
// resolver it pushes there; with `fail`, it throws.
function harness(maxInFlight, maxBatch = 100, hold = null, maxBacklog = 10_000, sendInterval = 0, now = () => Date.now(), maxBytes = 1_000_000) {
    const mempool = new Map();
    const wtxids = new Map();
    const fees = new Map();
    const calls = [];
    const logs = [];
    const node = { fail: false };
    const deps = {
        inMempool: async (txids) => {
            if (hold)
                await new Promise((r) => hold.push(r));
            if (node.fail)
                throw new Error("timed out");
            return txids.map((t) => {
                const ps = mempool.get(t);
                return ps === undefined ? null : { depends: ps, wtxid: wtxids.get(t) ?? t, fee: fees.get(t) ?? 1_000, vsize: 100 };
            });
        },
        send: (batch) => new Promise((resolve) => {
            calls.push({
                txids: batch.map((b) => b.txid),
                withNext: batch.filter((b) => b.withNext).map((b) => b.txid),
                land: (o) => resolve({ outcomes: new Map(Object.entries(o)), calls: 1 }),
            });
        }),
        now,
        log: (m) => logs.push(m),
    };
    const stream = new Stream(deps, maxInFlight, maxBatch, maxBytes, maxBacklog, undefined, sendInterval);
    return { stream, mempool, wtxids, fees, node, calls, logs };
}
const tick = () => sleep(5);
const admitted = (txids) => Object.fromEntries(txids.map((t) => [t, "admitted"]));
{
    // Nothing goes before the first pass's read; then parents and children
    // go in one call; a child of a parent the stream doesn't have is left to
    // the pass; one not in the node's mempool (a block's) is skipped, and so
    // is a coinbase and a repeat.
    const h = harness(2);
    const a = tx([], 1);
    const b = tx([a.txid], 2);
    const x = tx([], 3); // in the node's mempool, but not announced
    const c = tx([x.txid], 4);
    const blockTx = tx([], 5);
    h.mempool.set(a.txid, []).set(b.txid, [a.txid]).set(c.txid, [x.txid]);
    for (const t of [a, b, c, blockTx, a])
        h.stream.arrive(t.raw);
    await tick();
    check("waits for the first pass", h.calls.length === 0);
    h.stream.endRead(new Set([a.txid, b.txid, x.txid, c.txid]), new Set());
    h.stream.go();
    await tick();
    check("parent and child in one call", h.calls.length === 1 && eq(h.calls[0].txids, [a.txid, b.txid]), JSON.stringify(h.calls.map((c) => c.txids)));
    h.calls[0].land(admitted([a.txid, b.txid]));
    await tick();
    const s = h.stream.summary();
    check("summary counts", /arrived 5 \(1 seen, 0 coinbase, 1 not in the node's mempool, 1 left to the pass, 0 not the node's bytes, 0 over the backlog\)/.test(s) && /admitted 2/.test(s), s);
    check("in the canister after", h.stream.inCanister.has(a.txid) && h.stream.inCanister.has(b.txid));
}
{
    // A child whose parent's call is out waits for it, then goes.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 11);
    const b = tx([a.txid], 12);
    h.mempool.set(a.txid, []).set(b.txid, [a.txid]);
    h.stream.arrive(a.raw);
    await tick();
    h.stream.arrive(b.raw);
    await tick();
    check("a child waits for its parent's call", h.calls.length === 1 && eq(h.calls[0].txids, [a.txid]));
    h.calls[0].land(admitted([a.txid]));
    await tick();
    check("then goes", h.calls.length === 2 && eq(h.calls[1].txids, [b.txid]));
    h.calls[1].land(admitted([b.txid]));
    await tick();
}
{
    // A rejected parent takes its waiting child along.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 21);
    const b = tx([a.txid], 22);
    h.mempool.set(a.txid, []).set(b.txid, [a.txid]);
    h.stream.arrive(a.raw);
    await tick();
    h.stream.arrive(b.raw);
    await tick();
    h.calls[0].land({ [a.txid]: "rejected" });
    await tick();
    check("a rejected parent's child isn't sent", h.calls.length === 1);
    const s = h.stream.summary();
    check("left to the pass", /1 left to the pass/.test(s) && /rejected 1/.test(s) && /queued 0/.test(s), s);
}
{
    // With every call out, what arrives goes together in the next.
    const h = harness(1);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const ts = [31, 32, 33, 34].map((i) => tx([], i));
    for (const t of ts)
        h.mempool.set(t.txid, []);
    h.stream.arrive(ts[0].raw);
    await tick();
    for (const t of ts.slice(1))
        h.stream.arrive(t.raw);
    await tick();
    check("one call out at most", h.calls.length === 1);
    h.calls[0].land(admitted([ts[0].txid]));
    await tick();
    check("the rest in one call", h.calls.length === 2 && eq(h.calls[1].txids, ts.slice(1).map((t) => t.txid)));
    // A call that fails (no outcomes): left to the pass, and asked about
    // again if announced again.
    h.calls[1].land({});
    await tick();
    const s = h.stream.summary();
    check("unsent counted", /unsent 3/.test(s), s);
    h.stream.arrive(ts[1].raw);
    await tick();
    check("an unsent one can come again", h.calls.length === 3 && eq(h.calls[2].txids, [ts[1].txid]));
}
{
    // The batch limit, and a parent announced after its child (a poll's
    // order) goes first.
    const h = harness(4, 2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 41);
    const b = tx([a.txid], 42);
    const c = tx([], 43);
    h.mempool.set(a.txid, []).set(b.txid, [a.txid]).set(c.txid, []);
    // In one turn: one check for all three, sorted parents first (a and c,
    // then b). Two fill the call; b then waits for a's.
    h.stream.arrive(b.raw);
    h.stream.arrive(a.raw);
    h.stream.arrive(c.raw);
    await tick();
    check("parents first, batches of 2", eq(h.calls.map((c) => c.txids), [[a.txid, c.txid]]), JSON.stringify(h.calls.map((c) => c.txids)));
    h.calls[0].land(admitted([a.txid, c.txid]));
    await tick();
    check("the child after", h.calls.length === 2 && eq(h.calls[1].txids, [b.txid]));
}
{
    // The pass's own calls: a stream child of a transaction the pass is
    // sending waits for it; the pass leaves what the stream has.
    const h = harness(2);
    const p = tx([], 51);
    const c = tx([p.txid], 52);
    const q = tx([], 53);
    h.mempool.set(p.txid, []).set(c.txid, [p.txid]).set(q.txid, []);
    h.stream.arrive(q.raw);
    await tick();
    h.stream.beginRead();
    h.stream.endRead(new Set([p.txid, q.txid]), new Set());
    check("the pass leaves what the stream has queued", h.stream.busy().has(q.txid) && !h.stream.busy().has(p.txid));
    h.stream.track([p.txid]);
    h.stream.go();
    await tick();
    h.stream.arrive(c.raw);
    await tick();
    check("the stream sends its own", h.calls.length === 1 && eq(h.calls[0].txids, [q.txid]));
    h.stream.settle(new Map([[p.txid, "admitted"]]));
    await tick();
    check("a child of the pass's goes once the pass's call is back", h.calls.length === 2 && eq(h.calls[1].txids, [c.txid]));
    // Admitted during a read: in the canister after it, though the read
    // didn't have it.
    h.stream.beginRead();
    h.calls[0].land(admitted([q.txid]));
    await tick();
    h.stream.endRead(new Set([p.txid, q.txid, c.txid]), new Set([p.txid]));
    check("admitted during the read counts", h.stream.inCanister.has(q.txid) && h.stream.inCanister.has(p.txid));
}
{
    // While the node is asked about an arrival, the pass may take it: the
    // stream drops one the pass claimed or the canister has by the answer.
    // A pass's read meanwhile (one it didn't see in the node yet) doesn't
    // forget it: announced again, it's a repeat.
    const held = [];
    const h = harness(2, 100, held);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const [a, b, c] = [61, 62, 63].map((n) => tx([], n));
    h.mempool.set(a.txid, []).set(b.txid, []).set(c.txid, []);
    for (const t of [a, b, c])
        h.stream.arrive(t.raw);
    await tick();
    check("asked about: not busy", held.length === 1 && h.stream.busy().size === 0);
    h.stream.beginRead();
    h.stream.endRead(new Set([a.txid, c.txid]), new Set([a.txid]));
    h.stream.track([c.txid]);
    h.stream.arrive(b.raw);
    // The pass's call for c comes back before the answer: rejected.
    h.stream.settle(new Map([[c.txid, "rejected"]]));
    held[0]();
    await tick();
    check("the pass's (rejected since) and the canister's dropped at the answer", h.calls.length === 1 && eq(h.calls[0].txids, [b.txid]), JSON.stringify(h.calls.map((x) => x.txids)));
    check("a repeat during the ask", h.stream.stats.duplicate === 3 && h.stream.stats.arrived === 4, h.stream.summary());
}
{
    // The pass's share: what the stream has, and its descendants, are left;
    // a waiting one is left, not its children (as before the stream).
    const node = ["p", "c", "g", "x", "s", "y", "k"];
    const deps = { c: ["p"], g: ["c"], y: ["s"] };
    const todo = passTodo(node, (t) => deps[t] ?? [], new Set(["k"]), new Set(["p"]), (t) => t === "s");
    check("passTodo", eq(todo, ["x", "y"]), JSON.stringify(todo));
}
{
    // Stopped: no new call; the drain waits for the calls out, or gives up.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 71);
    const b = tx([], 72);
    h.mempool.set(a.txid, []).set(b.txid, []);
    h.stream.arrive(a.raw);
    await tick();
    h.stream.stop();
    h.stream.arrive(b.raw);
    await tick();
    check("stopped: no new call", h.calls.length === 1);
    let drained = null;
    void h.stream.drain(1000).then((d) => { drained = d; });
    await tick();
    check("the drain waits", drained === null);
    h.calls[0].land(admitted([a.txid]));
    await tick();
    check("the drain ends when the call is back", drained === true);
    const h2 = harness(1);
    h2.stream.endRead(new Set(), new Set());
    h2.stream.go();
    h2.mempool.set(a.txid, []);
    h2.stream.arrive(a.raw);
    await tick();
    h2.stream.stop();
    check("the drain gives up", (await h2.stream.drain(30)) === false);
}
{
    // A frame over the limit is an error: the subscriber connects again.
    const got = [];
    const statuses = [];
    let conns = 0;
    const server = await publisher((sock) => {
        conns++;
        if (conns === 1)
            publish(sock, [Buffer.from("rawtx"), Buffer.alloc(1000, 1), seqLE(1)]);
        else
            publish(sock, [Buffer.from("rawtx"), Buffer.alloc(100, 2), seqLE(2)]);
    });
    const port = server.address().port;
    const sub = new ZmqSub(`tcp://127.0.0.1:${port}`, ["rawtx"], { message: (p) => got.push(p), status: (m) => statuses.push(m) }, null, 50, 500);
    sub.start();
    for (let i = 0; i < 60 && got.length < 1; i++)
        await sleep(25);
    sub.stop();
    server.close();
    check("an oversized frame disconnects", statuses.some((m) => m.includes("a frame of 1000 bytes, over 500")), statuses.join(" | "));
    check("and the next connection goes on", got.length === 1 && got[0][1].length === 100 && conns === 2, `got ${got.length}, conns ${conns}`);
}
{
    // The node holds the txid with other bytes (another witness): the
    // stream doesn't send these, and leaves it to the pass.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 81);
    h.mempool.set(a.txid, []);
    h.wtxids.set(a.txid, "00".repeat(32));
    h.stream.arrive(a.raw);
    await tick();
    check("other bytes: not sent, the pass's", h.calls.length === 0 && !h.stream.busy().has(a.txid) && h.stream.stats.otherBytes === 1);
}
{
    // A lookup that fails (or times out) leaves its transactions to the pass.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    h.node.fail = true;
    const a = tx([], 82);
    h.mempool.set(a.txid, []);
    h.stream.arrive(a.raw);
    await tick();
    check("a failed lookup: the pass's", h.calls.length === 0 && !h.stream.busy().has(a.txid) && h.logs.some((m) => m.includes("left to the pass")));
}
{
    // The backlog's budget: what arrives over it is the pass's; sent, it's
    // room again.
    const held = [];
    const h = harness(2, 100, held, 2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const [a, b, c, d] = [91, 92, 93, 94].map((n) => tx([], n));
    for (const t of [a, b, c, d])
        h.mempool.set(t.txid, []);
    h.stream.arrive(a.raw);
    h.stream.arrive(b.raw);
    h.stream.arrive(c.raw);
    await tick();
    check("no room left", h.stream.room() === 0);
    held[0]();
    await tick();
    check("sent: room again", h.stream.room() === 2);
    check("over the budget: the pass's", h.stream.stats.overflow === 1 && h.calls.length === 1 && eq(h.calls[0].txids, [a.txid, b.txid]), JSON.stringify(h.calls.map((x) => x.txids)));
    h.stream.arrive(d.raw);
    await tick();
    held[1]();
    await tick();
    check("sent, it's room again", h.stream.stats.overflow === 1 && h.calls.length === 2 && eq(h.calls[1].txids, [d.txid]), `overflow ${h.stream.stats.overflow}`);
}
{
    // A split batch: the second half's descendants of a parent the first
    // half didn't get in aren't sent; the rest are.
    const p = tx([], 101);
    const q = tx([], 102);
    const c = tx([p.txid], 103);
    const g = tx([c.txid], 104);
    const d = tx([q.txid], 105);
    const x = tx([], 106);
    const rest = secondHalf([p, q], [c, g, d, x], new Map([[p.txid, "rejected"], [q.txid, "known"]]));
    check("secondHalf", eq(rest.map((t) => t.txid), [d.txid, x.txid]), JSON.stringify(rest.map((t) => t.txid)));
}
{
    // One the node's mempool doesn't hold isn't remembered: announced again,
    // it's asked about again. Stopped, the stream takes no arrival.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const a = tx([], 111);
    h.stream.arrive(a.raw);
    await tick();
    h.stream.arrive(a.raw);
    await tick();
    check("not in the mempool: not remembered", h.stream.stats.notInMempool === 2 && h.stream.stats.duplicate === 0, `not in ${h.stream.stats.notInMempool}, seen ${h.stream.stats.duplicate}`);
    h.stream.stop();
    h.stream.arrive(tx([], 112).raw);
    await tick();
    check("stopped: no arrival", h.stream.stats.arrived === 2, `arrived ${h.stream.stats.arrived}`);
}
{
    // Stopped while the address resolves: no connection.
    let conns = 0;
    const server = await publisher(() => { conns++; });
    const port = server.address().port;
    const sub = new ZmqSub("tcp://127.0.0.1:1", ["rawtx"], { message: () => { }, status: () => { } }, async () => { await sleep(50); return `tcp://127.0.0.1:${port}`; }, 50);
    sub.start();
    sub.stop();
    await sleep(150);
    server.close();
    check("stopped while resolving: no connection", conns === 0, `conns ${conns}`);
}
{
    // A dropped parent (its own parent nowhere) takes its child along in the
    // same scan: both are the pass's at once.
    const h = harness(2);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const x = tx([], 121); // neither in the canister nor the stream's
    const p = tx([x.txid], 122);
    const c = tx([p.txid], 123);
    h.mempool.set(p.txid, [x.txid]).set(c.txid, [p.txid]);
    h.stream.arrive(p.raw);
    h.stream.arrive(c.raw);
    await tick();
    check("a dropped parent's child: dropped in the same scan", h.stream.stats.orphaned === 2 && !h.stream.busy().has(c.txid) && h.calls.length === 0, `orphaned ${h.stream.stats.orphaned}`);
    h.stream.stop();
    check("stopped: no room", h.stream.room() === 0);
}
{
    // At a pass's read, what waits in the queue and has left the node's
    // mempool since it arrived (a block confirmed it) is dropped, and its
    // child is the pass's. What arrived after the read began stays, though
    // the read didn't see it.
    const h = harness(1);
    const a = tx([], 131); // confirmed while queued
    const b = tx([], 132);
    const c = tx([a.txid], 133); // a's child
    const d = tx([], 134); // arrives after the read began
    h.mempool.set(a.txid, []).set(b.txid, []).set(c.txid, [a.txid]).set(d.txid, []);
    for (const t of [a, b, c])
        h.stream.arrive(t.raw);
    await tick();
    check("queued before the first pass", h.stream.queued === 3 && h.calls.length === 0, `queued ${h.stream.queued}`);
    await sleep(2);
    h.stream.beginRead();
    h.stream.arrive(d.raw);
    await tick();
    h.stream.endRead(new Set([b.txid, c.txid]), new Set());
    check("the gone one is dropped at the read", h.stream.stats.gone === 1 && !h.stream.busy().has(a.txid), `gone ${h.stream.stats.gone}`);
    h.stream.go();
    await tick();
    check("then the rest go, without it or its child", h.calls.length === 1 && eq(h.calls[0].txids, [b.txid, d.txid]), JSON.stringify(h.calls.map((x) => x.txids)));
    check("its child is the pass's", h.stream.stats.orphaned === 1 && !h.stream.busy().has(c.txid), `orphaned ${h.stream.stats.orphaned}`);
    h.calls[0].land(admitted([b.txid, d.txid]));
    await tick();
    check("the summary counts it", /, 1 dropped as gone from the node's mempool;/.test(h.stream.summary()));
}
{
    // With a send interval: the first send goes at once; what arrives within
    // the interval waits and goes together, in one call, once it's up; a call
    // returning early doesn't send before then; stop() cancels the timer.
    const h = harness(2, 100, null, 10_000, 150);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const ts = [81, 82, 83, 84, 85].map((i) => tx([], i));
    for (const t of ts)
        h.mempool.set(t.txid, []);
    h.stream.arrive(ts[0].raw);
    await tick();
    check("interval: the first goes at once", h.calls.length === 1 && eq(h.calls[0].txids, [ts[0].txid]), JSON.stringify(h.calls.map((x) => x.txids)));
    h.stream.arrive(ts[1].raw);
    h.stream.arrive(ts[2].raw);
    await tick();
    h.calls[0].land(admitted([ts[0].txid]));
    await tick();
    check("interval: the next wait, a call back or not", h.calls.length === 1 && h.stream.queued === 2, `calls ${h.calls.length}, queued ${h.stream.queued}`);
    await sleep(200);
    check("interval: then go together", h.calls.length === 2 && eq(h.calls[1].txids, [ts[1].txid, ts[2].txid]), JSON.stringify(h.calls.map((x) => x.txids)));
    h.stream.arrive(ts[3].raw);
    await tick();
    h.stream.stop();
    await sleep(200);
    check("interval: none after stop", h.calls.length === 2, `calls ${h.calls.length}`);
    // At 0, as before: each goes as soon as there's room.
    const h0 = harness(2);
    h0.stream.endRead(new Set(), new Set());
    h0.stream.go();
    h0.mempool.set(ts[4].txid, []).set(ts[3].txid, []);
    h0.stream.arrive(ts[4].raw);
    await tick();
    h0.stream.arrive(ts[3].raw);
    await tick();
    check("interval 0: two calls at once", h0.calls.length === 2, `calls ${h0.calls.length}`);
    // A wall clock stepped back an hour after a send doesn't hold the next.
    let clock = Date.now();
    const hc = harness(2, 100, null, 10_000, 150, () => clock);
    hc.stream.endRead(new Set(), new Set());
    hc.stream.go();
    const cs = [86, 87].map((i) => tx([], i));
    for (const t of cs)
        hc.mempool.set(t.txid, []);
    hc.stream.arrive(cs[0].raw);
    check("interval: the first sent before the clock steps back", await until(() => hc.calls.length === 1), `calls ${hc.calls.length}`);
    clock -= 3_600_000;
    hc.stream.arrive(cs[1].raw);
    await until(() => hc.calls.length === 2);
    check("interval: a clock stepped back doesn't hold the queue", hc.calls.length === 2 && eq(hc.calls[1].txids, [cs[1].txid]), JSON.stringify(hc.calls.map((x) => x.txids)));
    hc.stream.stop();
}
{
    // A full batch doesn't wait for the interval (far longer than this test):
    // with a call out it goes as that call comes back, and with none out as
    // it fills. What's less than a full batch waits.
    const h = harness(1, 3, null, 10_000, 60_000);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const ts = Array.from({ length: 9 }, (_, i) => tx([], 101 + i));
    const ids = ts.map((t) => t.txid);
    for (const t of ts)
        h.mempool.set(t.txid, []);
    const sent = () => JSON.stringify(h.calls.map((x) => x.txids));
    h.stream.arrive(ts[0].raw);
    await tick();
    check("full batch: the first goes at once", h.calls.length === 1 && eq(h.calls[0].txids, [ids[0]]), sent());
    for (const t of ts.slice(1, 6))
        h.stream.arrive(t.raw);
    await tick();
    check("full batch: waits for the call out", h.calls.length === 1 && h.stream.queued === 5, `calls ${h.calls.length}, queued ${h.stream.queued}`);
    h.calls[0].land(admitted([ids[0]]));
    await tick();
    check("full batch: goes as the call comes back", h.calls.length === 2 && eq(h.calls[1].txids, ids.slice(1, 4)), sent());
    h.calls[1].land(admitted(ids.slice(1, 4)));
    await tick();
    check("full batch: the rest, not full, waits", h.calls.length === 2 && h.stream.queued === 2, `calls ${h.calls.length}, queued ${h.stream.queued}`);
    h.stream.arrive(ts[6].raw);
    await tick();
    check("full batch: goes as it fills", h.calls.length === 3 && eq(h.calls[2].txids, ids.slice(4, 7)), sent());
    h.calls[2].land(admitted(ids.slice(4, 7)));
    h.stream.arrive(ts[7].raw);
    await tick();
    check("full batch: the next one waits again", h.calls.length === 3 && h.stream.queued === 1, `calls ${h.calls.length}, queued ${h.stream.queued}`);
    h.stream.stop();
}
{
    // Full by bytes: what's queued reaches maxBytes with fewer than maxBatch
    // transactions. One byte less waits.
    const ts = Array.from({ length: 3 }, (_, i) => tx([], 141 + i));
    const ids = ts.map((t) => t.txid);
    const two = ts[1].raw.length + ts[2].raw.length;
    for (const [name, maxBytes, goes] of [["at maxBytes", two, true], ["a byte under", two + 1, false]]) {
        const h = harness(1, 100, null, 10_000, 60_000, undefined, maxBytes);
        h.stream.endRead(new Set(), new Set());
        h.stream.go();
        for (const t of ts)
            h.mempool.set(t.txid, []);
        const sent = () => JSON.stringify(h.calls.map((x) => x.txids));
        h.stream.arrive(ts[0].raw);
        await tick();
        h.calls[0].land(admitted([ids[0]]));
        await tick();
        h.stream.arrive(ts[1].raw);
        await tick();
        check(`full by bytes, ${name}: one waits`, h.calls.length === 1 && h.stream.queued === 1, `${sent()}, queued ${h.stream.queued}`);
        h.stream.arrive(ts[2].raw);
        await tick();
        check(`full by bytes, ${name}: two ${goes ? "go" : "wait"}`, goes ? h.calls.length === 2 && eq(h.calls[1].txids, ids.slice(1, 3)) : h.calls.length === 1 && h.stream.queued === 2, `${sent()}, queued ${h.stream.queued}`);
        h.stream.stop();
    }
}
{
    // After an early call the interval counts from it: what's left goes once
    // that's up, with the early call still out if there's room for another;
    // before that a second full batch doesn't go beside the first.
    const h = harness(2, 2, null, 10_000, 150);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const ts = Array.from({ length: 6 }, (_, i) => tx([], 121 + i));
    const ids = ts.map((t) => t.txid);
    for (const t of ts)
        h.mempool.set(t.txid, []);
    const sent = () => JSON.stringify(h.calls.map((x) => x.txids));
    h.stream.arrive(ts[0].raw);
    await until(() => h.calls.length === 1);
    h.calls[0].land(admitted([ids[0]]));
    await sleep(0);
    const t0 = performance.now();
    for (const t of ts.slice(1, 4))
        h.stream.arrive(t.raw);
    await until(() => h.calls.length === 2);
    for (const t of ts.slice(4, 6))
        h.stream.arrive(t.raw);
    await until(() => h.stream.queued === 3);
    check("full batch, two in flight: one goes", h.calls.length === 2 && eq(h.calls[1].txids, ids.slice(1, 3)) && h.stream.queued === 3, `${sent()}, queued ${h.stream.queued}`);
    await until(() => h.calls.length === 3);
    const after = performance.now() - t0;
    check("full batch, two in flight: the second at the interval", h.calls.length === 3 && eq(h.calls[2].txids, ids.slice(3, 5)) && after >= 145, `${sent()}, after ${after.toFixed(0)} ms`);
    h.stream.stop();
}
{
    // A parent below the min relay fee: its child right after it in the same
    // call, also where others are queued between them, and no full batch comes
    // between the two.
    const h = harness(1, 3);
    h.stream.endRead(new Set(), new Set());
    const [a, b, x] = [tx([], 141), tx([], 142), tx([], 143)];
    const p = tx([], 144);
    const c = tx([p.txid], 145);
    const other = tx([p.txid], 146); // it can't pay for both
    for (const t of [a, b, x, p])
        h.mempool.set(t.txid, []);
    h.mempool.set(other.txid, [p.txid]).set(c.txid, [p.txid]);
    h.fees.set(p.txid, 0).set(other.txid, 12);
    for (const t of [a, b, p, other, x, c])
        h.stream.arrive(t.raw);
    await tick();
    h.stream.go();
    await tick();
    check("a pair: not cut by a full batch", h.calls.length === 1 && eq(h.calls[0].txids, [a.txid, b.txid, x.txid]) && h.calls[0].withNext.length === 0, JSON.stringify(h.calls.map((k) => k.txids)));
    h.calls[0].land(admitted([a.txid, b.txid, x.txid]));
    await tick();
    check("a pair: the child right after its parent", h.calls.length === 2 && eq(h.calls[1].txids, [p.txid, c.txid, other.txid]) && eq(h.calls[1].withNext, [p.txid]), JSON.stringify(h.calls[1]?.txids));
    h.calls[1].land(admitted([p.txid, c.txid, other.txid]));
    await tick();
    check("a pair: nothing left", h.stream.queued === 0 && h.stream.busy().size === 0);
}
{
    // The child queued before its parent (a poll's two lookups): both in one
    // call, and the child once.
    const h = harness(1, 100, null, 2);
    h.stream.endRead(new Set(), new Set());
    const p = tx([], 147);
    const c = tx([p.txid], 148);
    h.mempool.set(p.txid, []).set(c.txid, [p.txid]);
    h.fees.set(p.txid, 0);
    h.stream.arrive(c.raw);
    await tick();
    h.stream.arrive(p.raw);
    await tick();
    h.stream.go();
    await tick();
    check("a pair, the child first: the parent before it", h.calls.length === 1 && eq(h.calls[0].txids, [p.txid, c.txid]) && h.stream.queued === 0, `${JSON.stringify(h.calls.map((k) => k.txids))}, queued ${h.stream.queued}`);
    h.calls[0].land(admitted([p.txid, c.txid]));
    await tick();
    check("a pair, the child first: sent once", h.calls.length === 1 && h.stream.room() === 2, `${h.calls.length} calls, room ${h.stream.room()}`);
}
{
    // One whose child hasn't arrived, or can't go yet, is the pass's, and its
    // child too. A later child of one in the canister goes as any other.
    const h = harness(1);
    h.stream.endRead(new Set(), new Set());
    h.stream.go();
    const p = tx([], 151);
    const c = tx([p.txid], 152);
    h.mempool.set(p.txid, []).set(c.txid, [p.txid]);
    h.fees.set(p.txid, 0);
    h.stream.arrive(p.raw);
    await tick();
    h.stream.arrive(c.raw);
    await tick();
    check("a pair, the child late: both left to the pass", h.calls.length === 0 && h.stream.queued === 0 && h.stream.busy().size === 0 && h.stream.stats.orphaned === 2, String(h.stream.stats.orphaned));
    const todo = passTodo([p.txid, c.txid], (t) => h.mempool.get(t) ?? [], h.stream.inCanister, h.stream.busy(), () => false);
    check("a pair, the child late: the pass sends both", eq(todo, [p.txid, c.txid]));
    h.stream.track(todo);
    h.stream.settle(new Map(todo.map((t) => [t, "admitted"])));
    const d = tx([p.txid], 153);
    h.mempool.set(d.txid, [p.txid]);
    h.stream.arrive(d.raw);
    await tick();
    check("a pair in the canister: its later child alone", h.calls.length === 1 && eq(h.calls[0].txids, [d.txid]));
}
{
    // The pass: a parent below the fee waits with the child that pays for it,
    // and so do its other descendants; the rest goes.
    const depends = { p: [], c: ["p", "x"], d: ["p"], e: ["d"], q: ["e"], f: ["q"], x: [], y: [], r: [], g: ["r"] };
    const order = ["x", "p", "c", "d", "e", "q", "f", "y", "r", "g"];
    const payer = new Map([["p", "c"], ["q", "f"], ["r", "g"]]);
    const todo = (busy, waits = [], inCanister = []) => passTodo(order, (t) => depends[t], new Set(inCanister), new Set(busy), (t) => waits.includes(t), payer).join("");
    check("passTodo: pairs whole", todo([]) === "xpcdeqfyrg", todo([]));
    check("passTodo: the child the stream's", todo(["c"]) === "xyrg", todo(["c"]));
    check("passTodo: the child's other parent the stream's", todo(["x"]) === "yrg", todo(["x"]));
    check("passTodo: both wait", todo([], ["r", "g"]) === "xpcdeqfy", todo([], ["r", "g"]));
    check("passTodo: the pair in the canister", todo([], [], ["x", "p", "c"]) === "deqfyrg", todo([], [], ["x", "p", "c"]));
}
{
    // A split batch's second half: no parent without the child that pays for
    // it.
    const x = tx([], 161);
    const p = { ...tx([], 162), withNext: true };
    const c = tx([p.txid, x.txid], 163);
    const y = tx([], 164);
    check("secondHalf: a pair whose child spends a rejected one", eq(secondHalf([x], [p, c, y], new Map([[x.txid, "rejected"]])).map((t) => t.txid), [y.txid]));
    check("secondHalf: a pair", eq(secondHalf([x], [p, c, y], new Map([[x.txid, "admitted"]])).map((t) => t.txid), [p.txid, c.txid, y.txid]));
}
console.log(`${passed} checks passed${failures ? `, ${failures} failed` : ""}`);
process.exit(failures ? 1 : 0);
