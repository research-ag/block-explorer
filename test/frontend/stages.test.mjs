// The "Near the tip" bars' stages (frontend/stages.js): what share of a
// block's txids, wtxids and raw transactions the canister has, and of the
// block the set has applied, from what the uploads report; the poll's pace; the order of the typed query's
// replies.
//
//   node test/frontend/stages.test.mjs

import assert from "node:assert/strict";
import {
  AHEAD,
  BUSY_GRACE_MS,
  MAX_BLOCK_TXS,
  NO_ORDER,
  POLL_BUSY_MS,
  POLL_IDLE_MS,
  STALE_RETRIES,
  askFresh,
  blockStages,
  isOlder,
  pollDelay,
} from "../../frontend/stages.js";

let passed = 0;
async function test(name, f) {
  await f();
  passed += 1;
  console.log("ok  " + name);
}

// The raw upload has stored 100; the txids are in up to 102. Blocks 101 to
// 104 are shown, with hashes "h101" and so on.
function ctx(over = {}) {
  return {
    newest: 100n,
    txidHeight: 102n,
    txidTip: { height: 103n, offset: 0n },
    wtxids: { kind: "waiting", reason: "txids" },
    raw: null,
    undoing: false,
    heightOf: new Map([101n, 102n, 103n, 104n].map((h) => [`h${h}`, h])),
    ...over,
  };
}
const block = (height, txCount = 4000n) => ({ height, txCount });
const fs = (st) => [st.txids.f, st.wtxids.f, st.raw.f];

await test("a stored block is complete", () => {
  assert.deepEqual(fs(blockStages(block(100n), ctx())), [1, 1, 1]);
  assert.deepEqual(fs(blockStages(block(90n), ctx())), [1, 1, 1]);
});

await test("a header alone: empty", () => {
  assert.deepEqual(fs(blockStages(block(104n, null), ctx())), [0, 0, 0]);
});

await test("txids partly in: a lower bound from the weight limit", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 10_000n } }));
  assert.equal(st.txids.low, true);
  assert.equal(st.txids.offset, 10_000n);
  assert.equal(st.txids.f, 10_000 / Number(MAX_BLOCK_TXS));
  assert.deepEqual([st.wtxids.f, st.raw.f], [0, 0]);
});

await test("txids partly in: a tighter bound from the tree's depth", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 8_000n, depth: 13 } }));
  assert.equal(st.txids.f, 8_000 / 8_192);
  // The weight limit stays the bound when 2^d is above it.
  const deep = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 10_000n, depth: 15 } }));
  assert.equal(deep.txids.f, 10_000 / Number(MAX_BLOCK_TXS));
});

await test("a bound that reaches 1 is still a bound: no wtxids yet", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 17_000n }, wtxids: { kind: "waiting", reason: "ahead" } }));
  assert.equal(st.txids.f, 1);
  assert.equal(st.txids.low, true);
  assert.equal(st.wtxids.f, 0);
});

await test("wtxids under way: exact, from the transaction count", () => {
  const c = ctx({ wtxids: { kind: "wtxids", hashHex: "h102", offset: 1000n } });
  assert.deepEqual(fs(blockStages(block(101n), c)), [1, 1, 0]);
  const st = blockStages(block(102n), c);
  assert.deepEqual(fs(st), [1, 0.25, 0]);
  assert.equal(st.wtxids.offset, 1000n);
  assert.deepEqual(fs(blockStages(block(103n, null), c)), [0, 0, 0]);
});

await test("wtxids at a block below those shown: none of them done", () => {
  const c = ctx({ wtxids: { kind: "wtxids", hashHex: "h90", offset: 0n } });
  assert.equal(blockStages(block(101n), c).wtxids.f, 0);
});

await test("the wtxid upload waiting for txids: the blocks with txids are done", () => {
  const c = ctx();
  assert.equal(blockStages(block(101n), c).wtxids.f, 1);
  assert.equal(blockStages(block(102n), c).wtxids.f, 1);
  assert.equal(blockStages(block(103n, null), c).wtxids.f, 0);
});

await test("the wtxid upload AHEAD blocks ahead: done up to there, not while undoing", () => {
  const c = ctx({ txidHeight: 110n, wtxids: { kind: "waiting", reason: "ahead" } });
  assert.equal(blockStages(block(100n + AHEAD), c).wtxids.f, 1);
  assert.equal(blockStages(block(101n + AHEAD), c).wtxids.f, 0);
  assert.equal(blockStages(block(101n), { ...c, undoing: true }).wtxids.f, 0);
});

await test("the raw upload under way: exact", () => {
  const c = ctx({ raw: { height: 101n, pos: 1000n, txCount: 4000n }, wtxids: { kind: "wtxids", hashHex: "h102", offset: 0n } });
  const st = blockStages(block(101n), c);
  assert.deepEqual(fs(st), [1, 1, 0.25]);
  assert.equal(st.raw.pos, 1000n);
  assert.equal(blockStages(block(102n), c).raw.f, 0);
});

await test("with the set: stored ahead of applying, the block being applied", () => {
  // Applied up to 100; 101 and 102 stored whole, 101 being applied; 103
  // being stored.
  const c = ctx({
    hasSet: true,
    stored: 102n,
    applying: { height: 101n, applied: 1000n, txCount: 4000n },
    raw: { height: 103n, pos: 10n, txCount: 4000n },
    txidHeight: 104n,
  });
  const fs4 = (st) => [...fs(st), st.applied.f];
  assert.deepEqual(fs4(blockStages(block(100n), c)), [1, 1, 1, 1]);
  const s101 = blockStages(block(101n), c);
  assert.deepEqual(fs4(s101), [1, 1, 1, 0.25]);
  assert.equal(s101.applied.applied, 1000n);
  assert.deepEqual(fs4(blockStages(block(102n), c)), [1, 1, 1, 0]);
  assert.deepEqual(fs4(blockStages(block(103n), c)), [1, 1, 10 / 4000, 0]);
  // While a block is undone, the engine's counter may be the displaced
  // block's: no progress shown at its height.
  assert.equal(blockStages(block(101n), { ...c, undoing: true }).applied.f, 0);
  // Without the set: no applied stage.
  assert.equal(blockStages(block(100n), ctx()).applied, null);
  // `stored` left out: the newest applied block is the newest stored.
  assert.deepEqual(fs4(blockStages(block(100n), ctx({ hasSet: true }))), [1, 1, 1, 1]);
  assert.deepEqual(fs4(blockStages(block(101n), ctx({ hasSet: true }))), [1, 1, 0, 0]);
});

await test("the wtxid upload loading or halted: nothing past the stored blocks", () => {
  assert.equal(blockStages(block(101n), ctx({ wtxids: { kind: "halted" } })).wtxids.f, 0);
  assert.equal(blockStages(block(101n), ctx({ newest: null })).raw.f, 0);
});

await test("the poll's pace: fast while a block moves, 2 s between blocks and once it stalls", () => {
  assert.equal(pollDelay(true, 0), POLL_BUSY_MS);
  assert.equal(pollDelay(true, BUSY_GRACE_MS - 1), POLL_BUSY_MS);
  assert.equal(pollDelay(true, BUSY_GRACE_MS), POLL_IDLE_MS);
  assert.equal(pollDelay(false, 0), POLL_IDLE_MS);
  assert.equal(POLL_IDLE_MS, 2000);
  assert.ok(POLL_BUSY_MS < POLL_IDLE_MS);
});

await test("replies in order: the state's time first, then when they were sent", () => {
  assert.ok(isOlder({ time: 5n, seq: 9 }, { time: 6n, seq: 1 }));
  assert.ok(!isOlder({ time: 6n, seq: 1 }, { time: 5n, seq: 9 }));
  assert.ok(isOlder({ time: 6n, seq: 1 }, { time: 6n, seq: 2 }));
  assert.ok(!isOlder({ time: 6n, seq: 2 }, { time: 6n, seq: 2 }));
  // A canister without state times: the send order alone.
  assert.ok(isOlder({ time: 0n, seq: 1 }, { time: 0n, seq: 2 }));
  assert.ok(isOlder(NO_ORDER, { time: 0n, seq: 1 }));
  // One upgraded to give them, or rolled back to before them: the send
  // order between a reply with a state time and one without.
  assert.ok(isOlder({ time: 0n, seq: 1 }, { time: 6n, seq: 2 }));
  assert.ok(isOlder({ time: 6n, seq: 1 }, { time: 0n, seq: 2 }));
  assert.ok(!isOlder({ time: 0n, seq: 2 }, { time: 6n, seq: 1 }));
  assert.ok(isOlder(NO_ORDER, { time: 6n, seq: 1 }));
  // Sent before a switch of the mempool's backend: older than any reply
  // after it, whatever its state's time; NO_ORDER is generation 0.
  assert.ok(isOlder({ time: 9n, seq: 9, gen: 0 }, { time: 6n, seq: 1, gen: 1 }));
  assert.ok(!isOlder({ time: 6n, seq: 1, gen: 1 }, { time: 9n, seq: 9 }));
  assert.ok(isOlder({ time: 6n, seq: 1, gen: 1 }, { time: 6n, seq: 2, gen: 1 }));
  // A reply Gate failed (no state of its own, time 0n): the next answer
  // replaces it whatever its state's time, and one sent before it doesn't.
  assert.ok(isOlder({ time: 0n, seq: 2, gen: 1 }, { time: 5n, seq: 3, gen: 1 }));
  assert.ok(isOlder({ time: 9n, seq: 1, gen: 1 }, { time: 0n, seq: 2, gen: 1 }));
});

// A fake query: answers with the state times in `times`, one per call.
function replies(times) {
  let calls = 0;
  const send = async () => ({ t: times[Math.min(calls++, times.length - 1)] });
  return { send, calls: () => calls };
}

await test("a reply from an older state is asked again, a newer or equal one is kept", async () => {
  const q = replies([7n, 9n]);
  assert.deepEqual(await askFresh(q.send, (r) => r.t, () => 8n), { r: { t: 9n }, time: 9n });
  assert.equal(q.calls(), 2);
  const eq = replies([8n]);
  assert.equal((await askFresh(eq.send, (r) => r.t, () => 8n)).time, 8n);
  assert.equal(eq.calls(), 1);
});

await test("a replica that stays behind: STALE_RETRIES more, then its reply", async () => {
  const q = replies([7n]);
  assert.equal((await askFresh(q.send, (r) => r.t, () => 8n)).time, 7n);
  assert.equal(q.calls(), 1 + STALE_RETRIES);
});

await test("a canister without state times: one call, also after replies with them", async () => {
  const q = replies([0n]);
  assert.equal((await askFresh(q.send, (r) => r.t, () => 0n)).time, 0n);
  assert.equal(q.calls(), 1);
  const back = replies([0n]);
  assert.equal((await askFresh(back.send, (r) => r.t, () => 8n)).time, 0n);
  assert.equal(back.calls(), 1);
});

await test("a reply whose other canister's parts are stale is asked again too", async () => {
  // Gate's time per call, block_explorer's fresh each time.
  const gate = [5n, 7n];
  let calls = 0;
  const send = async () => ({ t: 9n, g: gate[Math.min(calls++, gate.length - 1)] });
  const r = await askFresh(send, (r) => r.t, () => 8n, (r) => r.g >= 6n);
  assert.deepEqual(r, { r: { t: 9n, g: 7n }, time: 9n });
  assert.equal(calls, 2);
  // Never fresh: STALE_RETRIES more, then the last.
  calls = 0;
  const stuck = await askFresh(async () => ({ t: 9n, g: (calls++, 5n) }), (r) => r.t, () => 8n, () => false);
  assert.equal(stuck.time, 9n);
  assert.equal(calls, 1 + STALE_RETRIES);
});

console.log(`${passed} tests passed`);
