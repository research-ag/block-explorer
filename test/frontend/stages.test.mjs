// The "Near the tip" bars' stages (frontend/stages.js): what share of a
// block's txids, wtxids and raw transactions the canister has, from what
// the uploads report.
//
//   node test/frontend/stages.test.mjs

import assert from "node:assert/strict";
import { AHEAD, BUSY_GRACE_MS, MAX_BLOCK_TXS, POLL_BUSY_MS, POLL_IDLE_MS, blockStages, pollDelay } from "../../frontend/stages.js";

let passed = 0;
function test(name, f) {
  f();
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

test("a stored block is complete", () => {
  assert.deepEqual(fs(blockStages(block(100n), ctx())), [1, 1, 1]);
  assert.deepEqual(fs(blockStages(block(90n), ctx())), [1, 1, 1]);
});

test("a header alone: empty", () => {
  assert.deepEqual(fs(blockStages(block(104n, null), ctx())), [0, 0, 0]);
});

test("txids partly in: a lower bound from the weight limit", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 10_000n } }));
  assert.equal(st.txids.low, true);
  assert.equal(st.txids.offset, 10_000n);
  assert.equal(st.txids.f, 10_000 / Number(MAX_BLOCK_TXS));
  assert.deepEqual([st.wtxids.f, st.raw.f], [0, 0]);
});

test("txids partly in: a tighter bound from the tree's depth", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 8_000n, depth: 13 } }));
  assert.equal(st.txids.f, 8_000 / 8_192);
  // The weight limit stays the bound when 2^d is above it.
  const deep = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 10_000n, depth: 15 } }));
  assert.equal(deep.txids.f, 10_000 / Number(MAX_BLOCK_TXS));
});

test("a bound that reaches 1 is still a bound: no wtxids yet", () => {
  const st = blockStages(block(103n, null), ctx({ txidTip: { height: 103n, offset: 17_000n }, wtxids: { kind: "waiting", reason: "ahead" } }));
  assert.equal(st.txids.f, 1);
  assert.equal(st.txids.low, true);
  assert.equal(st.wtxids.f, 0);
});

test("wtxids under way: exact, from the transaction count", () => {
  const c = ctx({ wtxids: { kind: "wtxids", hashHex: "h102", offset: 1000n } });
  assert.deepEqual(fs(blockStages(block(101n), c)), [1, 1, 0]);
  const st = blockStages(block(102n), c);
  assert.deepEqual(fs(st), [1, 0.25, 0]);
  assert.equal(st.wtxids.offset, 1000n);
  assert.deepEqual(fs(blockStages(block(103n, null), c)), [0, 0, 0]);
});

test("wtxids at a block below those shown: none of them done", () => {
  const c = ctx({ wtxids: { kind: "wtxids", hashHex: "h90", offset: 0n } });
  assert.equal(blockStages(block(101n), c).wtxids.f, 0);
});

test("the wtxid upload waiting for txids: the blocks with txids are done", () => {
  const c = ctx();
  assert.equal(blockStages(block(101n), c).wtxids.f, 1);
  assert.equal(blockStages(block(102n), c).wtxids.f, 1);
  assert.equal(blockStages(block(103n, null), c).wtxids.f, 0);
});

test("the wtxid upload AHEAD blocks ahead: done up to there, not while undoing", () => {
  const c = ctx({ txidHeight: 110n, wtxids: { kind: "waiting", reason: "ahead" } });
  assert.equal(blockStages(block(100n + AHEAD), c).wtxids.f, 1);
  assert.equal(blockStages(block(101n + AHEAD), c).wtxids.f, 0);
  assert.equal(blockStages(block(101n), { ...c, undoing: true }).wtxids.f, 0);
});

test("the raw upload under way: exact", () => {
  const c = ctx({ raw: { height: 101n, pos: 1000n, txCount: 4000n }, wtxids: { kind: "wtxids", hashHex: "h102", offset: 0n } });
  const st = blockStages(block(101n), c);
  assert.deepEqual(fs(st), [1, 1, 0.25]);
  assert.equal(st.raw.pos, 1000n);
  assert.equal(blockStages(block(102n), c).raw.f, 0);
});

test("the wtxid upload loading or halted: nothing past the stored blocks", () => {
  assert.equal(blockStages(block(101n), ctx({ wtxids: { kind: "halted" } })).wtxids.f, 0);
  assert.equal(blockStages(block(101n), ctx({ newest: null })).raw.f, 0);
});

test("the poll's pace: fast while a block moves, 2 s between blocks and once it stalls", () => {
  assert.equal(pollDelay(true, 0), POLL_BUSY_MS);
  assert.equal(pollDelay(true, BUSY_GRACE_MS - 1), POLL_BUSY_MS);
  assert.equal(pollDelay(true, BUSY_GRACE_MS), POLL_IDLE_MS);
  assert.equal(pollDelay(false, 0), POLL_IDLE_MS);
  assert.equal(POLL_IDLE_MS, 2000);
  assert.ok(POLL_BUSY_MS < POLL_IDLE_MS);
});

console.log(`${passed} tests passed`);
