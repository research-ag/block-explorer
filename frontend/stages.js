// The uploads' progress for a block near the tip, for the bars of
// frontend/app.js's "Near the tip": the block's txids, then its wtxids,
// then its raw transactions stored, then, with the UTXO set, the block
// applied ("Storing apart from applying" in docs/utxo-set-spec.md), each
// as the share done (0 to 1). No DOM and no agent, so that it runs under
// node (test/frontend/stages.test.mjs).

// The most transactions a block can hold: 4,000,000 WU over 240 WU, the
// smallest transaction (60 bytes: one input and one output, both scripts
// empty). Of a block whose txids are partly in, the share uploaded is at
// least the txids so far over this, or over 2^d for a tree of depth d.
export const MAX_BLOCK_TXS = 16_666n;

// How far the wtxid upload may run ahead of the newest applied block
// (RawBlocks.AHEAD).
export const AHEAD = 6n;

// `b`: { height, txCount } (BigInts; txCount null until the txids are in).
// `ctx`, the uploads as the canister reports them:
//   newest      the newest applied block's height (without the set, the
//               newest stored), or null;
//   stored      the newest block stored whole (`newest` if left out);
//   hasSet      whether the canister applies blocks to the UTXO set;
//   applying    { height, applied, txCount }: the block being applied, or
//               null;
//   txidHeight  the newest block whose txids are all in, or null;
//   txidTip     { height, offset, depth? }: where the txid upload goes
//               next (offset > 0: part of that block is in), or null;
//   wtxids      the wtxid upload's next: { kind: "wtxids", hashHex,
//               offset }, { kind: "waiting", reason }, or { kind } of
//               anything else (loading, halted);
//   raw         { height, pos, txCount }: the block being stored, or null;
//   undoing     whether the set is undoing a block (a reorg);
//   heightOf    a Map from block hash (hex) to height, for the blocks shown.
// Returns { txids, wtxids, raw, applied }, each { f }: txids with `low`
// (f is a lower bound) and `offset` while part of it is in; wtxids with
// `offset`; raw with `pos` and `txCount`; applied with `applied` and
// `txCount`, and null without the set.
export function blockStages(b, ctx) {
  const h = b.height;
  const n = b.txCount;
  const top = ctx.stored ?? ctx.newest;
  const stored = top !== null && h <= top;

  let txids = { f: 0 };
  if (stored || (ctx.txidHeight !== null && h <= ctx.txidHeight)) txids = { f: 1 };
  else if (ctx.txidTip && ctx.txidTip.height === h && ctx.txidTip.offset > 0n) {
    const off = ctx.txidTip.offset;
    let bound = MAX_BLOCK_TXS;
    if (ctx.txidTip.depth !== undefined && ctx.txidTip.depth !== null) {
      const leaves = 1n << BigInt(ctx.txidTip.depth);
      if (leaves < bound) bound = leaves;
    }
    txids = { f: Math.min(1, Number(off) / Number(bound)), low: true, offset: off };
  }

  let wtxids = { f: 0 };
  if (stored) wtxids = { f: 1 };
  else if (txids.f === 1 && !txids.low) {
    const w = ctx.wtxids;
    if (w.kind === "wtxids") {
      // The upload is at block `hw`: those between the newest stored block
      // and it are done (or have no witness commitment, so need none).
      const hw = ctx.heightOf.get(w.hashHex) ?? null;
      if (hw !== null && h < hw) wtxids = { f: 1 };
      else if (hw === h && n !== null && n > 0n) wtxids = { f: Number(w.offset) / Number(n), offset: w.offset };
    } else if (w.kind === "waiting" && ctx.newest !== null) {
      // Waiting for the next block's txids, or AHEAD blocks ahead of the
      // raw upload: every block it could take is done.
      const free = w.reason === "txids" || (w.reason === "ahead" && !ctx.undoing);
      if (free && h <= ctx.newest + AHEAD) wtxids = { f: 1 };
    }
  }

  let raw = { f: 0 };
  if (stored) raw = { f: 1 };
  else if (ctx.raw && ctx.raw.height === h && ctx.raw.txCount > 0n) {
    raw = { f: Number(ctx.raw.pos) / Number(ctx.raw.txCount), pos: ctx.raw.pos, txCount: ctx.raw.txCount };
  }

  let applied = null;
  if (ctx.hasSet) {
    const a = ctx.applying ?? null;
    // While a block is undone, the engine's counter may still be the
    // displaced block's, at the height of the block shown: none is shown.
    if (ctx.newest !== null && h <= ctx.newest) applied = { f: 1 };
    else if (a !== null && !ctx.undoing && a.height === h && a.txCount > 0n) {
      applied = { f: Number(a.applied) / Number(a.txCount), applied: a.applied, txCount: a.txCount };
    } else applied = { f: 0 };
  }
  return { txids, wtxids, raw, applied };
}

// The poll's pace (frontend/app.js): POLL_IDLE_MS between blocks, the
// pace at which a new header shows up; POLL_BUSY_MS while a block near
// the tip is on its way: a bar not yet full (`incomplete`) whose fills
// moved less than BUSY_GRACE_MS ago (`sinceMovedMs`), so an upload that
// stalled doesn't keep it fast.
export const POLL_IDLE_MS = 2000;
export const POLL_BUSY_MS = 1000;
export const BUSY_GRACE_MS = 30_000;

export function pollDelay(incomplete, sinceMovedMs) {
  return incomplete && sinceMovedMs < BUSY_GRACE_MS ? POLL_BUSY_MS : POLL_IDLE_MS;
}

// The order of the typed query's replies (frontend/app.js's `ask`). The
// boundary node sends each query to any replica of the subnet, and one a
// round or more behind the last has older state: an upload's position
// would go back. A reply says which state it was read from (`state_time`,
// the replica's block time in ns; the same on every replica at that state,
// and it grows with every round). A reply's place, `{ time, seq }`: its
// state time (0n from a canister without it), then the order the queries
// were sent in, for replies from one state. Of two replies one of which
// has no state time (the canister was just upgraded to give it, or rolled
// back to before it), the one sent later is the newer. Before all that, an
// optional `gen`: the page's choice of mempool backend when it was sent
// (0 without), so that a reply asked of the backend before a switch is
// older than any after it.
export const NO_ORDER = { time: 0n, seq: 0 };

export function isOlder(a, b) {
  const ga = a.gen ?? 0, gb = b.gen ?? 0;
  if (ga !== gb) return ga < gb;
  if (a.time === 0n || b.time === 0n || a.time === b.time) return a.seq < b.seq;
  return a.time < b.time;
}

// How often a query is sent again while its reply is from an older state
// than the newest seen.
export const STALE_RETRIES = 3;

// Sends a query (`send`) and again while its reply is from an older state
// (`timeOf`) than `newest()`, the newest state seen so far, at most
// STALE_RETRIES more times: another replica likely answers the next one,
// or the same one has caught up. A reply without a state time (0n) isn't
// asked again. `fresh` (optional): whether the reply's other parts are
// fresh too (another canister's, by its own state time); one that isn't is
// asked again as well. Returns the last reply and its time.
export async function askFresh(send, timeOf, newest, fresh = () => true) {
  for (let tries = 0; ; tries++) {
    const r = await send();
    const time = timeOf(r);
    if (((time === 0n || time >= newest()) && fresh(r)) || tries >= STALE_RETRIES) return { r, time };
  }
}
