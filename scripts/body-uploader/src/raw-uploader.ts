/**
 * raw-uploader
 *
 * Runs the wtxid upload and the raw upload of the block_explorer canister
 * (push_wtxids, push_raw; see raw-upload.ts and RawBlocks.mo), as two loops
 * in one process. Both follow the canister's txid upload (chunk-uploader):
 * a block's wtxids go once its txids and coinbase are in, its raw
 * transactions once its wtxids are.
 *
 * Design: stateless, like the chunk-uploader. Each step asks the canister
 * what it expects next (`expected_next`: a block hash and an offset, or a
 * position and piece), fetches that block from bitcoind by hash, and sends
 * the next chunk from there. Parsed blocks are cached in memory, but the
 * canister is the only source of truth: a chunk that another uploader sent
 * first, or that a reorg made stale, is rejected in inspect, and the next
 * step asks again.
 *
 * Lagging replicas: a query is answered by one replica, and right after an
 * update some replicas haven't executed it yet. So each loop also keeps the
 * position its last accepted call answered, and sends from the higher of
 * that and the query's: the query's is higher when another uploader moved
 * the canister on, the answer's when the replica lags. A query that names
 * the block the loop just completed lags too, and is asked again after
 * RETRY_MS. An answer, or a completed block, outranks the query for
 * LAG_MS; after that the query alone decides. A call refused in inspect
 * (the replica that took it may lag as well) goes again after RETRY_MS, up
 * to RETRIES times in a row, before the loop waits POLL_INTERVAL as after
 * any other error. After RETRIES retries in a row, whatever their cause, a
 * loop forgets its answer and its completed block and goes from the query
 * alone (the canister isn't where they say: another uploader, or a reorg
 * that names the block again), so --until-idle's last try does too.
 *
 * With the UTXO set (docs/utxo-set-spec.md, "Storing apart from
 * applying"), push_raw only stores, and a chain of self-calls in the
 * canister applies what's stored, started by push_raw itself: chunks are
 * bounded by inspect's hashing alone, storing runs up to RawBlocks'
 * RAW_AHEAD blocks above the newest applied one and then waits for the
 * chain (#waiting #applying), and both uploads wait while the snapshot
 * loads (#loading). A reorg that displaces applied blocks, or a block that
 * fails a check, is undone by the chain too (#undo, with the hash of the
 * block being undone), before the winning branch's blocks are sent. The
 * uploader only waits for the chain, WAIT_MS at a time: it never starts
 * it. A chain that stopped with work left (status: set.applying, no
 * running_since) is an error, logged with the chain's last error, until
 * someone calls `resume` by hand.
 *
 * A transaction the canister's mempool holds goes as a placeholder, not
 * its bytes: before each raw chunk the `raw_held` query (free) names the
 * positions the mempool holds with the block's wtxid, and rawChunk puts
 * `{ mempool: null }` there. The mempool can drop one between the query
 * and the call (eviction, expiry, a replica that lags), and the chunk is
 * refused, in inspect or by the update: it goes again with a fresh query,
 * as a retry (so --until-idle goes on too), and after HELD_FAILURES
 * refusals of placeholder chunks in one block the rest of the block goes
 * whole. A canister without the query (an older one) gets whole chunks.
 * MEMPOOL_PLACEHOLDERS=0 turns placeholders off.
 *
 * Bitcoin Core's RPC is plain HTTP with the password in every request, so
 * the node must be local: a BTC_RPC_HOST other than a loopback address
 * (localhost, 127.x.x.x, ::1) is refused at startup (exit 2) unless
 * BTC_RPC_REMOTE=1 says that the path to it is encrypted (an SSH tunnel, a
 * TLS proxy) or otherwise trusted (btc-rpc.ts).
 *
 * Environment variables (all optional with shown defaults):
 *   BTC_RPC_HOST=127.0.0.1                # loopback, or BTC_RPC_REMOTE=1
 *   BTC_RPC_PORT=8332
 *   BTC_RPC_USER=bitcoin
 *   BTC_RPC_PASSWORD=changeme
 *   BTC_RPC_REMOTE=                       # 1: allow a host that isn't loopback
 *   IC_URL=https://icp0.io
 *   CANISTER_ID=                          # required
 *   IDENTITY_JSON=                        # path; if unset, anonymous identity
 *   WTXID_CHUNK_SIZE=10000                # wtxids per chunk, 1..10000
 *   POLL_INTERVAL=30                      # seconds to wait when idle or on error
 *   UPLOADS=wtxids,raw                    # which loops to run
 *   MEMPOOL_PLACEHOLDERS=1                # 0: every raw transaction whole
 *   STOP_AT=                              # a height: the raw upload stores no
 *                                         # block above it (to compare the
 *                                         # set with a node's dump there, or
 *                                         # to stop at a block boundary for
 *                                         # an upgrade); the chain still
 *                                         # applies and undoes
 *
 * Flags:
 *   --once         one step of each loop, then exit
 *   --until-idle   take turns, each upload as long as it has work, and exit
 *                  once neither has any and the chain that applies has
 *                  stopped (0), or on the first error (1)
 *   --dry-run      build and check the next chunk of each, log it, send nothing
 */

import * as fs from "node:fs";

import { HttpAgent, Actor, AnonymousIdentity } from "@icp-sdk/core/agent";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE, WtxidStart } from "../block_explorer.did.js";

import { btcRpcFromEnv } from "./btc-rpc.js";
import {
  type Block, CHUNK_COST_TARGET, MAX_WTXID_CHUNK, NONE_HELD, displayHex, heldOf, parseBlock, rawChunk, wtxidChunk,
} from "./raw-upload.js";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const btc = btcRpcFromEnv();

const IC_URL          = process.env.IC_URL          ?? "https://icp0.io";
const CANISTER_ID     = required("CANISTER_ID");
const IDENTITY_JSON   = process.env.IDENTITY_JSON   ?? "";

const WTXID_CHUNK_SIZE = Number(process.env.WTXID_CHUNK_SIZE ?? MAX_WTXID_CHUNK);
const POLL_INTERVAL_S  = Number(process.env.POLL_INTERVAL ?? 30);
const UPLOADS          = (process.env.UPLOADS ?? "wtxids,raw").split(",").map((s) => s.trim()).filter((s) => s !== "");
const STOP_AT          = process.env.STOP_AT ? Number(process.env.STOP_AT) : null;
const PLACEHOLDERS     = (process.env.MEMPOOL_PLACEHOLDERS ?? "1") !== "0";
const DRY_RUN          = process.argv.includes("--dry-run");
const ONCE             = process.argv.includes("--once");
const UNTIL_IDLE       = process.argv.includes("--until-idle");

if (!Number.isInteger(WTXID_CHUNK_SIZE) || WTXID_CHUNK_SIZE < 1 || WTXID_CHUNK_SIZE > MAX_WTXID_CHUNK) {
  console.error(`WTXID_CHUNK_SIZE must be an integer in 1..${MAX_WTXID_CHUNK}, got ${process.env.WTXID_CHUNK_SIZE}`);
  process.exit(2);
}
if (STOP_AT !== null && (!Number.isInteger(STOP_AT) || STOP_AT < 0)) {
  console.error(`STOP_AT must be a height, got ${process.env.STOP_AT}`);
  process.exit(2);
}
if (UPLOADS.length === 0 || UPLOADS.some((u) => u !== "wtxids" && u !== "raw")) {
  console.error(`UPLOADS must list wtxids and/or raw, got ${process.env.UPLOADS}`);
  process.exit(2);
}

function required(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`Missing required env var: ${name}`);
    process.exit(2);
  }
  return v;
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

function log(msg: string): void {
  console.log(`${new Date().toISOString()} ${msg}`);
}
function logErr(msg: string): void {
  console.error(`${new Date().toISOString()} ERROR ${msg}`);
}


// ---------------------------------------------------------------------------
// Blocks: fetched by hash, parsed and checked once, kept for a while. The
// wtxid upload runs up to 6 blocks ahead of the raw upload, so both loops
// usually share a few.
// ---------------------------------------------------------------------------

const CACHE_BLOCKS = 10;
const cache = new Map<string, Promise<Block>>();

function loadBlock(hash: Uint8Array): Promise<Block> {
  const key = displayHex(hash);
  const hit = cache.get(key);
  if (hit) {
    cache.delete(key);
    cache.set(key, hit); // most recently used last
    return hit;
  }
  const p = btc.call<string>("getblock", [key, 0]).then((hex) => parseBlock(Buffer.from(hex, "hex"), hash));
  p.catch(() => cache.delete(key));
  cache.set(key, p);
  while (cache.size > CACHE_BLOCKS) cache.delete(cache.keys().next().value!);
  return p;
}

// ---------------------------------------------------------------------------
// Placeholders: the positions of a block the canister's mempool holds, by
// the raw_held query, asked before each chunk. A block whose placeholder
// chunks were refused HELD_FAILURES times goes whole from then on.
// ---------------------------------------------------------------------------

const HELD_FAILURES = 2;
const heldFailures = new Map<string, number>();
let noHeldQuery = false; // the canister has no raw_held: logged once

// The positions held, and what the query says of them for the log: how
// many, and its instructions per position (a placeholder's lookup in
// push_raw's inspect, as COST_PER_HELD prices it).
interface Held { held: (i: number) => boolean; note: string }
const NOTHING_HELD: Held = { held: NONE_HELD, note: "" };

async function heldFor(actor: _SERVICE, hash: Uint8Array, n: number): Promise<Held> {
  if (!PLACEHOLDERS || noHeldQuery || (heldFailures.get(displayHex(hash)) ?? 0) >= HELD_FAILURES) return NOTHING_HELD;
  try {
    const r = await actor.raw_held(hash);
    if (r.length === 0) return NOTHING_HELD;
    const bits = Uint8Array.from(r[0].held);
    const held = heldOf(bits);
    let count = 0;
    for (let i = 1; i < n; i += 1) if (held(i)) count += 1;
    const per = Number(r[0].instructions) / Math.max(1, n);
    return { held, note: ` (the mempool holds ${count} of ${n}, raw_held ${(per / 1e3).toFixed(0)}K a position)` };
  } catch (e) {
    if (/has no query method|has no update method|method not found/i.test(errText(e))) {
      noHeldQuery = true;
      log("raw: the canister has no raw_held query: every transaction goes whole");
    } else {
      logErr(`raw: raw_held: ${errText(e)}`);
    }
    return NOTHING_HELD;
  }
}

// A chunk with placeholders refused: one more against its block.
function heldRefused(hash: Uint8Array) {
  const key = displayHex(hash);
  const n = (heldFailures.get(key) ?? 0) + 1;
  heldFailures.delete(key);
  heldFailures.set(key, n);
  while (heldFailures.size > CACHE_BLOCKS) heldFailures.delete(heldFailures.keys().next().value!);
  if (n >= HELD_FAILURES) log(`raw: block ${key}: ${n} chunks with placeholders refused, the rest goes whole`);
}

// ---------------------------------------------------------------------------
// IC agent / actor
// ---------------------------------------------------------------------------

function makeIdentity() {
  if (!IDENTITY_JSON) {
    log("no IDENTITY_JSON set — using AnonymousIdentity");
    return new AnonymousIdentity();
  }
  const id = Ed25519KeyIdentity.fromJSON(fs.readFileSync(IDENTITY_JSON, "utf8"));
  log(`Identity from ${IDENTITY_JSON} (principal=${id.getPrincipal().toText()})`);
  return id;
}

const MAINNET_HOSTS = ["icp0.io", "ic0.app"];

async function makeActor(): Promise<_SERVICE> {
  const agent = await HttpAgent.create({ host: IC_URL, identity: makeIdentity() });
  if (!MAINNET_HOSTS.some((h) => IC_URL.includes(h))) await agent.fetchRootKey();
  return Actor.createActor<_SERVICE>(idlFactory, { agent, canisterId: CANISTER_ID });
}

// ---------------------------------------------------------------------------
// One step: one chunk.
//   "work"  — a chunk was accepted (or built, in a dry run); go on at once.
//   "idle"  — nothing to send yet; sleep.
//   "error" — rejected, or the canister stands still; sleep, then ask again.
//   "retry" — a call refused in inspect, or a query that lags; ask again
//             after RETRY_MS, up to RETRIES times in a row, then as after
//             an error.
//   "wait"  — the canister's chain applies or undoes, and the raw upload
//             waits for it; ask again after WAIT_MS.
// ---------------------------------------------------------------------------

type Outcome = "work" | "idle" | "error" | "retry" | "wait";

// How often the raw upload asks again while the chain applies or undoes:
// a step is a round, a large block about 30 of them.
const WAIT_MS = 2_000;

// The agent's first line, and the replica's reject text and error code.
function errText(e: unknown): string {
  const lines = (e instanceof Error ? e.message : String(e)).split("\n").map((l) => l.trim()).filter((l) => l !== "");
  return [lines[0], ...lines.filter((l) => /^(Reject text|Error code):/.test(l))].join(" ");
}

// ---------------------------------------------------------------------------
// Lagging replicas (see the header): the position the last accepted call
// answered, and the block each loop last completed.
// ---------------------------------------------------------------------------

const RETRY_MS = 300;
const RETRIES = 5;
// How long the last answer, or the block just completed, outranks a query
// (after that, the query's answer stands: another uploader may have moved
// the canister on, or a reorg may name the block again).
const LAG_MS = 60_000;

function refusedInInspect(e: unknown): boolean {
  return (e instanceof Error ? e.message : String(e)).includes("canister_inspect_message explicitly refused");
}

type Done = { hash: string; at: number };
function justDone(d: Done | null, hash: Uint8Array): boolean {
  return d !== null && d.hash === displayHex(hash) && Date.now() - d.at < LAG_MS;
}
function recent<T extends { at: number }>(a: T | null): T | null {
  return a !== null && Date.now() - a.at < LAG_MS ? a : null;
}

// Each loop's retries in a row (kept by `guarded`): at RETRIES, the loop
// goes from the query alone until it's past them.
const retriesInRow = new Map<string, number>();
function queryOnly(loop: string): boolean {
  return (retriesInRow.get(loop) ?? 0) >= RETRIES;
}

// The raw upload's position in a block: a transaction, then, while a large
// one goes in pieces, the piece. Pieces go back to front, down to the head
// (0), all after the transaction's start (null).
type RawAt = { hash: Uint8Array; pos: number; piece: number | null };
function rawAfter(a: RawAt, b: RawAt): boolean {
  if (a.pos !== b.pos) return a.pos > b.pos;
  return (a.piece ?? Infinity) < (b.piece ?? Infinity);
}
let rawAnswered: (RawAt & { at: number }) | null = null;
let rawDone: Done | null = null;

let wtxidsAnswered: { hash: Uint8Array; offset: number; at: number } | null = null;
let wtxidsDone: Done | null = null;

// Reported once per change, not on every poll.
const lastWait = new Map<string, string>();
function waiting(loop: string, what: string): Outcome {
  if (lastWait.get(loop) !== what) log(`${loop}: waiting: ${what}`);
  lastWait.set(loop, what);
  return "idle";
}

let wtxidBlocks = 0;
let rawBlocks = 0; // stored whole

// The chain that applies (status: set.applying): whether it runs, whether
// it has work left, and its last error.
async function chainState(actor: _SERVICE): Promise<{ running: boolean; pending: boolean; error: string | null }> {
  const set = (await actor.status()).set[0];
  if (set === undefined) return { running: false, pending: false, error: null };
  const a = set.applying;
  return { running: a.running_since.length > 0, pending: a.work_pending, error: a.last_error[0]?.message ?? null };
}

// Whether the raw upload, waiting for something else (`what`), must wait
// for the chain too: a chain that stopped with work left (stored blocks
// not applied, say, while the next block's txids aren't in) is reported
// as by waitForChain, and with --until-idle a running chain is waited
// for. Null: it needn't.
async function chainHolds(actor: _SERVICE, what: string): Promise<Outcome | null> {
  const c = await chainState(actor);
  if (!c.running && c.pending) return waitForChain(actor, `${what}, with work left for the chain`);
  if (UNTIL_IDLE && c.running) return waitForChain(actor, `${what}, and the chain applies what's stored`);
  return null;
}

// The raw upload waits for the chain (`what` it does): "wait" while it
// runs. One that doesn't run may have just finished (the query's replica
// lags), so "retry", and after RETRIES of those an error: the chain
// stopped with work left, and waits for `resume` by hand.
async function waitForChain(actor: _SERVICE, what: string): Promise<Outcome> {
  const c = await chainState(actor);
  if (c.running) {
    waiting("raw", what);
    return "wait";
  }
  if (!queryOnly("raw")) return "retry";
  logErr(`raw: ${what}, but the chain that applies doesn't run${c.error === null ? "" : ` (its last error: ${c.error})`}; call resume() by hand`);
  return "error";
}

async function stepWtxids(actor: _SERVICE): Promise<Outcome> {
  if (queryOnly("wtxids")) {
    wtxidsAnswered = null;
    wtxidsDone = null;
  }
  const next = (await actor.expected_next()).wtxids;
  if ("halted" in next) {
    logErr("wtxids: the canister halted the uploads (a reorg went below the start height)");
    return "error";
  }
  if ("waiting" in next) return waiting("wtxids", Object.keys(next.waiting.reason)[0]);
  if ("loading" in next) return waiting("wtxids", `the UTXO snapshot loads (chunk ${next.loading.chunk} of ${next.loading.count})`);
  lastWait.delete("wtxids");

  const hash = Uint8Array.from(next.wtxids.hash);
  if (justDone(wtxidsDone, hash)) return "retry"; // the replica lags
  let offset = Number(next.wtxids.offset);
  const answered = recent(wtxidsAnswered);
  if (answered !== null && displayHex(answered.hash) === displayHex(hash) && answered.offset > offset)
    offset = answered.offset; // the replica lags
  const block = await loadBlock(hash);
  const chunk = wtxidChunk(block, offset, WTXID_CHUNK_SIZE);
  const n = block.txs.length;
  const what = `block ${displayHex(hash)} wtxids [${chunk.offset}, ${chunk.end}) of ${n} proof=${chunk.proof.length}`;
  const start: WtxidStart = chunk.first
    ? { first: { w: block.w!, reserved: block.reserved! } }
    : { offset: BigInt(offset) };
  if (DRY_RUN) {
    log(`wtxids: dry run: would send ${what}${chunk.first ? " with W and the reserved value" : ""}`);
    return "work";
  }
  const t0 = Date.now();
  const r = await actor.push_wtxids(hash, start, chunk.wtxids, chunk.proof);
  const ms = Date.now() - t0;
  if ("err" in r) {
    wtxidsAnswered = null;
    logErr(`wtxids: ${what} (${ms} ms): ${r.err}`);
    return "error";
  }
  if (r.ok.complete) {
    wtxidsAnswered = null;
    wtxidsDone = { hash: displayHex(hash), at: Date.now() };
  } else {
    wtxidsAnswered = { hash, offset: Number(r.ok.offset), at: Date.now() };
  }
  if (r.ok.complete) wtxidBlocks += 1;
  log(`wtxids: accepted ${what} height=${r.ok.height}${r.ok.complete ? " complete" : ""} (${ms} ms) | blocks since start: ${wtxidBlocks}`);
  return "work";
}

async function stepRaw(actor: _SERVICE): Promise<Outcome> {
  if (queryOnly("raw")) {
    rawAnswered = null;
    rawDone = null;
  }
  const next = (await actor.expected_next()).raw;
  if ("halted" in next || "invalidBlock" in next || "undo" in next) rawAnswered = null;
  const answered = recent(rawAnswered);
  if ("halted" in next) {
    logErr("raw: the canister halted the uploads (a reorg went below the start height)");
    return "error";
  }
  if ("invalidBlock" in next) {
    logErr(`raw: block ${displayHex(Uint8Array.from(next.invalidBlock.hash))} failed a check on the canister; waiting for a reorg`);
    return "error";
  }
  if ("undo" in next) {
    // A block a reorg displaced, or one that failed a check, is undone by
    // the chain: back to its start, then the next one the reorg displaced,
    // if any. Not held by STOP_AT, which only keeps new blocks out.
    rawDone = null;
    return waitForChain(actor, `the chain undoes block ${displayHex(Uint8Array.from(next.undo.hash))}`);
  }
  if ("waiting" in next && "applying" in next.waiting.reason && answered === null) {
    // RAW_AHEAD blocks stored above the newest applied one (with a recent
    // answer to go on from, the query lags).
    return waitForChain(actor, "the chain applies the blocks stored ahead");
  }
  if ("waiting" in next && answered === null) {
    const reason = Object.keys(next.waiting.reason)[0];
    const held = await chainHolds(actor, reason);
    if (held !== null) return held;
    return waiting("raw", reason === "depth" ? "depth (fewer than 6 headers above the next block)" : reason);
  }
  if ("loading" in next) return waiting("raw", `the UTXO snapshot loads (chunk ${next.loading.chunk} of ${next.loading.count})`);

  // The higher of the query's position and the last answer's (a query that
  // still waits, or names an earlier position in the same block, lags).
  let at: RawAt;
  if ("raw" in next) {
    at = { hash: Uint8Array.from(next.raw.hash), pos: Number(next.raw.pos), piece: next.raw.piece.length === 0 ? null : Number(next.raw.piece[0]) };
    if (justDone(rawDone, at.hash)) return "retry";
    if (answered !== null && displayHex(answered.hash) === displayHex(at.hash) && rawAfter(answered, at)) at = answered;
  } else {
    at = answered!; // "waiting" with a recent answer to go on from
  }
  const { hash, pos, piece } = at;
  if (STOP_AT !== null && pos === 0 && piece === null) {
    const st = await actor.status();
    const stored = st.stored[0] ?? st.newest[0];
    if (stored !== undefined && Number(stored.height) >= STOP_AT) {
      const held = await chainHolds(actor, `STOP_AT: block ${STOP_AT} is stored`);
      if (held !== null) return held;
      return waiting("raw", `STOP_AT: block ${STOP_AT} is stored`);
    }
  }
  lastWait.delete("raw");

  const block = await loadBlock(hash);
  const n = block.txs.length;
  // Every transaction stored: the canister names the next block, and a
  // query that names a position past the end lags.
  if (pos >= n && piece === null) return "retry";
  const held = await heldFor(actor, hash, n);
  const chunk = rawChunk(block, pos, piece, CHUNK_COST_TARGET, held.held);
  const kinds = chunk.entries.map((e) => Object.keys(e)[0]);
  const placeholders = kinds.filter((k) => k === "mempool").length;
  const shape = kinds.every((k) => k === "whole" || k === "mempool")
    ? `${kinds.length - placeholders} whole${placeholders > 0 ? `, ${placeholders} from the mempool${held.note}` : ""}`
    : kinds.join(",");
  const what = `block ${displayHex(hash)} txs from ${pos}${piece === null ? "" : ` piece ${piece}`} of ${n}: ` +
    `${shape}, ${chunk.bytes} bytes, cost ${(chunk.cost / 1e6).toFixed(1)}M`;
  if (DRY_RUN) {
    log(`raw: dry run: would send ${what}`);
    return "work";
  }
  const t0 = Date.now();
  let r: Awaited<ReturnType<_SERVICE["push_raw"]>>;
  try {
    r = await actor.push_raw(hash, BigInt(pos), chunk.entries);
  } catch (e) {
    if (placeholders > 0) heldRefused(hash);
    throw e;
  }
  const ms = Date.now() - t0;
  if ("err" in r) {
    rawAnswered = null;
    if (placeholders > 0) {
      // The mempool dropped one since raw_held (or the replica lagged): a
      // fresh query next time, and after HELD_FAILURES the block whole.
      heldRefused(hash);
      log(`raw: refused ${what} (${ms} ms): ${r.err}; again with a fresh raw_held`);
      return "retry";
    }
    logErr(`raw: ${what} (${ms} ms): ${r.err}`);
    return "error";
  }
  if (r.ok.complete) {
    rawBlocks += 1;
    rawAnswered = null;
    rawDone = { hash: displayHex(hash), at: Date.now() };
  } else {
    rawAnswered = { hash, pos: Number(r.ok.pos), piece: r.ok.piece.length === 0 ? null : Number(r.ok.piece[0]), at: Date.now() };
  }
  log(`raw: accepted ${what} height=${r.ok.height}${r.ok.complete ? " stored" : ""} (${ms} ms) | blocks stored since start: ${rawBlocks}`);
  return "work";
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

let shuttingDown = false;
function installSignalHandlers() {
  const handle = (sig: NodeJS.Signals) => {
    log(`signal ${sig} received, shutting down`);
    shuttingDown = true;
  };
  process.on("SIGINT", handle);
  process.on("SIGTERM", handle);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(done, ms);
    const tick = setInterval(() => { if (shuttingDown) done(); }, 500);
    function done() { clearTimeout(t); clearInterval(tick); resolve(); }
  });
}

type Step = (actor: _SERVICE) => Promise<Outcome>;

async function guarded(name: string, step: Step, actor: _SERVICE): Promise<Outcome> {
  const outcome = await attempt(name, step, actor);
  retriesInRow.set(name, outcome === "retry" ? (retriesInRow.get(name) ?? 0) + 1 : 0);
  return outcome;
}

async function attempt(name: string, step: Step, actor: _SERVICE): Promise<Outcome> {
  try {
    return await step(actor);
  } catch (e) {
    if (refusedInInspect(e)) {
      log(`${name}: refused in inspect (the replica that took the call may lag)`);
      return "retry";
    }
    logErr(`${name}: ${errText(e)}`);
    return "error";
  }
}

async function run(name: string, step: Step, actor: _SERVICE): Promise<void> {
  let retries = 0;
  while (!shuttingDown) {
    const outcome = await guarded(name, step, actor);
    // A dry run never moves the canister on, so it would repeat the chunk.
    if (ONCE || DRY_RUN || POLL_INTERVAL_S <= 0) return;
    retries = outcome === "retry" ? retries + 1 : 0;
    if (outcome === "retry" && retries <= RETRIES) await sleep(RETRY_MS);
    else if (outcome === "wait") await sleep(WAIT_MS);
    else if (outcome !== "work") await sleep(POLL_INTERVAL_S * 1000);
  }
}

// --until-idle: the uploads take turns, each as long as it has work (the
// raw upload waits for the wtxids of the block it's at, and for the chain
// that applies).
async function untilIdle(steps: [string, Step][], actor: _SERVICE): Promise<number> {
  while (!shuttingDown) {
    let worked = false;
    for (const [name, step] of steps) {
      let retries = 0;
      for (;;) {
        const outcome = await guarded(name, step, actor);
        if (outcome === "error") return 1;
        if (outcome === "idle") break;
        if (outcome === "retry") {
          if (++retries > RETRIES) return 1;
          await sleep(RETRY_MS);
          continue;
        }
        if (outcome === "wait") {
          // The chain works: the other upload's turn, then this one again.
          worked = true;
          await sleep(WAIT_MS);
          break;
        }
        retries = 0;
        worked = true;
        if (DRY_RUN) break;
      }
    }
    if (!worked || DRY_RUN) return 0;
  }
  return 0;
}

async function main(): Promise<number> {
  log(`raw-uploader starting: ${UPLOADS.join(" and ")} (stateless${DRY_RUN ? ", DRY RUN" : ""})`);
  log(`  bitcoind = ${btc.host}:${btc.port}`);
  log(`  canister = ${CANISTER_ID} via ${IC_URL}`);
  if (STOP_AT !== null) log(`  STOP_AT  = ${STOP_AT}: no raw block above it`);
  installSignalHandlers();
  const actor = await makeActor();
  const steps: [string, Step][] = [];
  if (UPLOADS.includes("wtxids")) steps.push(["wtxids", stepWtxids]);
  if (UPLOADS.includes("raw")) steps.push(["raw", stepRaw]);
  if (UNTIL_IDLE) return untilIdle(steps, actor);
  await Promise.all(steps.map(([name, step]) => run(name, step, actor)));
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => { logErr(`fatal: ${err?.stack ?? err}`); process.exit(1); },
);
