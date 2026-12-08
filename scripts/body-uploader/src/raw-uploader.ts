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
 * With the UTXO set (step 1d of docs/utxo-set-spec.md), the canister
 * applies each block as its raw transactions come in: chunks are cut so
 * that applying them fits a call too (rawChunk's `withSet`), a block that
 * a call's budget leaves unfinished goes on with `continue_raw` (expected
 * next: #continue), and both uploads wait while the snapshot loads
 * (#loading). With the undo log (step 1e), a reorg that displaces applied
 * blocks, or a block that fails a check, is undone through `continue_raw`
 * too (expected next: #undo, with the hash of the block being undone),
 * before the winning branch's blocks are sent; the canister no longer
 * waits for 6 headers above a block (#waiting #depth, which only a 1d
 * canister answers).
 *
 * Environment variables (all optional with shown defaults):
 *   BTC_RPC_HOST=127.0.0.1
 *   BTC_RPC_PORT=8332
 *   BTC_RPC_USER=bitcoin
 *   BTC_RPC_PASSWORD=changeme
 *   IC_URL=https://icp0.io
 *   CANISTER_ID=                          # required
 *   IDENTITY_JSON=                        # path; if unset, anonymous identity
 *   WTXID_CHUNK_SIZE=10000                # wtxids per chunk, 1..10000
 *   POLL_INTERVAL=30                      # seconds to wait when idle or on error
 *   UPLOADS=wtxids,raw                    # which loops to run
 *   STOP_AT=                              # a height: the raw upload stores no
 *                                         # block above it (to compare the
 *                                         # set with a node's dump there, or
 *                                         # to stop at a block boundary for
 *                                         # an upgrade); undo work still runs
 *
 * Flags:
 *   --once         one step of each loop, then exit
 *   --until-idle   take turns, each upload as long as it has work, and exit
 *                  once neither has any (0), or on the first error (1)
 *   --dry-run      build and check the next chunk of each, log it, send nothing
 */

import * as fs from "node:fs";

import { HttpAgent, Actor, AnonymousIdentity } from "@icp-sdk/core/agent";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE, WtxidStart } from "../block_explorer.did.js";

import { type Block, CHUNK_COST_TARGET, MAX_WTXID_CHUNK, displayHex, parseBlock, rawChunk, wtxidChunk } from "./raw-upload.js";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const BTC_RPC_HOST     = process.env.BTC_RPC_HOST     ?? "127.0.0.1";
const BTC_RPC_PORT     = Number(process.env.BTC_RPC_PORT ?? 8332);
const BTC_RPC_USER     = process.env.BTC_RPC_USER     ?? "bitcoin";
const BTC_RPC_PASSWORD = process.env.BTC_RPC_PASSWORD ?? "changeme";

const IC_URL          = process.env.IC_URL          ?? "https://icp0.io";
const CANISTER_ID     = required("CANISTER_ID");
const IDENTITY_JSON   = process.env.IDENTITY_JSON   ?? "";

const WTXID_CHUNK_SIZE = Number(process.env.WTXID_CHUNK_SIZE ?? MAX_WTXID_CHUNK);
const POLL_INTERVAL_S  = Number(process.env.POLL_INTERVAL ?? 30);
const UPLOADS          = (process.env.UPLOADS ?? "wtxids,raw").split(",").map((s) => s.trim()).filter((s) => s !== "");
const STOP_AT          = process.env.STOP_AT ? Number(process.env.STOP_AT) : null;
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
// Bitcoin Core JSON-RPC
// ---------------------------------------------------------------------------

const BTC_RPC_URL  = `http://${BTC_RPC_HOST}:${BTC_RPC_PORT}/`;
const BTC_RPC_AUTH = "Basic " + Buffer.from(`${BTC_RPC_USER}:${BTC_RPC_PASSWORD}`).toString("base64");

async function btcRpc<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(BTC_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": BTC_RPC_AUTH },
    body: JSON.stringify({ jsonrpc: "1.0", id: method, method, params }),
  });
  if (!res.ok) throw new Error(`bitcoind RPC ${method} HTTP ${res.status}: ${await res.text()}`);
  const body = await res.json() as { result: T; error: unknown };
  if (body.error) throw new Error(`bitcoind RPC ${method} error: ${JSON.stringify(body.error)}`);
  return body.result;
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
  const p = btcRpc<string>("getblock", [key, 0]).then((hex) => parseBlock(Buffer.from(hex, "hex"), hash));
  p.catch(() => cache.delete(key));
  cache.set(key, p);
  while (cache.size > CACHE_BLOCKS) cache.delete(cache.keys().next().value!);
  return p;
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
// ---------------------------------------------------------------------------

type Outcome = "work" | "idle" | "error" | "retry";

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
// With the block's height, which continue_raw's answer names (not its hash).
let rawAnswered: (RawAt & { height: bigint; at: number }) | null = null;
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
let rawBlocks = 0;
// The height of the block last counted complete, so that a continue_raw
// that only frees (and answers the newest block, complete) isn't counted
// again; cleared by an undo, after which a height comes again.
let lastComplete: bigint | null = null;
function countComplete(ok: { height: bigint; complete: boolean }) {
  if (!ok.complete || ok.height === lastComplete) return;
  rawBlocks += 1;
  lastComplete = ok.height;
}
let continues = 0;
let undos = 0;

// Whether the canister has the UTXO set (status().set), asked again every
// 10 minutes: with it, raw chunks must fit the cost of applying too.
const SET_RECHECK_MS = 10 * 60_000;
let setKnown: { has: boolean; at: number } | null = null;
async function hasSet(actor: _SERVICE): Promise<boolean> {
  if (setKnown === null || Date.now() - setKnown.at > SET_RECHECK_MS) {
    const has = (await actor.status()).set.length > 0;
    if (setKnown === null || setKnown.has !== has) log(`raw: the canister ${has ? "has" : "has no"} UTXO set`);
    setKnown = { has, at: Date.now() };
  }
  return setKnown.has;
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
  if ("waiting" in next && answered === null) {
    const reason = Object.keys(next.waiting.reason)[0];
    return waiting("raw", reason === "depth" ? "depth (fewer than 6 headers above the next block)" : reason);
  }
  if ("loading" in next) return waiting("raw", `the UTXO snapshot loads (chunk ${next.loading.chunk} of ${next.loading.count})`);
  if ("undo" in next) {
    // A block a reorg displaced, or one that failed a check, is undone
    // (step 1e): continue_raw takes it back to its start, then the next
    // one the reorg displaced, if any. Not held by STOP_AT, which only
    // keeps new blocks out.
    lastWait.delete("raw");
    const what = `block ${displayHex(Uint8Array.from(next.undo.hash))}`;
    if (DRY_RUN) {
      log(`raw: dry run: would call continue_raw to undo ${what}`);
      return "work";
    }
    const t0 = Date.now();
    const r = await actor.continue_raw();
    const ms = Date.now() - t0;
    if ("err" in r) {
      logErr(`raw: continue_raw undoing ${what} (${ms} ms): ${r.err}`);
      return "error";
    }
    undos += 1;
    lastComplete = null;
    rawDone = null;
    log(`raw: continue_raw undoing ${what}: newest applied height=${r.ok.height} (${ms} ms) | undo calls: ${undos}`);
    return "work";
  }
  if ("continue" in next) {
    // The block's bytes are stored; applying it goes on (step 1d), or the
    // long-script frees of logs leaving the window (step 1e).
    lastWait.delete("raw");
    if (DRY_RUN) {
      log("raw: dry run: would call continue_raw");
      return "work";
    }
    const t0 = Date.now();
    const r = await actor.continue_raw();
    const ms = Date.now() - t0;
    if ("err" in r) {
      logErr(`raw: continue_raw (${ms} ms): ${r.err}`);
      return "error";
    }
    continues += 1;
    countComplete(r.ok);
    if (r.ok.complete) {
      // The answered block is done only if the call names its height: the
      // call may have done other work (an undo the query didn't show yet).
      const a = recent(rawAnswered);
      if (a !== null && a.height === r.ok.height) rawDone = { hash: displayHex(a.hash), at: Date.now() };
      rawAnswered = null;
    }
    log(`raw: continue_raw height=${r.ok.height}${r.ok.complete ? " complete" : ""} (${ms} ms) | blocks since start: ${rawBlocks}, continue_raw calls: ${continues}`);
    return "work";
  }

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
    const newest = (await actor.status()).newest[0];
    if (newest !== undefined && Number(newest.height) >= STOP_AT) return waiting("raw", `STOP_AT: block ${STOP_AT} is stored`);
  }
  lastWait.delete("raw");

  const block = await loadBlock(hash);
  const n = block.txs.length;
  // Every transaction stored, the block not yet applied: the canister
  // answers #continue, and a query that names a position lags.
  if (pos >= n && piece === null) return "retry";
  const chunk = rawChunk(block, pos, piece, CHUNK_COST_TARGET, await hasSet(actor));
  const kinds = chunk.entries.map((e) => Object.keys(e)[0]);
  const shape = kinds.every((k) => k === "whole") ? `${kinds.length} whole` : kinds.join(",");
  const what = `block ${displayHex(hash)} txs from ${pos}${piece === null ? "" : ` piece ${piece}`} of ${n}: ` +
    `${shape}, ${chunk.bytes} bytes, cost ${(chunk.cost / 1e6).toFixed(1)}M`;
  if (DRY_RUN) {
    log(`raw: dry run: would send ${what}`);
    return "work";
  }
  const t0 = Date.now();
  const r = await actor.push_raw(hash, BigInt(pos), chunk.entries);
  const ms = Date.now() - t0;
  if ("err" in r) {
    rawAnswered = null;
    logErr(`raw: ${what} (${ms} ms): ${r.err}`);
    return "error";
  }
  countComplete(r.ok);
  if (r.ok.complete) {
    rawAnswered = null;
    rawDone = { hash: displayHex(hash), at: Date.now() };
  } else {
    rawAnswered = { hash, pos: Number(r.ok.pos), piece: r.ok.piece.length === 0 ? null : Number(r.ok.piece[0]), height: r.ok.height, at: Date.now() };
  }
  log(`raw: accepted ${what} height=${r.ok.height}${r.ok.complete ? " complete" : ""} (${ms} ms) | blocks since start: ${rawBlocks}`);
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
    else if (outcome !== "work") await sleep(POLL_INTERVAL_S * 1000);
  }
}

// --until-idle: the uploads take turns, each as long as it has work (the
// raw upload waits for the wtxids of the block it's at).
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
  log(`  bitcoind = ${BTC_RPC_HOST}:${BTC_RPC_PORT}`);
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
