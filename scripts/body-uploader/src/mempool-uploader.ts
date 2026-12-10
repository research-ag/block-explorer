/**
 * mempool-uploader
 *
 * Sends a Bitcoin Core node's mempool to the block_explorer canister
 * (push_mempool; step 2c of docs/utxo-set-spec.md, src/block_explorer/
 * Mempool.mo), and compares the two (--compare).
 *
 * Design: stateless towards the canister. Each pass reads the node's
 * mempool (`getrawmempool true`) and the canister's (`mempool_txids`), and
 * sends what the node has and the canister doesn't, parents first. So the
 * first pass sends the whole mempool, and so does the first pass after an
 * upgrade that dropped the canister's mempool: nothing needs restarting.
 *
 * A pass cuts what it sends into batches of at most BATCH_SIZE
 * transactions (and MAX_BATCH_BYTES bytes), each asked about first with the
 * free query `mempool_precheck` (the update's filter, no scripts): only
 * what passes it goes in the update, cut again where the canister's cost
 * estimate would pass BATCH_COST (a single transaction over it goes
 * alone). An update that inspect refuses is tried once more after
 * RETRY_MS (the replica that took it may lag behind the previous batch),
 * then split in halves; a single transaction refused twice waits like a
 * rejected one. inspect refuses by trapping too, on its instruction limit. A batch the update finds over its limit (its estimate
 * plus the filter's instructions) is split in halves at once.
 *
 * Rejections: one for a failing script is final for the process's life
 * (sending it again would cost the verification again). Any other (inputs
 * missing, a conflict, the cap, non-final, a refusal in inspect) is stale
 * after RETRY_AFTER seconds: the transaction is asked about again, by the
 * free precheck first.
 *
 * Bitcoin Core's RPC is plain HTTP with the password in every request, so
 * the node must be local: a BTC_RPC_HOST other than a loopback address is
 * refused unless BTC_RPC_REMOTE=1 says that the path to it is encrypted
 * (an SSH tunnel, a TLS proxy) or otherwise trusted.
 *
 * Environment variables (all optional with shown defaults):
 *   BTC_RPC_HOST=127.0.0.1                # loopback, or BTC_RPC_REMOTE=1
 *   BTC_RPC_PORT=8332
 *   BTC_RPC_USER=bitcoin
 *   BTC_RPC_PASSWORD=changeme
 *   IC_URL=https://icp0.io
 *   CANISTER_ID=                          # required
 *   IDENTITY_JSON=                        # path; if unset, anonymous identity
 *   BATCH_SIZE=100                        # transactions per update, 1..1000
 *   POLL_INTERVAL=10                      # seconds between passes
 *   RETRY_AFTER=600                       # seconds before a stale rejection
 *                                         # is asked about again
 *
 * Flags:
 *   --once         one pass, then exit
 *   --dry-run      precheck only, send nothing
 *   --compare      the node's txids against the canister's, with the
 *                  precheck's reasons for what only the node has; exit
 */

import * as fs from "node:fs";

import { HttpAgent, Actor, AnonymousIdentity } from "@icp-sdk/core/agent";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE, Verdict } from "../block_explorer.did.js";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const BTC_RPC_HOST     = process.env.BTC_RPC_HOST     ?? "127.0.0.1";
const BTC_RPC_PORT     = Number(process.env.BTC_RPC_PORT ?? 8332);
const BTC_RPC_USER     = process.env.BTC_RPC_USER     ?? "bitcoin";
const BTC_RPC_PASSWORD = process.env.BTC_RPC_PASSWORD ?? "changeme";
const BTC_RPC_REMOTE   = process.env.BTC_RPC_REMOTE === "1";

const IC_URL          = process.env.IC_URL          ?? "https://icp0.io";
const CANISTER_ID     = required("CANISTER_ID");
const IDENTITY_JSON   = process.env.IDENTITY_JSON   ?? "";

// The canister's limits (Mempool.mo, main.mo): MAX_BATCH transactions,
// BATCH_LIMIT instructions estimated, MEMPOOL_ARG_LIMIT bytes of argument.
const MAX_BATCH       = 1000;
const BATCH_COST      = 1_800_000_000n;
const MAX_BATCH_BYTES = 1_800_000;
// mempool_txids answers at most this many txids a page.
const TXIDS_PAGE      = 10_000;

const BATCH_SIZE      = Number(process.env.BATCH_SIZE ?? 100);
const POLL_INTERVAL_S = Number(process.env.POLL_INTERVAL ?? 10);
const RETRY_AFTER_S   = Number(process.env.RETRY_AFTER ?? 600);
const DRY_RUN         = process.argv.includes("--dry-run");
const ONCE            = process.argv.includes("--once");
const COMPARE         = process.argv.includes("--compare");

const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|::1|\[::1\])$/;
if (!LOOPBACK.test(BTC_RPC_HOST) && !BTC_RPC_REMOTE) {
  console.error(`BTC_RPC_HOST=${BTC_RPC_HOST} isn't a loopback address: the RPC password would cross the network in clear text. ` +
    `Use a tunnel to a local port, or set BTC_RPC_REMOTE=1 if the path is encrypted or trusted.`);
  process.exit(2);
}
if (!Number.isInteger(BATCH_SIZE) || BATCH_SIZE < 1 || BATCH_SIZE > MAX_BATCH) {
  console.error(`BATCH_SIZE must be an integer in 1..${MAX_BATCH}, got ${process.env.BATCH_SIZE}`);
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

// The agent's first line, and the replica's reject text and error code.
function errText(e: unknown): string {
  const lines = (e instanceof Error ? e.message : String(e)).split("\n").map((l) => l.trim()).filter((l) => l !== "");
  return [lines[0], ...lines.filter((l) => /^(Reject text|Error code):/.test(l))].join(" ");
}

// inspect refuses a message by answering false, or by trapping: a large
// transaction's checks after the filter's last stop can take it past its
// 200M instructions (spec, "A large single transaction"). Both are free.
function refusedInInspect(e: unknown): boolean {
  const m = e instanceof Error ? e.message : String(e);
  return m.includes("canister_inspect_message explicitly refused") || m.includes(INSPECT_INSTRUCTION_LIMIT);
}
const INSPECT_INSTRUCTION_LIMIT = "exceeded the limit of 200000000 instructions";

// ---------------------------------------------------------------------------
// Bitcoin Core JSON-RPC
// ---------------------------------------------------------------------------

// An IPv6 literal goes in brackets in a URL.
const BTC_RPC_URL  = `http://${BTC_RPC_HOST.includes(":") && !BTC_RPC_HOST.startsWith("[") ? `[${BTC_RPC_HOST}]` : BTC_RPC_HOST}:${BTC_RPC_PORT}/`;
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

// One JSON-RPC batch: a result per call, null where the call failed (a
// transaction that left the mempool in the meantime).
async function btcRpcBatch<T = unknown>(method: string, params: unknown[][]): Promise<(T | null)[]> {
  if (params.length === 0) return [];
  const res = await fetch(BTC_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": BTC_RPC_AUTH },
    body: JSON.stringify(params.map((p, i) => ({ jsonrpc: "1.0", id: i, method, params: p }))),
  });
  if (!res.ok) throw new Error(`bitcoind RPC batch ${method} HTTP ${res.status}: ${await res.text()}`);
  const body = await res.json() as { id: number; result: T; error: unknown }[];
  const out: (T | null)[] = new Array(params.length).fill(null);
  for (const r of body) if (!r.error) out[r.id] = r.result;
  return out;
}

type MempoolEntry = { time: number; depends: string[]; vsize: number; fees?: { base: number } };

// The node's mempool, parents first (Kahn's order over `depends`; among
// transactions free to go, the earlier seen first).
async function nodeMempool(): Promise<{ order: string[]; entries: Record<string, MempoolEntry> }> {
  const entries = await btcRpc<Record<string, MempoolEntry>>("getrawmempool", [true]);
  const waiting = new Map<string, number>();
  const children = new Map<string, string[]>();
  for (const [txid, e] of Object.entries(entries)) {
    const parents = e.depends.filter((p) => p in entries);
    waiting.set(txid, parents.length);
    for (const p of parents) {
      const cs = children.get(p);
      if (cs) cs.push(txid); else children.set(p, [txid]);
    }
  }
  const byTime = (a: string, b: string) => entries[a].time - entries[b].time || (a < b ? -1 : 1);
  let ready = [...waiting].filter(([, n]) => n === 0).map(([t]) => t).sort(byTime);
  const order: string[] = [];
  while (ready.length > 0) {
    const next: string[] = [];
    for (const t of ready) {
      order.push(t);
      for (const c of children.get(t) ?? []) {
        const n = waiting.get(c)! - 1;
        waiting.set(c, n);
        if (n === 0) next.push(c);
      }
    }
    ready = next.sort(byTime);
  }
  return { order, entries };
}

// Raw transactions of the node's mempool, kept while it holds them.
const rawCache = new Map<string, Uint8Array>();

async function rawOf(txids: string[]): Promise<Map<string, Uint8Array>> {
  const missing = txids.filter((t) => !rawCache.has(t));
  for (let i = 0; i < missing.length; i += 500) {
    const part = missing.slice(i, i + 500);
    const hexes = await btcRpcBatch<string>("getrawtransaction", part.map((t) => [t, false]));
    part.forEach((t, k) => { const h = hexes[k]; if (h) rawCache.set(t, Buffer.from(h, "hex")); });
  }
  const out = new Map<string, Uint8Array>();
  for (const t of txids) { const r = rawCache.get(t); if (r) out.set(t, r); }
  return out;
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

// Txids: the node's are display hex, the canister's internal byte order.
function displayHex(b: Uint8Array | number[]): string {
  return Buffer.from(Uint8Array.from(b)).reverse().toString("hex");
}

async function canisterTxids(actor: _SERVICE): Promise<Set<string>> {
  const out = new Set<string>();
  let start: [] | [Uint8Array] = [];
  for (;;) {
    const page = await actor.mempool_txids(start, BigInt(TXIDS_PAGE));
    for (const t of page.txids) out.add(displayHex(t));
    if (page.next.length === 0) return out;
    start = [Uint8Array.from(page.next[0])];
  }
}

// ---------------------------------------------------------------------------
// Rejections
// ---------------------------------------------------------------------------

// A failing script: final. Anything else: asked about again after
// RETRY_AFTER.
function final(reason: string): boolean {
  return reason.includes("script-verify-flag") || reason.includes("signature check failed");
}

const finalRejections = new Map<string, string>();
const staleAt = new Map<string, { at: number; reason: string }>();

function reject(txid: string, reason: string): void {
  if (final(reason)) finalRejections.set(txid, reason);
  else staleAt.set(txid, { at: Date.now() + RETRY_AFTER_S * 1000, reason });
}

// Why transactions were rejected this pass, by reason without the input.
class Tally {
  counts = new Map<string, number>();
  add(reason: string): void {
    const key = reason.replace(/, input \d+$/, "").replace(/\(.*\)/, "(…)");
    this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
  }
  toString(): string {
    return [...this.counts].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join("; ");
  }
}

// ---------------------------------------------------------------------------
// One pass
// ---------------------------------------------------------------------------

type Stats = { sent: number; calls: number; admitted: number; known: number; rejected: Tally; refused: number };

function cutByCost(txs: { txid: string; raw: Uint8Array; cost: bigint }[]): { txid: string; raw: Uint8Array }[][] {
  const out: { txid: string; raw: Uint8Array }[][] = [];
  let cur: { txid: string; raw: Uint8Array }[] = [];
  let cost = 0n;
  for (const t of txs) {
    if (cur.length > 0 && cost + t.cost > BATCH_COST) { out.push(cur); cur = []; cost = 0n; }
    cur.push(t);
    cost += t.cost;
  }
  if (cur.length > 0) out.push(cur);
  return out;
}

function record(v: Verdict, stats: Stats): void {
  const txid = displayHex(v.txid);
  const o = v.outcome;
  if ("admitted" in o) stats.admitted++;
  else if ("known" in o) stats.known++;
  else if ("rejected" in o) { reject(txid, o.rejected); stats.rejected.add(o.rejected); }
}

async function push(actor: _SERVICE, batch: { txid: string; raw: Uint8Array }[], stats: Stats): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      stats.calls++;
      const r = await actor.push_mempool(batch.map((t) => t.raw));
      if ("err" in r) {
        // The update adds its filter's instructions to the batch's estimate
        // (Mempool.sizeError), which inspect and the precheck don't, so a
        // batch cut at BATCH_COST can be over the limit there. Nothing was
        // admitted: its halves go instead. A single transaction is never
        // over it.
        if (batch.length > 1 && r.err.includes(OVER_BATCH_LIMIT)) { await halves(actor, batch, stats); return; }
        throw new Error(`push_mempool: ${r.err}`);
      }
      for (const v of r.ok) record(v, stats);
      stats.sent += batch.length;
      return;
    } catch (e) {
      if (!refusedInInspect(e)) throw e;
      if (attempt === 0) { await sleep(RETRY_MS); continue; }
      if (batch.length === 1) {
        stats.refused++;
        reject(batch[0].txid, "refused in inspect");
        return;
      }
      await halves(actor, batch, stats);
      return;
    }
  }
}

// A batch's first half, then its second: parents still go first.
async function halves(actor: _SERVICE, batch: { txid: string; raw: Uint8Array }[], stats: Stats): Promise<void> {
  const half = Math.ceil(batch.length / 2);
  await push(actor, batch.slice(0, half), stats);
  await push(actor, batch.slice(half), stats);
}

// The update's #err for a batch over Mempool.BATCH_LIMIT (Mempool.sizeError).
const OVER_BATCH_LIMIT = "over the batch limit";

const RETRY_MS = 1_000;

async function pass(actor: _SERVICE): Promise<void> {
  const [{ order, entries }, have] = await Promise.all([nodeMempool(), canisterTxids(actor)]);
  for (const t of rawCache.keys()) if (!(t in entries)) rawCache.delete(t);
  const now = Date.now();
  for (const [t, s] of staleAt) if (s.at <= now || !(t in entries)) staleAt.delete(t);
  for (const t of finalRejections.keys()) if (!(t in entries)) finalRejections.delete(t);
  const todo = order.filter((t) => !have.has(t) && !finalRejections.has(t) && !staleAt.has(t));
  const stats: Stats = { sent: 0, calls: 0, admitted: 0, known: 0, rejected: new Tally(), refused: 0 };
  const raws = await rawOf(todo);
  const txs = todo.filter((t) => raws.has(t)).map((t) => ({ txid: t, raw: raws.get(t)! }));
  let i = 0;
  while (i < txs.length && !shuttingDown) {
    const batch: { txid: string; raw: Uint8Array }[] = [];
    let bytes = 0;
    while (i < txs.length && batch.length < BATCH_SIZE && (batch.length === 0 || bytes + txs[i].raw.length <= MAX_BATCH_BYTES)) {
      batch.push(txs[i]);
      bytes += txs[i].raw.length;
      i++;
    }
    const pre = await actor.mempool_precheck(batch.map((t) => t.raw));
    if ("err" in pre) throw new Error(`mempool_precheck: ${pre.err}`);
    const ok: { txid: string; raw: Uint8Array; cost: bigint }[] = [];
    pre.ok.forEach((v, k) => {
      const o = v.outcome;
      if ("ok" in o) ok.push({ ...batch[k], cost: o.ok });
      else if ("known" in o) stats.known++;
      else if ("rejected" in o) { reject(batch[k].txid, o.rejected); stats.rejected.add(o.rejected); }
    });
    if (DRY_RUN) { stats.sent += ok.length; continue; }
    for (const part of cutByCost(ok)) await push(actor, part, stats);
  }
  log(
    `node ${order.length}, canister ${have.size}, to send ${todo.length}: ` +
    `${DRY_RUN ? "would send" : "sent"} ${stats.sent} in ${stats.calls} calls, admitted ${stats.admitted}, known ${stats.known}, ` +
    `refused in inspect ${stats.refused}, rejected ${[...stats.rejected.counts.values()].reduce((a, b) => a + b, 0)}` +
    (stats.rejected.counts.size > 0 ? ` (${stats.rejected})` : "") +
    `; waiting: ${staleAt.size} stale, ${finalRejections.size} final`,
  );
}

// ---------------------------------------------------------------------------
// --compare: the node's mempool against the canister's.
// ---------------------------------------------------------------------------

async function compare(actor: _SERVICE): Promise<void> {
  const [{ order, entries }, have] = await Promise.all([nodeMempool(), canisterTxids(actor)]);
  const nodeOnly = order.filter((t) => !have.has(t));
  const canisterOnly = [...have].filter((t) => !(t in entries));
  const both = order.length - nodeOnly.length;
  log(`node ${order.length}, canister ${have.size}: both ${both}, node only ${nodeOnly.length}, canister only ${canisterOnly.length}`);
  // What only the node has, asked about in order, in batches of up to 200
  // and MAX_BATCH_BYTES (each batch's parents first; a child of one in an
  // earlier batch counts as missing its input).
  const raws = await rawOf(nodeOnly);
  const sendable = nodeOnly.filter((t) => raws.has(t));
  const tally = new Tally();
  let passes = 0;
  let i = 0;
  while (i < sendable.length) {
    const part: string[] = [];
    let bytes = 0;
    while (i < sendable.length && part.length < 200 && (part.length === 0 || bytes + raws.get(sendable[i])!.length <= MAX_BATCH_BYTES)) {
      part.push(sendable[i]);
      bytes += raws.get(sendable[i])!.length;
      i++;
    }
    const pre = await actor.mempool_precheck(part.map((t) => raws.get(t)!));
    if ("err" in pre) throw new Error(`mempool_precheck: ${pre.err}`);
    for (const v of pre.ok) {
      const o = v.outcome;
      if ("ok" in o) passes++;
      else if ("known" in o) tally.add("known (in the canister since)");
      else if ("rejected" in o) tally.add(o.rejected);
    }
  }
  log(`node only, by the precheck: ${passes} would pass` + (tally.counts.size > 0 ? `; ${tally}` : ""));
  log(`node only, first: ${nodeOnly.slice(0, 5).join(" ")}`);
  log(`canister only (in a block the node has and the canister hasn't applied, or replaced on the node), first: ${canisterOnly.slice(0, 5).join(" ")}`);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

let shuttingDown = false;

function installSignalHandlers(): void {
  const handle = (sig: string) => {
    if (shuttingDown) process.exit(1);
    log(`${sig}: stopping after the current call`);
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

async function main(): Promise<number> {
  log(`mempool-uploader starting${DRY_RUN ? " (DRY RUN)" : ""}${COMPARE ? " (compare)" : ""}`);
  log(`  bitcoind = ${BTC_RPC_HOST}:${BTC_RPC_PORT}`);
  log(`  canister = ${CANISTER_ID} via ${IC_URL}`);
  log(`  batches of ${BATCH_SIZE}, a pass every ${POLL_INTERVAL_S}s, stale rejections again after ${RETRY_AFTER_S}s`);
  installSignalHandlers();
  const actor = await makeActor();
  if (COMPARE) { await compare(actor); return 0; }
  while (!shuttingDown) {
    try {
      await pass(actor);
    } catch (e) {
      logErr(errText(e));
      if (ONCE) return 1;
    }
    if (ONCE) return 0;
    await sleep(POLL_INTERVAL_S * 1000);
  }
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => { logErr(`fatal: ${err?.stack ?? err}`); process.exit(1); },
);
