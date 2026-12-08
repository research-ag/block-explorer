/**
 * snapshot-loader
 *
 * Loads the UTXO snapshot into the block_explorer canister (step 1d of
 * docs/utxo-set-spec.md): the chunks that `scripts/utxo-snapshot.py cut`
 * wrote, each with its RFC 6962 proof against the root that the upgrade
 * pinned, through `load_chunk`.
 *
 *   CANISTER_ID=5alk6-kyaaa-aaaag-ay2sq-cai IDENTITY_JSON=... \
 *     node dist/snapshot-loader.js WORK
 *
 * WORK holds chunks.bin and index.json (root, count, offsets, the height S
 * and its block hash). At the start the loader hashes every chunk, checks
 * the root against index.json, and checks index.json against the pin in
 * the canister's status: a snapshot that isn't the pinned one is never
 * sent.
 *
 * Stateless, like the uploaders: at the start, and after an error, it asks
 * `expected_next` which chunk the canister expects (#loading { chunk;
 * count }) and sends that one. After an update it sends the chunk the
 * update named: the reply's `next`, or the n of a refusal "expects chunk n
 * of m". It doesn't ask the query again there: a replica a round behind
 * can still name the chunk just applied, and the re-send is refused and
 * costs a 2 MB upload. A chunk another loader sent first is refused by the
 * update (inspect makes no check of load_chunk), and that refusal names
 * the chunk to send next. A chunk's call runs over several rounds (DTS), and after one the
 * canister may wait a few rounds before it runs the next (the replica's
 * heap-delta rate limit): the loader waits for each answer, polling. Once the canister stops saying #loading, the load
 * is done and the loader exits (0). A halted set exits with 1.
 *
 * Environment variables (all optional with shown defaults):
 *   IC_URL=https://icp0.io
 *   CANISTER_ID=                          # required
 *   IDENTITY_JSON=                        # path; if unset, anonymous identity
 *   POLL_INTERVAL=30                      # seconds to wait after an error
 *                                         # (none after a refusal that names
 *                                         # the expected chunk)
 *
 * Flags:
 *   --check     hash the chunks, check them against index.json and the pin,
 *               send nothing
 *   --once      one chunk, then exit
 */

import * as fs from "node:fs";
import { join } from "node:path";

import { HttpAgent, Actor, AnonymousIdentity, polling } from "@icp-sdk/core/agent";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE } from "../block_explorer.did.js";

import { Tree, leafHash } from "./snapshot-tree.js";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const IC_URL          = process.env.IC_URL          ?? "https://icp0.io";
const CANISTER_ID     = process.env.CANISTER_ID     ?? "";
const IDENTITY_JSON   = process.env.IDENTITY_JSON   ?? "";
const POLL_INTERVAL_S = Number(process.env.POLL_INTERVAL ?? 30);
const CHECK           = process.argv.includes("--check");
const ONCE            = process.argv.includes("--once");
const WORK            = process.argv.slice(2).find((a) => !a.startsWith("--"));

function log(msg: string): void {
  console.log(`${new Date().toISOString()} ${msg}`);
}
function logErr(msg: string): void {
  console.error(`${new Date().toISOString()} ERROR ${msg}`);
}

// ---------------------------------------------------------------------------
// The snapshot on disk
// ---------------------------------------------------------------------------

type Index = { root: string; count: number; offsets: number[]; height: number; hash: string; coins: number };

function readIndex(dir: string): Index {
  const ix = JSON.parse(fs.readFileSync(join(dir, "index.json"), "utf8")) as Index;
  if (ix.offsets.length !== ix.count + 1) throw new Error(`index.json: ${ix.offsets.length} offsets for ${ix.count} chunks`);
  return ix;
}

function readChunk(fd: number, ix: Index, i: number): Uint8Array {
  const start = ix.offsets[i];
  const n = ix.offsets[i + 1] - start;
  const buf = Buffer.alloc(n);
  let got = 0;
  while (got < n) {
    const r = fs.readSync(fd, buf, got, n - got, start + got);
    if (r === 0) throw new Error(`chunks.bin ends inside chunk ${i}`);
    got += r;
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, n);
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------------------
// The canister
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

// A chunk's call runs over several rounds (DTS), longer than the sync
// call's wait: the agent then polls. It polls every half second, not with
// the default backoff, which would add seconds to every call, and gives up
// on a request after 10 minutes (the loop then asks expected_next where
// the load is). The clock is per request: the agent's timeout() starts
// when it is made, so one shared instance would expire for every call.
const POLL_MS = 500;
const POLL_LIMIT_MS = 10 * 60 * 1000;
const firstPoll = new Map<string, number>();
const loadPolling: polling.PollStrategy = async (_target, requestId) => {
  const key = Buffer.from(requestId).toString("hex");
  const now = Date.now();
  if (firstPoll.size > 1000) for (const [k, t] of firstPoll) if (now - t > POLL_LIMIT_MS) firstPoll.delete(k);
  const t0 = firstPoll.get(key) ?? now;
  firstPoll.set(key, t0);
  if (now - t0 > POLL_LIMIT_MS) {
    firstPoll.delete(key);
    throw new Error(`no answer to request ${key} after ${POLL_LIMIT_MS / 60_000} minutes`);
  }
  await new Promise((resolve) => setTimeout(resolve, POLL_MS));
};
const LOAD_POLLING = { strategy: loadPolling };

async function makeActor(): Promise<_SERVICE> {
  const agent = await HttpAgent.create({ host: IC_URL, identity: makeIdentity() });
  if (!MAINNET_HOSTS.some((h) => IC_URL.includes(h))) await agent.fetchRootKey();
  return Actor.createActor<_SERVICE>(idlFactory, { agent, canisterId: CANISTER_ID, pollingOptions: LOAD_POLLING });
}

// The agent's first line, and the replica's reject text and error code.
function errText(e: unknown): string {
  const lines = (e instanceof Error ? e.message : String(e)).split("\n").map((l) => l.trim()).filter((l) => l !== "");
  return [lines[0], ...lines.filter((l) => /^(Reject text|Error code):/.test(l))].join(" ");
}

let shuttingDown = false;
function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(done, ms);
    const tick = setInterval(() => { if (shuttingDown) done(); }, 500);
    function done() { clearTimeout(t); clearInterval(tick); resolve(); }
  });
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<number> {
  if (!WORK || !CANISTER_ID) {
    console.error("usage: CANISTER_ID=... node dist/snapshot-loader.js WORK [--check | --once]");
    return 2;
  }
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => { log(`signal ${sig} received, shutting down`); shuttingDown = true; });

  const ix = readIndex(WORK);
  const fd = fs.openSync(join(WORK, "chunks.bin"), "r");
  if (fs.fstatSync(fd).size !== ix.offsets[ix.count]) throw new Error(`chunks.bin has ${fs.fstatSync(fd).size} bytes, index.json says ${ix.offsets[ix.count]}`);
  log(`snapshot at ${ix.height} (${ix.hash}): ${ix.count} chunks, ${ix.offsets[ix.count]} bytes, ${ix.coins} coins`);

  // Every chunk hashed; the root must be index.json's.
  const t0 = Date.now();
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < ix.count; i++) leaves.push(leafHash(readChunk(fd, ix, i)));
  const tree = new Tree(leaves);
  const root = tree.root();
  if (hex(root) !== ix.root) throw new Error(`the chunks' root ${hex(root)} isn't index.json's ${ix.root}`);
  log(`root ${hex(root)} checked over ${ix.count} chunks (${((Date.now() - t0) / 1000).toFixed(0)} s)`);

  // index.json must be what the upgrade pinned.
  const actor = await makeActor();
  const set = (await actor.status()).set;
  if (set.length === 0) throw new Error("the canister has no UTXO set: no pin to load against");
  const pin = set[0].pin;
  const pinHash = Uint8Array.from(Buffer.from(ix.hash, "hex")).reverse(); // index.json: display order
  const mismatch: string[] = [];
  if (!equal(Uint8Array.from(pin.root), root)) mismatch.push(`root ${hex(Uint8Array.from(pin.root))}`);
  if (Number(pin.count) !== ix.count) mismatch.push(`count ${pin.count}`);
  if (Number(pin.height) !== ix.height) mismatch.push(`height ${pin.height}`);
  if (!equal(Uint8Array.from(pin.hash), pinHash)) mismatch.push(`hash ${hex(Uint8Array.from(pin.hash).reverse())}`);
  if (mismatch.length > 0) throw new Error(`the canister's pin differs from index.json: ${mismatch.join(", ")}`);
  log("index.json is the canister's pin");
  if (CHECK) return 0;

  let sent = 0;
  let coins = 0n;
  const started = Date.now();
  // The chunk the last update named: its reply's `next`, or the n of a
  // refusal "expects chunk n of m". An update answers from the replicated
  // state; `expected_next` is a query, and a replica a round behind can
  // still name the chunk just applied, whose re-send is refused and costs a
  // 2 MB upload. null: ask `expected_next`.
  let named: number | null = null;
  while (!shuttingDown) {
    try {
      let i: number;
      if (named !== null) {
        i = named;
        named = null;
      } else {
        const next = (await actor.expected_next()).raw;
        if ("halted" in next) {
          logErr("the canister's set is halted");
          return 1;
        }
        if (!("loading" in next)) {
          log(`the snapshot is loaded (expected next: ${Object.keys(next)[0]}); ${sent} chunks sent by this loader`);
          return 0;
        }
        i = Number(next.loading.chunk);
        if (Number(next.loading.count) !== ix.count) throw new Error(`the canister expects ${next.loading.count} chunks, index.json has ${ix.count}`);
      }
      const chunk = readChunk(fd, ix, i);
      const t = Date.now();
      const r = await actor.load_chunk(BigInt(i), chunk, tree.path(i));
      const ms = Date.now() - t;
      if ("err" in r) {
        logErr(`chunk ${i} (${chunk.length} bytes, ${ms} ms): ${r.err}`);
        const m = /^expects chunk (\d+) of (\d+)$/.exec(r.err);
        if (m !== null && Number(m[2]) === ix.count && Number(m[1]) < ix.count && Number(m[1]) !== i) {
          named = Number(m[1]);
          continue;
        }
        await sleep(POLL_INTERVAL_S * 1000);
        continue;
      }
      sent += 1;
      coins += r.ok.coins;
      if (!r.ok.complete && Number(r.ok.next) < ix.count) named = Number(r.ok.next);
      if (sent % 10 === 1 || r.ok.complete) {
        const rate = sent / ((Date.now() - started) / 1000);
        const left = (ix.count - Number(r.ok.next)) / rate;
        log(`chunk ${i} of ${ix.count}: ${r.ok.coins} coins, ${chunk.length} bytes (${ms} ms) | ${sent} sent, ${coins} coins, ${(3600 * rate).toFixed(0)} chunks/h, ~${(left / 3600).toFixed(1)} h left`);
      }
      if (ONCE) return 0;
    } catch (e) {
      logErr(errText(e));
      await sleep(POLL_INTERVAL_S * 1000);
    }
  }
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => { logErr(`fatal: ${err?.stack ?? err}`); process.exit(1); },
);
