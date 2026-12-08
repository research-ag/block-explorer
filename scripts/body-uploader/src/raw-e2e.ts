/**
 * End-to-end run of the raw-uploader with real blocks, against the local
 * harness canister test/e2e/RawHarness.mo (block_explorer's wtxid and raw
 * uploads, inspect and HTTP routes, on a chain rooted at any mainnet
 * header).
 *
 * Each argument is a case: a height, or a range `a-b` of consecutive
 * heights. For each case the harness is reset at the header before the
 * first block, and the root's and each block's header and body go in (as
 * the header and txid uploads would put them). Then:
 *   - wtxids under a wrong W, which inspect must reject;
 *   - the wtxid upload alone, then, where the raw upload stands, the first
 *     raw chunk with a byte changed (rejected) and unchanged (accepted);
 *   - the raw-uploader itself (dist/raw-uploader.js --until-idle), or with
 *     RACERS=n, n of them at once as daemons, racing for every chunk, until
 *     the canister has stored the last block;
 *   - the canister's status and expected_next: every block stored, nothing
 *     pending;
 *   - what it serves, against bitcoind: /api/block/:hash/raw against
 *     getblock(hash, 0); size, weight and tx_count against getblock(hash, 1);
 *     /api/tx/:txid/hex for the coinbase, the largest transaction and the
 *     last against getrawtransaction.
 *
 * The harness, built and installed on the project's local network (from the
 * repository root; the wasm-opt pass as `mops build` makes it, since
 * inspect's cost model assumes it):
 *
 *   icp network start -d
 *   $(mops toolchain bin moc) $(mops sources) -o /tmp/h.wasm test/e2e/RawHarness.mo
 *   $(mops toolchain bin wasm-opt) -O3 -g --enable-bulk-memory \
 *     --enable-nontrapping-float-to-int --enable-sign-ext /tmp/h.wasm -o /tmp/h.wasm
 *   icp canister create --detached -n local --identity anonymous -q
 *   icp canister install <id> --wasm /tmp/h.wasm -n local --identity anonymous
 *
 * Then, with bitcoind's RPC reachable:
 *
 *   CANISTER_ID=<id> IC_URL=http://localhost:8001 BTC_RPC_HOST=... \
 *     node dist/raw-e2e.js 774628 955609 976949-976951
 *
 * A body over Esplora.MAX_BODY (a canister's reply is at most 3 MiB) comes
 * in pieces: the reply's first, then http_request_streaming_callback's, as
 * the HTTP gateway streams them. It must be served whole and in more than
 * one piece: /block/:hash/raw of block 774,628, and /tx/:txid/hex and /raw
 * of its 3.9 MB transaction.
 */

import { spawn } from "node:child_process";

import { HttpAgent, Actor, AnonymousIdentity } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE } from "../block_explorer.did.js";

import {
  type Block, displayHex, equal, parseBlock, rawChunk, strippedBytes, toHex, wtxidChunk,
} from "./raw-upload.js";

const BTC_RPC_URL  = `http://${process.env.BTC_RPC_HOST ?? "127.0.0.1"}:${process.env.BTC_RPC_PORT ?? 8332}/`;
const BTC_RPC_AUTH = "Basic " + Buffer.from(`${process.env.BTC_RPC_USER ?? "bitcoin"}:${process.env.BTC_RPC_PASSWORD ?? "changeme"}`).toString("base64");
const IC_URL = process.env.IC_URL ?? "http://localhost:8001";
const CANISTER_ID = process.env.CANISTER_ID ?? "";
if (!CANISTER_ID) {
  console.error("CANISTER_ID (the harness) is required");
  process.exit(2);
}

async function btcRpc<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(BTC_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": BTC_RPC_AUTH },
    body: JSON.stringify({ jsonrpc: "1.0", id: method, method, params }),
  });
  if (!res.ok) throw new Error(`bitcoind RPC ${method} HTTP ${res.status}`);
  const body = await res.json() as { result: T; error: unknown };
  if (body.error) throw new Error(`bitcoind RPC ${method} error: ${JSON.stringify(body.error)}`);
  return body.result;
}

// ---------------------------------------------------------------------------
// The harness's own methods; the uploads' through block_explorer's IDL.
// ---------------------------------------------------------------------------

type R = { ok: bigint } | { err: string };
type Token = { route: string; hash: Uint8Array | number[]; pos: bigint; size: bigint; offset: bigint };
interface HttpResponse {
  status_code: number;
  headers: [string, string][];
  body: Uint8Array | number[];
  streaming_strategy: [] | [{ Callback: { callback: unknown; token: Token } }];
}
interface Harness {
  reset(root: Uint8Array): Promise<void>;
  push_header(raw: Uint8Array): Promise<R>;
  push_body(hash: Uint8Array, txids: Uint8Array[], coinbase: Uint8Array): Promise<R>;
  http_request(req: { method: string; url: string; headers: [string, string][]; body: Uint8Array }): Promise<HttpResponse>;
  http_request_streaming_callback(token: Token): Promise<{ body: Uint8Array | number[]; token: [] | [Token] }>;
}

const harnessIdl: IDL.InterfaceFactory = ({ IDL }) => {
  const Bytes = IDL.Vec(IDL.Nat8);
  const Res = IDL.Variant({ ok: IDL.Nat, err: IDL.Text });
  const Headers = IDL.Vec(IDL.Tuple(IDL.Text, IDL.Text));
  const Token = IDL.Record({ route: IDL.Text, hash: Bytes, pos: IDL.Nat, size: IDL.Nat, offset: IDL.Nat });
  const Piece = IDL.Record({ body: Bytes, token: IDL.Opt(Token) });
  const Callback = IDL.Func([Token], [Piece], ["query"]);
  return IDL.Service({
    reset: IDL.Func([Bytes], [], []),
    push_header: IDL.Func([Bytes], [Res], []),
    push_body: IDL.Func([Bytes, IDL.Vec(Bytes), Bytes], [Res], []),
    http_request: IDL.Func(
      [IDL.Record({ method: IDL.Text, url: IDL.Text, headers: Headers, body: Bytes })],
      [IDL.Record({
        status_code: IDL.Nat16,
        headers: Headers,
        body: Bytes,
        streaming_strategy: IDL.Opt(IDL.Variant({ Callback: IDL.Record({ callback: Callback, token: Token }) })),
      })],
      ["query"],
    ),
    http_request_streaming_callback: IDL.Func([Token], [Piece], ["query"]),
  });
};

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

// Esplora.MAX_BODY: a reply is at most 3 MiB, with 1 KiB for the rest.
const MAX_BODY = 3_145_728 - 1_024;

type Got = { status: number; body: Uint8Array; pieces: number } | { error: string };

// The route serves `want`: whole, and over MAX_BODY in more than one piece.
function served(got: Got, want: Uint8Array): boolean {
  if ("error" in got) return false;
  return got.status === 200 && equal(got.body, want) && (want.length > MAX_BODY) === (got.pieces > 1);
}

function shown(got: Got): string {
  if ("error" in got) return `: ${got.error}`;
  const text = got.status === 200 ? `${got.body.length} bytes in ${got.pieces} piece${got.pieces === 1 ? "" : "s"}` : Buffer.from(got.body).toString().slice(0, 120);
  return ` [${got.status}: ${text}]`;
}

let checks = 0;
const failures: string[] = [];
function check(ok: boolean, what: string) {
  checks += 1;
  if (!ok) failures.push(what);
  console.log(`${ok ? "  ok  " : "  FAIL"} ${what}`);
}

function must(r: R, what: string): bigint {
  if ("err" in r) throw new Error(`${what}: ${r.err}`);
  return r.ok;
}

async function rejected(f: () => Promise<unknown>): Promise<string | null> {
  try {
    await f();
    return null;
  } catch (e) {
    return (e instanceof Error ? e.message : String(e)).split("\n").find((l) => /reject|inspect|error/i.test(l)) ?? "rejected";
  }
}

// The route's answer, its body put together from the pieces as the HTTP
// gateway would (http_request_streaming_callback until the token is null).
async function get(h: Harness, url: string): Promise<Got> {
  try {
    const r = await h.http_request({ method: "GET", url, headers: [], body: new Uint8Array(0) });
    const parts = [Uint8Array.from(r.body)];
    let token: Token | undefined = r.streaming_strategy[0]?.Callback.token;
    while (token !== undefined) {
      const p = await h.http_request_streaming_callback(token);
      parts.push(Uint8Array.from(p.body));
      token = p.token[0];
    }
    return { status: r.status_code, body: new Uint8Array(Buffer.concat(parts)), pieces: parts.length };
  } catch (e) {
    const lines = (e instanceof Error ? e.message : String(e)).split("\n").map((l) => l.trim());
    return { error: lines.filter((l) => /^(Reject code|Reject text|Error code)/.test(l)).join(" | ") || lines[0] };
  }
}

const RACERS = Number(process.env.RACERS ?? 1);
const UPLOADER = new URL("./raw-uploader.js", import.meta.url).pathname;

function runUploader(env: Record<string, string> = {}): Promise<number> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [UPLOADER, "--until-idle"], { env: { ...process.env, CANISTER_ID, IC_URL, ...env }, stdio: "inherit" });
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

// RACERS daemons at once, until the canister has stored `last` (0), or
// for at most two minutes (1).
async function race(be: _SERVICE, last: Uint8Array): Promise<number> {
  const children = Array.from({ length: RACERS }, (_, i) => {
    const child = spawn(process.execPath, [UPLOADER], {
      env: { ...process.env, CANISTER_ID, IC_URL, POLL_INTERVAL: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const out of [child.stdout, child.stderr]) {
      out.on("data", (d: Buffer) => process.stdout.write(d.toString().replace(/^(?=.)/gm, `[racer ${i}] `)));
    }
    // Listened for from the start: a racer may exit before the cleanup.
    const exited = new Promise<void>((r) => child.once("exit", () => r()));
    return { child, exited };
  });
  const t0 = Date.now();
  let code = 1;
  while (Date.now() - t0 < 120_000) {
    const s = await be.status();
    const n = s.newest[0];
    if (n !== undefined && equal(Uint8Array.from(n.hash), last) && s.in_progress.length === 0) {
      code = 0;
      break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  for (const { child } of children) if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  await Promise.all(children.map((c) => c.exited));
  return code;
}

// ---------------------------------------------------------------------------
// One case
// ---------------------------------------------------------------------------

async function fetchBlock(height: number): Promise<{ hashHex: string; raw: Uint8Array; block: Block }> {
  const hashHex = await btcRpc<string>("getblockhash", [height]);
  const raw = Buffer.from(await btcRpc<string>("getblock", [hashHex, 0]), "hex");
  const hash = Uint8Array.from(Buffer.from(hashHex, "hex")).reverse();
  return { hashHex, raw: new Uint8Array(raw), block: parseBlock(new Uint8Array(raw), hash) };
}

async function pushBody(h: Harness, b: Block, what: string) {
  must(await h.push_body(b.hash, b.txs.map((t) => t.txid), strippedBytes(b.txs[0])), `push_body ${what}`);
}

async function runCase(h: Harness, be: _SERVICE, first: number, last: number) {
  console.log(`\n=== heights ${first}..${last} ===`);
  const root = await fetchBlock(first - 1);
  await h.reset(root.block.header);
  await pushBody(h, root.block, `root ${first - 1}`);
  const blocks: { height: number; hashHex: string; raw: Uint8Array; block: Block }[] = [];
  for (let height = first; height <= last; height += 1) {
    const b = await fetchBlock(height);
    blocks.push({ height, ...b });
    must(await h.push_header(b.block.header), `push_header ${height}`);
    await pushBody(h, b.block, `${height}`);
    const big = Math.max(...b.block.txs.map((t) => t.raw.length));
    console.log(`  block ${height} ${b.hashHex}: ${b.block.txs.length} txs, ${b.raw.length} bytes, largest tx ${big}, ` +
      `${b.block.commitment ? "with" : "WITHOUT"} a witness commitment`);
  }

  // Hostile chunks, before the uploader: inspect must reject them.
  const b0 = blocks[0].block;
  if (b0.commitment) {
    const c = wtxidChunk(b0, 0);
    const wrongW = Uint8Array.from(b0.w!);
    wrongW[0] ^= 1;
    const why = await rejected(() => be.push_wtxids(b0.hash, { first: { w: wrongW, reserved: b0.reserved! } }, c.wtxids, c.proof));
    check(why !== null, `a wtxid chunk under a wrong W is rejected (${why})`);
  }

  // The wtxid upload alone, so the raw upload stands at the first block's
  // first transaction; there, a raw chunk with a byte changed must be
  // rejected, and the same chunk unchanged accepted.
  const wcode = await runUploader({ UPLOADS: "wtxids" });
  check(wcode === 0, `the wtxid upload ran until idle (exit ${wcode})`);
  const at = (await be.expected_next()).raw;
  check("raw" in at && equal(Uint8Array.from(at.raw.hash), b0.hash) && at.raw.pos === 0n && at.raw.piece.length === 0,
    `the raw upload stands at transaction 0 of ${first}`);
  const c0 = rawChunk(b0, 0, null);
  const k = c0.entries.map((e) => "whole" in e).lastIndexOf(true); // the coinbase at least
  const entries = c0.entries.slice(0, k + 1);
  const bad = Uint8Array.from((entries[k] as { whole: Uint8Array }).whole);
  bad[bad.length - 5] ^= 1;
  const why = await rejected(() => be.push_raw(b0.hash, 0n, [...entries.slice(0, k), { whole: bad }]));
  const after = await be.status();
  check(why !== null && after.in_progress.length === 0,
    `a raw chunk with a byte changed in transaction ${k} is rejected, and nothing is begun (${why})`);
  const control = await be.push_raw(b0.hash, 0n, entries);
  check("ok" in control && control.ok.pos === BigInt(k + 1), `the same chunk unchanged is accepted (${JSON.stringify(control, (_, v) => typeof v === "bigint" ? v.toString() : v)})`);

  if (RACERS > 1) {
    const code = await race(be, blocks[blocks.length - 1].block.hash);
    check(code === 0, `${RACERS} racing uploaders stored every block`);
  } else {
    const code = await runUploader();
    check(code === 0, `the uploader ran until idle (exit ${code})`);
  }

  const s = await be.status();
  const newest = s.newest[0];
  check(newest !== undefined && equal(Uint8Array.from(newest.hash), blocks[blocks.length - 1].block.hash),
    `status: the newest stored block is ${last}`);
  check(Number(s.records) === blocks.length && s.in_progress.length === 0 && s.invalid_block.length === 0 && !s.halted,
    `status: ${s.records} records, nothing in progress, nothing invalid, not halted`);
  const next = await be.expected_next();
  check("waiting" in next.raw && "txids" in next.raw.waiting.reason && "waiting" in next.wtxids,
    `expected_next: both uploads wait for the next block's txids (${JSON.stringify(next, (_, v) => typeof v === "bigint" ? v.toString() : v)})`);

  for (const { height, hashHex, raw, block } of blocks) {
    const r = await get(h, `/api/block/${hashHex}/raw`);
    check(served(r, raw), `${height}: /block/:hash/raw is getblock(hash, 0) (${raw.length} bytes)${shown(r)}`);
    const v = await btcRpc<{ size: number; weight: number; nTx: number }>("getblock", [hashHex, 1]);
    const j = await get(h, `/api/block/${hashHex}`);
    const json = "status" in j ? JSON.parse(Buffer.from(j.body).toString()) : {};
    check(json.size === v.size && json.weight === v.weight && json.tx_count === v.nTx,
      `${height}: size ${json.size}/${v.size}, weight ${json.weight}/${v.weight}, tx_count ${json.tx_count}/${v.nTx}`);
    const txs = block.txs;
    const largest = txs.reduce((m, t, i) => (t.raw.length > txs[m].raw.length ? i : m), 0);
    for (const i of [...new Set([0, largest, txs.length - 1])]) {
      const txid = displayHex(txs[i].txid);
      const want = await btcRpc<string>("getrawtransaction", [txid, 0, hashHex]);
      const t = await get(h, `/api/tx/${txid}/hex`);
      check(served(t, Buffer.from(want)), `${height}: /tx/:txid/hex of transaction ${i} (${txs[i].raw.length} bytes)${shown(t)}`);
      const tr = await get(h, `/api/tx/${txid}/raw`);
      check(served(tr, txs[i].raw), `${height}: /tx/:txid/raw of transaction ${i}${shown(tr)}`);
      if (i === 0) check(want === toHex(txs[0].raw), `${height}: the coinbase from bitcoind is the block's`);
    }
  }
}

async function main() {
  const agent = await HttpAgent.create({ host: IC_URL, identity: new AnonymousIdentity() });
  await agent.fetchRootKey();
  const h = Actor.createActor<Harness>(harnessIdl, { agent, canisterId: CANISTER_ID });
  const be = Actor.createActor<_SERVICE>(idlFactory, { agent, canisterId: CANISTER_ID });
  const cases = process.argv.slice(2);
  if (cases.length === 0) throw new Error("give heights or ranges a-b");
  for (const c of cases) {
    const [a, b] = c.includes("-") ? c.split("-").map(Number) : [Number(c), Number(c)];
    await runCase(h, be, a, b);
  }
  console.log(`\n${checks} checks, ${failures.length} failures`);
  for (const f of failures) console.log(`  FAIL ${f}`);
  process.exit(failures.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
