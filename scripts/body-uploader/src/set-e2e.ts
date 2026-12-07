/**
 * Step 1c's end-to-end test (docs/utxo-set-spec.md, 1c.5): a UTXO snapshot
 * at height h loaded into the set, blocks h + 1 .. T replayed through the
 * wtxid and raw uploads, and the set compared with our node's
 * dumptxoutset at T, by outpoint, amount and script. Against the local
 * harness canister test/e2e/SetHarness.mo, with mainnet data staged by
 * scripts/utxo-snapshot.py on the node:
 *
 *   dumptxoutset at T, then
 *   utxo-snapshot.py e2e-prepare WORK --height h --tip T
 *     (WORK/blocks/<h..T>.bin; WORK/extra.txt, the coins blocks h+1..T
 *     spend that were created at or below h; WORK/blockstats.json, each
 *     block's fees and fee rates from the node)
 *   utxo-snapshot.py convert DUMP WORK/e2e --heights HEIGHTS --max-height h
 *     --extra WORK/extra.txt --rebase h --expected
 *     (the snapshot: the dump's coins at the sampled heights and the extra
 *     ones, renumbered for a chain rooted at h; prelude.bin, the txids
 *     below h; expected.bin, the dump's coins at the sampled heights and
 *     above h)
 *
 * WORK copied here, the harness built and installed as RawHarness is (see
 * raw-e2e.ts), and topped up (the set's mainnet roots take about 2.3 GiB,
 * which the replica reserves cycles for: `icp canister top-up <id>
 * --amount 50t -n local`), then:
 *
 *   CANISTER_ID=<id> IC_URL=http://localhost:8001 node dist/set-e2e.js WORK
 *
 * (NO_FEE_ORACLE=1 runs without WORK/blockstats.json, the fee fields then
 * not compared. POCKETIC=http://localhost:<port>/instances/<id> counts the
 * rounds each load call takes, with that PocketIC instance ticked by hand:
 * see pocketic-rounds.ts.)
 *
 * Steps: the chain (placeholders below h, the prelude's txids, the root,
 * the headers and bodies above it); the snapshot pinned and loaded, with
 * hostile chunks that the update must refuse before it hashes them or
 * by the proof (inspect makes no check of load_chunk); the replay, as the uploaders
 * would drive it from expected_next (wtxids, raw chunks sized with the
 * set's cost formula, continue_raw); each block's fee fields against the
 * node's; the instructions each call took,
 * fitted per coin, input, output and byte (WORK/e2e/costs.json); the set's
 * invariants, checked in pages of records (a query each, since one call
 * can't check a set this size); and the comparison.
 */

import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { Actor, AnonymousIdentity, HttpAgent, RejectError } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Principal } from "@icp-sdk/core/principal";

import type { Entry } from "../block_explorer.did.js";
import { type Block, displayHex, equal, parseBlock, rawChunk, strippedBytes, toHex, wtxidChunk } from "./raw-upload.js";
import { sha256d } from "./chunk-proof.js";
import { Tree, leafHash } from "./snapshot-tree.js";
import { PocketRounds } from "./pocketic-rounds.js";

const IC_URL = process.env.IC_URL ?? "http://localhost:8001";
const CANISTER_ID = process.env.CANISTER_ID ?? "";
const WORK = process.argv[2] ?? "";
if (!CANISTER_ID || !WORK) {
  console.error("usage: CANISTER_ID=<harness> node dist/set-e2e.js WORK");
  process.exit(2);
}
// The fee fields of the replayed blocks are compared with
// WORK/blockstats.json (e2e-prepare writes it); a run with blocks to replay
// and without it fails before it starts, unless NO_FEE_ORACLE=1 skips the
// comparison. A load-only run needs none.
const noFeeOracle = process.env.NO_FEE_ORACLE === "1";
// POCKETIC=http://localhost:<port>/instances/<id>: each load call counted in
// rounds on that PocketIC instance, ticked by hand (pocketic-rounds.ts).
const POCKETIC = process.env.POCKETIC ?? "";
// POCKETIC_IDLE=0,2,4: the rounds ticked before each load call, in turn.
const IDLE = (process.env.POCKETIC_IDLE ?? "0").split(",").map(Number);
const statsFile = join(WORK, "blockstats.json");

// ---------------------------------------------------------------------------
// The harness
// ---------------------------------------------------------------------------

type Res<T> = { ok: T } | { err: string };
type RawOk = { height: bigint; pos: bigint; piece: [] | [bigint]; complete: boolean };
type LoadOk = { next: bigint; count: bigint; coins: bigint; complete: boolean };
type Cost = { method: string; instructions: bigint; inputs: bigint; outputs: bigint; bytes: bigint; coins: bigint };
type DumpEntry = { txid: Uint8Array | number[]; vout: bigint; amount: bigint; script: Uint8Array | number[] };
// Where a check page that ran out of budget within a list goes on.
type Walk = { link: number; walked: bigint; sum: bigint; last: [] | [[bigint, bigint]] };
type Expected = {
  wtxids: { wtxids: { hash: Uint8Array; offset: bigint } } | { waiting: unknown } | { loading: unknown } | { halted: null };
  raw: { raw: { hash: Uint8Array; pos: bigint; piece: [] | [bigint] } } | { continue: null } | { waiting: unknown } |
    { invalidBlock: unknown } | { loading: { chunk: bigint; count: bigint } } | { halted: null };
};
type SetStatus = {
  loading: [] | [{ next: bigint; count: bigint }];
  loaded_coins: bigint;
  halted: [] | [string];
  blocks_applied: bigint;
  inputs_applied: bigint;
  outputs_applied: bigint;
  set: { utxos: bigint; high: bigint; large: bigint; addresses20: bigint; addressesOther: bigint; allocPages: bigint };
};

interface Harness {
  reset(): Promise<void>;
  fill_placeholders(height: bigint, limit: bigint): Promise<bigint>;
  seed_txids(entries: [Uint8Array, number][]): Promise<bigint>;
  init_root(header: Uint8Array, height: bigint): Promise<void>;
  pin(root: Uint8Array, count: bigint, height: bigint, hash: Uint8Array): Promise<void>;
  push_header(raw: Uint8Array): Promise<Res<bigint>>;
  push_body(hash: Uint8Array, txids: Uint8Array[], coinbase: Uint8Array): Promise<Res<bigint>>;
  load_chunk(index: bigint, chunk: Uint8Array, proof: Uint8Array[]): Promise<Res<LoadOk>>;
  load_check_cost(index: bigint, chunk: Uint8Array, proof: Uint8Array[]): Promise<Res<bigint>>;
  push_wtxids(hash: Uint8Array, start: { first: { w: Uint8Array; reserved: Uint8Array } } | { offset: bigint }, wtxids: Uint8Array[], proof: Uint8Array[]): Promise<Res<unknown>>;
  push_raw(hash: Uint8Array, pos: bigint, entries: Entry[]): Promise<Res<RawOk>>;
  continue_raw(): Promise<Res<RawOk>>;
  expected_next(): Promise<Expected>;
  set_status(): Promise<[] | [SetStatus]>;
  costs_from(from: bigint): Promise<Cost[]>;
  dump_page(high: boolean, from: bigint, maxBytes: bigint): Promise<{ entries: DumpEntry[]; next: bigint; leaves: bigint }>;
  record_at(height: bigint): Promise<[] | [{ fees: bigint; feeRates: bigint[] }]>;
  check_page(other: boolean, from: bigint, n: bigint, walk: [] | [Walk]): Promise<{ errs: string[]; listed: bigint; flagged: bigint; leaves: bigint; next: bigint; walk: [] | [Walk] }>;
  check_totals(listed: bigint, flagged: bigint): Promise<string[]>;
}

// load_chunk's types, for a call through PocketRounds.
const LoadArgs = [IDL.Nat, IDL.Vec(IDL.Nat8), IDL.Vec(IDL.Vec(IDL.Nat8))];
const LoadRes = IDL.Variant({ ok: IDL.Record({ next: IDL.Nat, count: IDL.Nat, coins: IDL.Nat, complete: IDL.Bool }), err: IDL.Text });

const harnessIdl: IDL.InterfaceFactory = ({ IDL }) => {
  const Bytes = IDL.Vec(IDL.Nat8);
  const Res = (t: IDL.Type) => IDL.Variant({ ok: t, err: IDL.Text });
  const Entry = IDL.Variant({
    whole: Bytes,
    head: Bytes,
    middle: IDL.Record({ bytes: Bytes, midstate: Bytes }),
    tail: IDL.Record({ bytes: Bytes, midstate: Bytes, length: IDL.Nat }),
  });
  const RawOk = IDL.Record({ height: IDL.Nat, pos: IDL.Nat, piece: IDL.Opt(IDL.Nat), complete: IDL.Bool });
  const Loading = IDL.Record({ chunk: IDL.Nat, count: IDL.Nat });
  const Expected = IDL.Record({
    wtxids: IDL.Variant({
      wtxids: IDL.Record({ hash: Bytes, offset: IDL.Nat }),
      waiting: IDL.Record({ reason: IDL.Variant({ start: IDL.Null, txids: IDL.Null, coinbase: IDL.Null, ahead: IDL.Null }) }),
      loading: Loading,
      halted: IDL.Null,
    }),
    raw: IDL.Variant({
      raw: IDL.Record({ hash: Bytes, pos: IDL.Nat, piece: IDL.Opt(IDL.Nat) }),
      continue: IDL.Null,
      waiting: IDL.Record({ reason: IDL.Variant({ start: IDL.Null, txids: IDL.Null, coinbase: IDL.Null, wtxids: IDL.Null }) }),
      invalidBlock: IDL.Record({ hash: Bytes }),
      loading: Loading,
      halted: IDL.Null,
    }),
  });
  const Stats = IDL.Record({ utxos: IDL.Nat, high: IDL.Nat, large: IDL.Nat, addresses20: IDL.Nat, addressesOther: IDL.Nat, allocPages: IDL.Nat });
  const SetStatus = IDL.Record({
    loading: IDL.Opt(IDL.Record({ next: IDL.Nat, count: IDL.Nat })),
    loaded_coins: IDL.Nat,
    halted: IDL.Opt(IDL.Text),
    blocks_applied: IDL.Nat,
    inputs_applied: IDL.Nat,
    outputs_applied: IDL.Nat,
    set: Stats,
  });
  const Cost = IDL.Record({ method: IDL.Text, instructions: IDL.Nat, inputs: IDL.Nat, outputs: IDL.Nat, bytes: IDL.Nat, coins: IDL.Nat });
  const DumpEntry = IDL.Record({ txid: Bytes, vout: IDL.Nat, amount: IDL.Nat, script: Bytes });
  const Walk = IDL.Record({ link: IDL.Nat32, walked: IDL.Nat, sum: IDL.Nat, last: IDL.Opt(IDL.Tuple(IDL.Nat, IDL.Nat)) });
  return IDL.Service({
    reset: IDL.Func([], [], []),
    fill_placeholders: IDL.Func([IDL.Nat, IDL.Nat], [IDL.Nat], []),
    seed_txids: IDL.Func([IDL.Vec(IDL.Tuple(Bytes, IDL.Nat32))], [IDL.Nat], []),
    init_root: IDL.Func([Bytes, IDL.Nat], [], []),
    pin: IDL.Func([Bytes, IDL.Nat, IDL.Nat, Bytes], [], []),
    push_header: IDL.Func([Bytes], [Res(IDL.Nat)], []),
    push_body: IDL.Func([Bytes, IDL.Vec(Bytes), Bytes], [Res(IDL.Nat)], []),
    load_chunk: IDL.Func([IDL.Nat, Bytes, IDL.Vec(Bytes)], [Res(IDL.Record({ next: IDL.Nat, count: IDL.Nat, coins: IDL.Nat, complete: IDL.Bool }))], []),
    load_check_cost: IDL.Func([IDL.Nat, Bytes, IDL.Vec(Bytes)], [Res(IDL.Nat)], ["query"]),
    push_wtxids: IDL.Func(
      [Bytes, IDL.Variant({ first: IDL.Record({ w: Bytes, reserved: Bytes }), offset: IDL.Nat }), IDL.Vec(Bytes), IDL.Vec(Bytes)],
      [Res(IDL.Record({ height: IDL.Nat, offset: IDL.Nat, complete: IDL.Bool }))],
      [],
    ),
    push_raw: IDL.Func([Bytes, IDL.Nat, IDL.Vec(Entry)], [Res(RawOk)], []),
    continue_raw: IDL.Func([], [Res(RawOk)], []),
    expected_next: IDL.Func([], [Expected], ["query"]),
    set_status: IDL.Func([], [IDL.Opt(SetStatus)], ["query"]),
    costs_from: IDL.Func([IDL.Nat], [IDL.Vec(Cost)], ["query"]),
    dump_page: IDL.Func([IDL.Bool, IDL.Nat, IDL.Nat], [IDL.Record({ entries: IDL.Vec(DumpEntry), next: IDL.Nat, leaves: IDL.Nat })], ["query"]),
    record_at: IDL.Func(
      [IDL.Nat],
      [IDL.Opt(IDL.Record({
        size: IDL.Nat, strippedSize: IDL.Nat, weight: IDL.Nat, fees: IDL.Nat, feeRates: IDL.Vec(IDL.Nat),
        w: Bytes, reserved: Bytes, outputsTotal: IDL.Nat, inputsTotal: IDL.Nat,
      }))],
      ["query"],
    ),
    check_page: IDL.Func(
      [IDL.Bool, IDL.Nat, IDL.Nat, IDL.Opt(Walk)],
      [IDL.Record({ errs: IDL.Vec(IDL.Text), listed: IDL.Nat, flagged: IDL.Nat, leaves: IDL.Nat, next: IDL.Nat, walk: IDL.Opt(Walk) })],
      ["query"],
    ),
    check_totals: IDL.Func([IDL.Nat, IDL.Nat], [IDL.Vec(IDL.Text)], ["query"]),
  });
};

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

let checks = 0;
const failures: string[] = [];
function check(ok: boolean, what: string) {
  checks += 1;
  if (!ok) failures.push(what);
  console.log(`${ok ? "  ok  " : "  FAIL"} ${what}`);
}

function must<T>(r: Res<T>, what: string): T {
  if ("err" in r) throw new Error(`${what}: ${r.err}`);
  return r.ok;
}

// Whether the canister refused the call in inspect: the replica's reject
// for a refused message (IC0503, "canister_inspect_message explicitly
// refused message"). Any other error, an encoding or a transport error or
// another trap, is no evidence of that and fails the run.
async function rejected(f: () => Promise<unknown>): Promise<boolean> {
  try {
    await f();
    return false;
  } catch (e) {
    const code = e instanceof RejectError ? (e.code as { rejectErrorCode?: string; rejectMessage?: string }) : null;
    if (code?.rejectErrorCode === "IC0503" && code.rejectMessage?.includes("canister_inspect_message explicitly refused message")) return true;
    throw e;
  }
}

const show = (x: unknown) => JSON.stringify(x, (_, v) => (typeof v === "bigint" ? v.toString() : v instanceof Uint8Array ? toHex(v) : v));

// ---------------------------------------------------------------------------
// Cost fit: least squares
// ---------------------------------------------------------------------------

function fit(rows: number[][], y: number[]): number[] {
  if (rows.length === 0) return [];
  const k = rows[0].length;
  const a = Array.from({ length: k }, () => new Array<number>(k + 1).fill(0));
  rows.forEach((r, n) => {
    for (let i = 0; i < k; i += 1) {
      for (let j = 0; j < k; j += 1) a[i][j] += r[i] * r[j];
      a[i][k] += r[i] * y[n];
    }
  });
  for (let c = 0; c < k; c += 1) {
    let p = c;
    for (let r = c + 1; r < k; r += 1) if (Math.abs(a[r][c]) > Math.abs(a[p][c])) p = r;
    [a[c], a[p]] = [a[p], a[c]];
    if (Math.abs(a[c][c]) < 1e-9) return new Array<number>(k).fill(NaN);
    for (let r = 0; r < k; r += 1) {
      if (r === c) continue;
      const f = a[r][c] / a[c][c];
      for (let j = c; j <= k; j += 1) a[r][j] -= f * a[c][j];
    }
  }
  return a.map((row, i) => row[k] / a[i][i]);
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

async function main() {
  const agent = await HttpAgent.create({ host: IC_URL, identity: new AnonymousIdentity() });
  await agent.fetchRootKey();
  const h = Actor.createActor<Harness>(harnessIdl, { agent, canisterId: CANISTER_ID });

  const dir = join(WORK, "e2e");
  const index = JSON.parse(readFileSync(join(dir, "index.json"), "utf8"));
  const height: number = index.height;
  const tip: number = index.tip_height;
  if (tip > height && !noFeeOracle && !existsSync(statsFile)) {
    console.error(`${statsFile} is missing: utxo-snapshot.py e2e-prepare writes it (NO_FEE_ORACLE=1 skips the fee comparison)`);
    process.exit(2);
  }
  check(index.rebase?.root_height === height, `the snapshot is rebased at its height ${height}`);

  // Blocks h .. T, parsed and checked against their hashes.
  const blocks = new Map<number, Block>();
  const heights = readdirSync(join(WORK, "blocks")).map((f) => Number(f.replace(".bin", ""))).sort((a, b) => a - b);
  for (const ht of heights) {
    const raw = new Uint8Array(readFileSync(join(WORK, "blocks", `${ht}.bin`)));
    blocks.set(ht, parseBlock(raw, sha256d(raw.subarray(0, 80))));
  }
  check(heights[0] === height && heights[heights.length - 1] === tip, `blocks ${height}..${tip}`);
  // The staged tip is the dump's: push_header links the rest to it.
  check(displayHex(blocks.get(tip)!.hash) === index.tip_hash, `block ${tip} is the dump's (${index.tip_hash})`);
  const root = blocks.get(height)!;
  check(displayHex(root.hash) === index.hash, `block ${height} is the snapshot's (${index.hash})`);

  // 1. The chain.
  console.log(`\n=== the chain, rooted at ${height} ===`);
  await h.reset();
  let n = 0n;
  while (n < BigInt(height)) {
    n = await h.fill_placeholders(BigInt(height), 250_000n);
    console.log(`  placeholders: ${n}`);
  }
  const prelude = readFileSync(join(dir, "prelude.bin"));
  const entries: [Uint8Array, number][] = [];
  for (let at = 0; at < prelude.length; at += 36) entries.push([new Uint8Array(prelude.subarray(at, at + 32)), prelude.readUInt32LE(at + 32)]);
  let nextF = 0n;
  for (let i = 0; i < entries.length; i += 20_000) nextF = await h.seed_txids(entries.slice(i, i + 20_000));
  check(nextF === BigInt(index.rebase.prelude), `${nextF} txids below the root seeded`);
  await h.init_root(root.header, BigInt(height));
  must(await h.push_body(root.hash, root.txs.map((t) => t.txid), strippedBytes(root.txs[0])), `push_body ${height}`);
  for (let ht = height + 1; ht <= tip; ht += 1) {
    const b = blocks.get(ht)!;
    must(await h.push_header(b.header), `push_header ${ht}`);
    must(await h.push_body(b.hash, b.txs.map((t) => t.txid), strippedBytes(b.txs[0])), `push_body ${ht}`);
  }

  // 2. The snapshot.
  console.log(`\n=== the snapshot: ${index.count} chunks, ${index.coins} coins ===`);
  const all = new Uint8Array(readFileSync(join(dir, "chunks.bin")));
  const offsets: number[] = index.offsets;
  const chunks = Array.from({ length: index.count }, (_, i) => all.subarray(offsets[i], offsets[i + 1]));
  const leaves = chunks.map(leafHash);
  const tree = new Tree(leaves);
  const rootHash = tree.root();
  check(toHex(rootHash) === index.root, `the chunks hash to the converter's root ${index.root}`);
  await h.pin(rootHash, BigInt(index.count), BigInt(height), root.hash);
  const e0 = await h.expected_next();
  check("loading" in e0.raw && e0.raw.loading.chunk === 0n, `expected_next: loading, chunk 0 (${show(e0.raw)})`);
  const b1 = blocks.get(height + 1) ?? root; // a load-only run: the root block itself
  check(await rejected(() => h.push_raw(b1.hash, 0n, [{ whole: b1.txs[0].raw }])), "a raw chunk is rejected while the snapshot loads");
  // inspect makes no check of load_chunk: the update refuses a chunk out
  // of order and a proof of the wrong length before it hashes anything, and
  // a tampered chunk by its proof, before it decodes it. Index 1 first, with
  // a chunk and proof that encode even for a snapshot of one chunk.
  const one = chunks.length > 1 ? 1 : 0;
  const early = await h.load_chunk(1n, chunks[one], tree.path(one));
  check("err" in early && early.err === `expects chunk 0 of ${index.count}`, `chunk 1 before chunk 0 is refused (${show(early)})`);
  const p0 = tree.path(0);
  const long = await h.load_chunk(0n, chunks[0], [...p0, p0[0] ?? new Uint8Array(32)]);
  check("err" in long && long.err === `chunk 0's proof has ${p0.length} hashes, not ${p0.length + 1}`, `a proof of the wrong length is refused (${show(long)})`);
  const bad = Uint8Array.from(chunks[0]);
  bad[50] ^= 1;
  const badRes = await h.load_chunk(0n, bad, tree.path(0));
  check("err" in badRes && badRes.err === "the proof doesn't verify against the pinned root", `a chunk with a byte changed is refused (${show(badRes)})`);
  const pocket = POCKETIC ? new PocketRounds(POCKETIC) : null;
  const t0 = Date.now();
  const precheck: number[] = []; // the checks before any hash (precheckChunk), every 10th chunk
  const loadCalls: { index: number; ms: number; rounds: number; idle: number }[] = [];
  for (let i = 0; i < chunks.length; i += 1) {
    if (i % 10 === 0) precheck.push(Number(must(await h.load_check_cost(BigInt(i), chunks[i], tree.path(i)), `load_check_cost ${i}`)));
    const c0 = Date.now();
    let res: Res<LoadOk>;
    let rounds = 0;
    const idle = pocket ? IDLE[i % IDLE.length] : 0;
    if (pocket) {
      const r = await pocket.call(Principal.fromText(CANISTER_ID), "load_chunk", new Uint8Array(IDL.encode(LoadArgs, [BigInt(i), chunks[i], tree.path(i)])), idle);
      res = IDL.decode([LoadRes], r.reply)[0] as unknown as Res<LoadOk>;
      rounds = r.rounds;
    } else res = await h.load_chunk(BigInt(i), chunks[i], tree.path(i));
    const ok = must(res, `load_chunk ${i}`);
    loadCalls.push({ index: i, ms: Date.now() - c0, rounds, idle });
    if (ok.next !== BigInt(i + 1)) throw new Error(`load_chunk ${i}: next ${ok.next}`);
    if (i % 25 === 0 || ok.complete) console.log(`  chunk ${i}: ${ok.coins} coins${rounds ? `, ${rounds} rounds` : ""}${ok.complete ? ", complete" : ""}`);
  }
  console.log(`  loaded in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  const s0 = (await h.set_status())[0]!;
  check(s0.loading.length === 0 && s0.loaded_coins === BigInt(index.coins) && s0.set.utxos === BigInt(index.coins),
    `the set holds the snapshot's ${index.coins} coins (${show(s0.set)})`);

  // 3. The replay.
  console.log(`\n=== the replay: ${height + 1}..${tip} ===`);
  const byHash = new Map<string, Block>([...blocks.values()].map((b) => [toHex(b.hash), b]));
  let calls = 0;
  let continues = 0;
  let hostile = false;
  let idleContinue = false;
  const t1 = Date.now();
  for (;;) {
    const e = await h.expected_next();
    if ("continue" in e.raw) {
      must(await h.continue_raw(), "continue_raw");
      continues += 1;
      calls += 1;
      continue;
    }
    if ("raw" in e.raw) {
      const b = byHash.get(toHex(Uint8Array.from(e.raw.raw.hash)))!;
      const piece = e.raw.raw.piece.length ? Number(e.raw.raw.piece[0]) : null;
      const c = rawChunk(b, Number(e.raw.raw.pos), piece, undefined, true);
      if (!idleContinue) {
        // expected_next just said #raw: no continue_raw work is pending.
        idleContinue = true;
        check(await rejected(() => h.continue_raw()), "continue_raw without work pending is rejected");
      }
      const k = c.entries.findIndex((x) => "whole" in x);
      if (!hostile && k >= 0) {
        // A byte changed in a transaction (a coinbase-only chunk's too):
        // inspect rejects it, nothing changes, and the valid push follows.
        hostile = true;
        const x = Uint8Array.from((c.entries[k] as { whole: Uint8Array }).whole);
        x[x.length - 5] ^= 1;
        check(await rejected(() => h.push_raw(b.hash, BigInt(c.pos), c.entries.map((e, i) => (i === k ? { whole: x } : e)))),
          "a raw chunk with a byte changed is rejected");
      }
      const ok = must(await h.push_raw(b.hash, BigInt(c.pos), c.entries), `push_raw at ${c.pos}`);
      calls += 1;
      if (ok.complete) console.log(`  block ${ok.height} applied (${calls} calls so far, ${continues} continue_raw)`);
      continue;
    }
    if ("wtxids" in e.wtxids) {
      const b = byHash.get(toHex(Uint8Array.from(e.wtxids.wtxids.hash)))!;
      const w = wtxidChunk(b, Number(e.wtxids.wtxids.offset));
      const start = w.first ? { first: { w: b.w!, reserved: b.reserved! } } : { offset: BigInt(w.offset) };
      must(await h.push_wtxids(b.hash, start, w.wtxids, w.proof), "push_wtxids");
      continue;
    }
    if ("waiting" in e.raw) break;
    throw new Error(`expected_next: ${show(e)}`);
  }
  console.log(`  replayed in ${((Date.now() - t1) / 1000).toFixed(0)} s: ${calls} calls, ${continues} of them continue_raw`);
  if (tip > height) check(hostile && idleContinue, "the replay ran both rejection probes");
  else console.log("  (a load-only run: no blocks above the snapshot to replay)");
  const s1 = (await h.set_status())[0]!;
  check(s1.halted.length === 0, `not halted (${s1.halted[0] ?? ""})`);
  check(s1.blocks_applied === BigInt(tip - height), `${s1.blocks_applied} blocks applied`);
  console.log(`  ${s1.inputs_applied} inputs, ${s1.outputs_applied} outputs applied; set ${show(s1.set)}`);

  // The fee fields, against the node's (WORK/blockstats.json, written by
  // e2e-prepare): the fees exactly, the seven rates as BlockEngine
  // computes them.
  if (tip > height && !noFeeOracle) {
    const stats: Record<string, { fees: number; fee_rates: number[] }> = JSON.parse(readFileSync(statsFile, "utf8"));
    let same = 0;
    const off: string[] = [];
    for (let ht = height + 1; ht <= tip; ht++) {
      const r = (await h.record_at(BigInt(ht)))[0];
      const want = stats[String(ht)];
      const got = r ? { fees: Number(r.fees), fee_rates: r.feeRates.map(Number) } : undefined;
      if (got && want && got.fees === want.fees && got.fee_rates.join() === want.fee_rates.join()) same += 1;
      else off.push(`${ht}: ${show(got)} vs the node's ${show(want)}`);
    }
    check(off.length === 0, `the fee fields of ${same} of ${tip - height} blocks equal the node's${off.length ? ": " + off.slice(0, 3).join("; ") : ""}`);
  } else if (tip > height) console.log("  (NO_FEE_ORACLE=1: the fee fields not compared)");

  // 4. Costs.
  const costs = await h.costs_from(0n);
  const load = costs.filter((c) => c.method === "load_chunk");
  const apply = costs.filter((c) => c.method !== "load_chunk");
  const num = (x: bigint) => Number(x);
  const lf = fit(load.map((c) => [num(c.coins), num(c.bytes), 1]), load.map((c) => num(c.instructions)));
  const af = fit(apply.map((c) => [num(c.inputs), num(c.outputs), num(c.bytes), 1]), apply.map((c) => num(c.instructions)));
  const max = (cs: Cost[]) => cs.reduce((m, c) => Math.max(m, num(c.instructions)), 0);
  const result = {
    load: {
      calls: load.length, maxInstructions: max(load), perCoin: lf[0], perByte: lf[1], base: lf[2], precheckMax: Math.max(0, ...precheck),
      maxMs: Math.max(0, ...loadCalls.map((c) => c.ms)),
      ...(pocket ? { rounds: loadCalls.map((c) => c.rounds), idle: loadCalls.map((c) => c.idle), maxRounds: Math.max(...loadCalls.map((c) => c.rounds)) } : {}),
    },
    apply: { calls: apply.length, maxInstructions: max(apply), perInput: af[0], perOutput: af[1], perByte: af[2], base: af[3] },
    status: s1,
  };
  writeFileSync(join(dir, "costs.json"), show({ ...result, costs }));
  console.log(`\n=== costs ===\n${show(result)}`);
  // The load is the one-time exception to one round per call: a chunk may
  // take several rounds (DTS) up to the 40B update cap. A stray call costs
  // the checks before any hash, which must be small. Every call that runs
  // in normal operation stays within a round's 2B.
  check(max(load) < 40_000_000_000, `every load call stayed under the 40B update cap (the largest ${(max(load) / 1e9).toFixed(1)}B, ${Math.ceil(max(load) / 2e9)} rounds)`);
  check(Math.max(0, ...precheck) < 20_000_000, `the checks before any hash took under 20M (at most ${(Math.max(0, ...precheck) / 1e6).toFixed(1)}M)`);
  check(max(apply) < 2_000_000_000, "every apply call stayed within a round's 2B instructions");

  // 5. The invariants, paged, and the comparison.
  console.log("\n=== the set against dumptxoutset at the tip ===");
  const errs: string[] = [];
  let listed = 0n;
  let flagged = 0n;
  let records = 0n;
  for (const other of [false, true]) {
    let from = 0n;
    let walk: [] | [Walk] = [];
    for (;;) {
      const p = await h.check_page(other, from, 2_000n, walk);
      errs.push(...p.errs);
      listed += p.listed;
      flagged += p.flagged;
      if (p.leaves > from && p.next <= from && p.walk.length === 0) throw new Error(`check_page(${other}, ${from}) made no progress`);
      from = p.next;
      walk = p.walk;
      if (from >= p.leaves) {
        records += p.leaves;
        break;
      }
    }
  }
  errs.push(...(await h.check_totals(listed, flagged)));
  check(errs.length === 0, `the invariants hold over ${records} record leaves listing ${listed} coins${errs.length ? ": " + errs.slice(0, 5).join("; ") : ""}`);
  const want = new Map<string, { amount: bigint; script: string }>();
  const exp = readFileSync(join(dir, "expected.bin"));
  for (let at = 0; at < exp.length;) {
    const txid = exp.subarray(at, at + 32);
    const vout = exp.readUInt32LE(at + 32);
    const amount = exp.readBigUInt64LE(at + 36);
    const len = exp.readUInt16LE(at + 44);
    want.set(`${toHex(txid)}:${vout}`, { amount, script: toHex(exp.subarray(at + 46, at + 46 + len)) });
    at += 46 + len;
  }
  const got = new Map<string, { amount: bigint; script: string }>();
  let pages = 0;
  for (const high of [false, true]) {
    let from = 0n;
    for (;;) {
      const p = await h.dump_page(high, from, 1_500_000n);
      pages += 1;
      for (const e of p.entries) {
        const key = `${toHex(Uint8Array.from(e.txid))}:${e.vout}`;
        if (got.has(key)) failures.push(`listed twice: ${key}`);
        got.set(key, { amount: e.amount, script: toHex(Uint8Array.from(e.script)) });
      }
      if (p.next >= p.leaves) break;
      from = p.next;
    }
  }
  let missing = 0;
  let differ = 0;
  let extra = 0;
  const examples: string[] = [];
  for (const [k, w] of want) {
    const g = got.get(k);
    if (!g) {
      missing += 1;
      if (examples.length < 5) examples.push(`missing ${k}`);
    } else if (g.amount !== w.amount || g.script !== w.script) {
      differ += 1;
      if (examples.length < 5) examples.push(`differs ${k}: ${g.amount} ${g.script.slice(0, 40)} vs ${w.amount} ${w.script.slice(0, 40)}`);
    }
  }
  for (const k of got.keys()) if (!want.has(k)) {
    extra += 1;
    if (examples.length < 5) examples.push(`extra ${k}`);
  }
  check(missing === 0 && differ === 0 && extra === 0,
    `the set (${got.size} coins, ${pages} pages) equals the dump's ${want.size}: ${missing} missing, ${differ} differ, ${extra} extra ${examples.join("; ")}`);

  console.log(`\n${checks} checks, ${failures.length} failures`);
  for (const f of failures) console.log(`  FAIL ${f}`);
  process.exit(failures.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
