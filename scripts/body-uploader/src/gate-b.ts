/**
 * Gate B: what the fill and the block feeder share. Gate's Candid (the
 * methods they call), the agent, and the table's key: SipHash-1-3-128 of
 * txid ‖ chunk under the canister's salt, as experiments/gate-a's
 * UtxoPages.mo computes it.
 */
import * as fs from "node:fs";
import { createHash } from "node:crypto";

import { HttpAgent, Actor } from "@icp-sdk/core/agent";
import type { ActorSubclass } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";

export type BlockResult = { height: bigint; txs: bigint; inputs: bigint; outputs: bigint; mempool_removed: bigint };
export type Coin = { value: bigint; script: Uint8Array; height: bigint; coinbase: boolean };
// push_headers's reply: the new headers Gate stored, those it held
// already, how often the heaviest chain switched, the first it refused.
export type HeadersResult = {
  taken: bigint;
  known: bigint;
  switched: bigint;
  refused: [] | [{ index: bigint; why: string }];
  header_tip: bigint;
};
// chain_state's reply: the tip, the heaviest chain's (Gate's headers), the
// block Gate takes next, and while the tip is off that chain the height
// Gate undoes its blocks down to (by itself), or why that undo failed.
export type ChainState = {
  tip: { height: bigint; hash: Uint8Array };
  header_tip: { height: bigint; hash: Uint8Array; low: bigint; ready: boolean };
  next: [] | [{ height: bigint; hash: Uint8Array }];
  undo_to: [] | [bigint];
  undo_failed: [] | [string];
};

// The conversion that fills the table (Gate.mo's Fill): its payload's
// sha256, the snapshot's block, the buckets and the salt its groups are
// laid out for, and how many buckets have groups.
export type Fill = { sha256: Uint8Array; base: Uint8Array; buckets: bigint; salt_check: Uint8Array; filled: bigint };

export interface GateService {
  fill_begin(f: Fill): Promise<Uint8Array>;
  fill_groups(sha256: Uint8Array, data: Uint8Array): Promise<bigint>;
  fill_state(b: bigint): Promise<[boolean, bigint]>;
  tip(): Promise<[bigint, Uint8Array]>;
  push_block(header: Uint8Array, txs: Uint8Array[]): Promise<BlockResult>;
  push_headers(headers: Uint8Array[]): Promise<HeadersResult>;
  set_raw_headers(headers: Uint8Array[]): Promise<void>;
  chain_state(): Promise<ChainState>;
  out_of_service(): Promise<[] | [{ why: string; tip: Uint8Array }]>;
  headers_held(hashes: Uint8Array[]): Promise<boolean[]>;
  set_tip(height: bigint, hash: Uint8Array, times: number[]): Promise<void>;
  set_headers(sha256: Uint8Array, hs: [bigint, Uint8Array, number][]): Promise<void>;
  coin(txid: Uint8Array, vout: number): Promise<[] | [Coin]>;
  stats(): Promise<Record<string, unknown>>;
}

export const gateIdl: IDL.InterfaceFactory = ({ IDL }) => {
  const BlockResult = IDL.Record({ height: IDL.Nat, txs: IDL.Nat, inputs: IDL.Nat, outputs: IDL.Nat, mempool_removed: IDL.Nat });
  const Coin = IDL.Record({ value: IDL.Nat64, script: IDL.Vec(IDL.Nat8), height: IDL.Nat, coinbase: IDL.Bool });
  const Stats = IDL.Record({
    tip: IDL.Nat,
    tip_mtp: IDL.Nat32,
    groups: IDL.Nat,
    outputs: IDL.Nat,
    pages: IDL.Nat,
    overflow_pages: IDL.Nat,
    collisions: IDL.Nat,
    memory: IDL.Nat,
    heap: IDL.Nat,
    mempool_txs: IDL.Nat,
    mempool_bytes: IDL.Nat,
    block_calls: IDL.Nat,
  });
  const Blob = IDL.Vec(IDL.Nat8);
  const Fill = IDL.Record({ sha256: Blob, base: Blob, buckets: IDL.Nat, salt_check: Blob, filled: IDL.Nat });
  const HeadersResult = IDL.Record({
    taken: IDL.Nat,
    known: IDL.Nat,
    switched: IDL.Nat,
    refused: IDL.Opt(IDL.Record({ index: IDL.Nat, why: IDL.Text })),
    header_tip: IDL.Nat,
  });
  const Point = IDL.Record({ height: IDL.Nat, hash: Blob });
  const ChainState = IDL.Record({
    tip: Point,
    header_tip: IDL.Record({ height: IDL.Nat, hash: Blob, low: IDL.Nat, ready: IDL.Bool }),
    next: IDL.Opt(Point),
    undo_to: IDL.Opt(IDL.Nat),
    undo_failed: IDL.Opt(IDL.Text),
  });
  return IDL.Service({
    fill_begin: IDL.Func([Fill], [Blob], []),
    fill_groups: IDL.Func([Blob, Blob], [IDL.Nat], []),
    fill_state: IDL.Func([IDL.Nat], [IDL.Bool, IDL.Nat], ["query"]),
    tip: IDL.Func([], [IDL.Nat, Blob], ["query"]),
    push_block: IDL.Func([Blob, IDL.Vec(Blob)], [BlockResult], []),
    push_headers: IDL.Func([IDL.Vec(Blob)], [HeadersResult], []),
    set_raw_headers: IDL.Func([IDL.Vec(Blob)], [], []),
    chain_state: IDL.Func([], [ChainState], ["query"]),
    out_of_service: IDL.Func([], [IDL.Opt(IDL.Record({ why: IDL.Text, tip: Blob }))], ["query"]),
    headers_held: IDL.Func([IDL.Vec(Blob)], [IDL.Vec(IDL.Bool)], ["query"]),
    set_tip: IDL.Func([IDL.Nat, Blob, IDL.Vec(IDL.Nat32)], [], []),
    set_headers: IDL.Func([Blob, IDL.Vec(IDL.Tuple(IDL.Nat, Blob, IDL.Nat32))], [], []),
    coin: IDL.Func([Blob, IDL.Nat32], [IDL.Opt(Coin)], ["query"]),
    stats: IDL.Func([], [Stats], ["query"]),
  });
};

// What a conversion's summary.json says of it (gate-fill convert).
export type Summary = {
  base: string; sha256: string; salt_check: string; buckets: number; empty_buckets: number; groups: number; outputs: number;
};

// Which salt it is, without giving it away (Gate.mo's saltCheck).
export const saltCheck = (salt: Uint8Array): string => createHash("sha256").update("gate-fill salt").update(salt).digest("hex");

// The conversion of a summary, as the canister knows it.
export function fillOf(s: Summary): Fill {
  if (!/^[0-9a-f]{64}$/.test(s.salt_check ?? "")) throw new Error("the conversion doesn't say which salt it is for (an older gate-fill's): convert again");
  return {
    sha256: Buffer.from(s.sha256, "hex"),
    base: Buffer.from(s.base, "hex").reverse(),
    buckets: BigInt(s.buckets),
    salt_check: Buffer.from(s.salt_check, "hex"),
    filled: BigInt(s.buckets - s.empty_buckets),
  };
}

// The mainnet API hosts: the pinned root key holds for them only.
const MAINNET_HOSTS = ["icp0.io", "ic0.app"];
const isMainnet = (url: string) => {
  const host = new URL(url).hostname;
  return MAINNET_HOSTS.some((h) => host === h || host.endsWith("." + h));
};

export function required(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`${name} is required`);
    process.exit(2);
  }
  return v;
}

// Gate's actor, called with the identity in IDENTITY_JSON (an
// Ed25519KeyIdentity's JSON). Only its principal is logged.
export async function gateActor(log: (m: string) => void): Promise<ActorSubclass<GateService>> {
  const host = process.env.IC_URL ?? "https://icp0.io";
  const canisterId = required("CANISTER_ID");
  const file = required("IDENTITY_JSON");
  const identity = Ed25519KeyIdentity.fromJSON(fs.readFileSync(file, "utf8"));
  log(`Gate ${canisterId} at ${host}, as ${identity.getPrincipal().toText()}`);
  const agent = await HttpAgent.create({ host, identity });
  if (!isMainnet(host)) await agent.fetchRootKey();
  return Actor.createActor<GateService>(gateIdl, { agent, canisterId });
}

// ---------------------------------------------------------------------------
// SipHash-1-3 with a 128-bit output, on 32-bit halves.
// ---------------------------------------------------------------------------

// The state: v0..v3 as (hi, lo) pairs.
const V = new Uint32Array(8);

function add(a: number, b: number): void {
  const lo = (V[a + 1] + V[b + 1]) >>> 0;
  const carry = lo < V[a + 1] ? 1 : 0;
  V[a] = (V[a] + V[b] + carry) >>> 0;
  V[a + 1] = lo;
}

function rotl(a: number, n: number): void {
  let h = V[a], l = V[a + 1];
  if (n >= 32) {
    const t = h;
    h = l;
    l = t;
    n -= 32;
  }
  if (n > 0) {
    const nh = ((h << n) | (l >>> (32 - n))) >>> 0;
    const nl = ((l << n) | (h >>> (32 - n))) >>> 0;
    h = nh;
    l = nl;
  }
  V[a] = h;
  V[a + 1] = l;
}

function xor(a: number, b: number): void {
  V[a] = (V[a] ^ V[b]) >>> 0;
  V[a + 1] = (V[a + 1] ^ V[b + 1]) >>> 0;
}

const V0 = 0, V1 = 2, V2 = 4, V3 = 6;

function round(): void {
  add(V0, V1); rotl(V1, 13); xor(V1, V0); rotl(V0, 32);
  add(V2, V3); rotl(V3, 16); xor(V3, V2);
  add(V0, V3); rotl(V3, 21); xor(V3, V0);
  add(V2, V1); rotl(V1, 17); xor(V1, V2); rotl(V2, 32);
}

export type Key = { k0h: number; k0l: number; k1h: number; k1l: number };

export function keyOf(salt: Uint8Array): Key {
  if (salt.length !== 16) throw new Error("the salt is 16 bytes");
  const dv = new DataView(salt.buffer, salt.byteOffset, 16);
  return { k0l: dv.getUint32(0, true), k0h: dv.getUint32(4, true), k1l: dv.getUint32(8, true), k1h: dv.getUint32(12, true) };
}

// The hash of txid ‖ chunk: [loHi, loLo, fpHi, fpLo]. `lo` picks the
// bucket, `fp` is the group's fingerprint.
export const H = new Uint32Array(4);

export function sipHash(k: Key, txid: Uint8Array, off: number, chunk: number): void {
  V[0] = (k.k0h ^ 0x736f6d65) >>> 0; V[1] = (k.k0l ^ 0x70736575) >>> 0;
  V[2] = (k.k1h ^ 0x646f7261) >>> 0; V[3] = (k.k1l ^ 0x6e646f6d ^ 0xee) >>> 0;
  V[4] = (k.k0h ^ 0x6c796765) >>> 0; V[5] = (k.k0l ^ 0x6e657261) >>> 0;
  V[6] = (k.k1h ^ 0x74656462) >>> 0; V[7] = (k.k1l ^ 0x79746573) >>> 0;
  for (let i = 0; i < 5; i++) {
    let mh: number, ml: number;
    if (i < 4) {
      const p = off + 8 * i;
      ml = (txid[p] | (txid[p + 1] << 8) | (txid[p + 2] << 16) | (txid[p + 3] << 24)) >>> 0;
      mh = (txid[p + 4] | (txid[p + 5] << 8) | (txid[p + 6] << 16) | (txid[p + 7] << 24)) >>> 0;
    } else {
      ml = chunk >>> 0;
      mh = (36 << 24) >>> 0;
    }
    V[6] = (V[6] ^ mh) >>> 0; V[7] = (V[7] ^ ml) >>> 0;
    round();
    V[0] = (V[0] ^ mh) >>> 0; V[1] = (V[1] ^ ml) >>> 0;
  }
  V[5] = (V[5] ^ 0xee) >>> 0;
  round(); round(); round();
  H[0] = (V[0] ^ V[2] ^ V[4] ^ V[6]) >>> 0;
  H[1] = (V[1] ^ V[3] ^ V[5] ^ V[7]) >>> 0;
  V[3] = (V[3] ^ 0xdd) >>> 0;
  round(); round(); round();
  H[2] = (V[0] ^ V[2] ^ V[4] ^ V[6]) >>> 0;
  H[3] = (V[1] ^ V[3] ^ V[5] ^ V[7]) >>> 0;
}

// The most buckets bucketOf computes exactly in doubles: loHi × b and the
// sum stay under 2^53. 2^20 buckets are a 64 GiB table.
export const MAX_BUCKETS = 1 << 20;

// The bucket of hash `lo` among `b` (fastrange, as UtxoPages.bucketOf),
// for b ≤ MAX_BUCKETS.
export function bucketOf(loHi: number, loLo: number, b: number): number {
  const TWO32 = 4294967296;
  return Math.floor((loHi * b + Math.floor((loLo * b) / TWO32)) / TWO32);
}
