/**
 * Gate B: what the fill and the block feeder share. Gate's Candid (the
 * methods they call), the agent, and the table's key: SipHash-1-3-128 of
 * txid ‖ chunk under the canister's salt, as experiments/gate-a's
 * UtxoPages.mo computes it.
 */
import * as fs from "node:fs";
import { createHash } from "node:crypto";
import { HttpAgent, Actor } from "@icp-sdk/core/agent";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
export const gateIdl = ({ IDL }) => {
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
// Which salt it is, without giving it away (Gate.mo's saltCheck).
export const saltCheck = (salt) => createHash("sha256").update("gate-fill salt").update(salt).digest("hex");
// The conversion of a summary, as the canister knows it.
export function fillOf(s) {
    if (!/^[0-9a-f]{64}$/.test(s.salt_check ?? ""))
        throw new Error("the conversion doesn't say which salt it is for (an older gate-fill's): convert again");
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
const isMainnet = (url) => {
    const host = new URL(url).hostname;
    return MAINNET_HOSTS.some((h) => host === h || host.endsWith("." + h));
};
export function required(name) {
    const v = process.env[name];
    if (!v) {
        console.error(`${name} is required`);
        process.exit(2);
    }
    return v;
}
// Gate's actor, called with the identity in IDENTITY_JSON (an
// Ed25519KeyIdentity's JSON). Only its principal is logged.
export async function gateActor(log) {
    const host = process.env.IC_URL ?? "https://icp0.io";
    const canisterId = required("CANISTER_ID");
    const file = required("IDENTITY_JSON");
    const identity = Ed25519KeyIdentity.fromJSON(fs.readFileSync(file, "utf8"));
    log(`Gate ${canisterId} at ${host}, as ${identity.getPrincipal().toText()}`);
    const agent = await HttpAgent.create({ host, identity });
    if (!isMainnet(host))
        await agent.fetchRootKey();
    return Actor.createActor(gateIdl, { agent, canisterId });
}
// ---------------------------------------------------------------------------
// SipHash-1-3 with a 128-bit output, on 32-bit halves.
// ---------------------------------------------------------------------------
// The state: v0..v3 as (hi, lo) pairs.
const V = new Uint32Array(8);
function add(a, b) {
    const lo = (V[a + 1] + V[b + 1]) >>> 0;
    const carry = lo < V[a + 1] ? 1 : 0;
    V[a] = (V[a] + V[b] + carry) >>> 0;
    V[a + 1] = lo;
}
function rotl(a, n) {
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
function xor(a, b) {
    V[a] = (V[a] ^ V[b]) >>> 0;
    V[a + 1] = (V[a + 1] ^ V[b + 1]) >>> 0;
}
const V0 = 0, V1 = 2, V2 = 4, V3 = 6;
function round() {
    add(V0, V1);
    rotl(V1, 13);
    xor(V1, V0);
    rotl(V0, 32);
    add(V2, V3);
    rotl(V3, 16);
    xor(V3, V2);
    add(V0, V3);
    rotl(V3, 21);
    xor(V3, V0);
    add(V2, V1);
    rotl(V1, 17);
    xor(V1, V2);
    rotl(V2, 32);
}
export function keyOf(salt) {
    if (salt.length !== 16)
        throw new Error("the salt is 16 bytes");
    const dv = new DataView(salt.buffer, salt.byteOffset, 16);
    return { k0l: dv.getUint32(0, true), k0h: dv.getUint32(4, true), k1l: dv.getUint32(8, true), k1h: dv.getUint32(12, true) };
}
// The hash of txid ‖ chunk: [loHi, loLo, fpHi, fpLo]. `lo` picks the
// bucket, `fp` is the group's fingerprint.
export const H = new Uint32Array(4);
export function sipHash(k, txid, off, chunk) {
    V[0] = (k.k0h ^ 0x736f6d65) >>> 0;
    V[1] = (k.k0l ^ 0x70736575) >>> 0;
    V[2] = (k.k1h ^ 0x646f7261) >>> 0;
    V[3] = (k.k1l ^ 0x6e646f6d ^ 0xee) >>> 0;
    V[4] = (k.k0h ^ 0x6c796765) >>> 0;
    V[5] = (k.k0l ^ 0x6e657261) >>> 0;
    V[6] = (k.k1h ^ 0x74656462) >>> 0;
    V[7] = (k.k1l ^ 0x79746573) >>> 0;
    for (let i = 0; i < 5; i++) {
        let mh, ml;
        if (i < 4) {
            const p = off + 8 * i;
            ml = (txid[p] | (txid[p + 1] << 8) | (txid[p + 2] << 16) | (txid[p + 3] << 24)) >>> 0;
            mh = (txid[p + 4] | (txid[p + 5] << 8) | (txid[p + 6] << 16) | (txid[p + 7] << 24)) >>> 0;
        }
        else {
            ml = chunk >>> 0;
            mh = (36 << 24) >>> 0;
        }
        V[6] = (V[6] ^ mh) >>> 0;
        V[7] = (V[7] ^ ml) >>> 0;
        round();
        V[0] = (V[0] ^ mh) >>> 0;
        V[1] = (V[1] ^ ml) >>> 0;
    }
    V[5] = (V[5] ^ 0xee) >>> 0;
    round();
    round();
    round();
    H[0] = (V[0] ^ V[2] ^ V[4] ^ V[6]) >>> 0;
    H[1] = (V[1] ^ V[3] ^ V[5] ^ V[7]) >>> 0;
    V[3] = (V[3] ^ 0xdd) >>> 0;
    round();
    round();
    round();
    H[2] = (V[0] ^ V[2] ^ V[4] ^ V[6]) >>> 0;
    H[3] = (V[1] ^ V[3] ^ V[5] ^ V[7]) >>> 0;
}
// The most buckets bucketOf computes exactly in doubles: loHi × b and the
// sum stay under 2^53. 2^20 buckets are a 64 GiB table.
export const MAX_BUCKETS = 1 << 20;
// The bucket of hash `lo` among `b` (fastrange, as UtxoPages.bucketOf),
// for b ≤ MAX_BUCKETS.
export function bucketOf(loHi, loLo, b) {
    const TWO32 = 4294967296;
    return Math.floor((loHi * b + Math.floor((loLo * b) / TWO32)) / TWO32);
}
