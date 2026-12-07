/**
 * Step 1e's deep-reorg test (docs/utxo-set-spec.md, "A reorg too deep for
 * one push"): how many full blocks one header push can displace before it
 * traps. The push that makes a reorg rolls back every displaced block's
 * txids (Chain's `beforeRollback`) in the same message.
 *
 * Against the e2e harness test/e2e/SetHarness.mo on a local replica (built
 * and installed as for set-e2e.ts; no snapshot is needed), with a mainnet
 * block staged in WORK/blocks/<h>.bin as the root (set-e2e's WORK will do):
 *
 *   CANISTER_ID=<id> IC_URL=http://localhost:8001 node dist/reorg-depth.js WORK h N1 N2 ...
 *
 * For each depth N: the harness is reset and rooted at block h; N synthetic
 * blocks of TXS txids each (TXS=4000, about a full block's count; random
 * txids under a coinbase of 100 random bytes, the header's merkle root
 * their real root; `reset_any_work` keys headers by their full hash, so
 * they need no proof of work) go in with
 * their bodies; then a branch of N + 1 headers on h, and its last push
 * displaces the N blocks. Reports that push's instructions (the harness
 * records them), per block and per txid, or that it was refused.
 */

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { Actor, AnonymousIdentity, HttpAgent } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";

import { parseBlock, strippedBytes } from "./raw-upload.js";
import { buildLevels, rootOf, sha256d } from "./chunk-proof.js";

const IC_URL = process.env.IC_URL ?? "http://localhost:8001";
const CANISTER_ID = process.env.CANISTER_ID ?? "";
const TXS = Number(process.env.TXS ?? 4000);
const [WORK, hArg, ...depthArgs] = process.argv.slice(2);
if (!CANISTER_ID || !WORK || !hArg || depthArgs.length === 0) {
  console.error("usage: CANISTER_ID=<harness> node dist/reorg-depth.js WORK h N1 N2 ...");
  process.exit(2);
}
const height = Number(hArg);
const depths = depthArgs.map(Number);

type Res<T> = { ok: T } | { err: string };
type Cost = { method: string; instructions: bigint };
interface Harness {
  reset_any_work(): Promise<void>;
  fill_placeholders(height: bigint, limit: bigint): Promise<bigint>;
  init_root(header: Uint8Array, height: bigint): Promise<void>;
  push_header(raw: Uint8Array): Promise<Res<bigint>>;
  push_body(hash: Uint8Array, txids: Uint8Array[], coinbase: Uint8Array): Promise<Res<bigint>>;
  costs_from(from: bigint): Promise<Cost[]>;
}

const idl: IDL.InterfaceFactory = ({ IDL }) => {
  const Bytes = IDL.Vec(IDL.Nat8);
  const Res = (t: IDL.Type) => IDL.Variant({ ok: t, err: IDL.Text });
  const Cost = IDL.Record({ method: IDL.Text, instructions: IDL.Nat, inputs: IDL.Nat, outputs: IDL.Nat, bytes: IDL.Nat, coins: IDL.Nat });
  return IDL.Service({
    reset_any_work: IDL.Func([], [], []),
    fill_placeholders: IDL.Func([IDL.Nat, IDL.Nat], [IDL.Nat], []),
    init_root: IDL.Func([Bytes, IDL.Nat], [], []),
    push_header: IDL.Func([Bytes], [Res(IDL.Nat)], []),
    push_body: IDL.Func([Bytes, IDL.Vec(Bytes), Bytes], [Res(IDL.Nat)], []),
    costs_from: IDL.Func([IDL.Nat], [IDL.Vec(Cost)], ["query"]),
  });
};

function must<T>(r: Res<T>, what: string): T {
  if ("err" in r) throw new Error(`${what}: ${r.err}`);
  return r.ok;
}

// A header on `prev` with `root`, the root's time and bits, and `nonce`.
function header(base: Uint8Array, prev: Uint8Array, root: Uint8Array, k: number, nonce: number): Uint8Array {
  const x = Uint8Array.from(base);
  const v = new DataView(x.buffer);
  x.set(prev, 4);
  x.set(root, 36);
  v.setUint32(68, v.getUint32(68, true) + 600 * k, true);
  v.setUint32(76, nonce, true);
  return x;
}

async function main() {
  const agent = await HttpAgent.create({ host: IC_URL, identity: new AnonymousIdentity() });
  await agent.fetchRootKey();
  const h = Actor.createActor<Harness>(idl, { agent, canisterId: CANISTER_ID });
  const raw = new Uint8Array(readFileSync(join(WORK, "blocks", `${height}.bin`)));
  const root = parseBlock(raw, sha256d(raw.subarray(0, 80)));
  const results: { depth: number; instructions: number | null; error?: string }[] = [];

  for (const n of depths) {
    console.log(`\n=== depth ${n}: ${n} blocks of ${TXS} txids ===`);
    await h.reset_any_work();
    let p = 0n;
    while (p < BigInt(height)) p = await h.fill_placeholders(BigInt(height), 250_000n);
    await h.init_root(root.header, BigInt(height));
    must(await h.push_body(root.hash, root.txs.map((t) => t.txid), strippedBytes(root.txs[0])), "push_body of the root");
    let prev = root.hash;
    for (let k = 1; k <= n; k += 1) {
      const coinbase = new Uint8Array(randomBytes(100));
      const txids = [sha256d(coinbase), ...Array.from({ length: TXS - 1 }, () => new Uint8Array(randomBytes(32)))];
      const x = header(root.header, prev, rootOf(buildLevels(txids)), k, k);
      const hash = sha256d(x);
      must(await h.push_header(x), `push_header ${height + k}`);
      must(await h.push_body(hash, txids, coinbase), `push_body ${height + k}`);
      prev = hash;
    }
    prev = root.hash;
    let done = 0;
    for (let k = 1; k <= n + 1; k += 1) {
      const x = header(root.header, prev, new Uint8Array(32), k, 0x80000000 + k);
      const c0 = (await h.costs_from(0n)).length;
      try {
        must(await h.push_header(x), `the competing push_header ${height + k}`);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        console.log(`  the push at ${height + k} failed: ${msg.slice(0, 400)}`);
        results.push({ depth: n, instructions: null, error: msg.slice(0, 400) });
        break;
      }
      prev = sha256d(x);
      if (k === n + 1) {
        const c = (await h.costs_from(BigInt(c0)))[0];
        const insns = Number(c.instructions);
        console.log(`  the push that displaced ${n} blocks: ${(insns / 1e9).toFixed(2)}B, ${(insns / n / 1e6).toFixed(0)}M a block, ${(insns / n / TXS / 1e3).toFixed(1)}K a txid`);
        results.push({ depth: n, instructions: insns });
      }
      done = k;
    }
    if (done < n + 1 && results[results.length - 1]?.depth !== n) results.push({ depth: n, instructions: null });
  }
  console.log(`\n${JSON.stringify(results)}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
