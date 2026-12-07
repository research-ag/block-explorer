/**
 * Checks the UTXO snapshot converter's join (scripts/utxo-snapshot.py)
 * against the live canister's txid trie: for a sample of the snapshot's
 * transactions, txid_at_index(F) is the converter's txid; for a sample of
 * heights, get_body(height).first_tx_index is the converter's first index;
 * and BIP30's live coin d5d27987...:0 (held at 91,842) is keyed by the F
 * of 91,812's coinbase.
 *
 *   IC_URL=https://icp0.io CANISTER_ID=5alk6-kyaaa-aaaag-ay2sq-cai \
 *     node dist/snapshot-check.js WORK/e2e/index.json
 *
 * Queries only, anonymous.
 */

import { readFileSync } from "node:fs";

import { Actor, AnonymousIdentity, HttpAgent } from "@icp-sdk/core/agent";

import { idlFactory } from "../block_explorer.did.js";
import type { _SERVICE } from "../block_explorer.did.js";

const IC_URL = process.env.IC_URL ?? "https://icp0.io";
const CANISTER_ID = process.env.CANISTER_ID ?? "5alk6-kyaaa-aaaag-ay2sq-cai";
const BIP30_TXID = "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599";

async function main() {
  const file = process.argv[2];
  if (!file) throw new Error("usage: node dist/snapshot-check.js index.json");
  const index = JSON.parse(readFileSync(file, "utf8"));
  const agent = await HttpAgent.create({ host: IC_URL, identity: new AnonymousIdentity() });
  const be = Actor.createActor<_SERVICE>(idlFactory, { agent, canisterId: CANISTER_ID });
  let checks = 0;
  const failures: string[] = [];
  const check = (ok: boolean, what: string) => {
    checks += 1;
    if (!ok) {
      failures.push(what);
      console.log(`  FAIL ${what}`);
    }
  };

  for (const s of index.sample as { f: number; txid: string; height: number }[]) {
    const t = await be.txid_at_index(BigInt(s.f));
    check(t[0] === s.txid, `txid_at_index(${s.f}) = ${t[0]}, the converter's ${s.txid} (height ${s.height})`);
  }
  console.log(`  ${index.sample.length} transactions: txid_at_index(F) checked`);
  const firsts = Object.entries(index.first_indexes as Record<string, number>);
  for (const [h, f] of firsts) {
    const b = await be.get_body(BigInt(h));
    check(b[0] !== undefined && Number(b[0].first_tx_index) === f, `get_body(${h}).first_tx_index = ${b[0]?.first_tx_index}, the converter's ${f}`);
  }
  console.log(`  ${firsts.length} heights: first_tx_index checked`);
  if (index.bip30) {
    const t = await be.txid_at_index(BigInt(index.bip30.f));
    check(t[0] === BIP30_TXID, `BIP30: txid_at_index(${index.bip30.f}) = ${t[0]}`);
    const b = await be.get_body(91_812n);
    check(b[0] !== undefined && Number(b[0].first_tx_index) === index.bip30.f, "BIP30: the coin is keyed by 91,812's coinbase");
    console.log(`  BIP30's coin at F ${index.bip30.f} checked`);
  }
  console.log(`${checks} checks, ${failures.length} failures`);
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
