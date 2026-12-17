/**
 * Parents that pay less than the min relay fee (step 2c of
 * docs/utxo-set-spec.md). The canister takes such a transaction only if the
 * one right after it in the batch spends it and the two together pay the
 * fee (Mempool.mo, `Ok.waits`), as Bitcoin Core takes a package of one
 * parent and one child. So the uploader puts that child right after its
 * parent (`mempoolOrder`), and cuts no batch between the two (`units`).
 */

// Bitcoin Core's min relay fee, and the canister's (Mempool.MIN_RELAY_FEE),
// in sat/kvB; a transaction's fee in sats and its vsize as the node has it.
export const MIN_RELAY_FEE = 100;
export type Fee = { fee: number; vsize: number };

const least = (vsize: number) => Math.max(1, Math.ceil((MIN_RELAY_FEE * vsize) / 1000));

// Whether it needs a child to pay for it, and whether `child` pays for both.
export const isLow = (t: Fee) => t.fee < least(t.vsize);
export const paysFor = (parent: Fee, child: Fee) => parent.fee + child.fee >= least(parent.vsize + child.vsize);

// What the node's `getrawmempool true` and `getmempoolentry` say.
export type MempoolEntry = { time: number; depends: string[]; vsize: number; wtxid: string; fees?: { base: number } };

// `fees.base` is in BTC. A node that doesn't give it: as if it paid enough.
export const feeOf = (e: MempoolEntry): Fee => ({ fee: e.fees ? Math.round(e.fees.base * 1e8) : Infinity, vsize: e.vsize });

// Each parent below the fee that has a child to pay for it, with that child:
// the one at the highest rate. A child pays for one parent.
function payers(entries: Record<string, MempoolEntry>): Map<string, string> {
  const low = new Set<string>();
  for (const [t, e] of Object.entries(entries)) if (isLow(feeOf(e))) low.add(t);
  const payer = new Map<string, string>();
  if (low.size === 0) return payer;
  const rate = (t: string) => feeOf(entries[t]).fee / entries[t].vsize;
  for (const [t, e] of Object.entries(entries)) {
    const p = e.depends.find((q) => low.has(q) && paysFor(feeOf(entries[q]), feeOf(e)));
    if (p === undefined) continue;
    const other = payer.get(p);
    if (other === undefined || rate(t) > rate(other)) payer.set(p, t);
  }
  return payer;
}

// Kahn's order of `txids` over `depends` (parents outside it are taken as
// gone before), a parent and its payer as one: among those free to go, the
// earlier seen first. Without those that wait for one another, which only
// pairs can.
function levels(txids: string[], entries: Record<string, MempoolEntry>, payer: Map<string, string>): string[] {
  const here = new Set(txids);
  const head = new Map([...payer].map(([p, c]) => [c, p]));
  const unit = (t: string) => head.get(t) ?? t;
  const waiting = new Map<string, number>();
  const children = new Map<string, string[]>();
  for (const t of txids) {
    if (head.has(t)) continue;
    const c = payer.get(t);
    const depends = c === undefined ? entries[t].depends : [...entries[t].depends, ...entries[c].depends];
    const parents = new Set(depends.filter((p) => here.has(p)).map(unit));
    parents.delete(t);
    waiting.set(t, parents.size);
    for (const p of parents) {
      const cs = children.get(p);
      if (cs) cs.push(t); else children.set(p, [t]);
    }
  }
  const byTime = (a: string, b: string) => entries[a].time - entries[b].time || (a < b ? -1 : 1);
  let ready = [...waiting].filter(([, n]) => n === 0).map(([t]) => t).sort(byTime);
  const order: string[] = [];
  while (ready.length > 0) {
    const next: string[] = [];
    for (const t of ready) {
      order.push(t);
      const c = payer.get(t);
      if (c !== undefined) order.push(c);
      for (const d of children.get(t) ?? []) {
        const n = waiting.get(d)! - 1;
        waiting.set(d, n);
        if (n === 0) next.push(d);
      }
    }
    ready = next.sort(byTime);
  }
  return order;
}

// The node's mempool, parents first, and each parent below the fee right
// before the child that pays for it (`payer`). Two that can't be side by
// side (a third between them) stay apart: the canister refuses them.
export function mempoolOrder(entries: Record<string, MempoolEntry>): { order: string[]; payer: Map<string, string> } {
  const payer = payers(entries);
  const txids = Object.keys(entries);
  const order = levels(txids, entries, payer);
  if (order.length < txids.length) {
    const placed = new Set(order);
    const rest = txids.filter((t) => !placed.has(t));
    for (const t of rest) payer.delete(t);
    order.push(...levels(rest, entries, new Map()));
  }
  return { order, payer };
}

// ---------------------------------------------------------------------------
// Batches
// ---------------------------------------------------------------------------

// `withNext`: a parent below the fee, which the one after it pays for.
export type Tx = { txid: string; raw: Uint8Array; withNext?: boolean };

// `txs` in order, each parent marked whose payer is right after it.
export function marked<T extends Tx>(txs: T[], payer: Map<string, string>): T[] {
  return txs.map((t, i) => (i + 1 < txs.length && payer.get(t.txid) === txs[i + 1].txid ? { ...t, withNext: true } : t));
}

// What goes in one call together: a parent with the child after it that pays
// for it, any other alone.
export function units<T extends { withNext?: boolean }>(txs: T[]): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < txs.length; i++) {
    if (txs[i].withNext && i + 1 < txs.length) { out.push([txs[i], txs[i + 1]]); i++; }
    else out.push([txs[i]]);
  }
  return out;
}

// `txs` cut into batches, no unit cut in two: each takes the next unit while
// `fits` says so of the batch with it, and one at least.
export function cut<T extends { withNext?: boolean }>(txs: T[], fits: (batch: T[]) => boolean): T[][] {
  const out: T[][] = [];
  let cur: T[] = [];
  for (const u of units(txs)) {
    if (cur.length > 0 && !fits([...cur, ...u])) { out.push(cur); cur = []; }
    cur.push(...u);
  }
  if (cur.length > 0) out.push(cur);
  return out;
}
