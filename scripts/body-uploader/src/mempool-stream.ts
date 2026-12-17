/**
 * The mempool uploader's stream (step 2c of docs/utxo-set-spec.md): each
 * transaction a Bitcoin Core node accepts into its mempool goes to the
 * canister (ZMQ `rawtx`, zmq-sub.ts), with up to `maxInFlight` calls at
 * once and a send every `sendInterval` ms: what arrives in between, or
 * while every call is out, goes together in the next. A send makes up to
 * `maxInFlight` calls; one more can't go before the interval is up, so a
 * call returning early doesn't send what waits. Each call pays the
 * canister's and the verifier's fees per message (about 17M cycles), so
 * fewer, fuller calls cost less; the price is up to an interval more before
 * a transaction is admitted, its first-seen time. With `sendInterval` 0, a
 * call goes as soon as there's room.
 *
 * - **A full batch doesn't wait:** with `maxBatch` transactions or
 *   `maxBytes` bytes queued and no call out, one call goes before the
 *   interval is up: waiting wouldn't make it fuller. So in a surge calls
 *   follow one another, each as the last comes back, instead of one batch
 *   an interval. Only with no call out: what waits for a parent in a call
 *   that's out would make it a small one.
 *
 * - **Arrivals:** `rawtx` also announces each transaction of a block the
 *   node connects. A coinbase is skipped, and so is a txid the stream has
 *   seen. Any other is asked about in the node's mempool (`getmempoolentry`,
 *   many at once): one the mempool doesn't hold is a block's (or gone
 *   already) and is skipped too. One it holds comes with its parents there
 *   (`depends`).
 * - **Parents first:** a transaction goes once each parent is in the
 *   canister (admitted, known, or in its last list) or goes before it in the
 *   same call. While a parent's call is out, it waits. A parent rejected,
 *   unsent or not known to the stream leaves the child to the full pass,
 *   which sends the node's mempool parents first.
 * - **A parent below the min relay fee** goes with the child that pays for
 *   it right after it (mempool-pairs.ts): the canister takes it only so. The
 *   node takes the two together, so they arrive together. One whose child
 *   isn't queued, or can't go yet, is left to the full pass.
 * - **The full pass** (mempool-uploader.ts, every minute) reads the node's
 *   mempool and the canister's, and sends what only the node has. Its reads
 *   keep the stream's view current (`endRead`), and the stream waits for the
 *   first (`ready`). A transaction the pass is sending counts as a call out
 *   (`track`, `settle`).
 * - **What left the node's mempool doesn't go:** at each pass's read, a
 *   queued transaction that arrived before the read and that the node no
 *   longer holds (a block confirmed it, or it was replaced or evicted) is
 *   dropped. The canister would reject it, and inspect then refuses the
 *   whole call it's in. Its children in the queue are the pass's.
 */

import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";

import { isLow, paysFor } from "./mempool-pairs.js";
import type { Fee, Tx } from "./mempool-pairs.js";

// ---------------------------------------------------------------------------
// A raw transaction: its txid, its inputs' txids, whether it's a coinbase.
// ---------------------------------------------------------------------------

export type Parsed = { txid: string; wtxid: string; parents: string[]; coinbase: boolean };

function varint(b: Uint8Array, o: number): [number, number] {
  need(b, o + 1);
  const b0 = b[o];
  if (b0 < 0xfd) return [b0, 1];
  if (b0 === 0xfd) { need(b, o + 3); return [b[o + 1] | (b[o + 2] << 8), 3]; }
  if (b0 === 0xfe) { need(b, o + 5); return [(b[o + 1] | (b[o + 2] << 8) | (b[o + 3] << 16)) + b[o + 4] * 0x1000000, 5]; }
  throw new Error(`a varint over 32 bits at ${o}`);
}

function need(b: Uint8Array, end: number): void {
  if (end > b.length) throw new Error(`truncated at ${b.length} bytes`);
}

const hexOf = (b: Uint8Array) => Buffer.from(b).reverse().toString("hex");

// Txids in display order (as the node's RPC has them).
export function parseTx(raw: Uint8Array): Parsed {
  need(raw, 10);
  let p = 4;
  const segwit = raw[p] === 0x00 && raw[p + 1] === 0x01;
  if (segwit) p += 2;
  const vinStart = p;
  const [nIn, l1] = varint(raw, p);
  p += l1;
  const parents = new Set<string>();
  let coinbase = false;
  for (let i = 0; i < nIn; i++) {
    need(raw, p + 36);
    const prev = raw.subarray(p, p + 32);
    const vout = (raw[p + 32] | (raw[p + 33] << 8) | (raw[p + 34] << 16) | (raw[p + 35] << 24)) >>> 0;
    if (nIn === 1 && vout === 0xffffffff && prev.every((x) => x === 0)) coinbase = true;
    else parents.add(hexOf(prev));
    p += 36;
    const [sl, sll] = varint(raw, p);
    p += sll + sl + 4;
  }
  const [nOut, l2] = varint(raw, p);
  p += l2;
  for (let i = 0; i < nOut; i++) {
    p += 8;
    const [sl, sll] = varint(raw, p);
    p += sll + sl;
  }
  const outsEnd = p;
  if (segwit) {
    for (let i = 0; i < nIn; i++) {
      const [n, l] = varint(raw, p);
      p += l;
      for (let j = 0; j < n; j++) {
        const [il, ill] = varint(raw, p);
        p += ill + il;
      }
    }
  }
  if (p + 4 !== raw.length) throw new Error(`${raw.length} bytes, the transaction ends at ${p + 4}`);
  const stripped = segwit
    ? Buffer.concat([raw.subarray(0, 4), raw.subarray(vinStart, outsEnd), raw.subarray(p, p + 4)])
    : raw;
  const sha256d = (b: Uint8Array) => createHash("sha256").update(createHash("sha256").update(b).digest()).digest();
  const txid = hexOf(sha256d(stripped));
  return { txid, wtxid: segwit ? hexOf(sha256d(raw)) : txid, parents: [...parents], coinbase };
}

// ---------------------------------------------------------------------------
// The stream
// ---------------------------------------------------------------------------

// A split batch's second half, without the descendants of what the first
// half didn't get in (a rejected parent's children are the pass's), nor a
// parent whose paying child is one: what to send of it.
export function secondHalf<T extends Tx>(
  first: T[],
  second: T[],
  outcomes: Map<string, Outcome>,
): T[] {
  const out = new Set(first.map((t) => t.txid).filter((t) => {
    const o = outcomes.get(t);
    return o !== "admitted" && o !== "known";
  }));
  const send: T[] = [];
  const orphan = (t: T) => parseTx(t.raw).parents.some((p) => out.has(p));
  second.forEach((t, i) => {
    if (orphan(t) || (t.withNext && i + 1 < second.length && orphan(second[i + 1]))) out.add(t.txid);
    else send.push(t);
  });
  return send;
}

// The pass's share of the node's mempool, in `order` (parents first): what
// the canister lacks and the stream doesn't have (`busy`), without what
// waits (a rejection). A descendant of the stream's goes with or after it,
// by the stream or the next pass: prechecked alone, it would miss its
// inputs and wait 10 minutes. So does a parent below the min relay fee whose
// child that pays for it (`payer`) doesn't go now, and its descendants.
export function passTodo(
  order: string[],
  depends: (txid: string) => string[],
  inCanister: Set<string>,
  busy: Set<string>,
  waits: (txid: string) => boolean,
  payer: Map<string, string> = new Map(),
): string[] {
  const held = new Set(busy);
  for (;;) {
    const later = new Set(held);
    const out: string[] = [];
    for (const t of order) {
      if (inCanister.has(t) || held.has(t)) continue;
      if (depends(t).some((p) => later.has(p))) {
        later.add(t);
        continue;
      }
      if (!waits(t)) out.push(t);
    }
    const going = new Set(out);
    const alone = out.filter((t) => payer.has(t) && !going.has(payer.get(t)!));
    if (alone.length === 0) return out;
    for (const t of alone) held.add(t);
  }
}

// Parents before their children, among `ps` (Kahn's order; otherwise as
// they came). ZMQ announces them so; a poll's new txids come in any order.
function parentsFirst<T extends { txid: string; parents: string[] }>(ps: T[]): T[] {
  const here = new Set(ps.map((p) => p.txid));
  const done = new Set<string>();
  const out: T[] = [];
  let left = ps;
  while (left.length > 0) {
    const next: T[] = [];
    for (const p of left) {
      if (p.parents.every((q) => !here.has(q) || done.has(q))) out.push(p);
      else next.push(p);
    }
    // A cycle can't be; if the input had one, what's left goes as it is.
    if (next.length === left.length) return [...out, ...next];
    for (const p of out) done.add(p.txid);
    left = next;
  }
  return out;
}

export type Outcome = "admitted" | "known" | "rejected" | "unsent";

export type StreamDeps = {
  // For each txid, its parents in the node's mempool, the wtxid the
  // mempool holds, and its fee and vsize, or null where the mempool doesn't
  // hold it.
  inMempool: (txids: string[]) => Promise<(InMempool | null)[]>;
  // One send (a call, with its retries and halves): an outcome per txid
  // (one missing is unsent), and how many calls it took.
  send: (batch: Tx[]) => Promise<{ outcomes: Map<string, Outcome>; calls: number }>;
  now: () => number;
  log: (msg: string) => void;
};

type InMempool = { depends: string[]; wtxid: string } & Fee;
type Pending = { txid: string; raw: Uint8Array; parents: string[]; at: number } & Fee;

export class StreamStats {
  arrived = 0;
  coinbase = 0;
  duplicate = 0;
  notInMempool = 0;
  otherBytes = 0; // the txid in the node's mempool with another witness
  overflow = 0; // over the backlog's budget
  orphaned = 0;
  sends = 0;
  calls = 0;
  sent = 0;
  admitted = 0;
  known = 0;
  rejected = 0;
  unsent = 0;
  gone = 0; // queued, then dropped: the node's mempool no longer held it
  mostInFlight = 0;
  delays: number[] = []; // ms from arrival to the call's return, for each admitted
}

function percentile(sorted: number[], q: number): number {
  return sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
}

export class Stream {
  // The canister's transactions as the last pass read them, with what calls
  // admitted (or found known) since that read began.
  inCanister = new Set<string>();
  private sinceRead = new Set<string>();
  // Txids the stream has handled, so that a block's announcement of one
  // isn't asked about again. Pruned at each pass to the node's mempool;
  // one the node's mempool doesn't hold isn't kept.
  private seen = new Set<string>();
  private arrivals: { txid: string; wtxid: string; raw: Uint8Array; at: number }[] = [];
  // What's arrived and not yet sent or set aside (arrivals, asked about,
  // queued): bounded by maxBacklog and maxBacklogBytes.
  private backlog = 0;
  private backlogBytes = 0;
  private checking = false;
  // The arrivals being asked about now.
  private asking = new Set<string>();
  private queue: Pending[] = [];
  // Out in the stream's calls, and claimed by the pass: each txid is in at
  // most one, and only its owner releases it.
  private sending = new Set<string>();
  private passing = new Set<string>();
  // Unchecked arrivals the pass claimed: the stream drops them at the
  // answer, though the pass's claim may have ended (a rejection) by then.
  private claimed = new Set<string>();
  private flying = 0;
  private stopped = false;
  // When the last send went (`deps.now`), and the timer for the next.
  private lastSend = -Infinity;
  private timer: ReturnType<typeof setTimeout> | null = null;
  // When the pass's read began (`beginRead`): what arrived before it and
  // isn't in the node's mempool the read found has left it.
  private readAt = -Infinity;
  private drainers: (() => void)[] = [];
  ready = false;
  stats = new StreamStats();

  constructor(
    private deps: StreamDeps,
    private maxInFlight: number,
    private maxBatch: number,
    private maxBytes: number,
    private maxBacklog = 10_000,
    private maxBacklogBytes = 64 * 1024 * 1024,
    private sendInterval = 0,
  ) {}

  private unlog(raw: Uint8Array): void {
    this.backlog--;
    this.backlogBytes -= raw.length;
  }

  // A raw transaction from the node.
  arrive(raw: Uint8Array): void {
    if (this.stopped) return;
    let p: Parsed;
    try {
      p = parseTx(raw);
    } catch (e) {
      this.deps.log(`stream: a transaction that doesn't parse (${e instanceof Error ? e.message : e})`);
      return;
    }
    this.stats.arrived++;
    if (p.coinbase) { this.stats.coinbase++; return; }
    if (this.seen.has(p.txid)) { this.stats.duplicate++; return; }
    // Over the budget: the pass sends it.
    if (this.backlog >= this.maxBacklog || this.backlogBytes + raw.length > this.maxBacklogBytes) { this.stats.overflow++; return; }
    this.seen.add(p.txid);
    this.backlog++;
    this.backlogBytes += raw.length;
    this.arrivals.push({ txid: p.txid, wtxid: p.wtxid, raw, at: this.deps.now() });
    // Those that arrive in the same turn (a poll's) are asked about
    // together, and sorted parents first.
    if (!this.checking) {
      this.checking = true;
      setImmediate(() => void this.check());
    }
  }

  // The arrivals, asked about together: those that came during the last
  // question go in the next.
  private async check(): Promise<void> {
    try {
      while (this.arrivals.length > 0) {
        const batch = this.arrivals;
        this.arrivals = [];
        // Still the stream's while asked about: the pass leaves them.
        for (const a of batch) this.asking.add(a.txid);
        let entries: (InMempool | null)[];
        try {
          entries = await this.deps.inMempool(batch.map((a) => a.txid));
        } catch (e) {
          this.deps.log(`stream: the node's mempool didn't answer (${e instanceof Error ? e.message : e}); ${batch.length} left to the pass`);
          for (const a of batch) {
            this.seen.delete(a.txid);
            this.claimed.delete(a.txid);
            this.unlog(a.raw);
          }
          continue;
        } finally {
          for (const a of batch) this.asking.delete(a.txid);
        }
        const held: Pending[] = [];
        batch.forEach((a, i) => {
          const e = entries[i];
          const byPass = this.claimed.delete(a.txid);
          if (e === null) {
            this.stats.notInMempool++;
            this.seen.delete(a.txid);
          }
          // Not the bytes the node holds (its witness differs): the pass
          // sends the node's, and a rejection of these isn't theirs.
          else if (e.wtxid !== a.wtxid) {
            this.stats.otherBytes++;
            this.seen.delete(a.txid);
          }
          // In the canister or the pass's already (a read since): not again.
          else if (byPass || this.passing.has(a.txid) || this.inCanister.has(a.txid)) this.stats.duplicate++;
          else {
            held.push({ txid: a.txid, raw: a.raw, at: a.at, parents: e.depends, fee: e.fee, vsize: e.vsize });
            return;
          }
          this.unlog(a.raw);
        });
        this.queue.push(...parentsFirst(held));
        this.pump();
      }
    } finally {
      this.checking = false;
    }
  }

  // Calls out while there's room and something can go, once the interval
  // since the last send is up; before that, one call if a full batch is
  // queued and none is out, else the timer comes back then. Runs whenever
  // that can have changed: at arrivals, at a call's return, at the timer.
  pump(): void {
    if (!this.ready || this.stopped) return;
    if (this.flying >= this.maxInFlight || this.queue.length === 0) return;
    // Elapsed time, not the wall clock: a clock stepped back doesn't hold
    // the queue. With interval 0 there's no wait.
    let wait = this.sendInterval > 0 ? this.lastSend + this.sendInterval - performance.now() : 0;
    if (wait > 0 && this.flying === 0 && this.full() && this.launch()) wait = this.sendInterval;
    if (wait > 0) {
      if (this.flying >= this.maxInFlight || this.queue.length === 0) return;
      this.timer ??= setTimeout(() => {
        this.timer = null;
        this.pump();
      }, wait);
      return;
    }
    while (this.flying < this.maxInFlight && this.queue.length > 0 && this.launch());
  }

  // Whether a full batch is queued, by count or by bytes. The bytes are
  // summed only under maxBatch transactions.
  private full(): boolean {
    return this.queue.length >= this.maxBatch || this.queue.reduce((n, p) => n + p.raw.length, 0) >= this.maxBytes;
  }

  // One call with what can go now: whether anything could.
  private launch(): boolean {
    const batch = this.take();
    if (batch.length === 0) return false;
    this.fly(batch);
    this.lastSend = performance.now();
    return true;
  }

  // The queue's transactions that can go now, in order, up to maxBatch and
  // maxBytes: each whose parents are in the canister or before it in this
  // call. One whose parent is out (or waits) waits; one whose parent the
  // stream doesn't have is left to the pass. A parent below the min relay
  // fee goes with the child that pays for it right after it, else it's left
  // to the pass too.
  private take(): (Pending & { withNext?: boolean })[] {
    const batch: (Pending & { withNext?: boolean })[] = [];
    const inBatch = new Set<string>();
    const waiting = new Set<string>();
    const queued = new Set([...this.queue.map((p) => p.txid), ...this.arrivals.map((a) => a.txid), ...this.asking]);
    const keep: Pending[] = [];
    let bytes = 0;
    for (const p of this.queue) {
      // It went with its parent.
      if (inBatch.has(p.txid)) continue;
      let state: "go" | "wait" | "drop" = "go";
      for (const q of p.parents) {
        if (this.inCanister.has(q) || inBatch.has(q)) continue;
        if (this.sending.has(q) || this.passing.has(q) || waiting.has(q) || queued.has(q)) { state = "wait"; continue; }
        state = "drop";
        break;
      }
      const unit = [p];
      if (state === "go" && isLow(p)) {
        const child = this.queue.find(
          (c) => c.parents.includes(p.txid) && paysFor(p, c) && c.parents.every((q) => q === p.txid || this.inCanister.has(q) || inBatch.has(q)),
        );
        if (child) unit.push(child); else state = "drop";
      }
      if (state === "drop") {
        this.stats.orphaned++;
        this.seen.delete(p.txid);
        this.unlog(p.raw);
        // Its children later in the queue go with it, in this scan.
        queued.delete(p.txid);
        continue;
      }
      const size = unit.reduce((n, t) => n + t.raw.length, 0);
      const full = batch.length > 0 && (batch.length + unit.length > this.maxBatch || bytes + size > this.maxBytes);
      if (state === "wait" || full) {
        keep.push(p);
        waiting.add(p.txid);
        continue;
      }
      batch.push(...(unit.length > 1 ? [{ ...p, withNext: true }, unit[1]] : unit));
      for (const t of unit) {
        inBatch.add(t.txid);
        this.unlog(t.raw);
      }
      bytes += size;
    }
    // A child queued before its parent was kept, then went with it.
    this.queue = keep.filter((p) => !inBatch.has(p.txid));
    return batch;
  }

  private fly(batch: (Pending & { withNext?: boolean })[]): void {
    this.flying++;
    this.stats.mostInFlight = Math.max(this.stats.mostInFlight, this.flying);
    this.stats.sends++;
    this.stats.sent += batch.length;
    for (const p of batch) this.sending.add(p.txid);
    this.deps.send(batch.map(({ txid, raw, withNext }) => (withNext ? { txid, raw, withNext } : { txid, raw }))).then(
      (r) => { this.stats.calls += r.calls; this.landed(batch, r.outcomes); },
      (e) => {
        this.deps.log(`stream: a call failed (${e instanceof Error ? e.message.split("\n")[0] : e}); ${batch.length} left to the pass`);
        this.landed(batch, new Map());
      },
    );
  }

  private landed(batch: Pending[], outcomes: Map<string, Outcome>): void {
    this.flying--;
    const now = this.deps.now();
    for (const p of batch) {
      const o = outcomes.get(p.txid) ?? "unsent";
      this.stats[o]++;
      if (o === "admitted") this.stats.delays.push(now - p.at);
      if (o === "unsent") this.seen.delete(p.txid);
    }
    this.release(this.sending, outcomes, batch.map((p) => p.txid));
    if (this.flying === 0) {
      const ds = this.drainers;
      this.drainers = [];
      for (const d of ds) d();
    }
  }

  // The pass's claim on what it sends (the stream's children of those wait
  // for them), and what it found.
  track(txids: string[]): void {
    const unchecked = new Set([...this.arrivals.map((a) => a.txid), ...this.asking]);
    for (const t of txids) {
      if (!this.sending.has(t)) this.passing.add(t);
      if (unchecked.has(t)) this.claimed.add(t);
    }
  }
  settle(outcomes: Map<string, Outcome>, txids: string[] = [...outcomes.keys()]): void {
    this.release(this.passing, outcomes, txids);
  }

  private release(owner: Set<string>, outcomes: Map<string, Outcome>, txids: string[]): void {
    for (const t of txids) {
      owner.delete(t);
      const o = outcomes.get(t);
      if (o === "admitted" || o === "known") {
        this.inCanister.add(t);
        this.sinceRead.add(t);
      }
    }
    this.pump();
  }

  // What the stream holds as the node's (queued, out) and what the pass
  // claimed: the pass leaves it. Not yet what's arrived or asked about:
  // the node may not hold those bytes. One the pass claims meanwhile, the
  // stream drops at the answer.
  busy(): Set<string> {
    return new Set([...this.sending, ...this.passing, ...this.queue.map((p) => p.txid)]);
  }
  // All the stream has, the unchecked too.
  private holding(): Set<string> {
    return new Set([...this.busy(), ...this.arrivals.map((a) => a.txid), ...this.asking]);
  }

  // No more calls; then the calls out, given up to `ms`: whether all came
  // back.
  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
  drain(ms: number): Promise<boolean> {
    if (this.flying === 0) return Promise.resolve(true);
    return new Promise((resolve) => {
      const t = setTimeout(() => resolve(false), ms);
      this.drainers.push(() => {
        clearTimeout(t);
        resolve(true);
      });
    });
  }

  // The pass reads the node's mempool and the canister's, then claims what
  // it sends (`track`), then lets the stream go.
  beginRead(): void {
    this.sinceRead = new Set();
    this.readAt = this.deps.now();
  }
  endRead(node: Set<string>, canister: Set<string>): void {
    this.inCanister = new Set([...canister, ...this.sinceRead]);
    // What waits and has left the node's mempool since it arrived. A later
    // arrival the read may not have seen, so it stays.
    const gone = this.queue.filter((p) => p.at < this.readAt && !node.has(p.txid));
    if (gone.length > 0) {
      const ids = new Set(gone.map((p) => p.txid));
      this.queue = this.queue.filter((p) => !ids.has(p.txid));
      for (const p of gone) this.unlog(p.raw);
      this.stats.gone += gone.length;
    }
    for (const t of node) this.seen.add(t);
    const holding = this.holding();
    for (const t of this.seen) if (!node.has(t) && !holding.has(t)) this.seen.delete(t);
  }
  go(): void {
    this.ready = true;
    this.pump();
  }

  // How many more arrivals the backlog takes (none once stopped).
  room(): number {
    if (this.stopped || this.backlogBytes >= this.maxBacklogBytes) return 0;
    return Math.max(0, this.maxBacklog - this.backlog);
  }

  get queued(): number {
    return this.queue.length + this.arrivals.length;
  }
  get out(): number {
    return this.flying;
  }

  // What happened since the last summary, and a fresh count.
  summary(): string {
    const s = this.stats;
    this.stats = new StreamStats();
    const d = [...s.delays].sort((a, b) => a - b);
    const delay = d.length > 0
      ? `; arrival to admitted: median ${(percentile(d, 0.5) / 1000).toFixed(1)} s, 95% ${(percentile(d, 0.95) / 1000).toFixed(1)} s`
      : "";
    return (
      `stream: arrived ${s.arrived} (${s.duplicate} seen, ${s.coinbase} coinbase, ${s.notInMempool} not in the node's mempool, ` +
      `${s.orphaned} left to the pass, ${s.otherBytes} not the node's bytes, ${s.overflow} over the backlog), sent ${s.sent} in ${s.sends} sends, ${s.calls} calls (at most ${s.mostInFlight} out at once), ` +
      `admitted ${s.admitted}, known ${s.known}, rejected ${s.rejected}, unsent ${s.unsent}, ${s.gone} dropped as gone from the node's mempool; ` +
      `queued ${this.queued}, out ${this.flying}` +
      delay
    );
  }
}
