/**
 * The mempool uploader's rejections (step 2c of docs/utxo-set-spec.md), and
 * the block the canister has applied last, which says when they're worth
 * asking about again. Apart from mempool-uploader.ts so that the self-test
 * can drive them.
 *
 * - **Final:** a failing script, for the process's life.
 * - **Stale:** any other, until `retryAfterMs` is up or the canister has
 *   applied another block, whichever comes first. While the canister
 *   applies a block, its outputs can't be spent: the transactions applied
 *   so far have left the mempool, and the set gives its coins only once the
 *   block is whole (Mempool.mo, `coinOf`). What spends them is rejected
 *   for missing inputs, and so is every descendant the pass asks about
 *   after it. A chain the block shortens is rejected as too long. Both pass
 *   the filter once the block is applied. With the timer alone they
 *   waited 10 minutes each: 1,820 rejected in one pass after block
 *   980,370, with the block applied 100 s before.
 *
 * A rejection was judged by the set as it was when its call ran, which may
 * be before the block that `applied` says by the time the answer is back.
 * So a call takes `applied` when it goes out (`judgedAt`), and a rejection
 * holds only while that's still the newest. One judged after the block and
 * noted under the one before it is asked about once more, for nothing.
 */

// A failing script: final.
export function final(reason: string): boolean {
  return reason.includes("script-verify-flag") || reason.includes("signature check failed");
}

export class Rejections {
  private finals = new Set<string>();
  private stales = new Map<string, { until: number; judgedAt: string }>();
  // The newest block the canister has applied, as last read ("" before the
  // first answer, and for a canister that doesn't say).
  applied = "";

  constructor(private retryAfterMs: number, private now: () => number = Date.now) {}

  add(txid: string, reason: string, judgedAt: string): void {
    if (final(reason)) this.finals.add(txid);
    else this.stales.set(txid, { until: this.now() + this.retryAfterMs, judgedAt });
  }

  // Whether the pass leaves `txid` for now. A parent below the min relay fee
  // with the child that pays for it (`payer`, mempool-pairs.ts): as long as
  // that one waits. Refused with another child, it goes with this one.
  waits(txid: string, payer?: string): boolean {
    if (this.finals.has(txid)) return true;
    return payer === undefined ? this.stales.has(txid) : this.finals.has(payer) || this.stales.has(payer);
  }

  // At a pass: without what's due, and without what left the node's mempool.
  prune(inNode: (txid: string) => boolean): void {
    const now = this.now();
    for (const [t, s] of this.stales) if (s.until <= now || s.judgedAt !== this.applied || !inNode(t)) this.stales.delete(t);
    for (const t of this.finals) if (!inNode(t)) this.finals.delete(t);
  }

  get stale(): number { return this.stales.size; }
  get finalCount(): number { return this.finals.size; }
}

// The canister has no such method (Gate: it applies a block in one call,
// so it has no block in progress to wait for).
function noMethod(e: unknown): boolean {
  return /IC0536|has no (query|update) method/.test(e instanceof Error ? e.message : String(e));
}

// How long a read of the canister's newest applied block may take. The
// passes wait for it, and it's only there to bring one forward.
export const READ_TIMEOUT_MS = 10_000;

// The canister's newest applied block, read into `rejections.applied`.
export class AppliedBlock {
  private off = false;
  private failing = false;

  constructor(
    private read: () => Promise<string | null>,
    private rejections: Rejections,
    private log: (msg: string) => void,
    private errText: (e: unknown) => string,
    private timeoutMs = READ_TIMEOUT_MS,
  ) {}

  // The read, or an error once `timeoutMs` is up. What it answers after
  // that is dropped, so it can't replace a newer read's.
  private async readInTime(): Promise<string | null> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`no answer within ${this.timeoutMs} ms`)), this.timeoutMs);
    });
    try {
      return await Promise.race([this.read(), late]);
    } finally {
      clearTimeout(timer);
    }
  }

  // Whether it's another one than at the last read. The first answer isn't
  // a change, unless transactions were rejected before it came (the reads
  // until then failed, or no block was applied yet). Neither is a read that
  // fails or takes too long: the last answer stands. Failures are logged
  // once in a row. Where the method is missing, it isn't asked again, and
  // only the timer is left.
  async changed(): Promise<boolean> {
    if (this.off) return false;
    let hash: string | null;
    try {
      hash = await this.readInTime();
    } catch (e) {
      if (noMethod(e)) {
        this.off = true;
        this.log("the canister doesn't say which block it applied last: stale rejections wait for the timer alone");
      } else if (!this.failing) {
        this.failing = true;
        this.log(`the newest applied block: ${this.errText(e)}`);
      }
      return false;
    }
    this.failing = false;
    if (hash === null || hash === this.rejections.applied) return false;
    const first = this.rejections.applied === "";
    this.rejections.applied = hash;
    return !first || this.rejections.stale > 0;
  }

  // Between passes: up to `ms`, or until the canister has applied another
  // block (true), asked at once and then every `everyMs`.
  async wait(ms: number, everyMs: number, sleep: (ms: number) => Promise<void>, now: () => number, stopped: () => boolean): Promise<boolean> {
    const end = now() + ms;
    while (!stopped()) {
      if (await this.changed()) return true;
      const left = end - now();
      if (left <= 0) return false;
      await sleep(this.off ? left : Math.min(left, everyMs));
    }
    return false;
  }
}
