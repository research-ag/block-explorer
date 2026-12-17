/**
 * Offline self-test of mempool-rejections.ts: when a rejected transaction
 * is asked about again, with a fake clock and a fake canister. Run:
 * node dist/mempool-rejections.selftest.js
 */
import { AppliedBlock, Rejections, final } from "./mempool-rejections.js";
let failures = 0;
let passed = 0;
function check(name, ok, detail = "") {
    if (ok)
        passed++;
    else {
        failures++;
        console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
    }
}
const RETRY = 600_000;
const MISSING = "bad-txns-inputs-missingorspent";
const all = () => true;
// A clock that only `sleep` moves, and a canister that has applied
// `blocks`' last entry whose time has come.
function setup(blocks, answer) {
    const s = { t: 0, reads: 0, log: [], slept: [] };
    const rejections = new Rejections(RETRY, () => s.t);
    const read = async () => {
        s.reads++;
        if (answer)
            return answer(s.reads);
        let newest = null;
        for (const [at, hash] of blocks)
            if (at <= s.t)
                newest = hash;
        return newest;
    };
    const applied = new AppliedBlock(read, rejections, (m) => s.log.push(m), (e) => e.message);
    const sleep = async (ms) => { s.slept.push(ms); s.t += ms; };
    const wait = (ms = 60_000, stopped = () => false) => applied.wait(ms, 5_000, sleep, () => s.t, stopped);
    return { s, rejections, applied, wait };
}
// --- The timer alone ---
{
    const { s, rejections: r, applied } = setup([[0, "A"]]);
    check("the first read isn't a change", !(await applied.changed()) && r.applied === "A");
    r.add("x", MISSING, r.applied);
    check("a rejected one waits", r.waits("x") && !r.waits("y") && r.stale === 1);
    s.t = RETRY - 1;
    r.prune(all);
    check("until the timer is up", r.waits("x"));
    s.t = RETRY;
    r.prune(all);
    check("then it's asked about again", !r.waits("x") && r.stale === 0);
}
// --- A parent below the min relay fee, with the child that pays for it ---
{
    const { s, rejections: r } = setup([]);
    r.add("p", "min relay fee not met: the child that pays for it, right after it, didn't come in", "");
    s.t = 1_000;
    r.add("c", MISSING, "");
    check("a pair waits together", r.waits("p", "c") && r.waits("c"));
    s.t = RETRY;
    r.prune(all);
    check("a pair: the parent as long as the child", r.waits("p", "c") && !r.waits("p"));
    check("a pair: with another child it goes", !r.waits("p", "d"));
    r.add("p", "min relay fee not met: …", "");
    check("a pair: refused with the last child, it goes with a new one", r.waits("p") && !r.waits("p", "d"));
    s.t = 2 * RETRY;
    r.add("c", "mandatory-script-verify-flag-failed (a signature check failed)", "");
    r.prune(all);
    check("a pair: the child final, both", r.waits("p", "c") && !r.waits("p"));
    r.add("p", "mandatory-script-verify-flag-failed (a signature check failed)", "");
    check("a pair: the parent final", r.waits("p", "d"));
}
// --- A block applied ---
{
    const { s, rejections: r, applied, wait } = setup([[0, "A"], [22_000, "B"]]);
    await applied.changed();
    r.add("x", MISSING, r.applied);
    r.add("bad", "mandatory-script-verify-flag-failed (…)", r.applied);
    check("the wait ends at the block", (await wait()) && s.t === 25_000, `at ${s.t}`);
    check("what it was rejected under is gone, until the pass prunes", r.waits("x") && r.applied === "B");
    r.prune(all);
    check("the stale one is asked about again", !r.waits("x"));
    check("a failing script isn't", r.waits("bad") && r.finalCount === 1);
    r.add("x", MISSING, r.applied);
    r.prune(all);
    check("rejected again after the block, it waits", r.waits("x"));
    check("no other block: the whole interval", !(await wait()) && s.t === 85_000, `at ${s.t}`);
    r.prune(all);
    check("and it still waits", r.waits("x"));
}
// --- A call out while the block finishes: judged before it, back after ---
{
    const { s, rejections: r, applied } = setup([[0, "A"], [1_000, "B"]]);
    await applied.changed();
    const judgedAt = r.applied;
    s.t = 1_000;
    check("the block is seen first", await applied.changed());
    r.prune(all);
    r.add("late", MISSING, judgedAt);
    check("the answer comes back", r.waits("late"));
    r.prune(all);
    check("the next pass asks about it", !r.waits("late"));
}
// --- Two blocks in a row, and one applied during the pass ---
{
    const { s, rejections: r, applied, wait } = setup([[0, "A"], [3_000, "B"], [12_000, "C"]]);
    await applied.changed();
    s.t = 4_000; // the pass took this long
    check("applied during the pass: the next starts at once", (await wait()) && s.t === 4_000);
    r.add("x", MISSING, r.applied);
    check("the second block", (await wait()) && r.applied === "C" && s.t === 14_000, `at ${s.t}`);
    r.prune(all);
    check("what spends it is asked about again", !r.waits("x"));
}
// --- A reorg: another block at the same height is another hash ---
{
    const { rejections: r, applied } = setup([], (n) => ["A2", "A1", "B2"][n - 1]);
    await applied.changed();
    r.add("x", MISSING, r.applied);
    check("the undo is a change", await applied.changed());
    r.prune(all);
    check("and stale ones are asked about again", !r.waits("x"));
    check("and so is the other branch's block", await applied.changed());
}
// --- Out of the node's mempool ---
{
    const { rejections: r, applied } = setup([[0, "A"]]);
    await applied.changed();
    r.add("x", MISSING, r.applied);
    r.add("bad", "input 0: signature check failed", r.applied);
    r.prune((t) => t !== "x" && t !== "bad");
    check("neither is kept", !r.waits("x") && !r.waits("bad"));
}
// --- A canister without the method (Gate): the timer alone, asked once ---
{
    const { s, rejections: r, applied, wait } = setup([], () => { throw new Error("Error from Canister zq5ia: Canister has no query method 'status'."); });
    check("no change", !(await applied.changed()) && r.applied === "");
    r.add("x", MISSING, r.applied);
    check("the whole interval, in one sleep", !(await wait()) && s.t === 60_000 && s.slept.length === 1, `${s.slept}`);
    r.prune(all);
    check("it waits", r.waits("x"));
    check("asked once, said once", s.reads === 1 && s.log.length === 1, `${s.reads} reads, ${s.log.length} lines`);
    s.t = RETRY;
    r.prune(all);
    check("until the timer", !r.waits("x"));
}
// --- A read that fails: the last answer stands, and it's read again ---
{
    const { s, rejections: r, applied, wait } = setup([], (n) => {
        if (n === 2 || n === 3 || n === 5)
            throw new Error("fetch failed");
        return n < 6 ? "A" : "B";
    });
    await applied.changed();
    r.add("x", MISSING, r.applied);
    check("the wait outlasts failures", (await wait()) && r.applied === "B" && s.reads === 6, `${s.reads} reads`);
    check("each run of failures is said once", s.log.length === 2, s.log.join(" | "));
}
// --- The first reads fail, or say no block: what was rejected meanwhile ---
for (const none of [() => { throw new Error("fetch failed"); }, () => null]) {
    const { s, rejections: r, applied, wait } = setup([], (n) => (n < 3 ? none() : "A"));
    check("no answer isn't a change", !(await applied.changed()) && r.applied === "");
    r.add("x", MISSING, r.applied);
    check("the first answer after it is", (await wait()) && r.applied === "A" && s.t === 5_000, `at ${s.t}`);
    r.prune(all);
    check("and it's asked about again", !r.waits("x"));
}
// --- A read that hangs: given up, and dropped when it answers after all ---
{
    const r = new Rejections(RETRY, () => 0);
    const log = [];
    let reads = 0;
    let answerLate = () => { };
    const read = () => {
        reads++;
        return reads === 2 ? new Promise((resolve) => { answerLate = resolve; }) : Promise.resolve(reads === 1 ? "A" : "C");
    };
    const applied = new AppliedBlock(read, r, (m) => log.push(m), (e) => e.message, 20);
    await applied.changed();
    const started = Date.now();
    check("no change", !(await applied.changed()) && r.applied === "A");
    check("in time", Date.now() - started < 5_000 && log.length === 1 && log[0].includes("no answer within 20 ms"), log.join(" | "));
    check("the next read counts", (await applied.changed()) && r.applied === "C");
    answerLate("B");
    await new Promise((resolve) => setTimeout(resolve, 5));
    check("not the late answer", r.applied === "C" && reads === 3);
}
// --- No block applied yet, and a stop ---
{
    const { s, rejections: r, applied, wait } = setup([], () => null);
    check("none yet", !(await applied.changed()) && r.applied === "" && s.log.length === 0);
    check("stopped: no read, no sleep", !(await wait(60_000, () => true)) && s.reads === 1 && s.t === 0);
}
check("what's final", final("input 1: signature check failed") && !final(MISSING) && !final("too-large-cluster: over 64 transactions linked in the mempool"));
if (failures > 0) {
    console.error(`mempool-rejections selftest: ${failures} failed, ${passed} passed`);
    process.exit(1);
}
console.log(`mempool-rejections selftest: ${passed} passed`);
