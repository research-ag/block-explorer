/**
 * The rounds an update call takes, counted on a local PocketIC instance:
 * auto-progress stopped, the call submitted as an ingress message through
 * PocketIC's REST API, and the instance ticked by hand until the call has
 * an answer. The count runs from the round that inducts the message to the
 * one that answers it, so a call that runs in one round counts 1 and a DTS
 * call one more for each further slice. Auto-progress is started again
 * after each call. `idle` rounds are ticked before the call is submitted,
 * to tell the rounds the call runs from those its canister waits before it
 * may run (the heap-delta rate limit after a call that wrote a lot of
 * memory). set-e2e uses it for the snapshot load (step 1d,
 * docs/utxo-set-spec.md, Appendix A):
 *
 *   POCKETIC=http://localhost:<port>/instances/<id>
 *
 * `icp network start` writes the port and the instance to
 * .icp/cache/networks/local/descriptor.json (pocketic-config-port,
 * pocketic-instance-id).
 */
import { Principal } from "@icp-sdk/core/principal";
const b64 = (b) => Buffer.from(b).toString("base64");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export class PocketRounds {
    instance;
    server;
    constructor(instance) {
        this.instance = instance;
        this.server = new URL(instance).origin;
    }
    // One REST request. PocketIC answers 200 with the result, 202 when the
    // operation has started (its result then comes from read_graph), or 409
    // when the instance is busy with another one (then we ask again).
    async request(path, body) {
        for (;;) {
            let res = await fetch(`${this.instance}/${path}`, {
                method: "POST",
                headers: { "content-type": "application/json", "processing-timeout-ms": "300000" },
                body: JSON.stringify(body),
            });
            if (res.status === 409) {
                await sleep(20);
                continue;
            }
            if (res.status === 202) {
                const { state_label, op_id } = (await res.json());
                for (;;) {
                    await sleep(20);
                    res = await fetch(`${this.server}/read_graph/${state_label}/${op_id}`);
                    if (res.status !== 404)
                        break;
                }
                void fetch(`${this.server}/prune_graph/${state_label}/${op_id}`, { method: "DELETE" }).catch(() => { });
            }
            if (res.status !== 200)
                throw new Error(`PocketIC ${path}: ${res.status} ${await res.text()}`);
            return res.json();
        }
    }
    async call(canister, method, arg, idle = 0, limit = 1000) {
        await this.request("stop_progress", "");
        try {
            for (let i = 0; i < idle; i += 1)
                await this.request("update/tick", { blockmakers: null });
            const id = canister.toUint8Array();
            const sub = (await this.request("update/submit_ingress_message", {
                sender: b64(Principal.anonymous().toUint8Array()),
                canister_id: b64(id),
                effective_principal: { CanisterId: b64(id) },
                method,
                payload: b64(arg),
            }));
            if (sub.Ok === undefined)
                throw new Error(`${method}: not submitted: ${JSON.stringify(sub.Err)}`);
            for (let rounds = 1; rounds <= limit; rounds += 1) {
                await this.request("update/tick", { blockmakers: null });
                const st = (await this.request("read/ingress_status", { raw_message_id: sub.Ok, raw_caller: null }));
                if (st === null)
                    continue;
                if (st.Ok === undefined)
                    throw new Error(`${method}: rejected: ${JSON.stringify(st.Err)}`);
                return { reply: new Uint8Array(Buffer.from(st.Ok, "base64")), rounds };
            }
            throw new Error(`${method}: no answer after ${limit} rounds`);
        }
        finally {
            await this.request("auto_progress", { artificial_delay_ms: null });
        }
    }
}
