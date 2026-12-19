/**
 * Self-test of btc-rpc.ts: which hosts count as loopback, the refusal of
 * any other (exit 2, the password not in the message) unless
 * BTC_RPC_REMOTE=1, and calls against a stand-in node on 127.0.0.1.
 *
 *   node dist/btc-rpc.selftest.js
 */

import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { btcRpcFromEnv, isLoopback, rpcUrl } from "./btc-rpc.js";

function check(ok: boolean, what: string) {
  if (!ok) throw new Error(`FAIL ${what}`);
}

for (const h of ["localhost", "127.0.0.1", "127.1.2.3", "::1", "[::1]"]) check(isLoopback(h), `${h} is loopback`);
for (const h of ["", "0.0.0.0", "10.0.0.5", "192.168.1.10", "dappnode.lan", "localhost.example.com", "127.0.0.1.example.com",
  "128.0.0.1", "::2", "fe80::1", "example.com"]) check(!isLoopback(h), `${h} isn't loopback`);

check(rpcUrl("127.0.0.1", 8332) === "http://127.0.0.1:8332/", "an IPv4 URL");
check(rpcUrl("::1", 8332) === "http://[::1]:8332/", "an IPv6 literal in brackets");
check(rpcUrl("[::1]", 8332) === "http://[::1]:8332/", "an IPv6 literal already in brackets");

// btcRpcFromEnv in a child process, since a refusal exits.
const PASSWORD = "selftest-password-not-printed";
function startWith(env: Record<string, string>) {
  const mod = new URL("./btc-rpc.js", import.meta.url).href;
  return spawnSync(process.execPath, ["--input-type=module", "-e",
    `import { btcRpcFromEnv } from ${JSON.stringify(mod)}; const b = btcRpcFromEnv(); console.log(b.host + ":" + b.port);`],
    { env: { BTC_RPC_PASSWORD: PASSWORD, ...env }, encoding: "utf8" });
}
for (const host of ["10.0.0.5", "dappnode.lan"]) {
  const r = startWith({ BTC_RPC_HOST: host });
  check(r.status === 2, `${host} refused with exit 2, got ${r.status}`);
  check(r.stderr.includes("isn't a loopback address") && r.stderr.includes("BTC_RPC_REMOTE=1"), `${host}: the message says why`);
  check(!(r.stdout + r.stderr).includes(PASSWORD), `${host}: the password isn't printed`);
  const ok = startWith({ BTC_RPC_HOST: host, BTC_RPC_REMOTE: "1" });
  check(ok.status === 0 && ok.stdout.trim() === `${host}:8332`, `${host} allowed with BTC_RPC_REMOTE=1: ${ok.status} ${ok.stderr}`);
  check(startWith({ BTC_RPC_HOST: host, BTC_RPC_REMOTE: "yes" }).status === 2, `${host}: only BTC_RPC_REMOTE=1 allows it`);
}
for (const env of [{}, { BTC_RPC_HOST: "localhost" }, { BTC_RPC_HOST: "::1", BTC_RPC_PORT: "18443" }] as Record<string, string>[]) {
  const r = startWith(env);
  check(r.status === 0, `${JSON.stringify(env)} allowed: ${r.stderr}`);
}

// A stand-in node: checks the credentials, answers getblockcount, and an
// error for anything else.
const server = createServer((req, res) => {
  let data = "";
  req.on("data", (c) => { data += c; });
  req.on("end", () => {
    if (req.headers.authorization !== "Basic " + Buffer.from(`u:${PASSWORD}`).toString("base64")) {
      res.writeHead(401).end("unauthorized");
      return;
    }
    const r = JSON.parse(data) as { id: unknown; method: string };
    if (r.method === "endless") {
      // A reply that goes on, a space at a time, and never ends.
      res.writeHead(200, { "content-type": "application/json" });
      const more = setInterval(() => res.write(" "), 20);
      res.on("close", () => clearInterval(more));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(r.method === "getblockcount"
      ? { id: r.id, result: 42, error: null }
      : { id: r.id, result: null, error: { code: -32601, message: "Method not found" } }));
  });
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = (server.address() as AddressInfo).port;
try {
  const env = { BTC_RPC_HOST: "127.0.0.1", BTC_RPC_PORT: String(port), BTC_RPC_USER: "u", BTC_RPC_PASSWORD: PASSWORD };
  const btc = btcRpcFromEnv(env);
  check(btc.host === "127.0.0.1" && btc.port === port, "host and port");
  check(await btc.call<number>("getblockcount") === 42, "a call");
  const nodeErr = await btc.call("nosuchmethod").then(() => "", (e: Error) => e.message);
  check(nodeErr.startsWith("bitcoind RPC nosuchmethod error:") && nodeErr.includes("-32601"), `the node's error: ${nodeErr}`);
  const wrong = btcRpcFromEnv({ ...env, BTC_RPC_PASSWORD: "wrong" });
  const err = await wrong.call("getblockcount").then(() => "", (e: Error) => e.message);
  check(err.startsWith("bitcoind RPC getblockcount HTTP 401"), `a refused call: ${err}`);
  const bounded = btcRpcFromEnv(env, 300);
  check(await bounded.call<number>("getblockcount") === 42, "a call with a deadline");
  const t0 = Date.now();
  const late = await bounded.call("endless").then(() => "", (e: Error) => e.name);
  check(late === "TimeoutError" && Date.now() - t0 < 5_000, `an endless reply: ${late} after ${Date.now() - t0} ms`);
} finally {
  server.close();
}
console.log("btc-rpc selftest: passed");
