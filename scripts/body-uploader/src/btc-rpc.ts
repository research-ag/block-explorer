/**
 * Bitcoin Core JSON-RPC, as the uploaders use it (index, chunk-uploader,
 * raw-uploader, raw-e2e).
 *
 * The RPC is plain HTTP with the password in every request, so the node
 * must be local: a BTC_RPC_HOST other than a loopback address (localhost,
 * 127.x.x.x, ::1) is refused at startup (exit 2) unless BTC_RPC_REMOTE=1
 * says that the path to it is encrypted (an SSH tunnel, a TLS proxy) or
 * otherwise trusted.
 *
 * Environment variables (all optional with shown defaults):
 *   BTC_RPC_HOST=127.0.0.1                # loopback, or BTC_RPC_REMOTE=1
 *   BTC_RPC_PORT=8332
 *   BTC_RPC_USER=bitcoin
 *   BTC_RPC_PASSWORD=changeme
 *   BTC_RPC_REMOTE=                       # 1: allow a host that isn't loopback
 */

const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|::1|\[::1\])$/;

export function isLoopback(host: string): boolean {
  return LOOPBACK.test(host);
}

// An IPv6 literal goes in brackets in a URL.
export function rpcUrl(host: string, port: number): string {
  return `http://${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}/`;
}

export type BtcRpc = {
  host: string;
  port: number;
  // One call; throws on an HTTP error or the node's error.
  call<T = unknown>(method: string, params?: unknown[]): Promise<T>;
};

// The node named by the environment, or exit 2 if it isn't loopback and
// BTC_RPC_REMOTE=1 doesn't allow it. `timeoutMs`: the longest a call may
// take, its reply's last byte included; none by default.
export function btcRpcFromEnv(env: NodeJS.ProcessEnv = process.env, timeoutMs?: number): BtcRpc {
  const host = env.BTC_RPC_HOST ?? "127.0.0.1";
  const port = Number(env.BTC_RPC_PORT ?? 8332);
  if (!isLoopback(host) && env.BTC_RPC_REMOTE !== "1") {
    console.error(`BTC_RPC_HOST=${host} isn't a loopback address: the RPC password would cross the network in clear text. ` +
      `Use a tunnel to a local port, or set BTC_RPC_REMOTE=1 if the path is encrypted or trusted.`);
    process.exit(2);
  }
  const url = rpcUrl(host, port);
  const auth = "Basic " + Buffer.from(`${env.BTC_RPC_USER ?? "bitcoin"}:${env.BTC_RPC_PASSWORD ?? "changeme"}`).toString("base64");

  return {
    host,
    port,
    async call<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", "authorization": auth },
        body: JSON.stringify({ jsonrpc: "1.0", id: method, method, params }),
        signal: timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`bitcoind RPC ${method} HTTP ${res.status}: ${await res.text()}`);
      const body = await res.json() as { result: T; error: unknown };
      if (body.error) throw new Error(`bitcoind RPC ${method} error: ${JSON.stringify(body.error)}`);
      return body.result;
    },
  };
}
