/**
 * A ZeroMQ SUB socket over TCP: as much of ZMTP 3.0 (rfc.zeromq.org/spec/23)
 * as a subscriber of Bitcoin Core's notifications needs. The NULL mechanism,
 * the READY handshake, a subscription per topic (ZMTP 3.0's message form,
 * which libzmq takes from a peer that greets as 3.0), multipart messages.
 * No dependency: libzmq isn't installed where the uploaders run.
 *
 * It connects again after a close or an error, waiting 1 s, then twice as
 * long each time up to 30 s. A publisher that doesn't finish the handshake
 * within 10 s counts as an error, and TCP keepalive finds one that's gone
 * without a word. So does a frame, or a message of up to MAX_PARTS
 * frames, over `maxMessage` bytes (8 MiB: a transaction is at most 4 MB),
 * told by its size before its body is kept: what's received is bounded. Before each connection it asks `resolve` for
 * the address, if there is one (a container's address can change when it
 * restarts). A publisher drops what a slow subscriber doesn't take past its
 * high-water mark, and nothing is replayed after a reconnection: what's
 * missed is the caller's to catch (the mempool uploader's full pass).
 */
import * as net from "node:net";
const MORE = 0x01;
const LONG = 0x02;
const COMMAND = 0x04;
const MAX_PARTS = 16;
export class ZmqSub {
    url;
    topics;
    on;
    resolve;
    firstRetryMs;
    maxMessage;
    sock = null;
    buf = Buffer.alloc(0);
    greeted = false;
    subscribed = false;
    parts = [];
    partsBytes = 0;
    stopped = false;
    retryMs;
    connected = false;
    constructor(url, topics, on, resolve = null, firstRetryMs = 1_000, maxMessage = 8 * 1024 * 1024) {
        this.url = url;
        this.topics = topics;
        this.on = on;
        this.resolve = resolve;
        this.firstRetryMs = firstRetryMs;
        this.maxMessage = maxMessage;
        this.retryMs = firstRetryMs;
    }
    start() {
        void this.connect();
    }
    stop() {
        this.stopped = true;
        this.sock?.destroy();
    }
    async connect() {
        if (this.stopped)
            return;
        if (this.resolve) {
            try {
                this.url = (await this.resolve()).trim();
            }
            catch (e) {
                this.on.status(`zmq: resolving the address failed (${e instanceof Error ? e.message : e}); trying ${this.url}`);
            }
            // Stopped while resolving: no socket.
            if (this.stopped)
                return;
        }
        const m = /^tcp:\/\/(\[[^\]]+\]|[^:]+):(\d+)$/.exec(this.url);
        if (!m) {
            this.on.status(`zmq: not a tcp://host:port address: ${this.url}`);
            this.again();
            return;
        }
        const host = m[1].replace(/^\[|\]$/g, "");
        const s = net.connect(Number(m[2]), host);
        this.sock = s;
        this.buf = Buffer.alloc(0);
        this.greeted = false;
        this.subscribed = false;
        this.parts = [];
        this.partsBytes = 0;
        s.setNoDelay(true);
        s.setKeepAlive(true, 30_000);
        s.on("connect", () => {
            s.write(greeting());
            setTimeout(() => {
                if (this.sock === s && !this.connected) {
                    this.on.status(`zmq ${this.url}: no handshake in 10 s`);
                    s.destroy();
                }
            }, 10_000).unref();
        });
        s.on("data", (d) => this.data(s, d));
        s.on("error", (e) => this.on.status(`zmq ${this.url}: ${e.message}`));
        s.on("close", () => {
            if (this.sock !== s)
                return;
            this.connected = false;
            this.sock = null;
            if (!this.stopped)
                this.again();
        });
    }
    again() {
        if (this.stopped)
            return;
        const ms = this.retryMs;
        this.retryMs = Math.min(this.retryMs * 2, 30_000);
        this.on.status(`zmq ${this.url}: disconnected, connecting again in ${ms / 1000} s`);
        setTimeout(() => void this.connect(), ms);
    }
    data(s, d) {
        this.buf = this.buf.length === 0 ? d : Buffer.concat([this.buf, d]);
        try {
            this.parse(s);
        }
        catch (e) {
            this.on.status(`zmq ${this.url}: ${e instanceof Error ? e.message : e}`);
            s.destroy();
        }
    }
    parse(s) {
        if (!this.greeted) {
            if (this.buf.length < 64)
                return;
            if (this.buf[0] !== 0xff || this.buf[9] !== 0x7f)
                throw new Error("not a ZMTP greeting");
            if (this.buf[10] < 3)
                throw new Error(`the publisher speaks ZMTP ${this.buf[10]}, not 3`);
            const mechanism = this.buf.subarray(12, 32).toString("latin1").replace(/\0+$/, "");
            if (mechanism !== "NULL")
                throw new Error(`the publisher wants the ${mechanism} mechanism`);
            this.buf = this.buf.subarray(64);
            this.greeted = true;
            s.write(frame(ready(), COMMAND));
        }
        for (;;) {
            const size = frameSize(this.buf);
            if (size !== null && size > this.maxMessage)
                throw new Error(`a frame of ${size} bytes, over ${this.maxMessage}`);
            const f = readFrame(this.buf);
            if (!f)
                return;
            this.buf = this.buf.subarray(f.length);
            if (f.flags & COMMAND) {
                const name = f.body.subarray(1, 1 + f.body[0]).toString("latin1");
                if (name === "READY" && !this.subscribed) {
                    for (const t of this.topics)
                        s.write(frame(Buffer.concat([Buffer.from([1]), Buffer.from(t, "latin1")]), 0));
                    this.subscribed = true;
                    this.connected = true;
                    this.retryMs = this.firstRetryMs;
                    this.on.status(`zmq ${this.url}: connected, subscribed to ${this.topics.join(", ")}`);
                }
                else if (name === "ERROR") {
                    throw new Error(`the publisher's error: ${f.body.subarray(1 + f.body[0] + 1).toString("latin1")}`);
                }
                continue; // PING and the like
            }
            this.parts.push(f.body);
            this.partsBytes += f.body.length;
            if (this.parts.length > MAX_PARTS || this.partsBytes > this.maxMessage) {
                throw new Error(`a message of over ${MAX_PARTS} frames or ${this.maxMessage} bytes`);
            }
            if (!(f.flags & MORE)) {
                const parts = this.parts;
                this.parts = [];
                this.partsBytes = 0;
                this.on.message(parts);
            }
        }
    }
}
// The greeting: signature (0xFF, a 64-bit length of 1 as libzmq sends it,
// 0x7F), version 3.0, the NULL mechanism, not a server, filler.
export function greeting() {
    const g = Buffer.alloc(64);
    g[0] = 0xff;
    g[8] = 0x01;
    g[9] = 0x7f;
    g[10] = 3;
    g[11] = 0;
    g.write("NULL", 12, "latin1");
    return g;
}
// READY with Socket-Type SUB.
function ready(socketType = "SUB") {
    const name = Buffer.from("READY", "latin1");
    const key = Buffer.from("Socket-Type", "latin1");
    const value = Buffer.from(socketType, "latin1");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(value.length);
    return Buffer.concat([Buffer.from([name.length]), name, Buffer.from([key.length]), key, len, value]);
}
export { ready as readyBody };
export function frame(body, flags) {
    if (body.length <= 255)
        return Buffer.concat([Buffer.from([flags, body.length]), body]);
    const head = Buffer.alloc(9);
    head[0] = flags | LONG;
    head.writeBigUInt64BE(BigInt(body.length), 1);
    return Buffer.concat([head, body]);
}
// A frame's size as its head says, once the head is in.
export function frameSize(buf) {
    if (buf.length < 2)
        return null;
    if (!(buf[0] & LONG))
        return buf[1];
    if (buf.length < 9)
        return null;
    const n = buf.readBigUInt64BE(1);
    return n > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(n);
}
export function readFrame(buf) {
    if (buf.length < 2)
        return null;
    const flags = buf[0];
    const head = flags & LONG ? 9 : 2;
    if (buf.length < head)
        return null;
    const size = flags & LONG ? Number(buf.readBigUInt64BE(1)) : buf[1];
    if (buf.length < head + size)
        return null;
    return { flags, body: buf.subarray(head, head + size), length: head + size };
}
export const FLAGS = { MORE, LONG, COMMAND };
