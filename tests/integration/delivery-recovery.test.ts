import { expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer, get } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { observeHttpDelivery, delivery } from "../../src/security/delivery.js";
import { RedisRateLimitStore } from "../../src/security/redis-rate-limit-store.js";
import { RateLimiter } from "../../src/security/rate-limiter.js";

const url = process.env.REDIS_TEST_URL;

it.skipIf(!url)("recovers abandoned debits after process death and keeps committed charges", async () => {
  const keyPrefix = "recovery:" + randomUUID() + ":";
  const store = new RedisRateLimitStore({ url: url!, keyPrefix });
  const limiter = new RateLimiter(undefined, { store });
  const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `
    import { RedisRateLimitStore } from "./src/security/redis-rate-limit-store.ts";
    import { RateLimiter } from "./src/security/rate-limiter.ts";
    const store = new RedisRateLimitStore({ url: process.env.REDIS_TEST_URL, keyPrefix: process.env.TEST_PREFIX });
    const limiter = new RateLimiter(undefined, { store });
    await store.ping();
    await limiter.chargeReleasedRows("person", "analyst", 3);
    const invoke = store.intent.bind(store);
    store.intent = async (action, c) => {
      if (action === "release") {
        process.stdout.write("charged");
        return new Promise(() => {});
      }
      return invoke(action, c);
    };
    await limiter.chargeReleasedRows("person", "analyst", 4);
  `], { env: { ...process.env, TEST_PREFIX: keyPrefix }, stdio: ["ignore", "pipe", "inherit"] });
  try {
    const first = await Promise.race([once(child.stdout, "data"), once(child, "exit")]);
    expect(String(first[0])).toBe("charged");
    const stopped = once(child, "exit");
    child.kill("SIGKILL");
    await stopped;
    // Separate connection establishment from the timed accounting operation.
    expect(await store.ping()).toBe(true);
    const rows = async () => {
      const result = await limiter.acquire("person", "analyst");
      if (!result.allowed) throw new Error(result.reason);
      return result.remainingRows;
    };
    const before = await rows();
    limiter.startJournal("data", keyPrefix);
    await expect.poll(rows, { interval: 500, timeout: 15000 }).toBe(before + 4);
    await delay(2200);
    expect(await rows()).toBe(before + 4);
  } finally {
    if (!child.killed) child.kill();
    limiter.stopJournal();
    await store.close();
  }
}, 30000);

it.each(["none", "empty", "body", "end", "error"])("accounts for HTTP disconnect with %s output", async mode => {
  observeHttpDelivery();
  const store = url ? new RedisRateLimitStore({ url, keyPrefix: "disconnect:" + randomUUID() + ":" }) : undefined;
  const limiter = new RateLimiter(undefined, { store });
  let ready!: () => void;
  const registered = new Promise<void>(resolve => { ready = resolve; });
  const server = createServer(async (_request, response) => {
    if (!delivery.getStore()) { response.end("missing context"); return; }
    await limiter.chargeReleasedRows("person", "analyst", 5);
    if (mode === "empty") response.write(Buffer.alloc(0));
    if (mode === "body") response.write("first bytes");
    if (mode === "end") response.end("complete");
    if (mode === "error") response.writeHead(500).end("failed");
    ready();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("listener unavailable");
    const before = await limiter.acquire("person", "analyst");
    if (!before.allowed) throw new Error(before.reason);
    const client = get({ hostname: "127.0.0.1", port: addr.port, method: "POST" });
    client.on("error", () => {});
    await registered;
    const closed = once(server, "close");
    client.destroy();
    server.close();
    await closed;
    await expect.poll(async () => limiter.acquire("person", "analyst")).toMatchObject({
      remainingRows: before.remainingRows - (mode === "body" || mode === "end" ? 5 : 0),
    });
  } finally {
    server.closeAllConnections();
    server.close();
    await limiter.close();
  }
});
