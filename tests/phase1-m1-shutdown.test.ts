/**
 * Phase 1 / M1: graceful shutdown drains in-flight tool calls before closing.
 */
import { describe, it, expect } from "vitest";
import {
  InflightTracker,
  runGracefulShutdown,
} from "../src/lifecycle/shutdown.js";
import { createSecureMcpServer } from "../src/index.js";

const quiet = () => {};

describe("InflightTracker", () => {
  it("resolves waitForIdle once every call has ended", async () => {
    const t = new InflightTracker();
    const a = t.enter();
    const b = t.enter();
    expect(t.inflight).toBe(2);
    const idle = t.waitForIdle(5);
    a();
    a(); // releasing twice is harmless
    expect(t.inflight).toBe(1);
    b();
    await expect(idle).resolves.toBe(true);
  });

  it("reports false when the drain timeout passes", async () => {
    const t = new InflightTracker();
    t.enter();
    await expect(t.waitForIdle(0.05)).resolves.toBe(false);
  });
});

describe("runGracefulShutdown", () => {
  it("waits for in-flight calls, then runs cleanup steps in order", async () => {
    const inflight = new InflightTracker();
    const release = inflight.enter();
    const order: string[] = [];
    setTimeout(() => {
      order.push("call finished");
      release();
    }, 50);

    const result = await runGracefulShutdown({
      inflight,
      drainTimeoutSeconds: 5,
      log: quiet,
      steps: [
        { name: "server", run: () => order.push("server closed") },
        { name: "engine", run: async () => order.push("engine closed") },
      ],
    });
    expect(result.drained).toBe(true);
    expect(order).toEqual(["call finished", "server closed", "engine closed"]);
  });

  it("still runs later steps when one step fails", async () => {
    const ran: string[] = [];
    await runGracefulShutdown({
      inflight: new InflightTracker(),
      log: quiet,
      steps: [
        { name: "bad", run: () => { throw new Error("boom"); } },
        { name: "good", run: () => ran.push("good") },
      ],
    });
    expect(ran).toEqual(["good"]);
  });
});

describe("server while draining", () => {
  it("reports /readyz 503 and refuses new tool calls", async () => {
    const instance = createSecureMcpServer();
    try {
      const ready = await instance.server.fetch(new Request("http://localhost/readyz"));
      expect(ready.status).toBe(200);

      instance.inflight.startDrain();

      const draining = await instance.server.fetch(new Request("http://localhost/readyz"));
      expect(draining.status).toBe(503);
      expect(await draining.json()).toMatchObject({ status: "draining" });

      const res = await instance.server.fetch(
        new Request("http://localhost/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: "Bearer token-analyst-demo",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "whoami", arguments: {} },
          }),
        })
      );
      const text = await res.text();
      expect(text).toContain("ServerShuttingDown");
    } finally {
      await instance.engine.close();
    }
  });

  it("counts a tool call as in flight until it completes", async () => {
    const instance = createSecureMcpServer();
    try {
      const call = instance.server.fetch(
        new Request("http://localhost/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: "Bearer token-analyst-demo",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "execute_analytical_sql",
              arguments: { query: "SELECT id, name FROM customers ORDER BY id" },
            },
          }),
        })
      );
      const idle = instance.inflight.waitForIdle(10);
      const res = await call;
      expect(res.status).toBe(200);
      await res.text();
      await expect(idle).resolves.toBe(true);
      expect(instance.inflight.inflight).toBe(0);
    } finally {
      await instance.engine.close();
    }
  });
});

// Real signal delivery only works on POSIX; Windows terminates the child outright.
describe.skipIf(process.platform === "win32")("CLI SIGTERM handling (HTTP transport)", () => {
  it("reports draining on /readyz, then exits cleanly", async () => {
    const { spawn } = await import("node:child_process");
    const path = await import("node:path");
    const port = 18000 + Math.floor(Math.random() * 1000);
    const child = spawn(
      process.execPath,
      [path.resolve("dist/cli.js"), "--transport", "http", "--port", String(port)],
      {
        env: {
          ...process.env,
          MCP_SECURE_DB_AUDIT_PATH: "tests/scratch/vitest-shutdown-audit.jsonl",
          MCP_SECURE_DB_SHUTDOWN_DELAY_SECONDS: "1",
          VITEST: "",
        },
        stdio: ["ignore", "ignore", "pipe"],
      }
    );
    let stderr = "";
    child.stderr.on("data", (c) => (stderr += c.toString()));
    const exited = new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
    try {
      const base = `http://127.0.0.1:${port}`;
      let ready = false;
      for (let i = 0; i < 60 && !ready; i++) {
        try {
          ready = (await fetch(`${base}/readyz`)).status === 200;
        } catch {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      expect(ready).toBe(true);

      child.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 300));
      const draining = await fetch(`${base}/readyz`);
      expect(draining.status).toBe(503);

      expect(await exited).toBe(0);
      expect(stderr).toContain("shutdown: complete");
    } finally {
      if (child.exitCode === null) child.kill("SIGKILL");
    }
  }, 30000);
});
