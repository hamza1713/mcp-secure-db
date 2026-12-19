/** Only operates on the private Docker network and containers created by this run. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";

const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", timeout: 90000 }).trim();
const network = "mcp-redis-" + randomUUID();
const containers: string[] = [];
const gateways: SecureMcpServerInstance[] = [];
function start(name: string, ...args: string[]) {
  const id = docker("run", "-d", "--network", network, "--network-alias", name,
    "-p", "127.0.0.1::6379", "redis:7-alpine", "redis-server", "--appendonly", "yes",
    "--appendfsync", "always", "--repl-diskless-sync-delay", "0", ...args);
  containers.push(id);
  return id;
}
function gateway(id: string) {
  process.env.MCP_SECURE_DB_RATE_LIMIT_STORE = "redis";
  process.env.MCP_SECURE_DB_REDIS_URL = "redis://" + docker("port", id, "6379");
  const instance = createSecureMcpServer({ policy: resolvePolicyObject({
    version: 1, roles: { analyst: { tables: ["customers"], aggregate_only: true } },
    aggregates: { min_group_size: 2, privacy_budget_per_hour: 1, tables: { customers: { entity_key: "id" } } },
    approvals: { rules: [{ name: "confirm_reads", level: "confirm", when: { tables: ["customers"] } }] },
  }, process.cwd()) });
  gateways.push(instance);
  return instance;
}
const tier = { maxQueriesPerMinute: 10, maxRowsPerHour: 8 };
docker("network", "create", network);
try {
  const primary = start("source");
  const replica = start("standby", "--replicaof", "source", "6379");
  const cli = (...args: string[]) => docker("exec", replica, "redis-cli", "--raw", ...args);
  for (let i = 0; i < 60 && !cli("INFO", "replication").includes("master_link_status:up"); i++) await delay(300);
  assert.match(cli("INFO", "replication"), /master_link_status:up/);
  const a = gateway(primary);
  const b = gateway(replica);
  assert.equal(await b.rateLimitStore!.ping(), false, "read-only replica must fail readiness");
  await a.rateLimitStore!.addRows("alice", 3);
  assert.equal((await a.privacyBudgetStore!.consume("alice", ["customers"], 1)).allowed, true);
  const now = Date.now();
  await a.approvalStore!.create({ id: "test", status: "approved", level: "confirm", rules: ["confirm_reads"],
    tool: "execute_analytical_sql", queryPreview: "SELECT 1", binding: "binding",
    requester: { principal: "alice", baseRole: "analyst" }, createdAt: now, expiresAt: now + 120000 });
  // Wait for the last write on the source to become visible before fencing it.
  for (let i = 0; i < 50 && !(await b.approvalStore!.get("test")); i++) await delay(100);
  assert.ok(await b.approvalStore!.get("test"));
  docker("stop", primary);
  assert.equal(await a.rateLimitStore!.ping(), false);
  assert.equal(cli("REPLICAOF", "NO", "ONE"), "OK");
  assert.equal(await b.rateLimitStore!.ping(), true);
  assert.equal((await b.rateLimitStore!.consume("alice", tier)).rowsUsed, 3);
  assert.equal((await b.privacyBudgetStore!.consume("alice", ["customers"], 1)).allowed, false);
  assert.equal(await b.approvalStore!.consume("test", "binding", Date.now(), false), true);
  assert.equal(await b.approvalStore!.consume("test", "binding", Date.now(), false), false);
  console.log("Redis promotion passed with row, privacy and single-use approval state intact.");
} finally {
  await Promise.allSettled(gateways.map((gateway) => gateway.closeResources()));
  if (containers.length) docker("rm", "-fv", ...containers);
  docker("network", "rm", network);
}
