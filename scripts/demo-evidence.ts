import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import type { AuditLogEntry } from "../src/types.js";
import { dates } from "./demo-revenue.js";

export interface Observation {
  tenantId: string;
  principal: string;
  since: string;
  requestId: string;
  rowCount: number;
}

export function reconcile(observations: Observation[], local: AuditLogEntry[], remote: AuditLogEntry[]) {
  const pending = new Set(["tenant_acme", "tenant_globex"].flatMap(t => dates.map(d => t + "/" + d)));
  const used = new Set<string>();
  const subjects = new Map<string, string>();
  const receipts = observations.map(({ principal, tenantId, since, requestId, rowCount }) => {
    assert.ok(pending.delete(tenantId + "/" + since), "duplicate or unexpected case");
    assert.match(requestId, /^req_[a-z0-9]+_[0-9a-f]+$/);
    assert.ok(!used.has(requestId), "request reused");
    used.add(requestId);
    assert.ok(typeof principal === "string" && principal.length > 0);
    if (!subjects.has(tenantId)) subjects.set(tenantId, principal);
    assert.equal(subjects.get(tenantId), principal);
    const match = (events: AuditLogEntry[]) => {
      const entries = events.filter(e => e.requestId === requestId && e.status === "RELEASE_INTENT");
      assert.equal(entries.length, 1, "expected one release intent per request");
      const event = entries[0];
      assert.equal(event.principal, principal);
      assert.equal(event.role, "analyst");
      assert.equal(event.tenantId, tenantId);
      assert.equal(event.tool, "monthly_revenue");
      assert.equal(event.rowCount, rowCount);
      assert.match(event.entryHash ?? "", /^[a-f0-9]{64}$/);
      assert.match(event.id, /^audit_[a-z0-9_]+$/);
      return { id: event.id, hash: event.entryHash };
    };
    const receipt = match(local);
    assert.deepEqual(match(remote), receipt);
    return { tenantId, since, requestId, rowCount, ...receipt };
  });
  assert.equal(pending.size, 0, "incomplete evaluation");
  assert.equal(new Set(subjects.values()).size, 2);
  assert.equal(new Set(receipts.map(r => r.id)).size, receipts.length);
  return receipts;
}

export function recordEvidence(observations: Observation[]): void {
  const read = (...args: string[]) => execFileSync("docker", ["compose", "exec", "-T", ...args],
    { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  const parse = (text: string): AuditLogEntry[] => text.trim().split(/\r?\n/).map(line => JSON.parse(line));
  const policy = readFileSync("tests/scratch/evaluation.yaml", "utf8");
  assert.equal(read("gateway", "cat", "/app/demo/stakeholder-demo.policy.yaml"), policy);
  const policySha256 = createHash("sha256").update(policy).digest("hex");
  const local = parse(read("gateway", "cat", "/app/data/audit.jsonl"));
  const remote = parse(read("audit", "psql", "-XAt", "-U", "postgres", "-d", "receipts", "-c",
    "SELECT payload FROM mcp_audit.audit_log WHERE status='RELEASE_INTENT'"));
  const receipts = reconcile(observations, local, remote);
  writeFileSync("tests/scratch/evaluation.json", JSON.stringify({
    commit: process.env.GITHUB_SHA, policySha256, receipts,
  }, null, 2) + "\n");
  console.log(`Matched ${receipts.length} report answers to local and PostgreSQL receipts`);
}
