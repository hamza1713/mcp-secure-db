import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { expect, it } from "vitest";
import { AuditLogger, verifyAuditLogChain } from "../src/database/audit.js";
import { ChargeJournal } from "../src/security/charge-journal.js";
import { backupState, restoreState } from "../src/database/state-backup.js";
import { DatabaseSync } from "node:sqlite";

it("restores retained audit history and SQLite usage state without copying unrelated files", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "state-test-"));
  const out = path.join(root, "snapshot");
  const fresh = path.join(root, "restored");
  const journal = new ChargeJournal(async () => {}, root, "0123456789abcdef");
  try {
    journal.recordRefund({ id: "owed", rows: 4, budgets: [{key: "alice", limit: 10}] });
    const logFilePath = path.join(root, "audit.jsonl");
    const logger = new AuditLogger({ logFilePath, enablePersistence: true });
    logger.log({ principal: "alice", role: "analyst", query: "SELECT 1", status: "SUCCESS" });
    fs.renameSync(logFilePath, logFilePath + ".seg-000000000001");
    logger.log({ principal: "alice", role: "analyst", query: "SELECT 2", status: "SUCCESS" });
    fs.writeFileSync(path.join(root, ".env"), "excluded");
    const report = await backupState(root, out);
    expect(report.files).toHaveLength(3);
    expect(fs.existsSync(path.join(out, ".env"))).toBe(false);
    expect(() => restoreState(out, fresh, "wrong")).toThrow(/Manifest/);
    restoreState(out, fresh, report.sha256);
    expect(() => restoreState(out, fresh, report.sha256)).toThrow(/EEXIST/);
    expect(verifyAuditLogChain(path.join(fresh, "audit.jsonl"))).toMatchObject({valid: true, totalEntries: 2});
    const db = new DatabaseSync(path.join(fresh, "usage-0123456789abcdef.db"));
    try {
      expect(db.prepare("SELECT id FROM intents").get()?.id).toBe("owed");
    } finally { db.close(); }
    fs.appendFileSync(path.join(out, "audit.jsonl"), "tampered");
    expect(() => restoreState(out, path.join(root, "bad"), report.sha256)).toThrow(/mismatch/);
  } finally {
    journal.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
});
