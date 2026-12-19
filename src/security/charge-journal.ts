import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import path from "node:path";
import type { RowCharge } from "./rate-limit-store.js";

/** A pending intent is never released until deleted by its original attempt.
 * Recovery atomically claims abandoned intents first, fencing late replies. */
export class ChargeJournal {
  private db: DatabaseSync;
  private timer: NodeJS.Timeout;
  private running = false;
  private pending: Array<{
    write: () => boolean;
    resolve: (value: boolean) => void;
    reject: (error: unknown) => void;
  }> = [];

  constructor(private cancel: (c: RowCharge) => Promise<void>, directory: string, scope: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path.join(directory, "usage-" + scope + ".db"));
    this.db.exec(`PRAGMA busy_timeout=250;
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS intents (
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, deadline INTEGER NOT NULL
      )`);
    this.timer = setInterval(() => void this.recover(), 2000);
    this.timer.unref();
  }

  // Share a durable commit among waiting requests. No caller proceeds
  // until its own operation is known to have committed.
  private enqueue(write: () => boolean) {
    return new Promise<boolean>((resolve, reject) => {
      this.pending.push({ write, resolve, reject });
      if (this.pending.length === 1) setTimeout(() => this.flush(), 8);
    });
  }

  private flush() {
    const batch = this.pending.splice(0);
    if (!batch.length) return;
    try {
      this.db.exec("BEGIN IMMEDIATE");
      const results = batch.map(item => item.write());
      this.db.exec("COMMIT");
      batch.forEach((item, i) => item.resolve(results[i]));
    } catch (error) {
      if (this.db.isOpen && this.db.isTransaction) this.db.exec("ROLLBACK");
      for (const item of batch) item.reject(error);
    }
  }

  prepare(charge: RowCharge) {
    return this.enqueue(() => this.db.prepare("INSERT INTO intents VALUES (?,?,?)")
      .run(charge.id, JSON.stringify(charge), Date.now() + 5000).changes === 1);
  }

  // The transport has closed without a write. Commit before any network await,
  // even if shutdown interrupts the refund or Redis has already lost connectivity.
  recordRefund(charge: RowCharge) {
    this.db.prepare("INSERT OR IGNORE INTO intents VALUES (?,?,0)")
      .run(charge.id, JSON.stringify(charge));
  }

  acknowledgeRefund(id: string) {
    this.db.prepare("DELETE FROM intents WHERE id=? AND deadline=0").run(id);
  }

  release(id: string) {
    return this.enqueue(() => this.db.prepare("DELETE FROM intents WHERE id=? AND deadline>?")
      .run(id, Date.now()).changes === 1);
  }

  private async recover() {
    if (this.running || !this.db.isOpen) return;
    this.running = true;
    try {
      const pending = this.db.prepare(
        "UPDATE intents SET deadline=0 WHERE id IN (SELECT id FROM intents WHERE deadline<=? LIMIT 32) RETURNING payload"
      ).all(Date.now());
      for (const row of pending) {
        const charge = JSON.parse(String(row.payload)) as RowCharge;
        await this.cancel(charge);
        if (!this.db.isOpen) return;
        this.acknowledgeRefund(charge.id);
      }
    } catch {
      process.stderr.write("[mcp-secure-db] Unreleased usage requires reconciliation. Retrying.\n");
    } finally {
      this.running = false;
    }
  }

  close() {
    clearInterval(this.timer);
    this.flush();
    if (this.db.isOpen) this.db.close();
  }
}
