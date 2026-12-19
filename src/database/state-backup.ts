import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { backup, DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { listAuditSegments, verifyAuditLogChain } from "./audit.js";

const fileName = z.string().regex(/^(audit\.jsonl(?:\.seg-\d{12})?|usage-[0-9a-f]{16}\.db)$/);
const receipt = z.object({
  version: z.literal(1),
  files: z.array(z.object({
    name: fileName,
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  }).strict()).min(1),
}).strict();

function digest(file: string) {
  const hash = createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buffer = Buffer.allocUnsafe(65536);
    let size;
    while ((size = fs.readSync(fd, buffer)) > 0) hash.update(buffer.subarray(0, size));
    return hash.digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function regular(file: string) {
  if (!fs.lstatSync(file).isFile()) throw new Error("Expected regular state file.");
  return file;
}

function check(directory: string, files: string[]) {
  if (files.includes("audit.jsonl")) {
    const report = verifyAuditLogChain(path.join(directory, "audit.jsonl"));
    if (!report.valid || !report.totalEntries) throw new Error("Audit chain verification failed.");
  } else if (files.some(name => name.startsWith("audit."))) {
    throw new Error("Missing active audit log.");
  }
  for (const name of files.filter(name => name.endsWith(".db"))) {
    const db = new DatabaseSync(path.join(directory, name), { readOnly: true });
    try {
      if (db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok") {
        throw new Error("Invalid usage journal.");
      }
      db.prepare("SELECT id, payload, deadline FROM intents LIMIT 0").all();
    } finally {
      db.close();
    }
  }
}

/** The destination is always new. Never overwrite live state or follow source file links. */
export async function backupState(directory: string, destination: string) {
  const active = path.join(directory, "audit.jsonl");
  const names = [...listAuditSegments(active).map(file => path.basename(file)),
    ...fs.readdirSync(directory).filter(name => /^usage-[0-9a-f]{16}\.db$/.test(name)).sort()];
  z.array(fileName).min(1).parse(names);
  fs.mkdirSync(destination, { mode: 0o700 });
  const files = [];
  for (const name of names) {
    const source = regular(path.join(directory, name));
    const target = path.join(destination, name);
    if (name.endsWith(".db")) {
      const db = new DatabaseSync(source, { readOnly: true });
      try { await backup(db, target); } finally { db.close(); }
    } else {
      fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL);
    }
    files.push({ name, sha256: digest(target) });
  }
  check(destination, names);
  const manifest = path.join(destination, "manifest.json");
  fs.writeFileSync(manifest, JSON.stringify({ version: 1, files }), { flag: "wx", mode: 0o600 });
  return { sha256: digest(manifest), files: names };
}

export function restoreState(directory: string, destination: string, expected: string) {
  const manifest = regular(path.join(directory, "manifest.json"));
  const raw = fs.readFileSync(manifest);
  if (createHash("sha256").update(raw).digest("hex") !== expected) throw new Error("Manifest mismatch.");
  const { files } = receipt.parse(JSON.parse(raw.toString("utf8")));
  const names = files.map(file => file.name);
  if (new Set(names).size !== files.length) throw new Error("Duplicate backup file.");
  for (const file of files) {
    if (digest(regular(path.join(directory, file.name))) !== file.sha256) throw new Error("Backup file mismatch.");
  }
  fs.mkdirSync(destination, { mode: 0o700 });
  for (const file of files) {
    const target = path.join(destination, file.name);
    fs.copyFileSync(regular(path.join(directory, file.name)), target, fs.constants.COPYFILE_EXCL);
    if (digest(target) !== file.sha256) throw new Error("Restored file mismatch.");
  }
  check(destination, names);
  return { restored: names };
}
