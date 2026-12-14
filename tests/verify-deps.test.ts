import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import { verifyDependencies } from "../scripts/verify-deps.js";

describe("dependency verification", () => {
  it("checks non-SDK pins and transitive integrity fields independently", () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-pins-"));
    const resolution = { integrity: "sha512-" + Buffer.alloc(64).toString("base64") };
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({
        dependencies: { "mcp-use": "1.0.0" }, devDependencies: { test: "2.0.0" },
      }));
      const lock = {
        importers: { ".": {
          dependencies: { "mcp-use": { specifier: "1.0.0", version: "1.0.0(peer@1.1.1)" } },
          devDependencies: { test: { specifier: "2.0.0", version: "2.0.0" } },
        } },
        packages: {
          "mcp-use@1.0.0": { resolution }, "test@2.0.0": { resolution },
          "peer@1.1.1": { resolution: { ...resolution } },
        },
      };
      const check = () => {
        writeFileSync(join(dir, "pnpm-lock.yaml"), JSON.stringify(lock));
        return verifyDependencies(dir);
      };
      expect(check().ok).toBe(true);
      lock.importers["."].devDependencies.test.version = "2.0.1";
      lock.packages["peer@1.1.1"].resolution.integrity = "sha512-bad";
      expect(check().errors).toEqual([
        "Lockfile importer mismatch for test@2.0.0.",
        "Missing or invalid SHA-512 integrity field for peer@1.1.1.",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
