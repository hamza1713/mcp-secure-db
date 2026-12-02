/**
 * Live login safety check (B2) against the CI database: the least-privilege gateway
 * login from docker/postgres/init/02-roles.sql must pass in roles mode, and a policy
 * naming a role the login cannot switch into must stop the engine at startup.
 */
import { describe, it, expect } from "vitest";
import pg from "pg";
import { checkPostgresLogin } from "../../src/database/pg-login-check.js";
import { PostgresQueryEngine } from "../../src/database/postgres-adapter.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

const url = process.env.PG_TEST_URL;

describe.skipIf(!url)("Live PostgreSQL login safety check", () => {
  it("passes the CI gateway login and its read-only roles", async () => {
    const client = new pg.Client({ connectionString: url });
    await client.connect();
    try {
      const report = await checkPostgresLogin(client, {
        schemas: ["public"],
        mode: "roles",
        targetRoles: ["mcp_viewer", "mcp_analyst", "mcp_admin"],
      });
      expect(report.findings.filter((f) => f.level === "fail")).toEqual([]);
      expect(report.ok).toBe(true);
    } finally {
      await client.end();
    }
  });

  it("refuses to start when the policy names a role the login cannot use", async () => {
    const engine = new PostgresQueryEngine({
      connectionString: url,
      policy: resolvePolicyObject(
        {
          version: 1,
          engine: { type: "postgres", connection_string_env: "PG_TEST_URL" },
          roles: { analyst: { tables: ["customers"], pg_role: "pg_monitor" } },
        },
        process.cwd()
      ),
    });
    try {
      await expect(engine.init()).rejects.toThrow(/unsafe database login[\s\S]*pg_monitor/);
    } finally {
      await engine.close();
    }
  });
});
