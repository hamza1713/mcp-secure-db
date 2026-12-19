import pg from "pg";
import { expect, it } from "vitest";
import { PgAccessMonitor } from "../../src/database/pg-access-monitor.js";
import { reviewPostgresAccess } from "../../src/database/pg-role-provisioner.js";
import { resolvePolicyObject } from "../../src/policy/loader.js";

it.skipIf(!process.env.PG_DBA_TEST_URL)("blocks drift across two independent monitors and verifies recovery", async () => {
  const dba = new pg.Client({ connectionString: process.env.PG_DBA_TEST_URL });
  await dba.connect();
  const pool = new pg.Pool({ connectionString: process.env.PG_TEST_URL });
  const reader = "mcp_reader_" + process.pid;
  const viewer = "mcp_viewer_" + process.pid;
  const policy = resolvePolicyObject({
    version: 1, engine: { type: "postgres", connection_string_env: "PG_TEST_URL" },
    roles: { analyst: { tables: ["customers"], pg_role: reader },
      public_viewer: { tables: ["api_usage"], pg_role: viewer }, admin: { tables: [] } },
    pii: { columns: { customers: ["billing_email", "stripe_customer_id"] } },
  }, process.cwd());
  const monitors = [1, 2].map(() => new PgAccessMonitor(pool, policy, () => {}));
  let created = false;
  try {
    await dba.query(await reviewPostgresAccess(policy, false));
    created = true;
    for (const m of monitors) expect(await m.check(reader)).toBe("verified");
    await dba.query(`GRANT SELECT (billing_email) ON customers TO ${reader}`);
    for (const m of monitors) {
      await expect(m.check(reader)).rejects.toThrow(/Blocked/);
      expect(await m.check(viewer)).toBe("restricted");
    }
    await dba.query(`COMMENT ON ROLE ${reader} IS NULL`);
    for (const m of monitors) await expect(m.check(viewer)).rejects.toThrow(/Blocked/);
    await dba.query(`COMMENT ON ROLE ${reader} IS 'mcp-secure-db:mcp_analytics:mcp_gateway'`);
    await dba.query(await reviewPostgresAccess(policy, false));
    for (const m of monitors) expect(await m.check(reader)).toBe("verified");
  } finally {
    await dba.query("ROLLBACK");
    if (created) await dba.query(`DROP OWNED BY ${reader}, ${viewer}; DROP ROLE ${reader}, ${viewer}`);
    await pool.end();
    await dba.end();
  }
});
