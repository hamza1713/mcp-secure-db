import { expect, it } from "vitest";
import pg from "pg";
import { resolvePolicyObject } from "../../src/policy/loader.js";
import { reviewPostgresAccess } from "../../src/database/pg-role-provisioner.js";

it.skipIf(!process.env.PG_DBA_TEST_URL)("previews, applies and narrows a dedicated disposable role", async () => {
  const dba = new pg.Client({ connectionString: process.env.PG_DBA_TEST_URL });
  await dba.connect();
  const role = "mcp_test_" + process.pid;
  const config = (pii: string[]) => resolvePolicyObject({
    version: 1, engine: { type: "postgres", connection_string_env: "PG_TEST_URL" },
    roles: { analyst: { tables: ["customers"], pg_role: role }, admin: { tables: [] }, public_viewer: { tables: [] } },
    pii: { columns: { customers: pii } },
  }, process.cwd());
  try {
    const policy = config(["billing_email", "stripe_customer_id"]);
    const sql = await reviewPostgresAccess(policy, false);
    expect((await dba.query("SELECT FROM pg_roles WHERE rolname=$1", [role])).rowCount).toBe(0);
    await dba.query(sql);
    expect(await reviewPostgresAccess(policy, true)).toMatch(/Verified/);
    const narrow = config(["billing_email", "stripe_customer_id", "name"]);
    await expect(reviewPostgresAccess(narrow, true)).rejects.toThrow(/drift/);
    await dba.query(await reviewPostgresAccess(narrow, false));
    expect(await reviewPostgresAccess(narrow, false)).toMatch(/No changes/);
    const { rows } = await dba.query("SELECT has_column_privilege($1,'customers','name','SELECT') AS allowed", [role]);
    expect(rows[0].allowed).toBe(false);
  } finally {
    await dba.query("ROLLBACK");
    if ((await dba.query("SELECT FROM pg_roles WHERE rolname=$1 AND shobj_description(oid,'pg_authid') LIKE 'mcp-secure-db:%'", [role])).rowCount) {
      await dba.query(`DROP OWNED BY ${role}; DROP ROLE ${role}`);
    }
    await dba.end();
  }
});
