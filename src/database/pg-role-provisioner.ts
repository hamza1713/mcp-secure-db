import pg from "pg";
import type { ResolvedPolicy } from "../policy/loader.js";
import { inspectAccess } from "./pg-access-catalog.js";
import { compareAccess } from "./pg-access-diff.js";

export function maskedSchemaForPgRole(pgRole: string): string {
  return `mcp_masked_${pgRole.toLowerCase()}`;
}

export async function reviewPostgresAccess(policy: ResolvedPolicy, verify: boolean) {
  const connectionString = process.env[policy.engine.connectionStringEnv];
  if (policy.engine.type !== "postgres" || !connectionString) {
    throw new Error("PostgreSQL policy and live gateway connection required.");
  }
  const pool = new pg.Pool({ connectionString, ssl: policy.engine.ssl, connectionTimeoutMillis: 5000 });
  try {
    const client = await pool.connect();
    try {
      const plan = compareAccess(policy, await inspectAccess(client, policy));
      if (plan.conflicts.length) throw new Error(plan.conflicts.join("\n"));
      if (verify && plan.changed.size) throw new Error("Permission drift: " + [...plan.changed].join(", "));
      return verify ? "Verified effective PostgreSQL access." : plan.sql;
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
}
