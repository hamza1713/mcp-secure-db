/**
 * `mcp-secure-db init`: connect to an existing PostgreSQL database and produce
 *  1. a ready-to-review policy file (every table, personal data flagged), and
 *  2. a least-privilege setup script for the DBA (read-only roles and a gateway login),
 * so a team goes from "here is our database" to a running gateway without writing config.
 *
 * Reads only catalog metadata by default. With `samplePii`, it also reads up to
 * SAMPLE_ROWS values per text column to spot emails, phone numbers and card numbers;
 * that reads real data, so it is off unless asked for.
 */
import type pg from "pg";
import { stringify } from "yaml";
import { DEFAULT_PII_AUTO_TAG_PATTERNS } from "../policy/schema.js";

export interface InitOptions {
  schemas: string[];
  mode: "roles" | "single_login";
  samplePii: boolean;
  /** Name of the env var the generated policy reads the connection string from. */
  connectionStringEnv: string;
  generatedAt: string;
}

export interface InitColumn {
  name: string;
  type: string;
  comment?: string;
  pii?: { reason: string };
  /** Credentials (password hashes, tokens, keys): granted to no role, admins included. */
  secret?: boolean;
}

/** Column names that hold credentials rather than personal data. */
const SECRET_NAME = /(?:^|_)(?:password|passwd|pwd|secret|token|api_?key|private_?key|client_secret|salt|hash)(?:$|_)/i;

export interface InitTable {
  schema: string;
  name: string;
  kind: "table" | "view";
  rowEstimate: number;
  comment?: string;
  columns: InitColumn[];
}

export interface InitResult {
  database: string;
  user: string;
  /** Schemas where PUBLIC (every login) may create objects. */
  publicCreateSchemas: string[];
  tables: InitTable[];
  skipped: Array<{ name: string; reason: string }>;
  tenantColumnHint?: string;
  policyYaml: string;
  setupSql: string;
}

type Queryable = Pick<pg.ClientBase, "query">;

const SAMPLE_ROWS = 200;
const SAFE_IDENTIFIER = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

/** Column names that usually hold personal or secret data, beyond the default auto-tags. */
const EXTRA_PII_NAME = new RegExp(
  "(?:^|_)(?:first_?name|last_?name|middle_?name|full_?name|given_?name|surname|contact_?name|maiden_?name|" +
    "phone|mobile|cell|fax|address|address\\d|street|postal_?code|post_?code|zip(?:_?code)?|" +
    "birth_?date|birthday|national_?id|passport|tax_?id|ssn|nin|driver_?licen[cs]e|" +
    "card|cvv|iban|account_?number|routing|password|passwd|secret|token|api_?key|ip_?address|geo|latitude|longitude|" +
    "picture|photo|avatar|signature|selfie)(?:$|_)",
  "i"
);
const DEFAULT_PII_NAME = DEFAULT_PII_AUTO_TAG_PATTERNS.map((p) => new RegExp(p, "i"));
const TENANT_NAMES = ["tenant_id", "org_id", "organization_id", "organisation_id", "account_id", "company_id", "customer_org_id"];

const EMAIL_VALUE = /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i;
const PHONE_VALUE = /^\+?[\d\s().-]{7,20}$/;
const CARD_VALUE = /^(?:\d[ -]?){13,19}$/;

function luhn(digits: string): boolean {
  const d = digits.replace(/\D/g, "");
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

/** Identity numbers stay personal data even though they end in _id. */
const IDENTITY_NUMBER = /(?:^|_)(?:national|tax|passport|ssn|nin|driver_?licen[cs]e|social_security|employee_?number)_?id$/i;

function piiByName(column: string): string | undefined {
  const lower = column.toLowerCase();
  // Keys (address_id, customer_id, id) point at rows; they are not personal data themselves,
  // and flagging them would block every join on them.
  if ((lower === "id" || lower.endsWith("_id")) && !IDENTITY_NUMBER.test(lower)) return undefined;
  if (DEFAULT_PII_NAME.some((re) => re.test(lower))) return "column name";
  if (EXTRA_PII_NAME.test(lower)) return "column name";
  return undefined;
}

const quoteIdent = (name: string) => `"${name.replace(/"/g, '""')}"`;

export async function runInit(db: Queryable, opts: InitOptions): Promise<InitResult> {
  const schemas = opts.schemas.map((s) => s.toLowerCase());
  const meta = (
    await db.query<{ user: string; database: string }>("SELECT current_user AS user, current_database() AS database")
  ).rows[0];

  const res = await db.query<{
    schema: string;
    table_name: string;
    relkind: string;
    row_estimate: string;
    table_comment: string | null;
    column_name: string;
    data_type: string;
    column_comment: string | null;
  }>(
    `SELECT n.nspname AS schema, c.relname AS table_name, c.relkind,
            GREATEST(0, c.reltuples::bigint)::text AS row_estimate,
            pg_catalog.obj_description(c.oid, 'pg_class') AS table_comment,
            a.attname AS column_name, pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
            pg_catalog.col_description(c.oid, a.attnum) AS column_comment
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')
      ORDER BY n.nspname, c.relname, a.attnum`,
    [schemas]
  );

  const byKey = new Map<string, InitTable>();
  for (const r of res.rows) {
    const key = `${r.schema}.${r.table_name}`;
    let t = byKey.get(key);
    if (!t) {
      t = {
        schema: r.schema,
        name: r.table_name,
        kind: r.relkind === "v" || r.relkind === "m" ? "view" : "table",
        rowEstimate: Number(r.row_estimate) || 0,
        ...(r.table_comment ? { comment: r.table_comment } : {}),
        columns: [],
      };
      byKey.set(key, t);
    }
    const reason = piiByName(r.column_name);
    const secret = SECRET_NAME.test(r.column_name);
    t.columns.push({
      name: r.column_name,
      type: r.data_type,
      ...(r.column_comment ? { comment: r.column_comment } : {}),
      ...(reason || secret ? { pii: { reason: secret ? "credential" : reason! } } : {}),
      ...(secret ? { secret: true } : {}),
    });
  }

  // The policy names tables without a schema; keep the first of any duplicate name and
  // skip names the policy cannot express yet.
  const tables: InitTable[] = [];
  const skipped: InitResult["skipped"] = [];
  const seen = new Set<string>();
  // Deterministic: schemas in the order given (the first wins a duplicate name), then by name.
  const ordered = [...byKey.values()].sort(
    (a, b) => schemas.indexOf(a.schema) - schemas.indexOf(b.schema) || a.name.localeCompare(b.name)
  );
  for (const t of ordered) {
    const lower = t.name.toLowerCase();
    if (!SAFE_IDENTIFIER.test(t.name)) {
      skipped.push({ name: `${t.schema}.${t.name}`, reason: "name needs quoting (spaces or special characters)" });
      continue;
    }
    if (seen.has(lower)) {
      skipped.push({ name: `${t.schema}.${t.name}`, reason: "same table name exists in an earlier schema" });
      continue;
    }
    seen.add(lower);
    tables.push(t);
  }

  if (opts.samplePii) {
    for (const t of tables) {
      for (const c of t.columns) {
        if (c.pii || !/char|text/i.test(c.type) || !SAFE_IDENTIFIER.test(c.name)) continue;
        const sample = await db.query<{ v: string }>(
          `SELECT ${quoteIdent(c.name)}::text AS v FROM ${quoteIdent(t.schema)}.${quoteIdent(t.name)} WHERE ${quoteIdent(c.name)} IS NOT NULL LIMIT ${SAMPLE_ROWS}`
        );
        const values = sample.rows.map((r) => r.v.trim()).filter(Boolean);
        if (values.length < 5) continue;
        const share = (test: (v: string) => boolean) => values.filter(test).length / values.length;
        if (share((v) => EMAIL_VALUE.test(v)) >= 0.5) c.pii = { reason: "values look like email addresses" };
        else if (share((v) => CARD_VALUE.test(v) && luhn(v)) >= 0.5) c.pii = { reason: "values look like card numbers" };
        else if (share((v) => PHONE_VALUE.test(v) && v.replace(/\D/g, "").length >= 7) >= 0.8) {
          c.pii = { reason: "values look like phone numbers" };
        }
      }
    }
  }

  const publicCreateSchemas = (
    await db.query<{ name: string }>(
      `SELECT nspname AS name FROM pg_catalog.pg_namespace
        WHERE nspname = ANY($1::text[]) AND pg_catalog.has_schema_privilege('public', oid, 'CREATE') ORDER BY 1`,
      [schemas]
    )
  ).rows.map((r) => r.name);

  const tenantCounts = new Map<string, number>();
  for (const t of tables) for (const c of t.columns) if (TENANT_NAMES.includes(c.name.toLowerCase())) tenantCounts.set(c.name, (tenantCounts.get(c.name) ?? 0) + 1);
  const tenantColumnHint = [...tenantCounts.entries()].sort((a, b) => b[1] - a[1]).find(([, n]) => n >= 2)?.[0];

  const policyYaml = buildPolicyYaml(meta, tables, skipped, opts, tenantColumnHint);
  const setupSql = buildSetupSql(meta.database, tables, opts, publicCreateSchemas);
  return {
    database: meta.database,
    user: meta.user,
    publicCreateSchemas,
    tables,
    skipped,
    ...(tenantColumnHint ? { tenantColumnHint } : {}),
    policyYaml,
    setupSql,
  };
}

function buildPolicyYaml(
  meta: { user: string; database: string },
  tables: InitTable[],
  skipped: InitResult["skipped"],
  opts: InitOptions,
  tenantColumnHint: string | undefined
): string {
  const baseNames = tables.filter((t) => t.kind === "table").map((t) => t.name);
  const viewNames = tables.filter((t) => t.kind === "view").map((t) => t.name);
  const piiColumns: Record<string, string[]> = {};
  for (const t of tables) {
    const cols = t.columns.filter((c) => c.pii).map((c) => c.name);
    if (cols.length) piiColumns[t.name] = cols;
  }
  const roles = opts.mode === "roles";
  const doc = {
    version: 1,
    engine: {
      type: "postgres",
      connection_string_env: opts.connectionStringEnv,
      allowed_schemas: opts.schemas,
      statement_timeout_ms: 5000,
      max_connections: 10,
      role_switching: roles,
    },
    adhoc_sql: { enabled: true, allowed_roles: ["analyst", "admin"], default_limit: 100, max_rows: 1000 },
    roles: {
      public_viewer: { tables: [], ...(roles ? { pg_role: "mcp_viewer" } : {}) },
      analyst: { tables: [...baseNames], ...(roles ? { pg_role: "mcp_analyst" } : {}) },
      admin: {
        tables: [...baseNames],
        ...(viewNames.length ? { views: [...viewNames] } : {}),
        allow_pii: true, can_read_audit: true, ...(roles ? { pg_role: "mcp_admin" } : {}) },
    },
    pii: { columns: piiColumns },
  };
  const secretLines = tables.flatMap((t) => t.columns.filter((c) => c.secret).map((c) => `${t.name}.${c.name}`));
  const piiLines = tables.flatMap((t) =>
    t.columns.filter((c) => c.pii).map((c) => `#   ${t.name}.${c.name}  (${c.pii!.reason})`)
  );
  const header = [
    `# mcp-secure-db policy generated by \`mcp-secure-db --init\` on ${opts.generatedAt}`,
    `# from database '${meta.database}' (login '${meta.user}'), schemas: ${opts.schemas.join(", ")}.`,
    "#",
    "# REVIEW BEFORE USE. What this draft does:",
    "#  - analyst: every table, personal-data columns refused; admin: everything, plus the audit log.",
    ...(viewNames.length
      ? [
          `#  - Views (${viewNames.join(", ")}) are admin-only: a view can combine personal data from several`,
          "#    tables under harmless-looking column names. Grant one to analysts only after checking its columns.",
        ]
      : []),
    `#  - ${roles ? "Each role runs as its own read-only database role (see the setup SQL)." : "Single read-only login: role differences are enforced by the gateway only."}`,
    `#  - Personal data flagged (${piiLines.length} column(s)); add any it missed, remove false alarms:`,
    ...(piiLines.length ? piiLines : ["#   (none found by name; consider --sample-pii)"]),
    ...(skipped.length ? ["#  - Not included (rename or add by hand):", ...skipped.map((s) => `#   ${s.name}: ${s.reason}`)] : []),
    ...(tenantColumnHint
      ? [
          `#  - Several tables have a '${tenantColumnHint}' column. If each row belongs to one customer, turn on`,
          "#    tenant_isolation and add row-level security; see docs/REFERENCE.md.",
        ]
      : []),
    ...(secretLines.length
      ? [
          `#  - Credentials (${secretLines.join(", ")}) are granted to no database role, admins included;`,
          "#    in roles mode the database refuses them even to admins.",
        ]
      : []),
    "#  - Next: describe business terms under `catalog:` and add certified `templates:` for common questions.",
    "",
  ].join("\n");
  return `${header}${stringify(doc, { lineWidth: 0 })}`;
}

function buildSetupSql(database: string, tables: InitTable[], opts: InitOptions, publicCreateSchemas: string[]): string {
  const schemaList = opts.schemas.map(quoteIdent).join(", ");
  const lines: string[] = [
    `-- mcp-secure-db least-privilege setup for database ${quoteIdent(database)}, generated ${opts.generatedAt}.`,
    "-- Run once as the database owner, after reviewing it. It never grants write access.",
    "-- It only adds grants: if these roles already have broader access from earlier setups,",
    "-- revoke that first (for example REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM mcp_admin;).",
    "-- Replace CHANGE_ME with a strong password, and keep it out of source control.",
    "",
  ];
  if (publicCreateSchemas.length) {
    lines.push(
      `-- WARNING: every login may create objects in ${publicCreateSchemas.join(", ")} (CREATE granted to PUBLIC).`,
      "-- The gateway's login check refuses such a login. If no application relies on it, revoke it:",
      ...publicCreateSchemas.map((s) => `-- REVOKE CREATE ON SCHEMA ${quoteIdent(s)} FROM PUBLIC;`),
      ""
    );
  }
  if (opts.mode === "roles") {
    lines.push(
      "DO $$ BEGIN",
      "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_viewer')  THEN CREATE ROLE mcp_viewer  NOLOGIN; END IF;",
      "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_analyst') THEN CREATE ROLE mcp_analyst NOLOGIN; END IF;",
      "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_admin')   THEN CREATE ROLE mcp_admin   NOLOGIN; END IF;",
      "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway') THEN",
      "    CREATE ROLE mcp_gateway LOGIN NOINHERIT PASSWORD 'CHANGE_ME' CONNECTION LIMIT 30;",
      "  END IF;",
      "END $$;",
      "",
      `GRANT USAGE ON SCHEMA ${schemaList} TO mcp_viewer, mcp_analyst, mcp_admin;`,
      "",
      "-- analyst: every table column except personal data (the database refuses those too); no views.",
    );
    for (const t of tables.filter((x) => x.kind === "table")) {
      const cols = t.columns.filter((c) => !c.pii).map((c) => quoteIdent(c.name));
      const target = `${quoteIdent(t.schema)}.${quoteIdent(t.name)}`;
      if (cols.length) lines.push(`GRANT SELECT (${cols.join(", ")}) ON ${target} TO mcp_analyst;`);
    }
    lines.push("", "-- admin: read everything except credentials (password hashes, tokens, keys), write nothing.");
    for (const t of tables) {
      const target = `${quoteIdent(t.schema)}.${quoteIdent(t.name)}`;
      if (t.columns.some((c) => c.secret)) {
        const cols = t.columns.filter((c) => !c.secret).map((c) => quoteIdent(c.name));
        if (cols.length) lines.push(`GRANT SELECT (${cols.join(", ")}) ON ${target} TO mcp_admin;`);
      } else {
        lines.push(`GRANT SELECT ON ${target} TO mcp_admin;`);
      }
    }
    lines.push(
      "",
      "GRANT mcp_viewer, mcp_analyst, mcp_admin TO mcp_gateway;",
      "ALTER ROLE mcp_gateway SET default_transaction_read_only = on;",
      "",
      "-- Then point the gateway at: postgres://mcp_gateway:<password>@<host>:<port>/" + database,
    );
  } else {
    lines.push(
      "DO $$ BEGIN",
      "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_readonly') THEN",
      "    CREATE ROLE mcp_readonly LOGIN PASSWORD 'CHANGE_ME' CONNECTION LIMIT 30;",
      "  END IF;",
      "END $$;",
      "",
      `GRANT USAGE ON SCHEMA ${schemaList} TO mcp_readonly;`,
    );
    for (const t of tables) lines.push(`GRANT SELECT ON ${quoteIdent(t.schema)}.${quoteIdent(t.name)} TO mcp_readonly;`);
    lines.push(
      "ALTER ROLE mcp_readonly SET default_transaction_read_only = on;",
      "",
      "-- Then point the gateway at: postgres://mcp_readonly:<password>@<host>:<port>/" + database,
    );
  }
  lines.push(
    "",
    "-- Check the result before starting the gateway:",
    "--   DATABASE_URL=<that url> npx mcp-secure-db --doctor --config <generated policy>",
    ""
  );
  return lines.join("\n");
}
