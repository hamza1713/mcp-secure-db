/**
 * Login safety check for PostgreSQL ("doctor").
 *
 * The gateway must never sit on a database login that could change data or read past
 * its grants, whatever the policy says. This runs read-only catalog queries as the login
 * and reports each finding as ok / warn / fail. `--doctor` prints the report; the
 * PostgreSQL engine runs it at startup and refuses to start on any `fail`.
 *
 * Modes:
 *  - "roles" (default): the login switches per query into least-privilege roles
 *    (`SET LOCAL ROLE`). The login should be NOINHERIT, and every target role must be
 *    read-only.
 *  - "single_login": one read-only login for every query (for teams that cannot create
 *    roles). The login itself must be read-only; per-role differences are then enforced
 *    by the gateway only.
 */
import type pg from "pg";

export type FindingLevel = "ok" | "warn" | "fail";

export interface LoginFinding {
  level: FindingLevel;
  code: string;
  message: string;
}

export interface LoginCheckReport {
  user: string;
  database: string;
  serverVersion: string;
  mode: "roles" | "single_login";
  schemas: string[];
  findings: LoginFinding[];
  /** False when any finding is a failure. */
  ok: boolean;
}

export interface LoginCheckOptions {
  schemas: string[];
  mode: "roles" | "single_login";
  /** Roles the gateway switches into, in "roles" mode. */
  targetRoles?: string[];
}

type Queryable = Pick<pg.ClientBase, "query">;

const WRITE_PRIVILEGES = "INSERT, UPDATE, DELETE, TRUNCATE";

/** Built-in roles that read or write outside normal grants, or reach the server. */
const DANGEROUS_BUILTIN_ROLES: Array<[string, FindingLevel, string]> = [
  ["pg_write_all_data", "fail", "can write every table"],
  ["pg_write_server_files", "fail", "can write files on the database server"],
  ["pg_execute_server_program", "fail", "can run programs on the database server"],
  ["pg_read_server_files", "fail", "can read files on the database server"],
  ["pg_read_all_data", "warn", "can read every table regardless of column grants"],
  ["pg_signal_backend", "warn", "can cancel or terminate other sessions"],
];

export async function checkPostgresLogin(db: Queryable, opts: LoginCheckOptions): Promise<LoginCheckReport> {
  const findings: LoginFinding[] = [];
  const add = (level: FindingLevel, code: string, message: string) => findings.push({ level, code, message });
  const schemas = opts.schemas.map((s) => s.toLowerCase());

  const who = (
    await db.query<{
      user: string;
      database: string;
      version: string;
      rolsuper: boolean;
      rolbypassrls: boolean;
      rolreplication: boolean;
      rolcreaterole: boolean;
      rolcreatedb: boolean;
      rolinherit: boolean;
      read_only: string;
    }>(
      `SELECT current_user AS user, current_database() AS database, current_setting('server_version') AS version,
              r.rolsuper, r.rolbypassrls, r.rolreplication, r.rolcreaterole, r.rolcreatedb, r.rolinherit,
              current_setting('default_transaction_read_only') AS read_only
         FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`
    )
  ).rows[0];

  if (who.rolsuper) {
    // A superuser implies every other finding; one clear line is more useful than a dozen.
    add("fail", "superuser", `Login '${who.user}' is a superuser: it can read and change everything, ignoring grants and row-level security. Use a dedicated read-only login (mcp-secure-db --init writes the setup script).`);
    return { user: who.user, database: who.database, serverVersion: who.version, mode: opts.mode, schemas, findings, ok: false };
  }
  if (who.rolbypassrls) add("fail", "bypass_rls", `Login '${who.user}' bypasses row-level security, so tenant isolation in the database would not apply.`);
  if (who.rolreplication) add("fail", "replication", `Login '${who.user}' has the REPLICATION attribute and can stream the whole database.`);
  if (who.rolcreaterole) add("fail", "create_role", `Login '${who.user}' can create roles and grant itself more access.`);
  if (who.rolcreatedb) add("warn", "create_db", `Login '${who.user}' can create databases; not needed by the gateway.`);

  for (const [role, level, what] of DANGEROUS_BUILTIN_ROLES) {
    const r = await db.query<{ member: boolean }>(
      `SELECT pg_catalog.pg_has_role(current_user, oid, 'MEMBER') AS member FROM pg_catalog.pg_roles WHERE rolname = $1`,
      [role]
    );
    if (r.rows[0]?.member) add(level, `member_${role}`, `Login '${who.user}' is a member of ${role}, which ${what}.`);
  }

  // Objects the login owns (or could become the owner of) can be altered, dropped or written.
  const owned = await db.query<{ name: string }>(
    `SELECT n.nspname || '.' || c.relname AS name
       FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')
        AND pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER')
      ORDER BY 1 LIMIT 6`,
    [schemas]
  );
  if (owned.rows.length) {
    add(
      "fail",
      "owns_tables",
      `Login '${who.user}' owns (or can act as the owner of) ${listOf(owned.rows.map((r) => r.name))}; owners can always change their tables. Use a separate login that does not own anything.`
    );
  }

  const writable = await db.query<{ name: string }>(
    `SELECT n.nspname || '.' || c.relname AS name
       FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')
        AND pg_catalog.has_table_privilege(current_user, c.oid, '${WRITE_PRIVILEGES}')
      ORDER BY 1 LIMIT 6`,
    [schemas]
  );
  if (writable.rows.length) {
    add("fail", "can_write", `Login '${who.user}' may write to ${listOf(writable.rows.map((r) => r.name))}. Revoke INSERT, UPDATE, DELETE and TRUNCATE.`);
  }

  const creatable = await db.query<{ name: string }>(
    `SELECT nspname AS name FROM pg_catalog.pg_namespace
      WHERE nspname = ANY($1::text[]) AND pg_catalog.has_schema_privilege(current_user, oid, 'CREATE') ORDER BY 1`,
    [schemas]
  );
  if (creatable.rows.length) {
    add("fail", "can_create", `Login '${who.user}' can create objects in schema ${listOf(creatable.rows.map((r) => r.name))}. Revoke CREATE on these schemas.`);
  }

  const missingSchemas = await db.query<{ name: string }>(
    `SELECT s AS name FROM unnest($1::text[]) s WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = s)`,
    [schemas]
  );
  if (missingSchemas.rows.length) {
    add("fail", "schema_missing", `Schema ${listOf(missingSchemas.rows.map((r) => r.name))} does not exist in database '${who.database}'.`);
  }

  if (who.read_only !== "on") {
    add("warn", "not_read_only_default", `default_transaction_read_only is off for '${who.user}'. The gateway still opens every transaction READ ONLY; setting it on the login adds a third barrier (ALTER ROLE ... SET default_transaction_read_only = on).`);
  }

  if (opts.mode === "roles") {
    if (who.rolinherit) {
      add("warn", "inherits", `Login '${who.user}' inherits its roles' privileges outside a query. NOINHERIT is safer (ALTER ROLE ... NOINHERIT).`);
    }
    for (const role of [...new Set(opts.targetRoles ?? [])]) {
      const r = await db.query<{ exists: boolean; member: boolean; super: boolean; bypass: boolean; writable: string | null }>(
        `SELECT true AS exists, pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER') AS member, r.rolsuper AS super, r.rolbypassrls AS bypass,
                (SELECT n.nspname || '.' || c.relname
                   FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  WHERE n.nspname = ANY($2::text[]) AND c.relkind IN ('r','p','v','m','f')
                    AND (pg_catalog.has_table_privilege(r.oid, c.oid, '${WRITE_PRIVILEGES}') OR pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER'))
                  LIMIT 1) AS writable
           FROM pg_catalog.pg_roles r WHERE r.rolname = $1`,
        [role, schemas]
      );
      const row = r.rows[0];
      if (!row) add("fail", "role_missing", `Role '${role}' named in the policy does not exist.`);
      else if (!row.member) add("fail", "role_not_granted", `Login '${who.user}' cannot switch to role '${role}' (GRANT ${role} TO ${who.user}).`);
      else if (row.super || row.bypass) add("fail", "role_privileged", `Role '${role}' is a superuser or bypasses row-level security.`);
      else if (row.writable) add("fail", "role_can_write", `Role '${role}' can write to or owns ${row.writable}; per-query roles must be read-only.`);
    }
  } else {
    const readable = await db.query<{ n: string }>(
      `SELECT count(*)::text AS n FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')
          AND pg_catalog.has_table_privilege(current_user, c.oid, 'SELECT')`,
      [schemas]
    );
    if (Number(readable.rows[0].n) === 0) {
      add("warn", "reads_nothing", `Login '${who.user}' cannot read any table in ${listOf(schemas)}; grant SELECT on the tables agents should use.`);
    }
    add(
      "warn",
      "single_login_mode",
      "Single-login mode: every policy role runs with this login's own read access. Differences between roles (tables, personal data) are enforced by the gateway, not also by the database. Use per-role database roles when you can."
    );
  }

  if (!findings.some((f) => f.level === "fail")) {
    add("ok", "read_only_login", `Login '${who.user}' cannot write, own or create anything in ${listOf(schemas)}.`);
  }

  return {
    user: who.user,
    database: who.database,
    serverVersion: who.version,
    mode: opts.mode,
    schemas,
    findings,
    ok: !findings.some((f) => f.level === "fail"),
  };
}

function listOf(items: string[]): string {
  if (items.length === 0) return "";
  const shown = items.slice(0, 5).map((i) => `'${i}'`);
  return items.length > 5 ? `${shown.join(", ")} and more` : shown.join(", ");
}

export function formatLoginReport(report: LoginCheckReport): string {
  const mark = { ok: "OK  ", warn: "WARN", fail: "FAIL" } as const;
  const lines = [
    `Database login check: ${report.user} @ ${report.database} (PostgreSQL ${report.serverVersion}), mode: ${report.mode}, schemas: ${report.schemas.join(", ")}`,
    ...report.findings.map((f) => `  ${mark[f.level]}  ${f.message}`),
    report.ok
      ? "Result: safe to use. The gateway will start on this login."
      : "Result: NOT safe. The gateway refuses to start on this login until every FAIL is fixed.",
  ];
  return lines.join("\n");
}
