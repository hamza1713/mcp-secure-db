#!/usr/bin/env node
import dotenv from "dotenv";
dotenv.config({ quiet: true });
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { Delivery, delivery, observeHttpDelivery } from "./security/delivery.js";
import { parseArgs } from "node:util";
import { AuthenticatedRole, validateTenantId } from "./security/rbac.js";
import { loadPolicyFromFile } from "./policy/loader.js";
import { verifyAuditLogChain, verifyAuditLogFile } from "./database/audit.js";
import { reviewPostgresAccess } from "./database/pg-role-provisioner.js";
import { createSecureMcpServer } from "./server.js";
import { VERSION } from "./version.js";
import { claimProcessShutdown, installGracefulShutdown } from "./lifecycle/shutdown.js";

// This entry point installs its own graceful shutdown for the instance it runs.
claimProcessShutdown();

const BUILTIN_STDIO_ROLES = ["public_viewer", "analyst", "admin"];
const STDIO_ROLE_NAME_REGEX = /^[a-z][a-z0-9_]{1,31}$/;

function printHelp(): void {
  process.stderr.write(`mcp-secure-db v${VERSION} — Zero-Trust SQL MCP Gateway

Usage:
  mcp-secure-db [options]

Options:
  --config <path>            Path to declarative policy.yaml or policy.json
  --transport <http|stdio>   Transport protocol (default: http)
  --port <number>            HTTP listen port (default: $PORT or 8000)
  --host <address>           HTTP bind host (default: $HOST or 127.0.0.1)
  --stdio-role <role>        Explicit local role for stdio mode (public_viewer | analyst | admin)
                             When omitted, stdio uses $MCP_SECURE_DB_TOKEN or default-deny.
  --stdio-tenant <id>        Optional local tenantId paired with --stdio-role in stdio mode
  --validate-policy          Validate policy file, live schema introspection, and all templates, then exit
  --offline                  With --validate-policy, validate policy schema and templates without connecting to PostgreSQL
  --provision-pg-roles       Preview a live PostgreSQL permission migration for DBA review
  --verify-pg-roles          Check effective PostgreSQL access without changing grants
  --out <path>               Write --provision-pg-roles DDL to a file instead of stdout
  --verify-audit [path]      Cryptographically verify SHA-256 / HMAC-SHA256 hash chain of an audit JSONL file, then exit
  --audit-path <path>        Explicit audit JSONL path for --verify-audit (defaults to $MCP_SECURE_DB_AUDIT_PATH or ./data/audit.jsonl)
  --include-rotated          With --verify-audit, also verify every retained rotated segment and the links between them
  --backup-state <dir>       Copy audit.jsonl, retained segments and usage journals to a new --out directory offline
  --restore-state <dir>      Verify --manifest-sha256 and restore into a new --out directory offline
  --version                 Show version
  --help                     Show this help message
`);
}

function extractJsonRpcPayload(rawText: string): string | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    return trimmed;
  }
  const dataLines = trimmed
    .split(/\r?\n/)
    .filter((l) => l.startsWith("data:"))
    .map((l) => l.slice(5).trim())
    .filter(Boolean);
  if (dataLines.length === 0) return null;
  return dataLines[dataLines.length - 1];
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    options: {
      config: { type: "string", short: "c" },
      transport: { type: "string", short: "t", default: "http" },
      port: { type: "string", short: "p" },
      host: { type: "string" },
      "stdio-role": { type: "string" },
      "stdio-tenant": { type: "string" },
      "validate-policy": { type: "boolean", default: false },
      "verify-pg-roles": { type: "boolean", default: false },
      "provision-pg-roles": { type: "boolean", default: false },
      out: { type: "string" },
      "verify-audit": { type: "boolean", default: false },
      "audit-path": { type: "string" },
      "include-rotated": { type: "boolean", default: false },
      "backup-state": { type: "string" },
      "restore-state": { type: "string" },
      "manifest-sha256": { type: "string" },
      offline: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
    strict: true,
    allowPositionals: true,
  });

  if (values.help) {
    printHelp();
    process.exit(0);
  }

  if (values.version) {
    process.stdout.write(`mcp-secure-db ${VERSION}\n`);
    process.exit(0);
  }

  if (values["backup-state"] !== undefined || values["restore-state"] !== undefined) {
    const source = values["backup-state"] ?? values["restore-state"];
    if (!source || !values.out || positionals.length ||
        (values["backup-state"] !== undefined && values["restore-state"] !== undefined)) {
      throw new Error("Specify one state source and a new --out directory.");
    }
    const { backupState, restoreState } = await import("./database/state-backup.js");
    const result = values["backup-state"]
      ? await backupState(source, values.out)
      : restoreState(source, values.out, values["manifest-sha256"] ?? "");
    process.stdout.write(JSON.stringify(result) + "\n");
    return;
  }

  if (values["verify-audit"]) {
    const targetAuditPath =
      values["audit-path"] ??
      positionals[0] ??
      process.env.MCP_SECURE_DB_AUDIT_PATH?.trim() ??
      path.resolve(process.cwd(), "data", "audit.jsonl");

    const report = values["include-rotated"]
      ? verifyAuditLogChain(targetAuditPath)
      : verifyAuditLogFile(targetAuditPath);
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    process.exit(report.valid ? 0 : 1);
  }

  if (positionals.length > 0) {
    process.stderr.write(
      `[mcp-secure-db] Unexpected positional argument(s): ${positionals.join(" ")}\n`
    );
    process.exit(1);
  }

  const transport = (values.transport || "http").toLowerCase();
  if (transport !== "http" && transport !== "stdio") {
    process.stderr.write(
      `[mcp-secure-db] Invalid --transport '${values.transport}'. Expected 'http' or 'stdio'.\n`
    );
    process.exit(1);
  }

  let stdioRole: AuthenticatedRole | undefined;
  if (values["stdio-role"]) {
    if (transport !== "stdio") {
      process.stderr.write(
        "[mcp-secure-db] SecurityError: --stdio-role is only permitted with --transport stdio.\n"
      );
      process.exit(1);
    }
    const candidate = values["stdio-role"].toLowerCase() as AuthenticatedRole;
    if (!STDIO_ROLE_NAME_REGEX.test(candidate)) {
      process.stderr.write(
        `[mcp-secure-db] Invalid --stdio-role '${values["stdio-role"]}'. Expected a role name defined in the policy.\n`
      );
      process.exit(1);
    }
    stdioRole = candidate;
  }

  let stdioTenantId: string | undefined;
  if (values["stdio-tenant"]) {
    if (transport !== "stdio" || !stdioRole) {
      process.stderr.write(
        "[mcp-secure-db] SecurityError: --stdio-tenant requires --transport stdio and --stdio-role.\n"
      );
      process.exit(1);
    }
    const validated = validateTenantId(values["stdio-tenant"]);
    if (!validated) {
      process.stderr.write(
        `[mcp-secure-db] Invalid --stdio-tenant '${values["stdio-tenant"]}'. Must match /^[a-zA-Z0-9._:@-]{1,128}$/.\n`
      );
      process.exit(1);
    }
    stdioTenantId = validated;
  }

  const configPath =
    values.config ?? process.env.MCP_SECURE_DB_POLICY_PATH?.trim();

  const policy = configPath ? loadPolicyFromFile(configPath) : undefined;

  if (values["provision-pg-roles"] || values["verify-pg-roles"]) {
    if (!policy || values.offline || (values["verify-pg-roles"] && (values["provision-pg-roles"] || values.out))) {
      throw new Error("Choose one live PostgreSQL command with --config. Only preview supports --out.");
    }
    const ddl = await reviewPostgresAccess(policy, values["verify-pg-roles"]);
    if (values.out) {
      const outPath = path.resolve(values.out);
      fs.writeFileSync(outPath, ddl + "\n", { flag: "wx", mode: 0o600 });
      process.stderr.write(`[mcp-secure-db] Wrote PostgreSQL provisioning DDL to '${outPath}'.\n`);
    } else {
      process.stdout.write(ddl + "\n");
    }
    process.exit(0);
  }

  if (stdioRole) {
    const knownRoles = policy ? Object.keys(policy.roles) : BUILTIN_STDIO_ROLES;
    if (!knownRoles.includes(stdioRole)) {
      process.stderr.write(
        `[mcp-secure-db] Invalid --stdio-role '${stdioRole}'. Expected one of: ${knownRoles.join(", ")}.\n`
      );
      process.exit(1);
    }
  }

  if (values["validate-policy"]) {
    if (!policy) {
      process.stderr.write(
        "[mcp-secure-db] --validate-policy requires --config <path> or MCP_SECURE_DB_POLICY_PATH.\n"
      );
      process.exit(1);
    }

    if (values.offline && policy.engine.type === "postgres") {
      const { PostgresAstValidator } = await import(
        "./security/pg-ast-validator.js"
      );
      const { compileAndValidateTemplate } = await import(
        "./security/template-engine.js"
      );
      // Build synthetic table metadata for all declared tables so offline AST checks succeed
      const declaredTableMeta: Record<string, any> = {};
      const allTables = new Set(Object.values(policy.roleAllowedTables).flat());
      for (const tbl of allTables) {
        const piiCols = [...(policy.pii.explicitColumnsByTable[tbl] ?? [])];
        declaredTableMeta[tbl] = {
          name: tbl,
          description: "Declared policy table",
          adminOnly:
            !policy.roleAllowedTables.analyst.includes(tbl) &&
            !policy.roleAllowedTables.public_viewer.includes(tbl),
          rowCount: 0,
          columns: piiCols.map((c) => ({
            name: c,
            type: "TEXT",
            isPII: true,
            description: "Declared PII column",
          })),
        };
      }
      const allPii = new Set<string>();
      for (const s of Object.values(policy.pii.explicitColumnsByTable)) {
        for (const c of s) allPii.add(c);
      }
      const pgValidator = new PostgresAstValidator({
        maxRows: policy.adhocSql.maxRows,
        defaultLimit: policy.adhocSql.defaultLimit,
        maxOffset: policy.adhocSql.maxOffset,
        allowedSchemas: policy.engine.allowedSchemas,
        extraAllowedViews: policy.extraAllowedViews,
        roleAllowedTables: policy.roleAllowedTables,
        tableMetadata: declaredTableMeta,
        piiColumns: allPii,
        piiColumnsByTable: policy.pii.explicitColumnsByTable,
        piiAccessRoles: policy.piiAccessRoles,
      });

      try {
        const compiled = policy.templates.map((t) =>
          compileAndValidateTemplate(t, "postgresql", (sql, role) =>
            pgValidator.validate(sql, role)
          )
        );
        process.stdout.write(
          JSON.stringify(
            {
              valid: true,
              mode: "offline",
              policyPath: policy.sourcePath,
              engine: policy.engine.type,
              adhocSqlEnabled: policy.adhocSql.enabled,
              declaredTables: [...allTables],
              validatedTemplates: compiled.map((t) => ({
                name: t.definition.name,
                allowedRoles: t.definition.allowed_roles,
                paramCount: t.paramOrder.length,
                contextParams: t.contextParamsUsed,
                limitApplied: t.limitApplied,
              })),
            },
            null,
            2
          ) + "\n"
        );
        process.exit(0);
      } catch (err: any) {
        process.stderr.write(
          `[mcp-secure-db] Offline policy validation FAILED: ${err.message}\n`
        );
        process.exit(1);
      }
    }

    const instance = createSecureMcpServer({ policy });
    try {
      const compiled = await instance.validateTemplates();
      // Every table visible to at least one policy role
      const seen = new Set<string>();
      const adminTables = Object.keys(policy.roles)
        .flatMap((role) => instance.engine.getTables(role))
        .filter((t) => !seen.has(t.name) && seen.add(t.name) !== undefined);
      process.stdout.write(
        JSON.stringify(
          {
            valid: true,
            policyPath: policy.sourcePath,
            engine: policy.engine.type,
            adhocSqlEnabled: policy.adhocSql.enabled,
            introspectedTables: adminTables.map((t) => ({
              name: t.name,
              rowCount: t.rowCount,
              columnCount: t.columns.length,
            })),
            validatedTemplates: compiled.map((t) => ({
              name: t.definition.name,
              allowedRoles: t.definition.allowed_roles,
              paramCount: t.paramOrder.length,
              contextParams: t.contextParamsUsed,
              limitApplied: t.limitApplied,
            })),
          },
          null,
          2
        ) + "\n"
      );
      await instance.closeResources();
      await instance.engine.close();
      process.exit(0);
    } catch (err: any) {
      process.stderr.write(
        `[mcp-secure-db] Policy validation FAILED: ${err.message}\n`
      );
      await instance.closeResources().catch(() => {});
      await instance.engine.close().catch(() => {});
      process.exit(1);
    }
  }

  // In stdio mode, preserve a private handle to raw stdout exclusively for JSON-RPC
  // frames and redirect all incidental console/stdout writes (e.g. mcp-use request
  // access logs) to stderr so IDE MCP clients never receive corrupted frames.
  const rawStdoutWrite = process.stdout.write.bind(process.stdout);
  if (transport === "stdio" && !values["validate-policy"]) {
    const redirectToStderr = (...args: unknown[]) => console.error(...args);
    console.log = redirectToStderr;
    console.info = redirectToStderr;
    console.debug = redirectToStderr;
    console.warn = redirectToStderr;
    process.stdout.write = ((
      chunk: string | Uint8Array,
      encoding?: BufferEncoding | ((err?: Error | null) => void),
      cb?: (err?: Error | null) => void
    ): boolean => {
      if (typeof encoding === "function") {
        return process.stderr.write(chunk, encoding);
      }
      return process.stderr.write(chunk, encoding, cb);
    }) as typeof process.stdout.write;
  }

  // OAuth guards the network-facing HTTP endpoint. The stdio transport is a
  // local process whose trust comes from the launching user (--stdio-role or
  // MCP_SECURE_DB_TOKEN), so the OAuth gate is not applied there.
  const oauthEnvSet = Boolean(process.env.MCP_SECURE_DB_OAUTH_ISSUER?.trim());
  if (transport === "stdio" && oauthEnvSet) {
    process.stderr.write(
      "[mcp-secure-db] MCP_SECURE_DB_OAUTH_ISSUER is ignored for the stdio transport (local trust).\n"
    );
  }
  const instance = createSecureMcpServer({
    policy,
    stdioRole,
    stdioTenantId,
    ...(transport === "stdio" ? { oauth: null } : {}),
  });

  // Eagerly initialize engine introspection and validate all declared templates at boot
  await instance.validateTemplates();

  installGracefulShutdown({
    inflight: instance.inflight,
    steps: [
      ...(transport === "http"
        ? [{ name: "close server", run: () => instance.server.close() }]
        : []),
      { name: "flush audit and close stores", run: () => instance.closeResources() },
      { name: "close engine", run: () => instance.engine.close() },
    ],
  });

  if (transport === "stdio") {
    const envToken = process.env.MCP_SECURE_DB_TOKEN?.trim();
    const authLabel = envToken
      ? "env:MCP_SECURE_DB_TOKEN"
      : stdioRole
        ? `stdio-role:${stdioRole}`
        : "unauthenticated (default-deny)";

    // CRITICAL: stdout is exclusively reserved for JSON-RPC frames in stdio mode
    process.stderr.write(
      `[mcp-secure-db] stdio transport ready (engine=${instance.policy.engine.type}, policy=${instance.policy.mode}, auth=${authLabel}, templates=${instance.policy.templates.length})\n`
    );

    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
      terminal: false,
    });

    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (!line) continue;

      let parsedMsg: any;
      try {
        parsedMsg = JSON.parse(line);
      } catch (err: any) {
        rawStdoutWrite(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32700,
              message: `Parse error: ${err.message}`,
            },
          }) + "\n"
        );
        continue;
      }

      const headers: Record<string, string> = {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      };
      if (envToken) {
        headers.authorization = envToken.toLowerCase().startsWith("bearer ")
          ? envToken
          : `Bearer ${envToken}`;
      }

      const scope = new Delivery();
      try {
        const req = new Request("http://localhost/mcp", {
          method: "POST",
          headers,
          body: line,
        });
        const res = await delivery.run(scope, () => instance.server.fetch(req));
        const bodyText = await res.text();

        // MCP notifications (no `id`) do not expect a JSON-RPC response frame
        const isNotification =
          parsedMsg &&
          typeof parsedMsg === "object" &&
          !Object.hasOwn(parsedMsg, "id");
        if (isNotification) {
          continue;
        }

        const payload = extractJsonRpcPayload(bodyText);
        if (payload && process.stdout.writable && !process.stdout.destroyed) {
          rawStdoutWrite(payload + "\n");
          scope.write();
        }
      } catch (err: any) {
        if (parsedMsg && Object.hasOwn(parsedMsg, "id")) {
          rawStdoutWrite(
            JSON.stringify({
              jsonrpc: "2.0",
              id: parsedMsg.id,
              error: {
                code: -32603,
                message: `Internal stdio bridge error: ${err.message}`,
              },
            }) + "\n"
          );
        }
      } finally {
        await scope.close();
      }
    }

    await instance.closeResources();
    await instance.engine.close();
    process.exit(0);
  }

  // HTTP transport mode
  const rawPort = values.port ?? process.env.PORT ?? "8000";
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    process.stderr.write(
      `[mcp-secure-db] Invalid port '${rawPort}'. Expected an integer between 0 and 65535.\n`
    );
    await instance.engine.close().catch(() => {});
    await instance.closeResources().catch(() => {});
    process.exit(1);
  }
  const host = values.host ?? process.env.HOST ?? "127.0.0.1";
  process.stderr.write(
    `[mcp-secure-db] starting HTTP server on http://${host}:${port}/mcp (engine=${instance.policy.engine.type}, policy=${instance.policy.mode}, templates=${instance.policy.templates.length}, auth=${oauthEnvSet ? "oauth-jwt" : "api-keys"})\n`
  );
  observeHttpDelivery();
  await instance.server.listen(port, { host });
}

main().catch((err) => {
  process.stderr.write(`[mcp-secure-db] Fatal error: ${err.message}\n`);
  process.exit(1);
});
