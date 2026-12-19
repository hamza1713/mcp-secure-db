import { classifyTableMetadataWithPolicy, type ResolvedPolicy } from "../policy/loader.js";
import { parseObjectName } from "../security/object-names.js";
import { queryRoles, snapshotSql, type Catalog, type Relation } from "./pg-access-catalog.js";

export function ident(value: string): string {
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(value)) throw new Error("Unsupported PostgreSQL identifier.");
  return '"' + value + '"';
}

export function compareAccess(policy: ResolvedPolicy, catalog: Catalog) {
  const { login, database, fingerprint, roles, relations } = catalog;
  const conflicts: string[] = [];
  const changed = new Set<string>();
  const statements: string[] = [];
  const sources = relations.filter(t => policy.engine.allowedSchemas.includes(t.schema));
  const { tableMetadata } = classifyTableMetadataWithPolicy(
    sources.map(t => ({ ...t, rowCount: 0 })), policy
  );
  ident(database);
  ident(login);
  if (fingerprint !== null && !/^[0-9a-f]{32}$/.test(fingerprint)) throw new Error("Invalid snapshot");
  for (const [name, rule] of queryRoles(policy)) {
    const role = roles.find(r => r.name === name);
    const q = ident(name);
    if (name === login || (role && (!role.managed || role.unsafe || role.writes))) {
      conflicts.push(`DBA action required for ${name}. Expected a dedicated, registered read role without external privileges.`);
      continue;
    }
    function emit(sql: string) {
      changed.add(name);
      statements.push(sql);
    }
    if (!role) {
      emit(`CREATE ROLE ${q} NOLOGIN;\nCOMMENT ON ROLE ${q} IS 'mcp-secure-db:${database}:${login}';`);
    }
    if (!role?.member) emit(`GRANT ${q} TO ${ident(login)} WITH INHERIT FALSE;`);
    const wanted = new Map<Relation, string[]>();
    for (const object of new Set([...rule.tables, ...rule.views])) {
      const { schema, table } = parseObjectName(object);
      const matches = sources.filter(t => t.name === table && (!schema || schema === t.schema));
      const meta = tableMetadata[object];
      if (matches.length !== 1 || !meta?.columns.length) {
        throw new Error("Missing or ambiguous catalog entry for " + object);
      }
      const source = matches[0];
      const classified = policy.pii.explicitColumnsByTable[object] ?? new Set<string>();
      if ([...classified].some(c => !meta.columns.some(m => m.name === c))) {
        throw new Error("Missing classified column on " + object);
      }
      const transforms = policy.pii.transforms[object] ?? policy.pii.transforms[table] ?? {};
      const masked = rule.piiTransform && Object.keys(transforms).length > 0;
      const view = masked ? relations.find(t => t.schema === "mcp_masked_" + name && t.name === table) : undefined;
      if (masked && (sources.filter(t => t.name === table).length !== 1 ||
          !view?.verifiedView || view.base !== source.oid || view.kind !== "v")) {
        throw new Error("DBA must provision a unique verified masking view for " + object);
      }
      if (policy.tenantIsolation.enabled && !rule.bypassTenantRequirement) {
        const who = view?.owner ?? name;
        const rules = source.tenantRules?.filter(r => r.who === who || r.who.startsWith("unknown")) ?? [];
        const expected = "tenant_id=current_setting'" + policy.tenantIsolation.pgTenantSetting + "',true";
        if (!source.rls || source.owner === who || !rules.length ||
            rules.some(r => r.predicate?.replace(/::text|[()\s]/g, "") !== expected)) {
          throw new Error("Unverified tenant policy for " + object);
        }
      }
      if (view) {
        wanted.set(view, view.columns.map(c => c.name));
        continue;
      }
      wanted.set(source, meta.columns.filter(c => rule.allowPii || !c.isPII).map(c => c.name));
    }
    for (const schema of new Set([...wanted.keys()].map(t => t.schema))) {
      if (!role?.schemas.includes(schema)) emit(`GRANT USAGE ON SCHEMA ${ident(schema)} TO ${q};`);
    }
    for (const relation of relations) {
      const actual = role?.reads[relation.oid] ?? [];
      const expected = wanted.get(relation) ?? [];
      if (actual.length === expected.length && actual.every(c => expected.includes(c))) continue;
      if (!sources.includes(relation) && !wanted.has(relation)) {
        conflicts.push(`Unexpected access outside managed schemas for ${name}. DBA review required.`);
        continue;
      }
      const target = ident(relation.schema) + "." + ident(relation.name);
      if (actual.length) {
        emit(`REVOKE SELECT ON ${target} FROM ${q};\nREVOKE SELECT (${actual.map(ident).join(", ")}) ON ${target} FROM ${q};`);
      }
      if (expected.length) emit(`GRANT SELECT (${expected.map(ident).join(", ")}) ON ${target} TO ${q};`);
    }
  }
  if (fingerprint === null) return { changed, conflicts, sql: "" };
  const sql = statements.length ? [
    "-- Review before applying. Re-run --verify-pg-roles after commit.",
    "BEGIN;", "SET LOCAL search_path = pg_catalog;",
    `DO $guard$ BEGIN IF (${snapshotSql}) IS DISTINCT FROM '${fingerprint}' THEN
      RAISE EXCEPTION 'Catalog changed. Generate a fresh preview.';
    END IF; END $guard$;`, ...statements, "COMMIT;",
  ].join("\n") : "-- Effective access matches policy. No changes.";
  return { changed, conflicts, sql };
}
