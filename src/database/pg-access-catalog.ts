import type pg from "pg";
import { grantPoliciesOf, type ResolvedPolicy } from "../policy/loader.js";

export interface Relation {
  schema: string;
  name: string;
  oid: number;
  owner: string;
  kind: string;
  rls: boolean;
  policies: string;
  definition: string | null;
  verifiedView?: boolean;
  base?: number;
  tenantRules?: { who: string; predicate: string }[];
  columns: { name: string; type: string }[];
}
export interface RoleAccess {
  name: string;
  managed: boolean;
  unsafe: boolean;
  member: boolean;
  schemas: string[];
  reads: Record<string, string[]>;
  writes: boolean;
}
export interface Catalog {
  login: string;
  database: string;
  relations: Relation[];
  roles: RoleAccess[];
  fingerprint: string;
}
export function queryRoles(policy: ResolvedPolicy) {
  const roles = new Map<string, (typeof policy.roles)[string]>();
  for (const role of Object.values(grantPoliciesOf(policy.grants))) {
    if (!role.tables.length && !role.views.length) continue;
    const existing = roles.get(role.pgRole);
    const signature = (r: typeof role) => JSON.stringify([
      [...r.tables, ...r.views].sort(), r.allowPii, r.piiTransform, r.bypassTenantRequirement,
    ]);
    if (!role.pgRole || (existing && signature(existing) !== signature(role))) {
      throw new Error("Conflicting database permissions require separate dedicated roles.");
    }
    roles.set(role.pgRole, role);
  }
  return roles;
}

// This is also evaluated inside the DBA script. Avoid session-specific values.
export const snapshotSql = `SELECT md5(concat_ws('|', current_database(),
  (SELECT string_agg(row(oid,rolname,rolsuper,rolcanlogin,rolinherit,rolbypassrls,rolcreaterole,
    rolcreatedb,rolreplication,shobj_description(oid,'pg_authid'))::text, ',' ORDER BY oid) FROM pg_roles),
  (SELECT string_agg(m::text, ',' ORDER BY oid) FROM pg_auth_members m),
  (SELECT string_agg(row(oid,nspname,nspowner,nspacl)::text, ',' ORDER BY oid) FROM pg_namespace WHERE nspname !~ '^pg_'),
  (SELECT string_agg(row(c.oid,c.relname,c.relowner,c.relacl,c.relrowsecurity,c.relforcerowsecurity,
    a.attnum,a.attname,a.atttypid,a.attacl)::text, ',' ORDER BY c.oid,a.attnum)
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
    WHERE n.nspname !~ '^pg_' AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped),
  (SELECT string_agg(d::text, ',' ORDER BY oid) FROM pg_default_acl d),
  (SELECT string_agg(p::text, ',' ORDER BY oid) FROM pg_policy p),
  (SELECT string_agg(r::text, ',' ORDER BY oid) FROM pg_rewrite r WHERE ev_class>=16384)
)) AS fingerprint`;

export async function inspectAccess(client: pg.PoolClient, policy: ResolvedPolicy, migration = true): Promise<Catalog> {
  const names = [...queryRoles(policy).keys()];
  try {
    await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL search_path = pg_catalog");
    // Reuse query plans per connection. Each check still reads a new snapshot.
    const { rows: [target] } = await client.query({
      name: migration ? "access-migration" : "access-login",
      text: `SELECT current_user AS login,
      current_database() AS database, (${migration ? snapshotSql : "NULL::text"}) AS fingerprint FROM pg_roles r
      WHERE rolname=current_user AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb
      OR rolreplication OR rolinherit) AND rolcanlogin` });
    if (!target) throw new Error("Expected a restricted NOINHERIT gateway login.");
    const { rows: relations } = await client.query<Relation>({ name: "access-relations", text: `
      SELECT n.nspname AS schema,c.relname AS name,c.oid,pg_get_userbyid(c.relowner) AS owner,
        c.relkind AS kind,c.relrowsecurity AS rls,
        coalesce((SELECT string_agg(p::text,',' ORDER BY p.oid) FROM pg_policy p WHERE polrelid=c.oid),'') AS policies,
        CASE WHEN c.relkind='v' THEN pg_get_viewdef(c.oid) END AS definition,
        CASE WHEN c.relkind='v' THEN (
          SELECT count(DISTINCT d.refobjid)=1 AND bool_and(b.relowner<>c.relowner)
            AND obj_description(c.oid,'pg_class')='mcp-view:'||md5(pg_get_viewdef(c.oid))
            AND NOT coalesce(c.reloptions @> ARRAY['security_invoker=true'],false)
            AND EXISTS (SELECT FROM pg_roles o WHERE o.oid=c.relowner AND NOT
              (o.rolcanlogin OR o.rolbypassrls OR o.rolsuper OR o.rolcreaterole)
              AND shobj_description(o.oid,'pg_authid')='mcp-secure-db:'||current_database()||':'||current_user
              AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member=o.oid OR m.roleid=o.oid))
          FROM pg_rewrite w JOIN pg_depend d ON d.objid=w.oid JOIN pg_class b ON b.oid=d.refobjid
          WHERE w.ev_class=c.oid AND d.classid='pg_rewrite'::regclass
            AND d.refclassid='pg_class'::regclass AND d.refobjid<>c.oid
        ) END AS "verifiedView",
        CASE WHEN c.relkind='v' THEN (SELECT min(d.refobjid) FROM pg_rewrite w JOIN pg_depend d ON d.objid=w.oid
          WHERE w.ev_class=c.oid AND d.classid='pg_rewrite'::regclass
            AND d.refclassid='pg_class'::regclass AND d.refobjid<>c.oid) END AS base,
        (SELECT json_agg(json_build_object('who',CASE WHEN id=0 THEN 'unknown' ELSE pg_get_userbyid(id) END,'predicate',pg_get_expr(polqual,polrelid)))
          FROM pg_policy p, unnest(polroles) id WHERE polrelid=c.oid AND polcmd IN ('*','r')
          AND polpermissive) AS "tenantRules",
        json_agg(json_build_object('name',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY a.attnum) AS columns
      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
      WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
        AND a.attnum>0 AND NOT a.attisdropped GROUP BY n.nspname,c.oid ORDER BY c.oid` });
    const { rows: roles } = await client.query<RoleAccess>({ name: "access-roles", text: `
      SELECT r.rolname AS name,
        coalesce(shobj_description(r.oid,'pg_authid')='mcp-secure-db:'||current_database()||':'||current_user,false) AS managed,
        (r.rolsuper OR r.rolcanlogin OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication
         OR EXISTS (SELECT FROM pg_auth_members m WHERE m.member=r.oid OR
           (m.roleid=r.oid AND (pg_get_userbyid(m.member)<>current_user OR m.admin_option OR m.inherit_option)))
         OR EXISTS (SELECT FROM pg_class WHERE relowner=r.oid)
         OR EXISTS (SELECT FROM pg_namespace WHERE nspowner=r.oid)
         OR EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_' AND has_schema_privilege(r.oid,oid,'CREATE'))
         OR EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) x WHERE x.grantee=r.oid)
        ) AS unsafe,
        pg_has_role(current_user,r.oid,'SET') AS member,
        ARRAY(SELECT nspname FROM pg_namespace WHERE has_schema_privilege(r.oid,oid,'USAGE')) AS schemas,
        coalesce((SELECT json_object_agg(id,cols) FROM (
          SELECT attrelid AS id, array_agg(attname ORDER BY attnum) AS cols FROM pg_attribute
          WHERE attrelid=ANY($2::oid[]) AND attnum>0 AND NOT attisdropped
          AND has_column_privilege(r.oid,attrelid,attnum,'SELECT') GROUP BY attrelid
        ) q),'{}'::json) AS reads,
        EXISTS (SELECT FROM unnest($2::oid[]) t(id) WHERE
          has_table_privilege(r.oid,id,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,SELECT WITH GRANT OPTION')
          OR has_any_column_privilege(r.oid,id,'INSERT,UPDATE,REFERENCES,SELECT WITH GRANT OPTION')) AS writes
      FROM pg_roles r WHERE r.rolname=ANY($1::text[])`, values: [names, relations.map(r => r.oid)] });
    return { ...target, relations, roles };
  } finally {
    await client.query("ROLLBACK");
  }
}
