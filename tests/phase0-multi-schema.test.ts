/**
 * Phase 0 / P0-5: Multi-schema table disambiguation and schema-qualified policies.
 */
import { describe, it, expect } from "vitest";
import { classifyTableMetadataWithPolicy, resolvePolicyObject } from "../src/policy/loader.js";
import { PostgresAstValidator } from "../src/security/pg-ast-validator.js";
import { SQLValidator } from "../src/security/validator.js";
import {
  buildObjectResolutionIndex,
  parseObjectName,
  parseTransformKey,
  resolveSqlObjectReference,
} from "../src/security/object-names.js";

describe("Phase 0 P0-5: multi-schema object resolution", () => {
  it("parses qualified and unqualified object names and 2/3-part transform keys", () => {
    expect(parseObjectName("Customers")).toEqual({ table: "customers", qualified: "customers" });
    expect(parseObjectName("Billing.Invoices")).toEqual({
      schema: "billing",
      table: "invoices",
      qualified: "billing.invoices",
    });
    expect(parseTransformKey("customers.billing_email")).toEqual({
      table: "customers",
      column: "billing_email",
    });
    expect(parseTransformKey("billing.invoices.tax_id")).toEqual({
      table: "billing.invoices",
      column: "tax_id",
    });
  });

  it("fails closed on ambiguous unqualified references across multiple allowed schemas", () => {
    const idx = buildObjectResolutionIndex(
      ["public.invoices", "billing.invoices", "public.customers"],
      "public"
    );
    const amb = resolveSqlObjectReference(undefined, "invoices", idx);
    expect(amb.ok).toBe(false);
    if (!amb.ok) expect(amb.reason).toMatch(/Ambiguous table reference 'invoices'/);

    expect(resolveSqlObjectReference("billing", "invoices", idx)).toEqual({
      ok: true,
      canonical: "billing.invoices",
    });
    expect(resolveSqlObjectReference("public", "invoices", idx)).toEqual({
      ok: true,
      canonical: "public.invoices",
    });
    expect(resolveSqlObjectReference(undefined, "customers", idx)).toEqual({
      ok: true,
      canonical: "public.customers",
    });
  });

  it("validates schema.table policies and separates colliding tables during introspection", () => {
    const policy = resolvePolicyObject(
      {
        version: 1,
        engine: { type: "postgres", allowed_schemas: ["public", "billing"] },
        roles: {
          public_viewer: { tables: ["public.customers"] },
          analyst: { tables: ["public.customers", "billing.invoices"], pii_mode: "transform" },
          admin: { tables: ["public.customers", "public.invoices", "billing.invoices"], pg_role: "mcp_admin" },
        },
        pii: {
          columns: {
            "public.invoices": ["internal_notes"],
            "billing.invoices": ["tax_id"],
          },
          transforms: {
            "billing.invoices.tax_id": "last4",
          },
        },
        aggregates: {
          min_group_size: 5,
          tables: {
            "billing.invoices": { entity_key: "customer_id" },
          },
        },
      },
      process.cwd()
    );

    const classified = classifyTableMetadataWithPolicy(
      [
        {
          schema: "public",
          name: "customers",
          rowCount: 10,
          columns: [
            { name: "id", type: "int4" },
            { name: "name", type: "text" },
          ],
        },
        {
          schema: "public",
          name: "invoices",
          rowCount: 20,
          columns: [
            { name: "id", type: "int4" },
            { name: "internal_notes", type: "text" },
          ],
        },
        {
          schema: "billing",
          name: "invoices",
          rowCount: 30,
          columns: [
            { name: "id", type: "int4" },
            { name: "customer_id", type: "int4" },
            { name: "tax_id", type: "text" },
            { name: "amount_cents", type: "int4" },
          ],
        },
      ],
      policy
    );

    expect(classified.ambiguousTables.has("invoices")).toBe(true);
    expect(Object.keys(classified.tableMetadata).sort()).toEqual([
      "billing.invoices",
      "public.customers",
      "public.invoices",
    ]);
    expect(classified.tableMetadata["billing.invoices"].adminOnly).toBe(false);
    expect(classified.tableMetadata["public.invoices"].adminOnly).toBe(true);

    const pgVal = new PostgresAstValidator({
      allowedSchemas: policy.engine.allowedSchemas,
      roleAllowedTables: policy.roleAllowedTables,
      tableMetadata: classified.tableMetadata,
      piiColumns: classified.allPiiColumns,
      piiColumnsByTable: classified.piiColumnsByTable,
      piiAccessRoles: policy.piiAccessRoles,
      piiTransformRoles: policy.piiTransformRoles,
      piiTransforms: policy.pii.transforms,
      ambiguousTables: classified.ambiguousTables,
    });

    // Unqualified `invoices` fails closed due to cross-schema ambiguity
    const ambQuery = pgVal.validate("SELECT id FROM invoices", "admin");
    expect(ambQuery.valid).toBe(false);
    expect(ambQuery.violationReason).toMatch(/Ambiguous table reference 'invoices'/);

    // Analyst can query billing.invoices (and transform tax_id), but cannot query public.invoices
    const billingOk = pgVal.validate("SELECT id, tax_id FROM billing.invoices", "analyst");
    expect(billingOk.valid).toBe(true);
    expect(billingOk.tablesAccessed).toEqual(["billing.invoices"]);
    expect(billingOk.transformedOutputs?.[0]).toMatchObject({
      table: "billing.invoices",
      column: "tax_id",
      kind: "last4",
    });

    const publicDenied = pgVal.validate("SELECT id FROM public.invoices", "analyst");
    expect(publicDenied.valid).toBe(false);
    expect(publicDenied.violationReason).toMatch(/requires higher privileges/);

    // SQLValidator also enforces ambiguity when schema.table metadata is provided
    const sqliteVal = new SQLValidator({
      dialect: "sqlite",
      allowedSchemas: ["main", "billing"],
      roleAllowedTables: {
        unauthenticated: [],
        public_viewer: [],
        analyst: ["main.invoices", "billing.invoices"],
        admin: ["main.invoices", "billing.invoices"],
      },
      tableMetadata: {
        "main.invoices": {
          name: "main.invoices",
          description: "main",
          adminOnly: false,
          rowCount: 1,
          columns: [{ name: "id", type: "INT", isPII: false, description: "" }],
        },
        "billing.invoices": {
          name: "billing.invoices",
          description: "billing",
          adminOnly: false,
          rowCount: 1,
          columns: [{ name: "id", type: "INT", isPII: false, description: "" }],
        },
      },
      ambiguousTables: ["invoices"],
    });
    expect(sqliteVal.validate("SELECT id FROM invoices", "analyst").valid).toBe(false);
    expect(sqliteVal.validate("SELECT id FROM billing.invoices", "analyst").valid).toBe(true);
  });
});
