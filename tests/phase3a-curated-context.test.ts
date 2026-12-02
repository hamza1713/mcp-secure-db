/**
 * P3-M5 curated context: policy catalog descriptions (with precedence over database
 * comments and generated text), certified templates with owners and example questions,
 * and the role-filtered examples://queries resource. Descriptions never reveal columns
 * a role cannot see.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { classifyTableMetadataWithPolicy, resolvePolicyObject } from "../src/policy/loader.js";
import { PolicyFileSchema } from "../src/policy/schema.js";
import { AuditLogger } from "../src/database/audit.js";
import { rpc } from "./helpers/local-oauth.js";

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

const CUSTOMERS_TEXT = "Paying customer accounts, one row per company";
const NAME_TEXT = "Legal company name as it appears on invoices";
const EMAIL_TEXT = "Billing contact address for invoices (personal data)";

function policyDoc(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    roles: {
      public_viewer: { tables: ["customers"] },
      analyst: { tables: ["customers", "api_usage"] },
      admin: { tables: ["customers", "api_usage"], allow_pii: true },
    },
    pii: { columns: { customers: ["billing_email", "stripe_customer_id"] } },
    catalog: {
      tables: {
        customers: {
          description: CUSTOMERS_TEXT,
          columns: { name: NAME_TEXT, billing_email: EMAIL_TEXT },
        },
      },
    },
    templates: [
      {
        name: "customers_by_plan",
        description: "Customer accounts on a subscription plan",
        allowed_roles: ["analyst", "admin"],
        certified: true,
        owner: "Revenue Analytics",
        sql: "SELECT id, name, plan FROM customers WHERE plan = :plan ORDER BY id LIMIT 50",
        parameters: { plan: { type: "string", enum: ["starter", "pro", "enterprise"], description: "Plan tier" } },
        examples: [
          { question: "Which customers are on the enterprise plan?", arguments: { plan: "enterprise" } },
          { question: "List our starter customers", arguments: { plan: "starter" } },
        ],
      },
      {
        name: "usage_by_endpoint_admin",
        description: "Total requests per endpoint",
        allowed_roles: ["admin"],
        sql: "SELECT endpoint, SUM(request_count) AS requests FROM api_usage GROUP BY endpoint ORDER BY requests DESC LIMIT 20",
      },
    ],
    ...overrides,
  };
}

describe("P3-M5 policy schema", () => {
  it("accepts a catalog and template metadata", () => {
    expect(PolicyFileSchema.safeParse(policyDoc()).success).toBe(true);
  });

  it("rejects a catalog entry for a table no role is granted", () => {
    const r = PolicyFileSchema.safeParse(policyDoc({ catalog: { tables: { custmers: { description: "typo" } } } }));
    expect(r.success).toBe(false);
    expect(JSON.stringify(r.error?.issues)).toContain("no role is granted");
  });

  it("rejects an example argument that is not a template parameter", () => {
    const doc = policyDoc();
    (doc.templates as any)[0].examples = [{ question: "Enterprise customers?", arguments: { tier: "enterprise" } }];
    const r = PolicyFileSchema.safeParse(doc);
    expect(r.success).toBe(false);
    expect(JSON.stringify(r.error?.issues)).toContain("not a parameter");
  });
});

describe("P3-M5 description precedence", () => {
  const policy = resolve(policyDoc());
  const meta = classifyTableMetadataWithPolicy(
    [
      {
        name: "customers",
        rowCount: 5,
        description: "database comment on customers",
        columns: [
          { name: "id", type: "integer" },
          { name: "name", type: "text", description: "database comment on name" },
          { name: "plan", type: "text", description: "database comment on plan" },
          { name: "billing_email", type: "text" },
        ],
      },
      { name: "api_usage", rowCount: 1, description: "  ", columns: [{ name: "endpoint", type: "text" }] },
    ],
    policy
  ).tableMetadata;
  const col = (name: string) => meta.customers.columns.find((c) => c.name === name)!.description;

  it("prefers the policy catalog over database comments", () => {
    expect(meta.customers.description).toBe(CUSTOMERS_TEXT);
    expect(col("name")).toBe(NAME_TEXT);
  });

  it("uses database comments when the policy says nothing", () => {
    expect(col("plan")).toBe("database comment on plan");
  });

  it("falls back to generated text, ignoring blank comments", () => {
    expect(col("id")).toBe("Introspected column (integer)");
    expect(meta.api_usage.description).toMatch(/Authorized .* relation 'api_usage'/);
  });
});

describe("P3-M5 end to end (SQLite)", () => {
  const KEYS = [
    { token: "m5-viewer", role: "public_viewer", principal: "v@example.com" },
    { token: "m5-analyst", role: "analyst", principal: "a@example.com" },
    { token: "m5-admin", role: "admin", principal: "root@example.com" },
  ];
  const saved = process.env.MCP_SECURE_DB_API_KEYS;
  let inst: SecureMcpServerInstance;

  beforeAll(() => {
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify(KEYS);
    inst = createSecureMcpServer({
      oauth: null,
      audit: new AuditLogger({ enablePersistence: false }),
      policy: resolve(policyDoc()),
    });
  });
  afterAll(async () => {
    await inst.closeResources();
    await inst.engine.close();
    if (saved === undefined) delete process.env.MCP_SECURE_DB_API_KEYS;
    else process.env.MCP_SECURE_DB_API_KEYS = saved;
  });

  const read = async (uri: string, key: string) => rpc(inst, "resources/read", { uri }, key);
  const catalogFor = async (key: string) => JSON.parse((await read("schema://catalog", key)).result.contents[0].text);

  it("serves curated descriptions in the catalog", async () => {
    const cat = await catalogFor("m5-analyst");
    expect(cat.customers.description).toBe(CUSTOMERS_TEXT);
    expect(cat.customers.columns.find((c: any) => c.name === "name").description).toBe(NAME_TEXT);
  });

  it("never shows a hidden column or its description to a role without access", async () => {
    const raw = (await read("schema://catalog", "m5-analyst")).result.contents[0].text as string;
    expect(raw).not.toContain("billing_email");
    expect(raw).not.toContain(EMAIL_TEXT);
    const admin = await catalogFor("m5-admin");
    expect(admin.customers.columns.find((c: any) => c.name === "billing_email").description).toBe(EMAIL_TEXT);
  });

  it("describe_table carries the curated descriptions", async () => {
    const r = await rpc(inst, "tools/call", { name: "describe_table", arguments: { table_name: "customers" } }, "m5-analyst");
    const info = JSON.parse(r.result.content[0].text);
    expect(info.description).toBe(CUSTOMERS_TEXT);
    expect(JSON.stringify(info)).not.toContain(EMAIL_TEXT);
  });

  it("template tools show certification, owner and example questions", async () => {
    const tools = (await rpc(inst, "tools/list", {}, "m5-analyst")).result.tools as Array<{ name: string; description: string }>;
    const t = tools.find((x) => x.name === "customers_by_plan")!;
    expect(t.description).toContain("[Certified; owner: Revenue Analytics");
    expect(t.description).toContain('"Which customers are on the enterprise plan?"');
  });

  it("examples://queries lists only the templates the role may call", async () => {
    const listed = (await rpc(inst, "resources/list", {}, "m5-analyst")).result.resources.map((r: any) => r.uri);
    expect(listed).toContain("examples://queries");
    const body = JSON.parse((await read("examples://queries", "m5-analyst")).result.contents[0].text);
    expect(body.queries.map((q: any) => q.tool)).toEqual(["customers_by_plan"]);
    expect(body.queries[0]).toMatchObject({
      certified: true,
      owner: "Revenue Analytics",
      examples: [{ question: "Which customers are on the enterprise plan?", arguments: { plan: "enterprise" } }, expect.anything()],
    });
    expect(body.queries[0].parameters.plan.enum).toEqual(["starter", "pro", "enterprise"]);

    const admin = JSON.parse((await read("examples://queries", "m5-admin")).result.contents[0].text);
    expect(admin.queries.map((q: any) => q.tool)).toEqual(["customers_by_plan", "usage_by_endpoint_admin"]);
  });

  it("a role with no templates neither sees nor reads examples://queries", async () => {
    const listed = (await rpc(inst, "resources/list", {}, "m5-viewer")).result.resources.map((r: any) => r.uri);
    expect(listed).not.toContain("examples://queries");
    const r = await read("examples://queries", "m5-viewer");
    expect(r.error?.message ?? "").toMatch(/not authorized/i);
  });
});
