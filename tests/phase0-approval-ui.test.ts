/**
 * Phase 0 / P0-2: Out-of-band PENDING_APPROVAL webhooks & /approvals web console.
 */
import crypto from "node:crypto";
import http from "node:http";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/server.js";
import { AuditLogger } from "../src/database/audit.js";
import { MemoryApprovalStore } from "../src/security/approvals.js";
import {
  escapeHtml,
  signApprovalLinkToken,
  verifyApprovalLinkToken,
} from "../src/security/approval-ui.js";
import { callTool } from "./helpers/local-oauth.js";

const resolve = (doc: unknown) => resolvePolicyObject(doc, process.cwd());

describe("Phase 0 P0-2: approval notifications & web console", () => {
  const prevAlertUrl = process.env.MCP_SECURE_DB_ALERT_WEBHOOK_URL;
  const prevAlertSecret = process.env.MCP_SECURE_DB_ALERT_WEBHOOK_SECRET;
  const prevApprovalSecret = process.env.MCP_SECURE_DB_APPROVAL_SECRET;
  const prevApiKeys = process.env.MCP_SECURE_DB_API_KEYS;
  let webhookSrv: http.Server | undefined;
  let instance: SecureMcpServerInstance | undefined;

  beforeEach(() => {
    process.env.MCP_SECURE_DB_APPROVAL_SECRET = "test-approval-link-hmac-secret-32b";
    process.env.MCP_SECURE_DB_ALERT_WEBHOOK_SECRET = "test-alert-hmac-secret";
    process.env.MCP_SECURE_DB_API_KEYS = JSON.stringify([
      { token: "key-analyst", principal: "alice@corp.test", role: "analyst" },
      { token: "key-approver", principal: "carol@corp.test", role: "admin" },
    ]);
  });

  afterEach(async () => {
    await instance?.closeResources();
    await instance?.engine.close();
    instance = undefined;
    if (webhookSrv) {
      await new Promise<void>((r) => webhookSrv!.close(() => r()));
      webhookSrv = undefined;
    }
    process.env.MCP_SECURE_DB_ALERT_WEBHOOK_URL = prevAlertUrl;
    process.env.MCP_SECURE_DB_ALERT_WEBHOOK_SECRET = prevAlertSecret;
    process.env.MCP_SECURE_DB_APPROVAL_SECRET = prevApprovalSecret;
    process.env.MCP_SECURE_DB_API_KEYS = prevApiKeys;
  });

  it("signs/verifies approval magic tokens and escapes HTML safely", () => {
    const secret = "approval-secret-123456";
    const tok = signApprovalLinkToken({ approvalId: "apr_1", exp: 2_000_000_000 }, secret);
    expect(verifyApprovalLinkToken(tok, secret, 1_900_000_000 * 1000)).toEqual({
      valid: true,
      payload: { approvalId: "apr_1", exp: 2_000_000_000 },
    });
    expect(verifyApprovalLinkToken(tok, "wrong-secret", 1_900_000_000 * 1000).valid).toBe(false);
    expect(verifyApprovalLinkToken(tok, secret, 2_100_000_000 * 1000).valid).toBe(false);
    expect(escapeHtml(`<script>alert("x")</script>`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
    );
  });

  it("emits signed PENDING_APPROVAL webhook and approves via /api/approvals and /approvals", async () => {
    const alerts: Array<{ sig: string; body: any; raw: string }> = [];
    webhookSrv = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        alerts.push({
          sig: String(req.headers["x-mcp-alert-signature"] ?? ""),
          body: JSON.parse(raw),
          raw,
        });
        res.writeHead(200);
        res.end("ok");
      });
    });
    await new Promise<void>((resolveListen) => webhookSrv!.listen(0, "127.0.0.1", () => resolveListen()));
    const port = (webhookSrv.address() as { port: number }).port;
    process.env.MCP_SECURE_DB_ALERT_WEBHOOK_URL = `http://127.0.0.1:${port}/alerts`;

    const policy = resolve({
      version: 1,
      roles: {
        public_viewer: { tables: ["customers"] },
        analyst: { tables: ["customers", "api_usage"] },
        admin: { tables: ["customers", "api_usage"], can_approve: true },
      },
      approvals: {
        rules: [{ name: "usage_second_person", level: "second_person", when: { tables: ["api_usage"] } }],
        ttl_seconds: 300,
        allow_non_oauth_approvers: true,
        public_base_url: "https://gateway.example.test",
      },
    });

    instance = createSecureMcpServer({
      policy,
      oauth: null,
      approvalStore: new MemoryApprovalStore(),
      audit: new AuditLogger({ enablePersistence: false }),
    });

    const first = await callTool(
      instance,
      "execute_analytical_sql",
      { query: "SELECT endpoint, request_count FROM api_usage LIMIT 5" },
      "key-analyst"
    );
    expect(first.isError).toBe(true);
    const bodyText = first.content[0].text;
    const approvalId = JSON.parse(bodyText.replace(/^ApprovalRequired:\s*/, "")).approval_id as string;

    // Wait briefly for fire-and-forget webhook delivery
    for (let i = 0; i < 30 && alerts.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(alerts.length).toBe(1);
    expect(alerts[0].body.event).toBe("pending_approval");
    expect(alerts[0].body.approval_id).toBe(approvalId);
    expect(alerts[0].body.approval_url).toMatch(/^https:\/\/gateway\.example\.test\/approvals\?id=/);
    const expectedSig =
      "sha256=" +
      crypto
        .createHmac("sha256", "test-alert-hmac-secret")
        .update(alerts[0].raw, "utf8")
        .digest("hex");
    expect(alerts[0].sig).toBe(expectedSig);

    // Unauthenticated API access fails closed
    const unauthApi = await instance.server.fetch(new Request("http://localhost/api/approvals"));
    expect(unauthApi.status).toBe(401);

    const link = new URL(alerts[0].body.approval_url);
    const reviewToken = link.searchParams.get("token");
    expect(reviewToken).toBeTruthy();
    const linkOnly = await instance.server.fetch(
      new Request(`http://localhost/api/approvals/${approvalId}/decision`, {
        method: "POST",
        headers: { "x-approval-token": reviewToken!, "content-type": "application/json" },
        body: JSON.stringify({ decision: "approved" }),
      })
    );
    expect(linkOnly.status).toBe(401);

    // Approver fetches /approvals HTML console and /api/approvals
    const htmlRes = await instance.server.fetch(
      new Request("http://localhost/approvals", {
        headers: { authorization: "Bearer key-approver" },
      })
    );
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-security-policy")).toContain("default-src 'none'");
    const html = await htmlRes.text();
    expect(html).toContain(approvalId);
    expect(html).toContain("alice@corp.test");

    // Self-approval by requester via HTTP API fails closed
    const selfDecision = await instance.server.fetch(
      new Request(`http://localhost/api/approvals/${approvalId}/decision`, {
        method: "POST",
        headers: {
          authorization: "Bearer key-analyst",
          "content-type": "application/json",
        },
        body: JSON.stringify({ decision: "approved" }),
      })
    );
    expect(selfDecision.status).toBe(403);

    // Approver approves via HTTP API
    const approveRes = await instance.server.fetch(
      new Request(`http://localhost/api/approvals/${approvalId}/decision`, {
        method: "POST",
        headers: {
          authorization: "Bearer key-approver",
          "content-type": "application/json",
        },
        body: JSON.stringify({ decision: "approved", reason: "Reviewed in web console" }),
      })
    );
    expect(approveRes.status).toBe(200);
    const decided = await approveRes.json();
    expect(decided.decided.status).toBe("approved");

    // Requester retries the MCP query with approval_id and succeeds
    const rerun = await callTool(
      instance,
      "execute_analytical_sql",
      { query: "SELECT endpoint, request_count FROM api_usage LIMIT 5", approval_id: approvalId },
      "key-analyst"
    );
    expect(rerun.isError).toBeUndefined();
    expect(JSON.parse(rerun.content[0].text).rowCount).toBeGreaterThan(0);
  });
});
