/**
 * When the identity provider cannot be reached to verify a token, /mcp must refuse the
 * request with an error that says so (500 server_error with a clear description, a log
 * event and a metric), not a bare "Internal Server Error"; bad tokens keep their 401 and
 * good tokens keep working.
 */
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { createSecureMcpServer, type SecureMcpServerInstance } from "../src/index.js";
import { resolvePolicyObject } from "../src/policy/loader.js";
import { AuditLogger } from "../src/database/audit.js";
import {
  createSecureDbOAuthProvider,
  IDP_UNAVAILABLE_DESCRIPTION,
  isIdentityProviderUnavailable,
  readOAuthConfigFromEnv,
} from "../src/security/oauth-provider.js";

const RESOURCE = "http://localhost/mcp";
const AUDIENCE = "mcp-secure-db-api";
type Mode = "ok" | "http500" | "down";

interface Idp {
  issuer: string;
  sign: (claims?: Record<string, unknown>) => string;
  setMode: (m: Mode) => Promise<void>;
  close: () => Promise<void>;
}

/** A JWKS endpoint that can work, answer 500, or be shut down. */
async function startIdp(): Promise<Idp> {
  const kid = "idp-test-key";
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" };
  let mode: Mode = "ok";
  const server = http.createServer((_req, res) => {
    if (mode === "http500") {
      res.writeHead(500).end("upstream error");
      return;
    }
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [jwk] }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const issuer = `http://localhost:${(server.address() as AddressInfo).port}`;
  const b64 = (v: Buffer | string) => Buffer.from(v).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  let closed = false;
  const close = () =>
    closed ? Promise.resolve() : new Promise<void>((r) => ((closed = true), server.close(() => r())));
  return {
    issuer,
    sign: (claims = {}) => {
      const header = b64(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
      const body = b64(
        JSON.stringify({
          iss: issuer,
          aud: [AUDIENCE, RESOURCE],
          sub: "alice",
          groups: ["db-analysts"],
          iat: now,
          exp: now + 300,
          ...claims,
        })
      );
      const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${body}`), privateKey);
      return `${header}.${body}.${b64(sig)}`;
    },
    setMode: async (m) => {
      mode = m;
      if (m === "down") await close();
    },
    close,
  };
}

function gatewayFor(idp: Idp, onUnavailable?: (e: unknown) => void): SecureMcpServerInstance {
  const config = readOAuthConfigFromEnv({
    MCP_SECURE_DB_OAUTH_ISSUER: idp.issuer,
    MCP_SECURE_DB_OAUTH_JWKS_URL: `${idp.issuer}/jwks`,
    MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${idp.issuer}/authorize`,
    MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: `${idp.issuer}/token`,
    MCP_SECURE_DB_OAUTH_AUDIENCE: AUDIENCE,
    MCP_SECURE_DB_OAUTH_RESOURCE_URL: RESOURCE,
    MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "groups",
    MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify({ "db-analysts": "analyst" }),
  })!;
  return createSecureMcpServer({
    oauth: createSecureDbOAuthProvider(config, { onIdentityProviderUnavailable: onUnavailable }),
    audit: new AuditLogger({ enablePersistence: false }),
    policy: resolvePolicyObject({ version: 1, roles: { analyst: { tables: ["customers"] } } }, process.cwd()),
  });
}

function listTools(gw: SecureMcpServerInstance, bearer: string): Promise<Response> {
  return gw.server.fetch(
    new Request(RESOURCE, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${bearer}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    })
  );
}

describe("Phase 3A: identity provider outages get a clear error", () => {
  const cleanup: Array<() => Promise<void>> = [];
  afterEach(async () => {
    while (cleanup.length) await cleanup.pop()!();
  });

  async function setup() {
    const idp = await startIdp();
    const outages: unknown[] = [];
    const gw = gatewayFor(idp, (e) => outages.push(e));
    cleanup.push(idp.close, async () => {
      await gw.closeResources();
      await gw.engine.close();
    });
    return { idp, gw, outages };
  }

  it("a valid token still works while the identity provider is up", async () => {
    const { idp, gw } = await setup();
    const res = await listTools(gw, idp.sign());
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("whoami");
  });

  it("refuses with a clear error when the identity provider is down", async () => {
    const { idp, gw, outages } = await setup();
    const token = idp.sign();
    await idp.setMode("down");
    const res = await listTools(gw, token);
    expect(res.status).toBe(500);
    const body = (await res.json()) as { error: string; error_description: string };
    expect(body.error).toBe("server_error");
    expect(body.error_description).toBe(IDP_UNAVAILABLE_DESCRIPTION);
    expect(outages).toHaveLength(1);
  });

  it("refuses with a clear error when the identity provider answers 500 for its key set", async () => {
    const { idp, gw, outages } = await setup();
    await idp.setMode("http500");
    const res = await listTools(gw, idp.sign());
    expect(res.status).toBe(500);
    expect(((await res.json()) as { error_description: string }).error_description).toBe(IDP_UNAVAILABLE_DESCRIPTION);
    expect(outages).toHaveLength(1);
  });

  it("a bad token is still a 401 and is not counted as an outage", async () => {
    const { idp, gw, outages } = await setup();
    const [h, b] = idp.sign().split(".");
    const res = await listTools(gw, `${h}.${b}.${Buffer.from("forged").toString("base64url")}`);
    expect(res.status).toBe(401);
    expect(outages).toHaveLength(0);
  });

  it("classifies only reachability failures as an identity provider outage", () => {
    expect(isIdentityProviderUnavailable(Object.assign(new Error("timed out"), { code: "ERR_JWKS_TIMEOUT" }))).toBe(true);
    expect(isIdentityProviderUnavailable(new TypeError("fetch failed"))).toBe(true);
    expect(isIdentityProviderUnavailable(Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } }))).toBe(true);
    expect(
      isIdentityProviderUnavailable(
        Object.assign(new Error("Expected 200 OK from the JSON Web Key Set HTTP response"), { code: "ERR_JOSE_GENERIC" })
      )
    ).toBe(true);
    expect(isIdentityProviderUnavailable(new Error("signature verification failed"))).toBe(false);
    expect(isIdentityProviderUnavailable(Object.assign(new Error("no key"), { code: "ERR_JWKS_NO_MATCHING_KEY" }))).toBe(false);
    expect(isIdentityProviderUnavailable(undefined)).toBe(false);
  });
});
