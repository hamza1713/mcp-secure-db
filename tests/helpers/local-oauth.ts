/**
 * Test helper: a local JWKS server and RS256 token signer, so tests can send
 * real verified OAuth tokens (with any claims, e.g. `act` or `auth_time`)
 * through the gateway without an identity provider.
 */
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  createSecureDbOAuthProvider,
  readOAuthConfigFromEnv,
} from "../../src/security/oauth-provider.js";
import type { SecureMcpServerInstance } from "../../src/index.js";

export const RESOURCE = "http://localhost/mcp";
export const AUDIENCE = "mcp-secure-db-api";

export interface LocalOAuth {
  issuer: string;
  provider: () => ReturnType<typeof createSecureDbOAuthProvider>;
  sign: (claims: Record<string, unknown>) => string;
  close: () => Promise<void>;
}

export async function startLocalOAuth(
  roleMap: Record<string, string> = {
    "db-viewers": "public_viewer",
    "db-analysts": "analyst",
    "db-admins": "admin",
  }
): Promise<LocalOAuth> {
  const kid = "local-test-key";
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" };
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const issuer = `http://localhost:${(server.address() as AddressInfo).port}`;
  const config = readOAuthConfigFromEnv({
    MCP_SECURE_DB_OAUTH_ISSUER: issuer,
    MCP_SECURE_DB_OAUTH_JWKS_URL: `${issuer}/jwks`,
    MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT: `${issuer}/authorize`,
    MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT: `${issuer}/token`,
    MCP_SECURE_DB_OAUTH_AUDIENCE: AUDIENCE,
    MCP_SECURE_DB_OAUTH_RESOURCE_URL: RESOURCE,
    MCP_SECURE_DB_OAUTH_ROLE_CLAIM: "groups",
    MCP_SECURE_DB_OAUTH_ROLE_MAP: JSON.stringify(roleMap),
  })!;
  const b64 = (v: Buffer | string) => Buffer.from(v).toString("base64url");
  const now = () => Math.floor(Date.now() / 1000);
  return {
    issuer,
    provider: () => createSecureDbOAuthProvider(config),
    sign: (claims) => {
      const header = b64(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
      const body = b64(
        JSON.stringify({ iss: issuer, aud: [AUDIENCE, RESOURCE], iat: now(), exp: now() + 300, ...claims })
      );
      const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${body}`), privateKey);
      return `${header}.${body}.${b64(sig)}`;
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

/** One JSON-RPC call over the gateway's HTTP endpoint. */
export async function rpc(
  inst: SecureMcpServerInstance,
  method: string,
  params: object,
  bearer?: string
): Promise<any> {
  const res = await inst.server.fetch(
    new Request(RESOURCE, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    })
  );
  const text = await res.text();
  if (!text.trim()) return { status: res.status };
  const line = text.trim().startsWith("{")
    ? text
    : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).pop()!.slice(5);
  return JSON.parse(line);
}

/** Calls a tool and returns its result ({ content, isError }). */
export async function callTool(
  inst: SecureMcpServerInstance,
  name: string,
  args: object,
  bearer?: string
): Promise<{ isError?: boolean; content: Array<{ text: string }> }> {
  return (await rpc(inst, "tools/call", { name, arguments: args }, bearer)).result;
}

/** Parses an `ApprovalRequired: {...}` / `ApprovalInvalid: {...}` error body. */
export function approvalBody(result: { content: Array<{ text: string }> }): any {
  const text = result.content[0].text;
  const i = text.indexOf("{");
  return { kind: text.slice(0, text.indexOf(":")), ...JSON.parse(text.slice(i)) };
}
