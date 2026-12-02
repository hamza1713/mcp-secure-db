# Connecting an Identity Provider (OAuth / OIDC)

`mcp-secure-db` accepts signed JWT access tokens from any OpenID Connect identity provider (IdP) that publishes a JWKS. The gateway checks the signature, issuer, audience and expiry, then maps a role claim and a tenant claim onto policy roles [E:CLAIM-064].

| Provider | Status |
| :--- | :--- |
| Keycloak | **Verified.** CI requests real tokens from Keycloak and runs them through the gateway [E:CLAIM-077] |
| Okta, Microsoft Entra ID, Auth0 | **Not yet verified against live tenants.** The settings below follow each provider's documented token format; confirm with a test token before relying on them. |

## How it works

1. The MCP client signs the user in with your IdP and sends the access token as `Authorization: Bearer <token>`.
2. The gateway verifies the token against `MCP_SECURE_DB_OAUTH_JWKS_URL`, checks `iss` equals `MCP_SECURE_DB_OAUTH_ISSUER` **exactly** (including any trailing slash), checks the audience, and checks expiry.
3. Values in the claim named by `MCP_SECURE_DB_OAUTH_ROLE_CLAIM` are looked up in `MCP_SECURE_DB_OAUTH_ROLE_MAP`. The highest-ranked mapped role wins; unmapped values are ignored, so a valid token with no mapped role gets `whoami` only.
4. The claim named by `MCP_SECURE_DB_OAUTH_TENANT_CLAIM` becomes the caller's tenant (used for row-level security and `:ctx.tenant_id`).

Role map values can name built-in roles (`public_viewer`, `analyst`, `admin`) or custom roles declared in the policy. A role map that names a role the policy does not define stops the server at startup.

When OAuth is enabled the HTTP endpoint accepts only valid JWTs; static API keys and demo tokens are refused there. Get every endpoint value from your IdP's `/.well-known/openid-configuration` document rather than typing it by hand.

## Keycloak (verified)

The test realm in `docker/keycloak/realm-mcp.json` shows a working setup: confidential clients with a hardcoded `roles` claim, a `tenant_id` claim, and an audience mapper.

```bash
MCP_SECURE_DB_OAUTH_ISSUER=https://keycloak.example.com/realms/<realm>
MCP_SECURE_DB_OAUTH_JWKS_URL=https://keycloak.example.com/realms/<realm>/protocol/openid-connect/certs
MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT=https://keycloak.example.com/realms/<realm>/protocol/openid-connect/auth
MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT=https://keycloak.example.com/realms/<realm>/protocol/openid-connect/token
MCP_SECURE_DB_OAUTH_AUDIENCE=mcp-secure-db-api
MCP_SECURE_DB_OAUTH_ROLE_CLAIM=roles
MCP_SECURE_DB_OAUTH_ROLE_MAP={"db-viewers":"public_viewer","db-analysts":"analyst","db-admins":"admin"}
MCP_SECURE_DB_OAUTH_TENANT_CLAIM=tenant_id
```

In a real realm, put users in groups and add a **Group Membership** mapper (claim `roles`, full group path off) plus an **Audience** mapper for `mcp-secure-db-api` on the client. For realm roles instead of groups, use `MCP_SECURE_DB_OAUTH_ROLE_CLAIM=realm_access.roles`.

Run the same checks locally:

```bash
docker run -d --name keycloak -p 127.0.0.1:58080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=change-me \
  -e KC_HOSTNAME=http://localhost:58080 \
  -v "$PWD/docker/keycloak:/opt/keycloak/data/import:ro" \
  quay.io/keycloak/keycloak:26.4.0 start-dev --import-realm
KEYCLOAK_URL=http://localhost:58080 PG_TEST_URL=... pnpm run test:integration
```

### Agents through token exchange (Keycloak 26)

The test realm also sets up agents acting for a person, using Keycloak's standard token exchange (RFC 8693):

- **Roles come from the person.** User `alice` holds the realm role `db-analysts`. The `mcp-console` and `mcp-agent` clients emit the user's realm roles in a `roles` claim (a *User Realm Role* mapper), not a hardcoded claim, so an exchanged token carries the person's roles and never the agent client's.
- **The person's own app** is `mcp-console`. Its token also lists `mcp-agent` in its audience, which Keycloak requires before that client may exchange it.
- **The agent** is `mcp-agent`, a confidential client with *Standard token exchange* enabled. After an exchange, the token's `sub` is the person and `azp` is `mcp-agent`; the gateway reads the agent from `azp`.

Policy for this setup:

```yaml
agent_identity:
  direct_clients: [mcp-console]   # the person's own app, not an agent
agents:
  mcp-agent:
    tables: [customers]           # narrower than the person's analyst role
```

Keycloak's standard token exchange does not add an `act` claim, so the gateway reads the agent from `azp` there. Providers that do emit `act` (nested for multi-hop delegation) are handled too; that path is covered by locally signed tokens in `tests/phase2-m1-agent-identity.test.ts` [E:CLAIM-082]. The live exchange runs in `tests/integration/oauth-token-exchange.test.ts`.

### Approver client for the web approval page (Keycloak 26)

The test realm has `mcp-approvals`, a confidential client with only the *Standard flow* (authorization code) enabled, PKCE method `S256`, redirect URI `http://localhost/approvals/callback`, an audience mapper for `mcp-secure-db-api` and the *User Realm Role* mapper. User `bob` (`db-admins`) approves on the page; the live sign-in through Keycloak's login form runs in `tests/integration/approval-page-keycloak.test.ts` [E:CLAIM-096].

```bash
MCP_SECURE_DB_APPROVAL_PAGE_URL=https://db-gateway.example.com/approvals
MCP_SECURE_DB_APPROVAL_CLIENT_ID=mcp-approvals
MCP_SECURE_DB_APPROVAL_CLIENT_SECRET=<client secret>
MCP_SECURE_DB_APPROVAL_SESSION_KEY=<at least 32 random bytes, same on every replica>
```

```yaml
approvals:
  approver_clients: [mcp-approvals]   # the page's client must be listed when this is set
agent_identity:
  direct_clients: [mcp-console, mcp-approvals]   # needed when agents are configured
```

For other providers: register a web app with the authorization code flow and the redirect URI `<page URL>/callback`, and make its access tokens carry the gateway's audience. On Okta use the same custom authorization server; on Entra ID request the API's scope through `MCP_SECURE_DB_APPROVAL_SCOPES` (for example `openid api://<app>/.default`); on Auth0 pass the API identifier with `MCP_SECURE_DB_APPROVAL_AUTH_PARAMS={"audience":"<API identifier>"}`. These three are not yet verified. The approval checks also need an `auth_time` claim in the access token.

---

## Okta (not yet verified)

Use a **custom authorization server** (the org authorization server's access tokens cannot be validated by third parties).

```bash
MCP_SECURE_DB_OAUTH_ISSUER=https://<your-org>.okta.com/oauth2/<auth-server-id>
MCP_SECURE_DB_OAUTH_JWKS_URL=https://<your-org>.okta.com/oauth2/<auth-server-id>/v1/keys
MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT=https://<your-org>.okta.com/oauth2/<auth-server-id>/v1/authorize
MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT=https://<your-org>.okta.com/oauth2/<auth-server-id>/v1/token
MCP_SECURE_DB_OAUTH_AUDIENCE=api://mcp-secure-db      # the authorization server's Audience
MCP_SECURE_DB_OAUTH_ROLE_CLAIM=groups
MCP_SECURE_DB_OAUTH_ROLE_MAP={"MCP Analysts":"analyst","MCP Admins":"admin"}
MCP_SECURE_DB_OAUTH_TENANT_CLAIM=tenant_id
```

On the authorization server, add an access-token claim `groups` (value type *Groups*, filter on the groups you map) and a `tenant_id` claim from a user profile attribute.

## Microsoft Entra ID (not yet verified)

Register an API app, expose an Application ID URI, define **app roles**, and assign users or groups to them. Set `"accessTokenAcceptedVersion": 2` in the app manifest so tokens use the v2 issuer below.

```bash
MCP_SECURE_DB_OAUTH_ISSUER=https://login.microsoftonline.com/<directory-id>/v2.0
MCP_SECURE_DB_OAUTH_JWKS_URL=https://login.microsoftonline.com/<directory-id>/discovery/v2.0/keys
MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT=https://login.microsoftonline.com/<directory-id>/oauth2/v2.0/authorize
MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT=https://login.microsoftonline.com/<directory-id>/oauth2/v2.0/token
MCP_SECURE_DB_OAUTH_AUDIENCE=<application-client-id>  # v2 tokens carry the client ID as aud
MCP_SECURE_DB_OAUTH_ROLE_CLAIM=roles
MCP_SECURE_DB_OAUTH_ROLE_MAP={"Db.Analyst":"analyst","Db.Admin":"admin"}
MCP_SECURE_DB_OAUTH_TENANT_CLAIM=tid                  # the caller's Entra directory
```

Only tokens issued **for your API** can be verified; tokens meant for Microsoft Graph cannot. For a multi-tenant app, the issuer differs per customer directory, so run one gateway configuration per directory or front it with a single-directory app.

## Auth0 (not yet verified)

Create an **API** in Auth0; its *Identifier* is the audience. Auth0's issuer **ends with a slash**; keep it.

```bash
MCP_SECURE_DB_OAUTH_ISSUER=https://<tenant>.<region>.auth0.com/
MCP_SECURE_DB_OAUTH_JWKS_URL=https://<tenant>.<region>.auth0.com/.well-known/jwks.json
MCP_SECURE_DB_OAUTH_AUTHORIZATION_ENDPOINT=https://<tenant>.<region>.auth0.com/authorize
MCP_SECURE_DB_OAUTH_TOKEN_ENDPOINT=https://<tenant>.<region>.auth0.com/oauth/token
MCP_SECURE_DB_OAUTH_AUDIENCE=https://mcp-secure-db.example.com/api
MCP_SECURE_DB_OAUTH_ROLE_CLAIM=https://mcp-secure-db.example.com/roles
MCP_SECURE_DB_OAUTH_ROLE_MAP={"analyst":"analyst","admin":"admin"}
MCP_SECURE_DB_OAUTH_TENANT_CLAIM=https://mcp-secure-db.example.com/tenant_id
```

Add a post-login **Action** that sets the namespaced `roles` and `tenant_id` claims on the access token. Namespaced claim names are read as exact keys, so dots in the URL are fine.

## Checking a provider before going live

1. Get a token for a test user and decode its payload (any JWT decoder). Confirm `iss`, `aud`, the role claim and the tenant claim match your settings.
2. Start the gateway with the settings and call `whoami` with that token. It should report the expected `role`, `tenantId` and `authSource: "oauth"`.
3. Try a token for a user in no mapped group: `whoami` should report `unauthenticated` with a denial reason.
