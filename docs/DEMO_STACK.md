# Demo stack

A local, one-command environment for showing mcp-secure-db to stakeholders and for trying it as a real MCP server on realistic PostgreSQL data. It runs the gateway, PostgreSQL 17, Redis and Keycloak with Docker Compose (`docker-compose.demo.yml`). Every port binds to `127.0.0.1`, and every secret in it is a demo-only value.

## Start, use, stop

```bash
pnpm install --frozen-lockfile
pnpm demo:up            # builds the gateway image, starts everything, waits until ready
pnpm demo:smoke         # end-to-end checks through the real MCP endpoint
pnpm demo:token alice   # prints an access token for an MCP client
pnpm demo:down          # stops the stack and deletes its data
```

| What | Where |
|---|---|
| MCP endpoint (OAuth bearer token) | `http://localhost:8000/mcp` |
| Web approval page | `http://localhost:8000/approvals` |
| Admin console: activity and audit chain (sign in as `admin`) | `http://localhost:8000/admin` |
| Metrics (`Authorization: Bearer demo-metrics-token`) | `http://localhost:8000/metrics` |
| Keycloak (realm `demo`) | `http://localhost:8080` |
| PostgreSQL (database `mcp_demo`) | `localhost:55432` |

## Demo users

Passwords are `<user>-demo-password`. Roles and tenants come from the Keycloak token: realm roles map to policy roles, and the tenant comes from the user's group.

| User | Role | Tenant | Purpose |
|---|---|---|---|
| alice | analyst | `tenant_acme` | Asks business questions about Acme Retail |
| carol | analyst | `tenant_globex` | Asks business questions about Globex Supply |
| bob | approver | `tenant_acme` | Approves Acme's sensitive queries on the approval page |
| admin | admin | all tenants | Platform administrator: raw data, audit log, and the console's Activity tab |

## The data

A multi-tenant B2B commerce platform with three tenants (Acme Retail, Globex Supply, Initech Software): `tenants`, `customers`, `products`, `orders`, `order_items`, `invoices`, `support_tickets`, `employees`, `salaries` and `web_events`. The rows are generated deterministically by `docker/demo/postgres/init/02-data.sql`, so every fresh start has the same data. Names, emails and phone numbers are generated, and email domains are under `example.com`. Tables and columns carry `COMMENT ON` descriptions. A few support tickets contain prompt-injection text, as real customer input can.

Database-side controls, independent of the gateway (`docker/demo/postgres/init/04-roles.sql`, `05-rls.sql`):

- the gateway logs in as `mcp_gateway`, which has no privileges of its own and switches to a read-only role per query;
- row-level security on every tenant table shows analysts only their own tenant's rows;
- the analyst role cannot read employee names or emails at all (column grants).

## What the policy enforces

`examples/policies/stakeholder-demo.policy.yaml`:

- **Tenant isolation:** the tenant comes from the verified token; queries without one are refused.
- **Personal data:** customer contact names are redacted, emails and phone numbers are masked; employee names and emails are refused.
- **Pay data:** `salaries` is readable only as aggregates over groups of at least five employees, and each query needs a second person's approval on the web page.
- **Large exports:** asking for more than 500 rows needs the requester's own confirmation.
- **Untrusted text:** returned rows are wrapped in boundary markers, and cells that look like prompt injection are redacted.
- **Curated context:** business definitions (revenue, overdue, open ticket) in the policy `catalog`, on top of the database's `COMMENT ON` descriptions.
- **Certified templates** with owners and sample questions, also listed in `examples://queries`: `monthly_revenue`, `top_customers_by_revenue`, `overdue_invoices_by_segment`, `support_backlog`.

## What `pnpm demo:smoke` checks

Unauthenticated calls refused; identity and tenant taken from the token; a certified template answers; the catalog explains business terms (policy definitions first, then the database's own comments); the role's certified example queries are served; Acme and Globex see different data and only their own; the admin sees all tenants; contact details masked; employee names refused; writes refused; individual pay refused; injected ticket text redacted; a pay query held for a second person; approval refused from a non-approver app; bob signs in through Keycloak's login form and approves on the web page; the admin console shows activity with an intact audit chain, and analysts are refused; the approved query runs once and the approval cannot be reused; metrics need their token. CI runs the same checks on every pull request (`demo-smoke` job) and then verifies the audit hash chain.

## Notes

- The gateway shares Keycloak's network namespace (`network_mode: service:keycloak`), so `http://localhost:8080` means the same to your browser and to the gateway. The gateway accepts plain-http identity-provider URLs only on `localhost`.
- `MCP_SECURE_DB_POLICY_PATH` is set as well as `--config`, because the gateway module builds its default server from that variable when it loads.
- The token helper uses Keycloak's password grant with a demo-only client (`mcp-demo-cli`). Do not use that grant in production; real MCP clients should use the authorization code flow.
- Run on a laptop for demos and development only. It is not a production deployment; use the Helm chart for that.

## Connecting real clients

`pnpm demo:connect <user>` prints configuration for Claude Desktop, Claude Code and other MCP clients; `pnpm demo:clients` checks official MCP SDK sessions over HTTP and over the stdio bridge. See [CONNECTING_CLIENTS.md](CONNECTING_CLIENTS.md) and [E2E_CHECKLIST.md](E2E_CHECKLIST.md).
