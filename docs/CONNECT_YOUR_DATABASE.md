# Connect your own PostgreSQL database

This guide puts mcp-secure-db in front of a PostgreSQL database you already have, without writing any configuration by hand. You need Node 22.13 or later, and the ability to run one SQL script as the database owner (or to ask your DBA to).

## 1. Generate a policy and a setup script

Use a login that can read the catalog. The owner is fine here: `--init` only reads metadata, inside a read-only transaction.

```bash
npx mcp-secure-db --init --database-url "postgres://owner@db.example.com:5432/shop" --schemas public
```

It writes two files:

| File | What it is |
|---|---|
| `mcp-secure-db.policy.yaml` | A draft policy: every table and view; columns that look like personal data flagged; analysts see everything except personal data; admins see all of it and the audit log. |
| `mcp-secure-db.setup.sql` | Least-privilege database roles and a gateway login, with analysts' column grants excluding personal data. It never grants write access. |

- To also detect personal data from values (emails, card numbers, phone numbers), add `--sample-pii`. This reads up to 200 values per text column.
- If you cannot create roles, add `--mode single-login`. The setup script then creates one read-only login, and the gateway enforces the differences between roles on its own.

## 2. Review the policy

Read the comment block at the top of the policy. By default:
- views are admin-only, because a view can combine personal data from several tables under harmless-looking column names;
- credential columns (password hashes, tokens, keys) are granted to no database role, admins included.

In particular:
- add any personal-data columns it missed, and remove false alarms;
- trim the table lists per role;
- if several tables carry a customer or tenant column, consider tenant isolation (see `docs/REFERENCE.md`).

## 3. Run the setup script as the database owner

Replace `CHANGE_ME` with a strong password, then run:

```bash
psql "postgres://owner@db.example.com:5432/shop" -f mcp-secure-db.setup.sql
```

## 4. Check the new login

```bash
DATABASE_URL="postgres://mcp_gateway:<password>@db.example.com:5432/shop" npx mcp-secure-db --doctor --config mcp-secure-db.policy.yaml
```

Every line must be `OK` or `WARN`. A `FAIL` means the login could change data, own objects or read past its grants. The gateway itself also refuses to start on such a login.

## 5. Start the gateway and connect a chat client

```bash
DATABASE_URL="postgres://mcp_gateway:<password>@db.example.com:5432/shop" npx mcp-secure-db --config mcp-secure-db.policy.yaml
```

Then connect Claude, Gemini, Cursor or your own bot, as described in [CONNECTING_CLIENTS.md](CONNECTING_CLIENTS.md). For production, add your identity provider (OAuth) so that each person's role comes from their own sign-in; see `docs/OAUTH_IDP_SETUP.md`.

## What the database still enforces

| Mode | Second line of defence in the database |
|---|---|
| Roles (default) | Each query runs as a read-only role with column grants: analysts cannot read personal-data columns even if the gateway were bypassed. Read-only transaction; row-level security if you have it. |
| Single login | Read-only login and read-only transaction; row-level security if you have it. Role differences are enforced by the gateway only. |

## Use it from ChatGPT or claude.ai

The public demo mode can put the gateway in front of your database instead of the demo data:

```powershell
$env:DEMO_NGROK_DOMAIN = "<your-domain>.ngrok-free.dev"
pnpm demo:public -- --database-url "postgres://mcp_gateway:<password>@<host>:5432/<db>" --policy mcp-secure-db.policy.yaml
```

- **Login check first:** it runs the same check as `--doctor`, and changes nothing if the login is unsafe.
- **Local databases:** a database on your own machine is reached from Docker through `host.docker.internal`; the script rewrites `localhost` for you.
- **Sign-in roles:** the demo sign-in users are mapped onto your policy's roles: `alice` and `carol` as analysts, `admin` as admin. `bob` becomes an approver if the policy defines one, and an analyst otherwise.
- **Approvals:** the approval page and console need an `approvals:` section in the policy. Without one, they are switched off.
- **Connecting:** add the connector in ChatGPT or claude.ai as described in [CONNECTING_CLIENTS.md](CONNECTING_CLIENTS.md). The connector URL stays the same; only the data behind it changes.
- **Real data:** the endpoint is on the public internet, protected by sign-in with fresh random passwords and read-only access. Start with a copy or a non-sensitive database. For production, deploy the gateway inside your network with your own identity provider (`docs/OAUTH_IDP_SETUP.md`).

