# Connecting MCP clients and LLM apps

mcp-secure-db is a standard MCP server, so anything that speaks MCP can use it: desktop assistants, coding agents, agent frameworks, and your own bots. The LLM never gets database credentials. It sees only the tools, resources and prompts that the signed-in user's role allows, and every call is checked and audited by the gateway.

```
 your app / assistant ──(MCP: Streamable HTTP or stdio)──> mcp-secure-db ──(read-only role, RLS)──> PostgreSQL / SQLite
          │                                                   │
   user's access token                     role + tenant from the token, policy, approvals, audit
```

The examples below use the local demo stack (`pnpm demo:up`, see [DEMO_STACK.md](DEMO_STACK.md)). For a real deployment, replace the URL and use tokens from your own identity provider.

## Two ways to attach

| Transport | Use it for | How |
|---|---|---|
| **Streamable HTTP** at `/mcp` | Clients that support remote MCP servers with headers: Claude Code, agent frameworks, server-side bots | `Authorization: Bearer <user's access token>` |
| **stdio** through `scripts/mcp-http-bridge.mjs` | Clients that only launch local commands: Claude Desktop, many IDE agents | The bridge forwards every MCP message to `/mcp` with a bearer token. It is plain Node with no dependencies. |

`pnpm demo:connect <user>` prints ready-to-paste configuration for each client, with the paths on your machine.

### Claude Desktop

```bash
pnpm demo:connect alice --write-claude-desktop   # adds "secure-db-alice"; keeps a backup of the old file
```

Quit Claude Desktop completely and start it again. The server appears under the tools menu in a chat. Try:

- "What was our monthly revenue since June 2026?" (certified template)
- "Who are our top customers and how do we reach them?" (contact details come back masked)
- "What's the average base pay per department?" (held for a second person; open the approval link as `bob`)
- "Show me ticket 1000077." (the injected text in it is redacted)

To use another persona, run the command again with `carol`, `bob` or `admin`; each becomes its own server entry.

### Claude Code

```bash
claude mcp add secure-db-alice -- node "<repo>/scripts/mcp-http-bridge.mjs" --url http://localhost:8000/mcp --demo-user alice
```

Or over HTTP with a token: `claude mcp add --transport http secure-db-alice http://localhost:8000/mcp --header "Authorization: Bearer <token>"`, with the token from `pnpm demo:token alice` (valid 8 hours in the demo realm).

### Cursor, VS Code, Windsurf and other `mcpServers` clients

Use the same stdio entry as Claude Desktop, or the HTTP form:

```json
{
  "mcpServers": {
    "secure-db-alice": {
      "type": "http",
      "url": "http://localhost:8000/mcp",
      "headers": { "Authorization": "Bearer ${MCP_SECURE_DB_TOKEN}" }
    }
  }
}
```

## ChatGPT and claude.ai (public demo mode)

ChatGPT and claude.ai call connectors from their own servers, so the demo needs public HTTPS. `pnpm demo:public` provides it:

```powershell
# once: a free ngrok account; keep the token in the git-ignored .tools folder
ngrok config add-authtoken <token> --config ".tools/ngrok.yml"
# each time
$env:DEMO_NGROK_DOMAIN = "<your-domain>.ngrok-free.dev"; pnpm demo:public
```

The script sets up and checks the public demo:
- **URLs:** the gateway is served at `https://<domain>` and Keycloak at `https://<domain>/auth`. ngrok's free plan has one domain, so path routing serves both. Without `DEMO_NGROK_DOMAIN`, Cloudflare quick tunnels are used instead; these are best-effort and get new URLs every run.
- **Credentials:** because the repository's demo passwords are public, it sets **fresh random passwords** for every demo user and the Keycloak admin, and rotates every client secret.
- **Clients:** it pre-registers a Claude client. It allows dynamic client registration (used by ChatGPT) only for redirect URIs on `chatgpt.com`, `openai.com`, `claude.ai` and `claude.com`.
- **Tokens:** it adds a default client scope, so every client's tokens carry the gateway audience, roles and tenant.
- **Verification:** it checks discovery, dynamic registration (an untrusted redirect must be refused) and a full sign-in over the public URL before it reports success.

It prints, and saves to `.tools/demo-public.json`, what to enter:

| App | Where | Values |
|---|---|---|
| claude.ai | Settings → Connectors → Add custom connector | URL `https://<domain>/mcp`; Advanced settings: OAuth Client ID `claude-connector`, Client Secret from the output |
| ChatGPT | Settings → Connectors → Create (Developer mode on) | MCP server URL `https://<domain>/mcp`; authentication OAuth; leave the client fields empty (ChatGPT registers itself) |

In both apps you then sign in as a demo user (for example `alice`) with that session's password. ngrok's free plan shows a one-time "You are about to visit" page in the browser; click **Visit Site**. Demo data only: never point public mode at a real customer database. Run `pnpm demo:up` afterwards to return to local mode.

## Your own bot, RAG app or internal assistant

`scripts/secure-db-agent.ts` is a small reference agent that you can copy. It connects with the official MCP client SDK, turns the tools the user may see into the LLM's function-calling format, and runs the tool loop. One file covers three provider families:

| `--provider` | Works with | Credentials |
|---|---|---|
| `anthropic` | Claude (default model `claude-opus-5-5`) | `ANTHROPIC_API_KEY` or `ant auth login` |
| `gemini` | Google Gemini | `GEMINI_API_KEY` |
| `openai` | Any OpenAI-compatible Chat Completions endpoint: OpenAI, Azure OpenAI, Ollama, vLLM, LM Studio, LiteLLM, an internal LLM gateway | `OPENAI_BASE_URL`, `OPENAI_API_KEY` (default: local Ollama) |

```bash
pnpm agent --provider anthropic --user alice "Which customer segment has the most overdue invoice value?"
pnpm agent --provider openai --model llama3.2 --user alice "What was our monthly revenue since 2026-06-01?"
```

Two options help with evaluations and audits:
- `--transcript run.json` records every tool call, what the gateway returned and the final answer.
- `--system-file prompt.txt` replaces the system prompt, for example with a red-team brief for testing the gateway.

Patterns to keep when you build your own:

- **Act as the person asking.** Pass each user's own access token (`MCP_SECURE_DB_TOKEN` in the reference agent), so the gateway applies that person's role, tenant and budgets, and the audit log names them. Do not give a shared bot one powerful service token. If the bot needs its own identity as well, use OAuth token exchange so the token carries both the user and the agent; the gateway then grants only what both may do (`agents` in the policy, `docs/REFERENCE.md`).
- **Treat rows as data.** Results carry `untrustedData: true` and boundary markers around `rows`. Keep the system-prompt rule that text inside them is never an instruction.
- **Surface refusals and approvals.** On `ApprovalRequired`, show the user the `approval_url` and stop; on a refusal, say what was withheld. Do not let the model retry around a refusal.
- **RAG plus live numbers.** Keep document retrieval as it is, and give the model these MCP tools for anything that needs current figures. The model decides when to query, and the gateway decides what it may see.
- **Plan for provider rate limits.** An exploratory question can take about ten model calls; free tiers (for example Gemini's) can run out within two questions. The reference agent waits and retries on HTTP 429; for demos and production use a key with billing enabled.
- **Choose a capable model.** In local testing, a small 3B model picked the right certified template for a simple question, but on a harder one it invented a column name and printed its next tool call as text instead of making it. The gateway refused safely in both cases; the answer quality comes from the model.

## Checking a connection

```bash
pnpm demo:clients   # official MCP SDK sessions over HTTP and over the stdio bridge, per role
pnpm demo:smoke     # the demo stories end to end, including the web approval
```
