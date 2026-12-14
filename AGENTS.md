# Repository Guidelines

## Project Structure & Module Organization

`src/cli.ts` starts the HTTP or stdio gateway. `src/server.ts` registers MCP tools, resources, prompts, and middleware. Keep access checks and SQL validation in `src/security/`, policy schemas and loading in `src/policy/`, and database adapters and audit sinks in `src/database/`.

Use `examples/policies/` for sample configurations, `docker/` for service fixtures, `charts/` for Helm, and `bench/` and `load/` for performance testing. Treat `dist/` and `.mcp-use/` as generated output.

## Build, Test, and Development Commands

Use Node 24.12 or a later 24.x release for SQLite authorizer and defensive APIs. CI and Docker use pnpm 10.34.10.

- `pnpm install --frozen-lockfile` installs locked dependencies.
- `pnpm dev` starts the local MCP development server.
- `pnpm run build` builds the server bundle and compiles the CLI.
- `pnpm run typecheck` checks TypeScript without emitting files.
- `pnpm test` builds the CLI, runs Vitest, then checks documentation claims and dependency pins.

## Coding Style & Naming Conventions

Use strict TypeScript, NodeNext ESM, and `.js` extensions for relative imports. Match existing two-space indentation, double quotes, and semicolons. Use kebab-case filenames, PascalCase types and classes, camelCase functions and variables, and UPPER_SNAKE_CASE constants. Pin new dependencies to exact versions.

## Testing Guidelines

Name Vitest files `tests/<feature>.test.ts`. Run a focused suite with `pnpm exec vitest run tests/validator.test.ts`. Add an adversarial regression test for every new validator or policy rule. Cover permitted and denied behavior on both engines when applicable.

Live tests under `tests/integration/` run separately with `pnpm run test:integration`. Set `PG_TEST_URL` to a disposable PostgreSQL fixture. Configure `REDIS_TEST_URL` and `KEYCLOAK_URL` for the full suite using `.github/workflows/ci.yml` as a reference.

## Commits & Pull Requests

Create a feature branch. Follow Conventional Commits, such as `fix(chart): run the gateway CLI explicitly`. Add `!` before the colon for breaking changes.

Describe the change, security implications, and test results in the PR. Link related issues when available. Run `pnpm run typecheck` and `pnpm test` before submission. Record new factual or numeric claims in `docs/CLAIMS.md` and tag them with `[E:CLAIM-NNN]`.

## Security & Configuration

Copy `.env.example` to `.env` only if needed. Never commit credentials, `.env`, or `*.db` files. Report suspected bypasses privately through GitHub Security as described in `SECURITY.md`.
