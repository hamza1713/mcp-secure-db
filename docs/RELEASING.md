# Releasing

Releases are automated with [release-please](https://github.com/googleapis/release-please) and `.github/workflows/release.yml`. One version number is shared by the npm package, the container image and the Helm chart.

## How a release happens

1. Commits land on `main` using [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`, `feat!:` for breaking changes, and so on).
2. On every push to `main`, release-please opens or updates a **release PR**. It bumps the version in `package.json`, `.release-please-manifest.json` and `charts/mcp-secure-db/Chart.yaml` (`version` and `appVersion`), and writes `CHANGELOG.md`.
3. Merging the release PR tags `vX.Y.Z`, creates a GitHub release, and runs the publish jobs:

| Job | What it does |
|---|---|
| `verify` | Dependency pinning check, `pnpm audit`, typecheck, the unit test suite, and a check that `package.json` and `Chart.yaml` versions agree |
| `npm` | Packs the tarball, installs it into an empty project, checks `mcp-secure-db --version`, then `npm publish --provenance` |
| `image` | Builds `linux/amd64` and `linux/arm64`, pushes `ghcr.io/<owner>/mcp-secure-db:X.Y.Z`, `X.Y` and `X` with an SBOM and build provenance attestation |
| `chart` | `helm lint`, `helm package`, then pushes `oci://ghcr.io/<owner>/charts/mcp-secure-db` |

The chart job runs only after the image job succeeds, so a published chart always points at an image that exists.

## Dry run

Actions → **Release** → **Run workflow**, with *dry run* ticked (the default). Every job runs against the current commit, and nothing is published:

- `npm publish --dry-run` instead of publishing;
- the image is built for both platforms but not pushed;
- the chart is packaged and kept as a workflow artifact.

Do a dry run on a fork, or on `main` before merging the first release PR.

## One-time repository setup

1. **npm token:** create an npm *granular access token* with publish rights for `mcp-secure-db`, and save it as the repository secret `NPM_TOKEN`. After the first publish you can switch to npm trusted publishing (OIDC) for this workflow and delete the token.
2. **Let Actions open PRs:** Settings → Actions → General → *Allow GitHub Actions to create and approve pull requests*.
3. **CI on release PRs (optional):** PRs opened with the default `GITHUB_TOKEN` do not trigger other workflows. To run CI on release PRs, add a fine-grained token or GitHub App token as `RELEASE_PLEASE_TOKEN` (contents and pull requests: read/write).
4. **GHCR visibility:** after the first release, set the `mcp-secure-db` container and `charts/mcp-secure-db` packages to public in the package settings if they should be pullable without credentials.

## First release

`.release-please-manifest.json` starts at `0.0.0` and no release has been tagged yet. The history contains breaking-change commits (`!`), so the first release PR proposes **1.0.0**, which matches the version already in `package.json` and `Chart.yaml`. If a different first version is wanted, add `"release-as": "X.Y.Z"` to the package in `release-please-config.json`, and remove it after that release.

## Chart testing in CI

The `chart` job in `.github/workflows/ci.yml` runs on every push and PR:

- `ct lint` and a check that the chart refuses several replicas with per-pod memory rate limits;
- builds the image, loads it into a kind cluster, and runs `ct install` once per `charts/mcp-secure-db/ci/*-values.yaml`.

Each install runs `helm test`. The test checks `/healthz` and `/readyz`, checks that an MCP call without credentials is refused, and runs a real query with a test API key.
