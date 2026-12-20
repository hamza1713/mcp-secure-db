# Phase 3 evaluation and review

For staging, incident response and the operating cycle, follow [Operating a limited read pilot](PILOT_OPERATIONS.md).

Start with synthetic data. Keep buyer records, findings and signed decisions in a private system outside Git. Share only the minimum required with authorized reviewers. A green build establishes the results for its fixtures. A customer data owner decides whether a specific pilot may proceed.

## Reproduce the synthetic run

Use a clean checkout on an isolated Linux host with Docker Compose, Node 24.12 or newer in the 24.x series and pnpm 10.34.10. Use free demo ports and a fresh Compose project. The commands below remove that project's disposable volumes on exit.

```bash
set -euo pipefail
pnpm install --frozen-lockfile
export COMPOSE_PROJECT_NAME="evaluation-$(date +%s)-$$"
export COMPOSE_FILE=docker-compose.demo.yml:docker-compose.evaluation.yml
export GITHUB_SHA="$(git rev-parse HEAD)"
mkdir -p tests/scratch
cp examples/policies/stakeholder-demo.policy.yaml tests/scratch/evaluation.yaml
printf '\naudit:\n  fail_closed: true\n  sinks:\n    - type: postgres\n' >> tests/scratch/evaluation.yaml
trap 'docker compose down -v' EXIT
docker compose up -d --build --wait --wait-timeout 300
DEMO_EVALUATE=true pnpm demo:smoke
docker compose exec -T gateway node dist/cli.js --verify-audit
```

Use the current successful run's `synthetic-evaluation` artifact or local `tests/scratch/evaluation.json`. Match the commit and policy SHA-256 digest against the checkout and generated policy. Inspect the demo and chain verification logs. The digest describes the mounted policy for the run. It is separate from the individual audit records. [E:CLAIM-108]

The revenue cases use two tenants and 15 date cutoffs each. They check an inclusive start date, omit cancelled orders and compare each calendar month's count and revenue with fixture totals. Some cases deliberately return no rows. These are variations of one report. Choose real evaluation tasks with buyers separately. [E:CLAIM-107]

## Agree on each paid trial

Copy [the blank worksheet](../examples/evaluation.blank.json) outside the repository. Use private document references without credentials. Record the exact Git commit and CI run. Reassess after any change to the build or policy.

- Agree on one report, data exclusions, owners, fee, decision date and acceptance rules. Compare the current workflow and the least expensive credible alternative. Document the chosen baseline before timing any task.
- Agree on 30 distinct legitimate tasks per team. Replace each sample task with the full list. Measure minutes from question to accepted answer on each workflow. Use a positive baseline time and set gateway time to null for an incorrect answer or refusal. Record all reviewer time including rejected work. Investigate every refusal.
- Run separate policy checks for unauthorized access. Compare each required decision with the approved identity, scope, policy and audit record. Stop on an unexpected disclosure. Keep sensitive details in the private review channel described in [SECURITY.md](../SECURITY.md).
- Have a customer engineer install the supported profile. Record working days and assistance hours. Keep the agreement, raw results, comparison, costs and support decision with the referenced evidence.

## Independent review and decision

Ask independent application and database reviewers to assess the same build and policy. Cover authentication, approvals, result handling, audit continuity, grants, tenant isolation and restore procedures. Record scope, reviewer, date, severity, affected build and residual risk privately. Fix critical and high findings, rerun CI and obtain independent retest evidence. Where there are no findings, cite the report for the remediation record.

Give the named data owner the trial outcomes, remaining risks and proposed limits for one low-risk read workflow. Record a signed approval, decline or pending decision with its scope and expiry. A decline or missing decision stops progression.

## Check the private worksheet

```bash
pnpm exec tsx scripts/check-evaluation.ts /private/path/evaluation.json
```

The proposed targets require at least two distinct paying teams and one continuing support commitment. Each trial needs 27 correct answers out of 30, no policy violations or unmatched decisions, installation within one working day and no increase in total review time. Compare median times for the same accepted tasks and require at least a 30% reduction. Review the omitted tasks for selection bias. [E:CLAIM-109]

The checker compares the recorded commit with HEAD. Exit 1 means missing evidence or unmet criteria. Exit 2 means input or Git could not be read. Exit 0 still requires a person to check the source records, reviewer independence, signatures and applicability to the proposed pilot. Keep the worksheet private and out of CI. [E:CLAIM-109]
