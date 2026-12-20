# Operating a limited read pilot

Keep the route closed until the customer data owner and security lead sign off on the exact release, environment and workflow. Use a customer-managed environment, one read-only data source, one identity provider, named agents and a versioned report. Disable ad hoc SQL. Keep unrelated clients on the existing workflow. No command here sends traffic to a customer.

## Before traffic

1. Complete the [private evaluation](EVALUATION.md). Recheck the reviewed commit after changes. Record the immutable image and policy digests, signed release inventory, rollback pair and deployment revision. Pin the chart and dependent configuration as well. Verify signatures against the customer's trusted release process.
2. Have the DBA approve expected results and grants. Compare results on synthetic data across two tenants, two roles and two agents. Include missing credentials, masking and reused connections. Verify the target clients' tool lists, cancellations, retries, token expiry, proxy Origin checks and human approval binding. Keep the results under the correctness and client references.
3. In isolated staging, warm the service and measure the agreed baseline. Exercise loss of each required store. Confirm readiness changes, safe refusals, alert receipt by the on-call engineer and reconciliation after recovery. Test termination under traffic. Record start, alert, response and recovery times.
4. Time a rollback to the previous signed image **and** policy. Verify the live digests, expected permissions, database results and every required receipt before stopping the timer. Keep the route disabled on failure. The kind job uses local test tags, synthetic identities and a disposable receiver. It rehearses the transitions only. [E:CLAIM-110]
5. Restore an offline backup into an isolated environment. Verify the manifest digest from a separate trusted record. Restore the audit store and Redis snapshot, verify the chain including rotated files, compare receipt IDs, restore usage balances and rerun the permitted and denied cases. Record recovery time, any data loss and who witnessed the drill. [E:CLAIM-105]

## Measure the agreed workflow

Copy [the blank service record](../examples/service-cycle.blank.json) outside Git. Use private references and lowercase hex digests without prefixes. Set the exact workflow identifier, measured normal and peak requests per second and UTC starts aligned to minutes. Exclude warm-up. Retain the source trace for human review.

Collect an hour at twice peak followed by 24 hours at normal load. For each minute provide one JSON line in chronological order. The following line illustrates the format only. [E:CLAIM-111]

```json
{"start":"2026-01-01T00:00:00Z","workflow":"count_v1","imageSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","policySha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eligible":200,"correct":199,"below750ms":190,"unauthorizedRows":0,"identityMismatches":0,"missingReceipts":0,"unexplainedApprovals":0}
```

Count each eligible scheduled operation once, including failures, timeouts and dropped work. Do not count a retry as a new success. Compare answers to approved results. Count only completed responses strictly faster than 750 ms in the latency numerator. Track safety events from **all** requests including negative probes. Send incident alerts immediately, without waiting for the offline check. [E:CLAIM-111]

Use a clean checkout of the candidate commit. The inputs must refer to the same deployment. Keep customer data and signatures out of Git and CI.

```bash
pnpm exec tsx scripts/check-service-cycle.ts staging /private/evaluation.json /private/service.json /private/minutes.jsonl
```

The proposed thresholds per window are at least 99.5% correct, nearest-rank p95 below 750 ms and zero safety incidents. The staging rate check uses differences of cumulative whole requests per minute. Rollback must take at most 900 seconds. On any missed target pause progression. Investigate short bursts separately. A passing check cannot authenticate documents, establish approval or change routing. [E:CLAIM-111]

## Service commitments and operation

- **Support lead** records service hours, severity definitions, acknowledgement and update deadlines, escalation contacts, backup responders, recovery objectives, maintenance windows and exclusions in the signed support terms. Test paging and handoffs before opening. Keep the route closed when required coverage lapses.
- **Release owner** reviews dependency and security notices against the pinned inventory. Triage impact with security, document deadlines and compensating controls, patch on a separate branch and rerun all checks. Stage the signed replacement, test rollback and obtain renewed approval before switching. For urgent exposure disable the affected route first.
- **Data owner** agrees retention periods for audit segments, traces, backups and incident records. Limit readers, record access and protect keys separately. Suspend deletion on a hold. Verify archive integrity before rotation, document the retained chain boundary and record approved deletion across copies when the schedule expires.
- **Operator** opens only the allowlisted route after checking signatures and recording both approvals. Observe a known-answer request, match its authenticated identity and receipt and test the denied role. Keep the fallback available. Record the active pair, opening time, owner and incidents throughout the agreed cycle.

## Stop and recover

Immediately close the route on an unauthorized row, identity mismatch, missing mandatory receipt or unexplained approval. Drain in-flight work, isolate the affected role with the DBA if necessary and preserve restricted logs and snapshots. Notify security, on-call and the customer contact within the agreed deadlines. Share the UTC timeline, scope, known impact, containment, next update and incident owner. Avoid raw tokens, query results and personal data in notifications. Use [private reporting](../SECURITY.md) for suspected security defects.

Restore the last approved pair while the route is closed. Compare observed releases with database records and audit destinations. Investigate affected users with the customer. Require a regression test, reconciliation and signed security and data-owner clearance before resuming. Document the cause, outstanding risks, owners and follow-up dates.

## Before expansion

Agree on a complete operating cycle with the owner in advance. Add a `cycle` object to the private service record with UTC `start`, exclusive `end`, `ownerReviewRef`, `coverageRef` and `renewalRef`. Append each operating minute including idle minutes to the staging file. Repeat the command with `expansion` in place of `staging`. Check the full interval against the signed terms, coverage log, restore drill and renewal decision. Keep the existing scope until the owner approves any change. [E:CLAIM-111]
