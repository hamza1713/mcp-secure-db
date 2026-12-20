import { expect, it } from "vitest";
import { reviewEvidence } from "../scripts/evaluation-review.js";

const head = "a".repeat(40);
function sample() {
  const review = { reviewer: "private", independent: true, reportRef: "private",
    openCritical: 0, openHigh: 0, remediationRef: "private" };
  return {
    commit: head, ciRunRef: "private", application: { ...review }, database: { ...review },
    decision: { owner: "private", recordRef: "private", outcome: "approved" }, residualRiskRef: "private",
    trials: ["a", "b"].map(team => ({
      team, agreementRef: "private", resultsRef: "private", paid: true, supportCommitment: team === "a",
      installationDays: 1, assistanceHours: 2, policyViolations: 0, unmatchedDecisions: 0,
      tasks: Array.from({ length: 30 }, (_, i) => ({
        id: String(i), correct: i < 27, baselineMinutes: 10, gatewayMinutes: i < 27 ? 7 : null,
        baselineReviewMinutes: 2, gatewayReviewMinutes: 2,
      })),
    })),
  };
}

it("accepts the proposed thresholds at equality and keeps incomplete evidence open", () => {
  expect(reviewEvidence(sample(), head)).toEqual([]);
  expect(reviewEvidence({}, head).length).toBeGreaterThan(0);
  expect(reviewEvidence(sample(), "b".repeat(40))).toHaveLength(1);
});

it("checks independent reviews and decisions separately without printing private fields", () => {
  const data = sample();
  data.application.independent = false;
  data.database.openHigh = 1;
  data.decision.outcome = "declined";
  const issues = reviewEvidence(data, head);
  expect(issues).toHaveLength(3);
  expect(issues.join(" ")).not.toContain("private");
});

it("flags repeated teams and tasks, safety, utility, time, effort and commercial gaps", () => {
  const data = sample();
  const [t, second] = data.trials;
  second.team = " A ";
  t.paid = t.supportCommitment = false;
  t.unmatchedDecisions++;
  t.installationDays++;
  t.tasks[0].id = "1";
  t.tasks[0].correct = false;
  t.tasks[0].gatewayMinutes = null;
  t.tasks[0].gatewayReviewMinutes++;
  for (const task of t.tasks) if (task.correct) task.gatewayMinutes = 8;
  expect(reviewEvidence(data, head)).toHaveLength(9);
});

it("rejects invalid or missing measurement fields", () => {
  const data = sample();
  data.trials[0].tasks[0].gatewayMinutes = -1;
  data.trials[1].tasks.pop();
  expect(reviewEvidence(data, head)).toHaveLength(2);
});
