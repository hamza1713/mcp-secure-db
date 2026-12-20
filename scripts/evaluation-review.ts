import { z } from "zod";

const ref = z.string().trim().min(1);
const minutes = z.number().nonnegative();
const task = z.strictObject({
  id: ref,
  correct: z.boolean(),
  baselineMinutes: minutes.positive(),
  gatewayMinutes: minutes.nullable(),
  baselineReviewMinutes: minutes,
  gatewayReviewMinutes: minutes,
});
const trial = z.strictObject({
  team: ref,
  agreementRef: ref,
  resultsRef: ref,
  paid: z.boolean(),
  supportCommitment: z.boolean(),
  installationDays: z.number().positive(),
  assistanceHours: minutes,
  policyViolations: z.int().nonnegative(),
  unmatchedDecisions: z.int().nonnegative(),
  tasks: z.array(task).length(30),
});
const review = z.strictObject({
  reviewer: ref,
  independent: z.boolean(),
  reportRef: ref,
  openCritical: z.int().nonnegative(),
  openHigh: z.int().nonnegative(),
  remediationRef: ref,
});
const dossier = z.strictObject({
  commit: z.string().regex(/^[0-9a-f]{40}$/),
  ciRunRef: ref,
  trials: z.array(trial).min(2),
  application: review,
  database: review,
  residualRiskRef: ref,
  decision: z.strictObject({
    owner: ref,
    recordRef: ref,
    outcome: z.enum(["pending", "declined", "approved"]),
  }),
});

function median(values: number[]): number {
  values.sort((a, b) => a - b);
  const mid = Math.floor(values.length / 2);
  return (values[mid] + values[Math.floor((values.length - 1) / 2)]) / 2;
}

// Only return labels and indexes. Names, references and raw trial data stay private.
export function reviewEvidence(input: unknown, head: string): string[] {
  const parsed = dossier.safeParse(input);
  if (!parsed.success) return [...new Set(parsed.error.issues.map(i =>
    "Missing or invalid evidence at " + (i.path.join(".") || "root")))];
  const data = parsed.data;
  const issues: string[] = [];
  if (data.commit !== head) issues.push("Evidence is for a different commit");
  const teams = new Set<string>();
  for (const [i, t] of data.trials.entries()) {
    const flag = (problem: string) => issues.push(`Trial ${i + 1} - ${problem}`);
    teams.add(t.team.toLowerCase());
    if (!t.paid) flag("paid evaluation missing");
    if (t.installationDays > 1) flag("installation took more than one working day");
    if (t.policyViolations || t.unmatchedDecisions) flag("policy or audit exception");
    if (new Set(t.tasks.map(a => a.id)).size !== t.tasks.length) flag("duplicate task");
    const accepted = t.tasks.filter(a => a.correct);
    if (accepted.length < 27) flag("fewer than 27 correct answers");
    if (t.tasks.some(a => a.correct !== (a.gatewayMinutes !== null))) flag("inconsistent acceptance time");
    if (accepted.length && median(accepted.map(a => a.gatewayMinutes ?? Infinity)) >
        median(accepted.map(a => a.baselineMinutes)) * 0.7) flag("median time reduction below target");
    if (t.tasks.reduce((sum, a) => sum + a.gatewayReviewMinutes, 0) >
        t.tasks.reduce((sum, a) => sum + a.baselineReviewMinutes, 0)) flag("review workload increased");
  }
  if (teams.size !== data.trials.length) issues.push("Duplicate evaluation team");
  if (!data.trials.some(t => t.supportCommitment)) issues.push("Support commitment missing");
  for (const area of ["application", "database"] as const) {
    const r = data[area];
    if (!r.independent || r.openCritical || r.openHigh) issues.push(`Unresolved ${area} review`);
  }
  if (data.decision.outcome !== "approved") issues.push("Data owner approval missing or declined");
  return issues;
}
