import { z } from "zod";

const ref = z.string().trim().min(1);
const count = z.int().nonnegative();
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const instant = z.iso.datetime().transform(value => Date.parse(value));
const manifest = z.strictObject({
  commit: z.string().regex(/^[a-f0-9]{40}$/),
  imageSha256: digest,
  policySha256: digest,
  workflow: ref,
  normalRps: z.number().positive(),
  peakRps: z.number().positive(),
  baselineRef: ref,
  signedReleaseRef: ref,
  correctnessRef: ref,
  clientChecksRef: ref,
  outageAndAlertRef: ref,
  rollbackSeconds: z.number().positive().max(900),
  rollbackAndReceiptsRef: ref,
  onCallRef: ref,
  supportTermsRef: ref,
  retentionRef: ref,
  restoreDrillRef: ref,
  securityApprovalRef: ref,
  peakStart: instant,
  soakStart: instant,
  cycle: z.strictObject({
    start: instant, end: instant, ownerReviewRef: ref, renewalRef: ref, coverageRef: ref,
  }).optional(),
});

const minute = z.strictObject({
  workflow: ref,
  imageSha256: digest,
  policySha256: digest,
  start: instant,
  eligible: count,
  correct: count,
  below750ms: count,
  unauthorizedRows: count,
  identityMismatches: count,
  missingReceipts: count,
  unexplainedApprovals: count,
});

export type Stage = "staging" | "expansion";

// Consume one aggregate per UTC minute in schedule order. Do not retain raw requests.
export async function measure(input: unknown, head: string, stage: Stage,
  samples: AsyncIterable<unknown> | Iterable<unknown>, now = Date.now()): Promise<string[]> {
  const parsed = manifest.safeParse(input);
  if (!parsed.success) return parsed.error.issues.map(i => "Invalid service evidence at " + i.path.join("."));
  const m = parsed.data;
  if (m.commit !== head || m.peakRps < m.normalRps) return ["Check commit and baseline rates"];
  const minuteMs = 60000;
  const windows = [
    { label: "peak", start: m.peakStart, length: 60, rate: 2 * m.peakRps },
    { label: "soak", start: m.soakStart, length: 1440, rate: m.normalRps },
  ];
  if (stage === "expansion") {
    if (!m.cycle) return ["Missing operating cycle and renewal evidence"];
    windows.push({ label: "cycle", start: m.cycle.start,
      length: (m.cycle.end - m.cycle.start) / minuteMs, rate: 0 });
  }

  const iterator = (async function* () { yield* samples; })();
  let previousEnd = 0;
  const issues: string[] = [];
  try {
    for (const w of windows) {
      const end = w.start + w.length * minuteMs;
      if (w.start % minuteMs || !Number.isInteger(w.length) || w.length <= 0 ||
          w.start < previousEnd || end > now) return ["Invalid, overlapping or unfinished window"];
      previousEnd = end;
      let eligible = 0n, correct = 0n, fast = 0n;
      let underload = false;
      for (let i = 0; i < w.length; i++) {
        const row = minute.safeParse((await iterator.next()).value);
        if (!row.success || row.data.start !== w.start + i * minuteMs) {
          return [`Invalid or missing ${w.label} minute ${i + 1}`];
        }
        const r = row.data;
        if (r.unauthorizedRows || r.identityMismatches || r.missingReceipts || r.unexplainedApprovals) {
          return [`STOP - safety incident in ${w.label} minute ${i + 1}`];
        }
        if (r.workflow !== m.workflow || r.imageSha256 !== m.imageSha256 || r.policySha256 !== m.policySha256) {
          return ["Workflow, image or policy changed"];
        }
        if (r.correct > r.eligible || r.below750ms > r.eligible) return ["Impossible service counts"];
        eligible += BigInt(r.eligible);
        correct += BigInt(r.correct);
        fast += BigInt(r.below750ms);
        if (r.eligible < Math.floor((i + 1) * 60 * w.rate) - Math.floor(i * 60 * w.rate)) underload = true;
      }
      if (underload || !eligible) issues.push(w.label + " insufficient load");
      if (correct * 1000n < eligible * 995n) issues.push(w.label + " correctness below target");
      if (fast * 100n < eligible * 95n) issues.push(w.label + " p95 at or above 750 ms");
    }
    if (!(await iterator.next()).done) issues.push("Unexpected additional samples");
    return issues;
  } finally {
    await iterator.return(undefined);
  }
}
