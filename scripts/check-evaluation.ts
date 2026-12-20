import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { reviewEvidence } from "./evaluation-review.js";

try {
  const input: unknown = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const head = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const issues = reviewEvidence(input, head);
  if (issues.length) {
    console.error(issues.join("\n"));
    process.exitCode = 1;
  } else {
    console.log("Submitted fields meet the proposed thresholds. Verify source records and signatures manually.");
  }
} catch {
  console.error("Could not read the private JSON file or determine the Git commit.");
  process.exitCode = 2;
}
