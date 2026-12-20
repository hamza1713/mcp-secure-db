import { execFileSync } from "node:child_process";
import { createReadStream, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { reviewEvidence } from "./evaluation-review.js";
import { measure } from "./service-review.js";

async function* samples(path: string) {
  const file = createReadStream(path, "utf8");
  try {
    for await (const line of createInterface({ input: file, crlfDelay: Infinity })) {
      yield JSON.parse(line) as unknown;
    }
  } finally {
    file.destroy();
  }
}

try {
  const [stage, evaluation, manifest, log] = process.argv.slice(2);
  if (stage !== "staging" && stage !== "expansion") throw Error();
  const head = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const read = (path: string): unknown => JSON.parse(readFileSync(path, "utf8"));
  const issues = [
    ...reviewEvidence(read(evaluation), head),
    ...await measure(read(manifest), head, stage, samples(log)),
  ];
  if (issues.length) {
    console.error(issues.join("\n"));
    process.exitCode = 1;
  } else {
    console.log(`Recorded ${stage} checks passed. Verify source evidence and obtain human authorization.`);
  }
} catch {
  console.error("Expected staging or expansion, private evaluation JSON, service JSON and minute JSONL in a Git checkout.");
  process.exitCode = 2;
}
