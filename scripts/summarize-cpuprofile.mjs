#!/usr/bin/env node
// Summarises a V8 .cpuprofile: self time by function and by module/area, and
// inclusive time for a few named functions. Usage:
//   node scripts/summarize-cpuprofile.mjs <file.cpuprofile> [--top N]
import fs from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: summarize-cpuprofile.mjs <file.cpuprofile> [--top N]");
  process.exit(1);
}
const topIdx = process.argv.indexOf("--top");
const TOP = topIdx > 0 ? Number(process.argv[topIdx + 1]) : 25;

const prof = JSON.parse(fs.readFileSync(file, "utf8"));
const nodes = new Map(prof.nodes.map((n) => [n.id, n]));
const parent = new Map();
for (const n of prof.nodes) for (const c of n.children ?? []) parent.set(c, n.id);

// Self time per node from samples and time deltas (microseconds)
const self = new Map();
for (let i = 0; i < prof.samples.length; i++) {
  const id = prof.samples[i];
  self.set(id, (self.get(id) ?? 0) + (prof.timeDeltas[i] ?? 0));
}
const total = [...self.values()].reduce((a, b) => a + b, 0);

function area(url, name) {
  if (!url) {
    if (name === "(garbage collector)") return "GC";
    if (name === "(idle)" || name === "(program)") return name;
    return "native/builtin";
  }
  const m =
    /node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?((?:@[^/]+\/)?[^/]+)/.exec(url);
  if (m) return `pkg:${m[1]}`;
  const d = /\/dist\/(.+)$/.exec(url);
  if (d) return `app:${d[1]}`;
  if (url.startsWith("node:")) return `node:${url.slice(5).split("/")[0]}`;
  if (url.startsWith("data:")) return "app:sqlite-worker(data-url)";
  return url;
}

const byFn = new Map();
const byArea = new Map();
for (const [id, t] of self) {
  const n = nodes.get(id);
  const cf = n.callFrame;
  const key = `${cf.functionName || "(anonymous)"}  ${area(cf.url, cf.functionName)}:${cf.lineNumber + 1}`;
  byFn.set(key, (byFn.get(key) ?? 0) + t);
  const a = area(cf.url, cf.functionName);
  byArea.set(a, (byArea.get(a) ?? 0) + t);
}

const busy = total - (byArea.get("(idle)") ?? 0);
const pct = (t, base = busy) => ((100 * t) / base).toFixed(1).padStart(5) + "%";

// Inclusive time: attribute each sample to every distinct ancestor area once
const inclusiveArea = new Map();
for (const [id, t] of self) {
  const seen = new Set();
  let cur = id;
  while (cur !== undefined) {
    const n = nodes.get(cur);
    const a = area(n.callFrame.url, n.callFrame.functionName);
    if (!seen.has(a)) {
      seen.add(a);
      inclusiveArea.set(a, (inclusiveArea.get(a) ?? 0) + t);
    }
    cur = parent.get(cur);
  }
}

console.log(`profile: ${file}`);
console.log(`sampled ${(total / 1e6).toFixed(1)} s, busy (non-idle) ${(busy / 1e6).toFixed(1)} s\n`);
console.log("SELF time by area (share of busy time):");
for (const [a, t] of [...byArea].sort((x, y) => y[1] - x[1]).slice(0, TOP)) {
  if (a === "(idle)") continue;
  console.log(`  ${pct(t)}  ${a}`);
}
console.log("\nINCLUSIVE time by area (share of busy time; includes callees):");
for (const [a, t] of [...inclusiveArea].sort((x, y) => y[1] - x[1]).slice(0, TOP)) {
  if (a === "(idle)" || a === "(root)") continue;
  console.log(`  ${pct(t)}  ${a}`);
}
console.log(`\nTop ${TOP} functions by SELF time:`);
for (const [f, t] of [...byFn].sort((x, y) => y[1] - x[1]).slice(0, TOP)) {
  if (f.startsWith("(idle)")) continue;
  console.log(`  ${pct(t)}  ${f}`);
}
