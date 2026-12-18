#!/usr/bin/env node
// Builds docs/scorecard.md from the admission policies and their kyverno tests.
//
// For every control it runs the kyverno unit tests and records two facts:
//   - a compliant workload is ADMITTED  (the "good" fixture is expected to pass)
//   - a violating workload is BLOCKED    (the "bad" fixture is expected to fail)
// A control counts as verified only when kyverno's actual result matches both
// expectations. The image-signing control needs a registry, so it is verified in
// the live cluster during deploy, not here; it is listed with that note.
//
// Usage:  node scripts/score.mjs          (writes docs/scorecard.md)
//         node scripts/score.mjs --check  (also exits 1 if the file is stale)
// The kyverno binary is taken from $KYVERNO, else "kyverno" on PATH.

import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KYVERNO = process.env.KYVERNO || "kyverno";

// --- read policy metadata -------------------------------------------------
function field(text, re) {
  const m = text.match(re);
  return m ? m[1].trim().replace(/^['"]|['"]$/g, "") : "";
}

function walk(dir) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else if (e.name.endsWith(".yaml")) out.push(p);
  }
  return out;
}

const policies = [];
for (const file of walk(join(ROOT, "policies"))) {
  const text = readFileSync(file, "utf8");
  const kind = field(text, /^kind:\s*(\w+)/m);
  if (!/ValidatingPolicy|ImageValidatingPolicy/.test(kind)) continue;
  policies.push({
    name: field(text, /^\s{2}name:\s*(\S+)/m),
    kind,
    title: field(text, /policies\.kyverno\.io\/title:\s*(.+)/),
    category: field(text, /policies\.kyverno\.io\/category:\s*(.+)/),
    severity: field(text, /policies\.kyverno\.io\/severity:\s*(.+)/),
  });
}

// --- run the kyverno unit tests and collect results -----------------------
function extractArrays(text) {
  const arrays = [];
  let depth = 0, start = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "[") { if (depth === 0) start = i; depth++; }
    else if (c === "]") { depth--; if (depth === 0 && start >= 0) {
      try { arrays.push(JSON.parse(text.slice(start, i + 1))); } catch {}
      start = -1;
    } }
  }
  return arrays.flat();
}

let entries = [];
try {
  const out = execFileSync(KYVERNO, ["test", "tests/", "--output-format", "json", "--remove-color"], {
    cwd: ROOT, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
  });
  entries = extractArrays(out);
} catch (err) {
  // kyverno test exits non-zero if any test fails; still parse what it printed.
  entries = extractArrays(String(err.stdout || ""));
  if (entries.length === 0) { console.error("kyverno test produced no results"); process.exit(2); }
}

const byPolicy = new Map();
for (const e of entries) {
  const g = byPolicy.get(e.POLICY) || {};
  if (String(e.RESOURCE).endsWith("/good")) g.good = e.RESULT === "Pass";
  if (String(e.RESOURCE).endsWith("/bad")) g.bad = e.RESULT === "Pass";
  byPolicy.set(e.POLICY, g);
}

// --- build the markdown ---------------------------------------------------
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
policies.sort((a, b) =>
  (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) ||
  a.name.localeCompare(b.name));

// The image-signing control needs a registry, so it is proven on the live
// cluster (docs/live/admission-4-both.json, written by admission-matrix.mjs):
// the signed compliant pod admitted, the unsigned canary denied by Kyverno.
const liveFile = join(ROOT, "docs", "live", "admission-4-both.json");
const live = existsSync(liveFile) ? JSON.parse(readFileSync(liveFile, "utf8")) : null;
const liveRow = (c) => live?.results.find((r) => r.control === c && r.fixture === "bad");

let verified = 0, total = 0, liveOnly = 0;
const rows = [];
for (const p of policies) {
  const r = byPolicy.get(p.name);
  let status, admitted, blocked;
  if (p.kind === "ImageValidatingPolicy") {
    total++; liveOnly++;
    const lr = liveRow(p.name);
    const ok = Boolean(live?.compliantAdmitted && lr && !lr.admitted && lr.layer === "Kyverno");
    admitted = live ? (live.compliantAdmitted ? "✅" : "❌") : "—";
    blocked = lr ? (ok ? "✅" : "❌") : "—";
    if (ok) verified++;
    status = ok ? "✅ enforced (live AKS)" : "🔶 needs the live run";
  } else {
    total++;
    admitted = r?.good ? "✅" : "❌";
    blocked = r?.bad ? "✅" : "❌";
    const ok = r?.good && r?.bad;
    if (ok) verified++;
    status = ok ? "✅ enforced" : "❌ FAILED";
  }
  rows.push(`| \`${p.name}\` | ${p.category} | ${p.severity} | ${admitted} | ${blocked} | ${status} |`);
}

const date = new Date().toISOString().slice(0, 10);
const md = `# Control scorecard

_Generated by \`scripts/score.mjs\` from the admission policies and their kyverno
unit tests. Do not edit by hand._

**${verified} / ${total} admission controls enforced** — every compliant workload is
admitted and every violating workload is blocked. ${total - liveOnly} controls are proven offline by
\`kyverno test\`, with a passing and a failing fixture each; the image-signing control
needs a registry, so it is proven on a live AKS cluster: the signed pod admitted, an
unsigned canary image denied. See the [live evidence](live/README.md).

Last generated: ${date}

| Control | Category | Severity | Compliant admitted | Violating blocked | Status |
| --- | --- | --- | :---: | :---: | --- |
${rows.join("\n")}

## How this is measured

Each control ships two fixtures under \`tests/<control>/\`: a \`good.yaml\` that
satisfies it and a \`bad.yaml\` that breaks exactly one thing. \`kyverno test\`
replays both through the real admission engine offline. The control is counted
only when the compliant fixture is admitted **and** the violating one is denied —
a control that fails open is a red ❌ here, not a silent pass.
`;

const outPath = join(ROOT, "docs", "scorecard.md");
if (process.argv.includes("--check")) {
  const current = existsSync(outPath) ? readFileSync(outPath, "utf8") : "";
  // Compare everything except the "Last generated" line, which is expected to move.
  const strip = (s) => s.replace(/Last generated: .*/g, "");
  if (strip(current) !== strip(md)) {
    console.error("docs/scorecard.md is out of date — run: node scripts/score.mjs");
    process.exit(1);
  }
  console.log("scorecard is up to date");
} else {
  writeFileSync(outPath, md);
  console.log(`wrote docs/scorecard.md — ${verified}/${total} controls enforced`);
}

if (verified !== total) process.exit(1);
