#!/usr/bin/env node
// Live admission measurement against a real cluster.
//
// Sends every fixture from tests/ (one compliant pod, twelve violating pods) plus
// a signed / unsigned image pair through the API server's real admission chain
// with `kubectl apply --dry-run=server`: built-in Pod Security Admission and the
// Kyverno webhooks both run, nothing is persisted. Each request is recorded as
// admitted or denied, with the layer that denied it.
//
//   node scripts/admission-matrix.mjs --stage 1-default --label "No protection"
//   node scripts/admission-matrix.mjs --stage 3-both --latency 30
//
// Results go to docs/live/admission-<stage>.json (and latency-<stage>.json).
// kubectl is taken from $KUBECTL, else "kubectl" on PATH.

import { spawnSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KUBECTL = process.env.KUBECTL || "kubectl";
const OUT = join(ROOT, "docs", "live");
const UNSIGNED = "ghcr.io/yanisramy/k8s-security-hardening/web:unsigned-canary";

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : dflt;
};
const stage = opt("stage");
const label = opt("label", stage);
const latencyRuns = Number(opt("latency", 0));
if (!stage) {
  console.error("usage: admission-matrix.mjs --stage <id> [--label <text>] [--latency <n>]");
  process.exit(2);
}
mkdirSync(OUT, { recursive: true });

function apply(manifest, extra = []) {
  const t0 = performance.now();
  const r = spawnSync(KUBECTL, ["apply", "--dry-run=server", "-f", "-", "-o", "name", ...extra], {
    input: manifest, encoding: "utf8", maxBuffer: 16 * 1024 * 1024,
  });
  return { code: r.status, out: r.stdout || "", err: r.stderr || "", ms: performance.now() - t0 };
}

function classify(err) {
  if (/violates PodSecurity/.test(err)) {
    const m = err.match(/violates PodSecurity "[^"]+":\s*(.+)/);
    return { layer: "Pod Security Admission", reason: (m ? m[1] : err).trim() };
  }
  if (/admission webhook .*kyverno/i.test(err) || /kyverno/i.test(err)) {
    const m = err.match(/denied the request:\s*(.+)/s);
    return { layer: "Kyverno", reason: (m ? m[1] : err).replace(/\s+/g, " ").trim() };
  }
  return { layer: "error", reason: err.replace(/\s+/g, " ").trim() };
}

// --- the fixture set -------------------------------------------------------
const cases = [];
const good = readFileSync(join(ROOT, "tests", "disallow-privileged", "good.yaml"), "utf8");
cases.push({ control: "compliant pod", fixture: "good", manifest: good });
for (const control of readdirSync(join(ROOT, "tests")).sort()) {
  const p = join(ROOT, "tests", control, "bad.yaml");
  try { cases.push({ control, fixture: "bad", manifest: readFileSync(p, "utf8") }); } catch {}
}
// Image provenance: the same compliant pod, but running the unsigned canary.
cases.push({
  control: "require-signed-images",
  fixture: "bad",
  manifest: good.replace(/image: \S+/, `image: ${UNSIGNED}`),
});

// --- run -------------------------------------------------------------------
const results = [];
for (const c of cases) {
  const r = apply(c.manifest);
  const admitted = r.code === 0;
  const row = { control: c.control, fixture: c.fixture, admitted, ms: Math.round(r.ms) };
  if (!admitted) Object.assign(row, classify(r.err));
  results.push(row);
  const verdict = admitted ? "admitted" : `DENIED by ${row.layer}`;
  console.log(`${c.fixture === "good" ? "+" : "-"} ${c.control.padEnd(28)} ${verdict}`);
}

const bad = results.filter((r) => r.fixture === "bad");
const blocked = bad.filter((r) => !r.admitted && r.layer !== "error").length;
const summary = {
  stage, label,
  when: new Date().toISOString(),
  violating: bad.length,
  blocked,
  compliantAdmitted: results.find((r) => r.fixture === "good")?.admitted ?? false,
  errors: results.filter((r) => r.layer === "error").length,
  results,
};
writeFileSync(join(OUT, `admission-${stage}.json`), JSON.stringify(summary, null, 2) + "\n");
console.log(`\n${label}: ${blocked}/${bad.length} violating pods blocked, compliant pod ${summary.compliantAdmitted ? "admitted" : "DENIED"}`);

// --- optional admission latency ------------------------------------------------
if (latencyRuns > 0) {
  const samples = [];
  for (let i = 0; i < latencyRuns; i++) {
    const r = apply(good, ["-v=6"]);
    // kubectl >= 1.30 logs: "Response" verb="POST" ... milliseconds=37
    const m = r.err.match(/verb="POST"[^\n]*?milliseconds=(\d+)/) ||
              r.err.match(/POST https?:\S+ \d+ [A-Za-z ]+ in (\d+) milliseconds/);
    if (m) samples.push(Number(m[1]));
  }
  const s = [...samples].sort((a, b) => a - b);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  const lat = { stage, label, runs: latencyRuns, samples, p50: q(0.5), p95: q(0.95), max: s[s.length - 1], first: samples[0] };
  writeFileSync(join(OUT, `latency-${stage}.json`), JSON.stringify(lat, null, 2) + "\n");
  console.log(`admission latency (server round trip, ${s.length} runs): p50 ${lat.p50} ms, p95 ${lat.p95} ms, first ${lat.first} ms`);
}
