#!/usr/bin/env node
// Live runtime check: what happens when someone gets a shell in a running pod.
//
// Plays three post-exploitation steps inside the database pod (the one tier whose
// image ships a shell) and records, for each, whether it was PREVENTED by the pod's
// hardening or DETECTED by Falco - and how fast Falco raised the alert:
//   1. spawn a shell                      -> expect a Falco alert
//   2. write a file under /etc            -> expect "Read-only file system"
//   3. read the service-account token     -> expect "No such file" (not mounted)
//
//   node scripts/falcocheck.mjs            -> docs/live/falco.json
//
// Falco must run with json_output=true. Latency is measured on the node's clock:
// from the syscall's own timestamp to the moment the alert hit the Falco log.

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KUBECTL = process.env.KUBECTL || "kubectl";
const OUT = join(ROOT, "docs", "live");
mkdirSync(OUT, { recursive: true });
const RULE = "Shell spawned in shop container";

// Prints a result: a check mark wherever the defence held (prevented or
// detected), a cross wherever it did not.
function report(res) {
  for (const s of res.steps) {
    if (s.step === "spawn a shell") console.log(`\u2022 ran        ${s.step.padEnd(32)} ${s.output}`);
    else console.log(`${s.prevented ? "\u2713 PREVENTED" : "\u00d7 ran      "}  ${s.step.padEnd(32)} ${s.output}`);
  }
  const shells = res.steps.length;
  const ok = res.alerts.length >= shells;
  const lat = res.detectionLatencyMs;
  console.log(`\n${ok ? "\u2713 DETECTED " : "\u00d7 MISSED   "}  ${res.alerts.length}/${shells} shells raised the Falco alert "${RULE}"` +
    (lat ? ` - median ${lat.median} ms after the syscall` : ""));
  for (const a of res.alerts) console.log(`    ${a.priority}  ${a.cmdline}  (${a.latencyMs} ms)`);
}

// --print <file>: re-print a stored measurement instead of measuring again.
const pi = process.argv.indexOf("--print");
if (pi >= 0) { report(JSON.parse(readFileSync(process.argv[pi + 1], "utf8"))); process.exit(0); }

function kubectl(argv) {
  const r = spawnSync(KUBECTL, argv, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { out: (r.stdout || "").trim(), err: (r.stderr || "").trim(), code: r.status };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const db = kubectl(["get", "pod", "-n", "shop", "-l", "app=db", "-o", "jsonpath={.items[0].metadata.name}"]).out;
if (!db) { console.error("no db pod in namespace shop"); process.exit(2); }

// Each command carries a per-run marker, so only this run's alerts are counted
// - no dependence on the laptop and node clocks agreeing.
const RUN = `falcocheck-${Date.now().toString(36)}`;
const steps = [
  { step: "spawn a shell", cmd: `id # ${RUN}`, expect: "detected" },
  { step: "write under /etc", cmd: `echo pwned > /etc/pwned # ${RUN}`, expect: "prevented" },
  { step: "read the service-account token", cmd: `cat /var/run/secrets/kubernetes.io/serviceaccount/token # ${RUN}`, expect: "prevented" },
];

const started = new Date();
for (const s of steps) {
  const r = kubectl(["exec", "-n", "shop", db, "--", "sh", "-c", s.cmd]);
  s.exitCode = r.code;
  // Keep the shell's own message, not kubectl's "command terminated" trailer.
  const lines = `${r.out}\n${r.err}`.split("\n").map((l) => l.trim())
    .filter((l) => l && !l.startsWith("command terminated"));
  s.output = lines[0] || `exit code ${r.code}`;
  s.prevented = r.code !== 0;
}

// Give Falco a moment, then collect its alerts for this pod.
await sleep(8000);
const since = Math.ceil((Date.now() - started.getTime()) / 1000) + 30;
const logs = kubectl(["logs", "-n", "falco", "-l", "app.kubernetes.io/name=falco", "-c", "falco",
  "--timestamps", `--since=${since}s`, "--tail=-1", "--max-log-requests=10"]).out;

const alerts = [];
for (const line of logs.split("\n")) {
  const sp = line.indexOf(" ");
  if (sp < 0) continue;
  const logTs = line.slice(0, sp);
  let ev;
  try { ev = JSON.parse(line.slice(sp + 1)); } catch { continue; }
  if (ev.rule !== RULE || ev.output_fields?.["k8s.pod.name"] !== db) continue;
  if (!String(ev.output_fields?.["proc.cmdline"] || "").includes(RUN)) continue;
  const latency = Date.parse(logTs) - Date.parse(ev.time);
  alerts.push({
    rule: ev.rule, priority: ev.priority, eventTime: ev.time, loggedAt: logTs,
    latencyMs: Number.isFinite(latency) ? latency : null,
    cmdline: ev.output_fields?.["proc.cmdline"], user: ev.output_fields?.["user.name"],
  });
}

const detected = alerts.length > 0;
steps[0].detected = detected;
const lat = alerts.map((a) => a.latencyMs).filter((x) => x !== null).sort((a, b) => a - b);
const result = {
  when: started.toISOString(), run: RUN, pod: db, steps, alerts,
  detectionLatencyMs: lat.length ? { min: lat[0], max: lat[lat.length - 1], median: lat[Math.floor(lat.length / 2)] } : null,
};
writeFileSync(join(OUT, "falco.json"), JSON.stringify(result, null, 2) + "\n");
report(result);
