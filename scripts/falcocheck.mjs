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
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KUBECTL = process.env.KUBECTL || "kubectl";
const OUT = join(ROOT, "docs", "live");
mkdirSync(OUT, { recursive: true });
const RULE = "Shell spawned in shop container";

function kubectl(argv) {
  const r = spawnSync(KUBECTL, argv, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { out: (r.stdout || "").trim(), err: (r.stderr || "").trim(), code: r.status };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const db = kubectl(["get", "pod", "-n", "shop", "-l", "app=db", "-o", "jsonpath={.items[0].metadata.name}"]).out;
if (!db) { console.error("no db pod in namespace shop"); process.exit(2); }

const steps = [
  { step: "spawn a shell", cmd: "id", expect: "detected" },
  { step: "write under /etc", cmd: "echo pwned > /etc/pwned", expect: "prevented" },
  { step: "read the service-account token", cmd: "cat /var/run/secrets/kubernetes.io/serviceaccount/token", expect: "prevented" },
];

const started = new Date();
for (const s of steps) {
  const r = kubectl(["exec", "-n", "shop", db, "--", "sh", "-c", s.cmd]);
  s.exitCode = r.code;
  s.output = (r.out || r.err).split("\n").slice(-1)[0];
  s.prevented = r.code !== 0;
  console.log(`${s.prevented ? "PREVENTED" : "ran      "}  ${s.step.padEnd(32)} ${s.output}`);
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
  when: started.toISOString(), pod: db, steps, alerts,
  detectionLatencyMs: lat.length ? { min: lat[0], max: lat[lat.length - 1], median: lat[Math.floor(lat.length / 2)] } : null,
};
writeFileSync(join(OUT, "falco.json"), JSON.stringify(result, null, 2) + "\n");

console.log(`\nFalco "${RULE}": ${alerts.length} alert(s) for ${db}`);
for (const a of alerts) console.log(`  ${a.priority}  ${a.cmdline}  (alert ${a.latencyMs} ms after the syscall)`);
