#!/usr/bin/env node
// Live network segmentation check.
//
// Opens real TCP connections from inside running pods - using the Python
// interpreter of the distroless web image, so no shell is needed - and compares
// what gets through with what the NetworkPolicies intend. Run it once before the
// policies are applied and once after:
//
//   node scripts/netcheck.mjs --stage before
//   node scripts/netcheck.mjs --stage after
//
// Needs the shop app and the probe in tests/live/outsider-probe.yaml.
// Results go to docs/live/network-<stage>.json.

import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KUBECTL = process.env.KUBECTL || "kubectl";
const OUT = join(ROOT, "docs", "live");
const stageIdx = process.argv.indexOf("--stage");
const stage = stageIdx >= 0 ? process.argv[stageIdx + 1] : "after";
mkdirSync(OUT, { recursive: true });

const PROBE = [
  "import socket, sys",
  "h, p = sys.argv[1], int(sys.argv[2])",
  "s = socket.socket(); s.settimeout(3)",
  "try:",
  "    s.connect((h, p)); print('OPEN')",
  "except Exception as e:",
  "    print('BLOCKED', type(e).__name__)",
].join("\n");

function kubectl(argv) {
  const r = spawnSync(KUBECTL, argv, { encoding: "utf8" });
  return (r.stdout || "").trim() || (r.stderr || "").trim();
}
const podOf = (ns, app) =>
  kubectl(["get", "pod", "-n", ns, "-l", `app=${app}`,
    "--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}"]);

const web = podOf("shop", "web");
const outsider = podOf("outsider", "outsider-probe");
if (!web || !outsider) {
  console.error(`missing pods (web=${web || "none"}, outsider=${outsider || "none"})`);
  process.exit(2);
}

// [from namespace, from pod, target host, port, expected once policies apply, why]
const checks = [
  ["shop", web, "db", 5432, "OPEN", "web -> database: the one allowed path"],
  ["shop", web, "example.com", 443, "BLOCKED", "web -> internet: exfiltration path"],
  ["shop", web, "kubernetes.default.svc", 443, "BLOCKED", "web -> Kubernetes API"],
  ["shop", web, "outsider-probe.outsider.svc.cluster.local", 8080, "BLOCKED", "web -> another namespace (lateral move)"],
  ["outsider", outsider, "db.shop.svc.cluster.local", 5432, "BLOCKED", "other namespace -> database"],
  ["outsider", outsider, "web.shop.svc.cluster.local", 8080, "BLOCKED", "other namespace -> web, bypassing ingress"],
  ["outsider", outsider, "example.com", 443, "OPEN", "control: the probe itself can reach out"],
];

const results = [];
for (const [ns, pod, host, port, expected, why] of checks) {
  const got = kubectl(["exec", "-n", ns, pod, "--", "python3", "-c", PROBE, host, String(port)]);
  const state = got.startsWith("OPEN") ? "OPEN" : "BLOCKED";
  results.push({ from: ns, to: `${host}:${port}`, why, expected, got: state, detail: got });
  console.log(`${state.padEnd(8)} ${ns.padEnd(9)} -> ${(host + ":" + port).padEnd(46)} ${why}`);
}

const matches = results.filter((r) => r.got === r.expected).length;
writeFileSync(join(OUT, `network-${stage}.json`), JSON.stringify(
  { stage, when: new Date().toISOString(), matches, total: results.length, results }, null, 2) + "\n");
console.log(`\n${stage}: ${matches}/${results.length} paths behave as the policies intend`);
