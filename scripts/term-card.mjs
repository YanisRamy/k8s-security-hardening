#!/usr/bin/env node
// Turns a captured terminal session (plain text, committed under
// docs/live/captures/) into a terminal-style SVG for the README. The image is
// generated from the real output - nothing is retyped - so every screenshot can
// be traced back to its capture file.
//
//   node scripts/term-card.mjs docs/live/captures/kyverno-deny.txt "Kyverno denies a privileged pod" docs/screenshots/02-kyverno-deny.svg

import { readFileSync, writeFileSync } from "node:fs";

const [src, title, dst] = process.argv.slice(2);
if (!src || !title || !dst) {
  console.error("usage: term-card.mjs <capture.txt> <title> <out.svg>");
  process.exit(2);
}

const WRAP = 136;
const lines = [];
for (const raw of readFileSync(src, "utf8").replace(/\r/g, "").replace(/\n+$/, "").split("\n")) {
  let l = raw.replace(/\t/g, "  ");
  if (l.length === 0) { lines.push(""); continue; }
  while (l.length > WRAP) { lines.push(l.slice(0, WRAP)); l = "    " + l.slice(WRAP); }
  lines.push(l);
}

const esc = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
// An error keeps its colour across the lines it wraps onto, until a blank line
// or the next command.
let inError = false;
function color(line) {
  if (line.startsWith("$ ")) { inError = false; return "#79c0ff"; }
  if (line.trim() === "") { inError = false; return "#c9d1d9"; }
  if (line.startsWith("\u2713")) return "#7ee787";
  if (line.startsWith("\u00d7")) return "#ff7b72";
  if (/^Error from server/.test(line)) inError = true;
  if (inError) return "#ff7b72";
  if (/DENIED|denied|BLOCKED|forbidden|Forbidden|violates|failed|Read-only|No such file/.test(line)) return "#ff7b72";
  if (/admitted|OPEN|created|ready|passed|enforced|VERIFIED/.test(line)) return "#7ee787";
  if (/Warning|WARNING|Notice|Critical|Error/.test(line)) return "#e3b341";
  return "#c9d1d9";
}

const lh = 19, padX = 20, top = 52;
const width = Math.max(720, Math.min(1180, 40 + Math.max(...lines.map((l) => l.length)) * 7.85));
const height = top + lines.length * lh + 22;
let s = `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.round(width)}" height="${height}" viewBox="0 0 ${Math.round(width)} ${height}">`;
s += `<rect width="100%" height="100%" rx="12" fill="#0d1117" stroke="#30363d"/>`;
s += `<rect width="100%" height="34" rx="12" fill="#161b22"/><rect y="22" width="100%" height="12" fill="#161b22"/>`;
["#ff5f57", "#febc2e", "#28c840"].forEach((c, i) => { s += `<circle cx="${20 + i * 20}" cy="17" r="6" fill="${c}"/>`; });
s += `<text x="${Math.round(width) / 2}" y="22" fill="#8b949e" font-family="Segoe UI, Helvetica, Arial, sans-serif" font-size="13" text-anchor="middle">${esc(title)}</text>`;
lines.forEach((l, i) => {
  s += `<text x="${padX}" y="${top + i * lh}" fill="${color(l)}" font-family="Cascadia Mono, Consolas, Menlo, monospace" font-size="13" xml:space="preserve">${esc(l)}</text>`;
});
writeFileSync(dst, s + "</svg>\n");
console.log(`wrote ${dst} (${lines.length} lines)`);
