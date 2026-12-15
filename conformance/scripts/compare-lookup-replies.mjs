// Compare two files written by vana-ps-lookup-observer.ts: one from a run with the lookup trace on, one with it off.
// Usage: node compare-lookup-replies.mjs TRACE_ON.json TRACE_OFF.json   Exit 0 when every reply matches, 1 otherwise.
import { readFileSync } from "node:fs";
const [onFile, offFile] = process.argv.slice(2);
const read = (f) => JSON.parse(readFileSync(f, "utf8"));
const on = read(onFile);
const off = read(offFile);
const problems = [];
if (on.trace !== "on") problems.push(`first file is not a trace-on run (trace=${on.trace})`);
if (off.trace !== "off") problems.push(`second file is not a trace-off run (trace=${off.trace})`);
if (on.replies.length !== off.replies.length || on.replies.length === 0) problems.push(`reply counts differ or are empty: ${on.replies.length} vs ${off.replies.length}`);
for (const [i, a] of on.replies.entries()) {
  const b = off.replies[i];
  if (!b || JSON.stringify(a) !== JSON.stringify(b)) problems.push(`differs: ${a.label}\n  on : ${JSON.stringify(a)}\n  off: ${JSON.stringify(b)}`);
}
for (const r of on.replies) console.log(`${r.label.padEnd(44)} ${r.status} ${r.code ?? "-"}`);
if (problems.length) { console.log(`\nNOT THE SAME:\n${problems.join("\n")}`); process.exit(1); }
console.log(`\nSAME: ${on.replies.length} replies equal with the trace on and off.`);
