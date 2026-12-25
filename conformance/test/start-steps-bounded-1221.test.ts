// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A first start of the product once stood still until the suite's whole start limit was gone, and nothing said where. No
// step of a start may wait without a limit of its own: a step that stands still is made once more, and the step that ran
// is named in fixed words.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const account = readFileSync(new URL("../scripts/vana-account.sh", import.meta.url), "utf8");
const target = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");
const functions = (script: string, ...names: string[]) =>
  names.map((name) => {
    const found = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "mu").exec(script);
    assert.ok(found, name);
    return found[0];
  });
const between = (script: string, from: string, to: string) => {
  const start = script.indexOf(from);
  const end = script.indexOf(to, start);
  assert.ok(start >= 0 && end > start, from);
  return script.slice(start, end + to.length);
};
const run = (root: string, lines: string[]) => {
  writeFileSync(join(root, "run.sh"), ["set -euo pipefail", `log() { echo "$*" >&2; }; die() { log "$*"; exit 1; }`, ...lines].join("\n"));
  return spawnSync("bash", [join(root, "run.sh")], {
    encoding: "utf8",
    timeout: 60_000,
    env: { ...process.env, VANA_CONFORMANCE_STAGE_FILE: join(root, "stages") },
  });
};

test("an Account that accepts the first request and never answers is stopped and started once more", () => {
  const root = mkdtempSync(join(tmpdir(), "account-stuck-"));
  const slot = join(root, "slot");
  mkdirSync(join(slot, ".next"), { recursive: true });
  writeFileSync(
    join(root, "server.cjs"),
    `const fs = require("node:fs"), seen = ${JSON.stringify(join(root, "seen"))}, first = !fs.existsSync(seen);
fs.writeFileSync(seen, "");
require("node:http").createServer((_, reply) => { if (first) return; reply.statusCode = 401; reply.end(); }).listen(Number(process.env.PORT), "127.0.0.1");`,
  );
  const done = run(root, [
    `STATE_DIR=${root} SLOT=${slot} app_dir=${slot} node_dir= serve_limit=3`,
    `ACCOUNT_PORT="$(node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{process.stdout.write(String(s.address().port));s.close()})')"`,
    `start_account() { log starting; PORT=$ACCOUNT_PORT setsid node ${root}/server.cjs </dev/null >/dev/null 2>&1 & echo $! >"$STATE_DIR/next.pid"; }`,
    ...functions(account, "stage", "account_serves", "stop_group", "drop_kept_routes"),
    "main() {",
    'start_account "$app_dir" "$node_dir"',
    between(account, '  stage "Account first page"\n', "\n  fi\n"),
    "}",
    "main",
    'stop_group "$(cat "$STATE_DIR/next.pid")"',
    "echo served",
  ]);
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /served/u);
  assert.equal(done.stderr.match(/^starting$/gmu)?.length, 2, done.stderr);
  assert.deepEqual(
    readFileSync(join(root, "stages"), "utf8").trim().split("\n").map((line) => line.replace(/^\S+ /u, "")),
    ["Account first page", "Account first page, second start"],
  );
});

for (const [name, stalls, code] of [
  ["a dependency install that stands still is made once more", 1, 0],
  ["a dependency install that stands still twice ends the start", 2, 1],
] as const) {
  test(name, () => {
    const root = mkdtempSync(join(tmpdir(), "install-stuck-"));
    mkdirSync(join(root, "bin"));
    writeFileSync(
      join(root, "bin", "npm"),
      `#!/usr/bin/env bash\necho x >>${root}/calls\n[ "$(wc -l <${root}/calls)" -gt ${stalls} ] || exec sleep 30\n`,
    );
    chmodSync(join(root, "bin", "npm"), 0o755);
    const install = between(target, '  stage "server dependencies"\n', "  # npm 12's install-script policy").replace("timeout 240", "timeout 1");
    const done = run(root, [`RUN_DIR=${root} PATH="${root}/bin:$PATH"`, ...functions(target, "stage"), "main() {", install, "}", "main", "echo installed"]);
    assert.equal(done.status, code, done.stderr);
    assert.equal(/installed/u.test(done.stdout), code === 0);
    assert.equal(readFileSync(join(root, "calls"), "utf8").trim().split("\n").length, 2);
  });
}

test("every network request and download of a start has a limit", () => {
  for (const script of [account, target]) {
    const lines = script.split("\n").filter((line) => !/^\s*#/u.test(line));
    for (const line of lines) {
      if (/\bcurl -/u.test(line) && !/command -v/u.test(line)) assert.ok(/--max-time/u.test(line) || /\\$/u.test(line), line);
      if (/\bnpm (?:ci|rebuild|run build)\b.*(?:\)|--)/u.test(line) && /RUN_DIR/u.test(line)) assert.match(line, /timeout \d+ npm/u);
      if (/\bdocker (?:run|pull)\b/u.test(line)) assert.match(line, /timeout \d+ docker/u);
    }
  }
});
