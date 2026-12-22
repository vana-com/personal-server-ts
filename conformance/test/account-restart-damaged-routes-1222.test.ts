// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The suite ends every process of a run with SIGKILL and starts the product again. Account's dev server can come back
// from that with a damaged list of its kept routes: it is up, and answers 404 on its consent route for ever. The start
// must see that at once (it used to wait 90 s), empty the kept routes although the old server still writes into them as
// it exits (the delete used to report an error, which ended the start), and serve from a clean start.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const script = readFileSync(new URL("../scripts/vana-account.sh", import.meta.url), "utf8");
/** The named functions of the script, as written. */
const functions = (...names: string[]) =>
  names.map((name) => {
    const found = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}$`, "mu").exec(script);
    assert.ok(found, name);
    return found[0];
  });

const STAND_IN = `
const fs = require("node:fs"), path = process.env.SLOT + "/.next/dev";
const damaged = fs.existsSync(path + "/damaged");
fs.mkdirSync(path, { recursive: true });
require("node:http").createServer((_, reply) => { reply.statusCode = damaged ? 404 : 401; reply.end(); }).listen(Number(process.env.PORT), "127.0.0.1");
process.on("SIGTERM", () => {
  const end = Date.now() + 1500;
  let i = 0;
  setInterval(() => {
    if (Date.now() > end) process.exit(0);
    try { fs.mkdirSync(path, { recursive: true }); fs.writeFileSync(path + "/_events_" + (i++ % 50), "x"); fs.unlinkSync(path + "/_events_" + ((i + 25) % 50)); } catch {}
  }, 1);
});
`;

test("a start on damaged kept routes notices the 404s, empties the routes and serves from a clean start", () => {
  const root = mkdtempSync(join(tmpdir(), "account-damaged-"));
  const slot = join(root, "slot");
  mkdirSync(join(slot, ".next", "dev"), { recursive: true });
  writeFileSync(join(slot, ".next", "dev", "damaged"), "");
  for (let i = 0; i < 2000; i++) writeFileSync(join(slot, ".next", "dev", `chunk-${i}.js`), "x");
  writeFileSync(join(root, "server.cjs"), STAND_IN);
  const from = script.indexOf('  if ! account_serves "$serve_limit"; then');
  const restart = script.slice(from, script.indexOf("\n  fi\n", from) + 6);
  assert.match(restart, /drop_kept_routes/u);
  writeFileSync(
    join(root, "run.sh"),
    [
      "set -euo pipefail",
      `STATE_DIR=${root} SLOT=${slot} app_dir=${slot} node_dir= serve_limit=90`,
      `ACCOUNT_PORT="$(node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{process.stdout.write(String(s.address().port));s.close()})')"`,
      `log() { echo "$*" >&2; }; die() { log "$*"; exit 1; }`,
      `start_account() { log starting; SLOT=$SLOT PORT=$ACCOUNT_PORT setsid node ${root}/server.cjs </dev/null >/dev/null 2>&1 & echo $! >"$STATE_DIR/next.pid"; }`,
      ...functions("stage", "account_serves", "stop_group", "drop_kept_routes"),
      "main() {",
      'start_account "$app_dir" "$node_dir"',
      restart,
      "}",
      "main",
      'stop_group "$(cat "$STATE_DIR/next.pid")"',
      "echo served",
    ].join("\n"),
  );
  chmodSync(join(root, "run.sh"), 0o755);
  const began = Date.now();
  const done = spawnSync("bash", [join(root, "run.sh")], { encoding: "utf8", timeout: 80_000 });
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /served/u);
  assert.equal(done.stderr.match(/^starting$/gmu)?.length, 2, done.stderr);
  assert.equal(existsSync(join(slot, ".next", "dev", "damaged")), false);
  assert.ok(Date.now() - began < 30_000, `took ${Date.now() - began} ms`);
});
