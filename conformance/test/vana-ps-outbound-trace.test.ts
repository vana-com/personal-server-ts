// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The outbound-connection trace the launcher takes from outside the server process (strace -f -e trace=connect).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { parseConnects } from "../src/vana-ps-clock-process.ts";

test("parseConnects keeps internet connects and drops local-socket ones", () => {
  const text = [
    '1234  connect(21, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("10.1.2.3")}, 16) = -1 EINPROGRESS (Operation now in progress)',
    '1234  connect(22, {sa_family=AF_UNIX, sun_path="/run/x.sock"}, 110) = 0',
    '1234  connect(23, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), sin6_addr=inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0',
  ].join("\n");
  assert.deepEqual(parseConnects(text), [
    { family: "inet", port: 8443, address: "10.1.2.3" },
    { family: "inet6", port: 53, address: "::1" },
  ]);
});

test("strace taken from outside the process sees a connect the process makes, and none when it makes none", { skip: spawnSync("strace", ["-V"]).error ? "strace is not installed" : false }, () => {
  const dir = mkdtempSync(join(tmpdir(), "outbound-trace-"));
  try {
    const run = (code: string, file: string) => {
      const result = spawnSync("strace", ["-f", "-qq", "--kill-on-exit", "-e", "trace=connect", "-o", file, process.execPath, "-e", code], { encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      return parseConnects(readFileSync(file, "utf8"));
    };
    const quiet = run("1+1", join(dir, "quiet"));
    assert.deepEqual(quiet.filter(({ port }) => port !== 53), []);
    const loud = run("const s=require('net').connect(9,'127.0.0.1');s.on('error',()=>{});s.on('close',()=>process.exit(0))", join(dir, "loud"));
    assert.ok(loud.some(({ address, port }) => address === "127.0.0.1" && port === 9), JSON.stringify(loud));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
