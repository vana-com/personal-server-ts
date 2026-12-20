// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's `fault wall-clock-offset`: it records the offset the server's next start reads (libfaketime, the server's own
// process only). Without the library the fault is not offered (exit 3), and a value that is not whole seconds is refused.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const launch = new URL("../v3/launch", import.meta.url).pathname;
const fault = (state: string, library: string, ...args: string[]) =>
  spawnSync("bash", [launch, "fault", "wall-clock-offset", ...args], { env: { PATH: process.env.PATH, PDPP_STATE_DIR: state, FAKETIME_LIBRARY: library }, encoding: "utf8" });

test("the offset is written for the next start, and each call replaces the last", () => {
  const state = mkdtempSync(join(tmpdir(), "wall-clock-"));
  const library = join(state, "libfaketime.so.1");
  writeFileSync(library, "");
  assert.equal(fault(state, library, "--arg", "-3600").status, 0);
  assert.equal(readFileSync(join(state, "wall-clock-offset"), "utf8"), "-3600\n");
  assert.equal(fault(state, library, "--arg", "-5400").status, 0);
  assert.equal(readFileSync(join(state, "wall-clock-offset"), "utf8"), "-5400\n");
});

test("without libfaketime the fault is not offered, and a value that is not whole seconds is refused", () => {
  const state = mkdtempSync(join(tmpdir(), "wall-clock-"));
  assert.equal(fault(state, join(state, "absent.so"), "--arg", "-60").status, 3);
  const library = join(state, "libfaketime.so.1");
  writeFileSync(library, "");
  assert.equal(fault(state, library, "--arg", "1h").status, 1);
  assert.equal(fault(state, library).status !== 0, true);
});

test("the server's own start reads the offset: the launcher exports it and vana-target.sh shifts only the server's process", () => {
  const launcher = readFileSync(launch, "utf8");
  const target = readFileSync(new URL("../scripts/vana-target.sh", import.meta.url), "utf8");
  assert.match(launcher, /PDPP_VANA_WALL_CLOCK_OFFSET/u);
  // The offset is exported in the server's start, before its spawn; the connect tracer may wrap the same spawn.
  const offset = target.search(/if \[ -n "\$\{PDPP_VANA_WALL_CLOCK_OFFSET:-\}" \]; then\n\s+export LD_PRELOAD="[^"]+" FAKETIME="[^"]+"\n\s+fi\n/u);
  assert.ok(offset >= 0);
  const spawn = target.indexOf("spawn_detached", offset);
  assert.ok(spawn > offset && !target.slice(offset, spawn).includes("\n}\n"));
});
