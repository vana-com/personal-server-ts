// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { bootValuesFromRunContext } from "../src/vana-run-context.ts";

function setUp(port: unknown, boot: Record<string, unknown>) {
  const dir = mkdtempSync(join(tmpdir(), "vana-run-context-"));
  const context = join(dir, "context-1.json");
  writeFileSync(context, JSON.stringify({ values: { PDPP_PORT_HTTP: port } }));
  writeFileSync(join(dir, `${String(port)}.json`), JSON.stringify(boot));
  return { PDPP_RUN_CONTEXT: context, PDPP_VANA_RUN_BRIDGE: dir };
}

test("the boot values of the instance the run context names, without overriding the environment", () => {
  const env = setUp("41234", { PDPP_VANA_BASE_URL: "http://127.0.0.1:41234", PDPP_VANA_PAGE_DIR: "/boot", OTHER: "x", PDPP_VANA_N: 1 });
  const values = bootValuesFromRunContext({ ...env, PDPP_VANA_PAGE_DIR: "/runner" });
  assert.deepEqual(values, { PDPP_VANA_BASE_URL: "http://127.0.0.1:41234" });
});

test("a run context without an HTTP port, or a missing bridge, is an error", () => {
  assert.throws(() => bootValuesFromRunContext(setUp("../x", {})), /no HTTP listener port/);
  assert.throws(() => bootValuesFromRunContext({ PDPP_RUN_CONTEXT: "/nonexistent" }), /PDPP_VANA_RUN_BRIDGE/);
});
