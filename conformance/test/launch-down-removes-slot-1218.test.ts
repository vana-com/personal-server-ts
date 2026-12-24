// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const LAUNCH = fileURLToPath(new URL("../v3/launch", import.meta.url));
const SUITE_ENV = fileURLToPath(new URL("../suite.env", import.meta.url));
const COMMIT = /^ACCOUNT_COMMIT=(\S+)$/mu;

test("a `down` removes the instance's Account slot from the default checkout, as `up` named it", () => {
  const home = mkdtempSync(path.join(tmpdir(), "launch-down-"));
  try {
    const commit = COMMIT.exec(readFileSync(SUITE_ENV, "utf8"))?.[1]?.replace(/^["']|["']$/gu, "");
    assert.ok(commit, "suite.env names ACCOUNT_COMMIT");
    const slot = path.join(home, ".cache", "pdpp-conformance", `unity-surfaces-${commit}`, "apps", "account-slot-p41234");
    mkdirSync(slot, { recursive: true });
    writeFileSync(path.join(slot, "package.json"), "{}");
    const state = path.join(home, "state");
    mkdirSync(state, { recursive: true });
    const env = { PATH: process.env.PATH ?? "", HOME: home, PDPP_STATE_DIR: state, PDPP_LISTEN_APP: "41234", PDPP_LISTEN_ACCOUNT_DB: "41235" };
    spawnSync("bash", [LAUNCH, "down"], { env, encoding: "utf8", timeout: 60_000 });
    assert.equal(existsSync(slot), false, "the slot directory is gone after down");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
