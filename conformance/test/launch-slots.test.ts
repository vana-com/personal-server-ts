// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The launcher's per-slot numbers are measure-par.sh's: the test reads measure-par.sh's own port_of function and export
// lines and diffs them with what `launch env` prints for slots 0-3. Nothing is started.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const conformance = join(import.meta.dirname, "..");
const launch = join(conformance, "launch");
const measurePar = readFileSync(join(conformance, "measure-par.sh"), "utf8");
const PORT_OF = /^port_of\(\) \{[\s\S]*?^\}$/mu;
const STATE_DIR_LINE = /export PDPP_VANA_ACCOUNT_STATE_DIR=(?<value>\S+)/u;
const SLOT_LINE = /export PDPP_VANA_ACCOUNT_DB_PORT=\$db_port PDPP_VANA_ACCOUNT_SLOT=\$i/u;

/** The environment without any PDPP_VANA_* name, so only the launcher's own numbers show. */
function cleanEnv(home: string, slot?: number): NodeJS.ProcessEnv {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("PDPP_VANA_")));
  return { ...env, HOME: home, ...(slot === undefined ? {} : { PDPP_CONFORMANCE_SLOT: String(slot) }) };
}

/** What measure-par.sh gave slot i: its port_of output and the two names it exported beside the ports. */
function measureParSlot(i: number, home: string): Record<string, string> {
  const portOf = PORT_OF.exec(measurePar)?.[0];
  assert.ok(portOf, "measure-par.sh defines port_of");
  assert.match(measurePar, SLOT_LINE, "measure-par.sh exports PDPP_VANA_ACCOUNT_SLOT=$i");
  const stateDir = STATE_DIR_LINE.exec(measurePar)?.groups?.value;
  assert.equal(stateDir, "$HOME/.cache/pdpp-vana-account-slot-$i");
  const [ps, account, gateway, db] = execFileSync("bash", ["-c", `${portOf}\nport_of ${i}`], { encoding: "utf8" })
    .trim()
    .split(" ");
  return {
    PDPP_VANA_PORT: String(ps),
    PDPP_VANA_ACCOUNT_PORT: String(account),
    PDPP_VANA_ACCOUNT_GATEWAY_PORT: String(gateway),
    PDPP_VANA_ACCOUNT_DB_PORT: String(db),
    PDPP_VANA_ACCOUNT_SLOT: String(i),
    PDPP_VANA_ACCOUNT_STATE_DIR: `${home}/.cache/pdpp-vana-account-slot-${i}`,
  };
}

test("launch env prints measure-par.sh's numbers for slots 0-3", () => {
  const state = mkdtempSync(join(tmpdir(), "launch-state-"));
  try {
    for (const i of [0, 1, 2, 3]) {
      const home = `/home/slot-test-${i}`;
      const printed = JSON.parse(
        execFileSync(launch, ["env", "--state", state], { encoding: "utf8", env: cleanEnv(home, i) })
      ) as { env: Record<string, string> };
      assert.deepEqual(printed.env, measureParSlot(i, home), `slot ${i}`);
    }
  } finally {
    rmSync(state, { recursive: true, force: true });
  }
});

test("without a slot the launchers' own defaults stand, and verbs the product lacks are refused", () => {
  const state = mkdtempSync(join(tmpdir(), "launch-state-"));
  try {
    const printed = JSON.parse(
      execFileSync(launch, ["env", "--state", state], { encoding: "utf8", env: cleanEnv("/home/none") })
    ) as { env: Record<string, string> };
    assert.deepEqual(printed.env, {});
    for (const verb of ["reset", "restart", "backup", "restore"]) {
      assert.equal(spawnSync(launch, [verb], { env: cleanEnv("/home/none") }).status, 64, verb);
    }
    assert.equal(
      spawnSync(launch, ["env"], { env: { ...cleanEnv("/home/none"), PDPP_CONFORMANCE_SLOT: "two" } }).status,
      64
    );
  } finally {
    rmSync(state, { recursive: true, force: true });
  }
});
