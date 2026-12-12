// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The launcher's per-slot numbers are measure-par.sh's: the test reads measure-par.sh's own port_of function and export
// lines and diffs them with what `launch env` prints for slots 0-3. Nothing is started.

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

function stubLauncher() {
  const repo = mkdtempSync(join(tmpdir(), "launch-tests-"));
  const kit = join(repo, "conformance");
  const home = join(repo, "home");
  mkdirSync(join(kit, "scripts"), { recursive: true });
  mkdirSync(home);
  copyFileSync(launch, join(kit, "launch"));
  const launcher = join(kit, "launch");
  const log = join(repo, "calls.log");
  execFileSync("git", ["init", "-q", repo]);
  execFileSync("git", ["-C", repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "start"]);
  writeFileSync(join(kit, "suite.env"),
    `PERSONAL_SERVER_COMMIT=HEAD\nACCOUNT_COMMIT=$(git -C "${repo}" rev-parse HEAD)\nACCOUNT_REPO="${repo}"\n`);
  for (const service of ["target", "account"]) {
    writeFileSync(join(kit, "scripts", `vana-${service}.sh`), `#!/bin/bash
set -eu
case "$1" in
 up)
   printf '%s:%s:%s\\n' "${service}" up "${'${PDPP_VANA_PORT:-unset}'}" >> "${log}"
   [[ "${service}" != account || "${'${FAIL_UP:-}'}" != account ]]
   ;;
 stop)
   printf '%s:%s:%s:%s:%s:%s\\n' "${service}" stop "${'${PDPP_VANA_PORT:-unset}'}" "${'${PDPP_VANA_PS:-unset}'}" "${'${PDPP_VANA_ACCOUNT_CHECKOUT:-unset}'}" "${'${PDPP_VANA_ACCOUNT_DB_PORT:-unset}'}" >> "${log}"
   [[ ! -f "${repo}/fail-${service}" ]]
   ;;
 env)
   printf 'export PDPP_VANA_ROLE_MANIFEST=%q\\n' "${repo}/fixture"
   printf 'export PDPP_VANA_ACCOUNT_URL=%q\\n' "http://127.0.0.1:${'${PDPP_VANA_ACCOUNT_PORT:-3184}'}"
   ;;
 node-dir)
   dirname "$(command -v node)"
   ;;
esac
`);
  }
  writeFileSync(join(kit, "scripts", "vana-pics.mjs"), 'export function writeVanaPics() { if (process.env.FAIL_UP === "pics") throw new Error("pics failed"); }');
  writeFileSync(join(kit, "scripts", "subject-pins.mjs"), "");
  mkdirSync(join(kit, "node_modules", "@pdpp", "conformance-suite"), { recursive: true });
  const call = (args: string[], env: NodeJS.ProcessEnv) => spawnSync(launcher, args, { env, encoding: "utf8" });
  const clean = cleanEnv(home);
  clean.PDPP_SUITE_DIR = join(kit, "node_modules", "@pdpp", "conformance-suite");
  delete clean.PDPP_CONFORMANCE_SLOT;
  delete clean.PDPP_LAUNCH_STATE;
  const env = (slot: number) => ({ ...clean, PDPP_CONFORMANCE_SLOT: String(slot), PDPP_VANA_ACCOUNT_CHECKOUT: repo });
  return { repo, kit, launcher, log, home, call, env, clean, cleanup: () => rmSync(repo, { recursive: true, force: true }) };
}

test("down with a clean environment stops the recorded slot and reports stop failure", () => {
  const f = stubLauncher();
  try {
    const state = join(f.repo, "state");
    const up = f.call(["up", "--state", state], f.env(2));
    assert.equal(up.status, 0, up.stderr);
    writeFileSync(join(f.repo, "fail-account"), "");
    const failure = f.call(["down", "--state", state], f.clean);
    assert.notEqual(failure.status, 0);
    assert.match(failure.stdout, /"state":"stop-failed"/u);
    const log = readFileSync(f.log, "utf8");
    for (const service of ["account", "target"]) {
      assert.ok(log.includes(`${service}:stop:8440:${f.repo}:${f.repo}:55441`), log);
    }
    assert.equal(existsSync(join(state, "up.json")), false);
    rmSync(join(f.repo, "fail-account"));
    assert.equal(f.call(["down", "--state", state], f.clean).status, 0);
  } finally {
    f.cleanup();
  }
});

test("each partially started service is stopped and stale env is removed when up fails", () => {
  const f = stubLauncher();
  try {
    for (const step of ["account", "pics"]) {
      const state = join(f.repo, step);
      mkdirSync(state);
      writeFileSync(join(state, "up.json"), '{"env":{"PDPP_VANA_OWNER_KEY":"stale"}}');
      const up = f.call(["up", "--state", state], { ...f.env(1), FAIL_UP: step });
      assert.notEqual(up.status, 0);
      assert.equal(existsSync(join(state, "up.json")), false);
      assert.doesNotMatch(f.call(["env", "--state", state], f.clean).stdout, /stale/u);
    }
    const log = readFileSync(f.log, "utf8");
    for (const service of ["account", "target"]) {
      assert.equal(log.split(`${service}:stop:8430:`).length - 1, 2, log);
    }
  } finally {
    f.cleanup();
  }
});

test("parallel slots keep different launch records and prepare a cold Account cache once", async () => {
  const f = stubLauncher();
  try {
    const bin = join(f.repo, "bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "corepack"), `#!/bin/bash\nprintf 'install\\n' >> "${f.log}"\n`, { mode: 0o755 });
    const run = (slot: number) => new Promise<void>((resolve, reject) => {
      const env = { ...f.clean, PDPP_CONFORMANCE_SLOT: String(slot), PATH: `${bin}:${f.clean.PATH}` };
      const child = spawn(f.launcher, ["up"], { env, stdio: ["ignore", "ignore", "pipe"] });
      let error = "";
      child.stderr.on("data", (chunk: Buffer) => { error += chunk.toString(); });
      child.on("error", reject);
      child.on("close", (code) => code === 0 ? resolve() : reject(new Error(`slot ${slot} exited ${code}: ${error}`)));
    });
    const results = await Promise.allSettled([run(0), run(1)]);
    for (const result of results) if (result.status === "rejected") throw result.reason;
    const seen = [0, 1].map((slot) => {
      const result = f.call(["env"], { ...f.clean, PDPP_CONFORMANCE_SLOT: String(slot) });
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout).env as Record<string, string>;
    });
    assert.deepEqual(seen.map((env) => env.PDPP_VANA_ACCOUNT_URL), ["http://127.0.0.1:3184", "http://127.0.0.1:3194"]);
    assert.notEqual(seen[0]?.PDPP_VANA_PAGE_DIR, seen[1]?.PDPP_VANA_PAGE_DIR);
    assert.equal(readFileSync(f.log, "utf8").split("install\n").length - 1, 1);
  } finally {
    f.cleanup();
  }
});

test("Account stop reports an inaccessible or unremovable database and can retry", () => {
  const scratch = mkdtempSync(join(tmpdir(), "account-stop-test-"));
  try {
    const state = join(scratch, "account-state");
    mkdirSync(state);
    const docker = join(scratch, "docker");
    writeFileSync(docker, `#!/bin/bash
case "$1 $2" in
  "container ls")
    [[ "$FAIL_DOCKER" != list ]] || exit 3
    [[ "$FAIL_DOCKER" == absent ]] || printf 'owned-fixture\\n'
    ;;
  *)
    [[ "$FAIL_DOCKER" != remove ]] || exit 4
    ;;
esac
`, { mode: 0o755 });
    const launcher = join(conformance, "scripts", "vana-account.sh");
    const stop = (failure: string) => spawnSync("bash", [launcher, "stop"], {
      encoding: "utf8",
      env: { ...cleanEnv(scratch), PATH: `${scratch}:${process.env.PATH}`, PDPP_VANA_ACCOUNT_STATE_DIR: state, FAIL_DOCKER: failure },
    });
    assert.notEqual(stop("list").status, 0);
    assert.notEqual(stop("remove").status, 0);
    assert.equal(stop("absent").status, 0);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
