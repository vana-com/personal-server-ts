import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

const here = new URL("..", import.meta.url).pathname;
const launch = readFileSync(`${here}v3/launch`, "utf8");
const target = readFileSync(`${here}scripts/vana-target.sh`, "utf8");

test("the launcher parks the product on a signal and removes it only on down", () => {
  assert.match(launch, /trap 'park_all; exit 0' TERM INT/);
  assert.match(launch, /^down\)$/m);
  assert.match(launch, /^  stop_all$/m);
  assert.match(launch, /vana-target\.sh" park/);
});

test("park ends the server and keeps the state folder", () => {
  assert.match(target, /park\) cmd_stop keep-state ;;/);
  assert.match(target, /\[ "\$keep_state" != keep-state \] && owns_dir/);
  execFileSync("bash", ["-n", `${here}scripts/vana-target.sh`]);
});

test("a park gives the server three seconds on SIGTERM, inside the suite's five-second stop window", () => {
  assert.match(target, /if \[ "\$keep_state" = keep-state \]; then export VANA_STOP_TERM_MS=3000; fi/);
  assert.match(target, /os\.environ\.get\("VANA_STOP_TERM_MS", "10000"\)/);
});

test("down names the Account database's container from the ports the suite passes", () => {
  assert.match(launch, /down\)[\s\S]*PDPP_VANA_ACCOUNT_DB_PORT="\$PDPP_LISTEN_ACCOUNT_DB"[\s\S]*stop_all/);
});
