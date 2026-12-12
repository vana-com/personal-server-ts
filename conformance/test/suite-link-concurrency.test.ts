import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readlinkSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SUITE_SH = fileURLToPath(new URL("../scripts/suite.sh", import.meta.url));
const LAUNCHES = 16;
const ROUNDS = 6;

/**
 * Starts `LAUNCHES` copies of the suite-link step of scripts/suite.sh at the same moment, as launches of one
 * checkout do when several start at once. Each copy waits on a shared start file so they begin together.
 */
async function launchTogether(conformance: string, suites: readonly string[]) {
  const start = path.join(conformance, "start");
  const script = [
    "set -euo pipefail",
    `. ${JSON.stringify(SUITE_SH)}`,
    `conformance=${JSON.stringify(conformance)}`,
    'while [[ ! -e "$1.go" ]]; do :; done',
    'link_into_place "$2" "$conformance/node_modules/@pdpp/conformance-suite"',
  ].join("\n");
  const runs = suites.map(async (suite) => {
    const child = spawn("bash", ["-c", script, "bash", start, suite], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    const [code] = (await once(child, "close")) as [number | null];
    return { code, stderr };
  });
  await once(spawn("touch", [`${start}.go`]), "close");
  return await Promise.all(runs);
}

test("sixteen launches linking the suite at once all exit 0 and leave one valid link", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "suite-link-"));
  try {
    for (let round = 0; round < ROUNDS; round += 1) {
      const conformance = path.join(root, `round-${round}`);
      mkdirSync(path.join(conformance, "node_modules", "@pdpp"), { recursive: true });
      // Even rounds: every launch links the same suite directory (launches of one checkout). Odd rounds: each links
      // a different one, which is the harder case for a link that is replaced.
      const suites = Array.from({ length: LAUNCHES }, (_, index) => {
        const dir = path.join(root, `suite-${round}-${round % 2 === 0 ? 0 : index}`);
        mkdirSync(dir, { recursive: true });
        return realpathSync(dir);
      });
      const results = await launchTogether(conformance, suites);
      assert.deepEqual(
        results.filter((result) => result.code !== 0),
        [],
        "every launch's link step exits 0"
      );
      const link = path.join(conformance, "node_modules", "@pdpp", "conformance-suite");
      assert.ok(lstatSync(link).isSymbolicLink(), "the suite link is a symlink");
      assert.ok(suites.includes(readlinkSync(link)), "the link points at one of the suites");
      assert.ok(lstatSync(realpathSync(link)).isDirectory(), "the link resolves to a directory");
      assert.deepEqual(readdirSync(path.join(conformance, "node_modules", "@pdpp")), ["conformance-suite"], "no temporary link is left behind");
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
