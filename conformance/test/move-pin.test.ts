import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/move-pin.sh", import.meta.url));
const OLD = "f".repeat(40);
const NEW = "0123456789abcdef0123456789abcdef01234567";
const ENV = `# comment\nPDPP_SUITE_REPO=https://example.test/pdpp.git\nPDPP_SUITE_COMMIT=${OLD}\nPERSONAL_SERVER_COMMIT=${"a".repeat(40)}\n`;

function withEnvFile(body: (file: string) => void) {
  const dir = mkdtempSync(path.join(tmpdir(), "move-pin-"));
  try {
    const file = path.join(dir, "suite.env");
    writeFileSync(file, ENV);
    body(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("move-pin sets the suite commit and changes no other line", () => {
  withEnvFile((file) => {
    const run = spawnSync("bash", [SCRIPT, NEW, file], { encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(readFileSync(file, "utf8"), ENV.replace(OLD, NEW));
  });
});

test("move-pin refuses a commit that is not 40 hex characters and leaves the file as it was", () => {
  withEnvFile((file) => {
    const run = spawnSync("bash", [SCRIPT, "main", file], { encoding: "utf8" });
    assert.equal(run.status, 64);
    assert.equal(readFileSync(file, "utf8"), ENV);
  });
});
