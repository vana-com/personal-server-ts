import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/vana-target.sh", import.meta.url));
const SCRATCH = tmpdir();
const COMMAND_NOT_FOUND = /command not found/u;
const ADMISSION_COMMENT = /`urn:conformance:source:admission`/u;

function scratch(prefix: string): string {
  mkdirSync(SCRATCH, { recursive: true });
  return mkdtempSync(path.join(SCRATCH, prefix));
}

test("target.env round-trips hostile values through eval", () => {
  const state = scratch("vsh env ");
  try {
    const token = "a b'c\"$(touch PWNED)`x`;\\";
    const version = "v 'q' $HOME";
    const op = "op$tok'en";
    const script = `
      source "${SCRIPT}"
      OPERATOR_TOKEN=${JSON.stringify(op).replace(/\$/gu, "\\$")}
      write_target_env ${JSON.stringify(token).replace(/[$`]/gu, "\\$&")} ${JSON.stringify(version).replace(/[$`]/gu, "\\$&")}
      eval "$(cat "$ENV_FILE")"
      printf '%s\\n' "$PDPP_VANA_OWNER_TOKEN" "$PDPP_VANA_TARGET_VERSION" "$PDPP_VANA_OPERATOR_TOKEN" "$PDPP_VANA_DECLARATION_PATH"
    `;
    const r = spawnSync("bash", ["-c", script], {
      env: { ...process.env, PDPP_VANA_STATE_DIR: state },
      encoding: "utf8",
      cwd: state,
    });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(existsSync(path.join(state, "PWNED")), false);
    assert.deepEqual(r.stdout.split("\n").slice(0, 4), [
      token,
      version,
      op,
      path.join(state, "declarations/spotify.json"),
    ]);
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});

test("the generated boot file keeps its comments and runs no command from them", () => {
  const state = scratch("vsh boot ");
  try {
    const script = `
      source "${SCRIPT}"
      RUN_DIR="${state}"
      write_boot_file
      cat "$RUN_DIR/$BOOT_FILE_NAME"
    `;
    const r = spawnSync("bash", ["-c", script], {
      env: { ...process.env, PDPP_VANA_STATE_DIR: state },
      encoding: "utf8",
      cwd: state,
    });
    assert.equal(r.status, 0, r.stderr);
    assert.doesNotMatch(r.stderr, COMMAND_NOT_FOUND);
    assert.match(r.stdout, ADMISSION_COMMENT);
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});

test("target.env hands the suite the owner wallet the server booted with", () => {
  const state = scratch("vsh owner ");
  try {
    const script = `
      source "${SCRIPT}"
      PDPP_VANA_OWNER_KEY=0x${"ab".repeat(32)}
      write_target_env tok ver 0x1D4c4B2F2aDdC08a58e69C0c08b73BD0da96513b
      eval "$(cat "$ENV_FILE")"
      printf '%s\\n' "$PDPP_VANA_OWNER_ADDRESS" "$PDPP_VANA_OWNER_KEY"
    `;
    const r = spawnSync("bash", ["-c", script], {
      env: { ...process.env, PDPP_VANA_STATE_DIR: state },
      encoding: "utf8",
      cwd: state,
    });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.stdout.split("\n").slice(0, 2), [
      "0x1D4c4B2F2aDdC08a58e69C0c08b73BD0da96513b",
      `0x${"ab".repeat(32)}`,
    ]);
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});

test("the generated boot file takes its owner from a signature the launcher's wallet makes, not a fixed one", () => {
  const state = scratch("vsh wallet ");
  try {
    const script = `
      source "${SCRIPT}"
      RUN_DIR="${state}"
      write_boot_file
      cat "$RUN_DIR/$BOOT_FILE_NAME"
    `;
    const r = spawnSync("bash", ["-c", script], {
      env: { ...process.env, PDPP_VANA_STATE_DIR: state },
      encoding: "utf8",
      cwd: state,
    });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /privateKeyToAccount\(OWNER_KEY as `0x\$\{string\}`\)\.signMessage\(\{\s*message: "vana-master-key-v1"/u);
    assert.doesNotMatch(r.stdout, /0xedbb7743cce459/u);
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});

test("target.env carries the key-derived owner address only when one exists", () => {
  const state = scratch("vsh derived ");
  try {
    const script = `
      source "${SCRIPT}"
      PDPP_VANA_OWNER_KEY=0x${"ab".repeat(32)}
      write_target_env tok ver 0x1D4c4B2F2aDdC08a58e69C0c08b73BD0da96513b
      grep -c OWNER_ADDRESS_DERIVED "$ENV_FILE" || true
      write_target_env tok ver 0x1D4c4B2F2aDdC08a58e69C0c08b73BD0da96513b 0x1d4c4b2f2addc08a58e69c0c08b73bd0da96513b
      eval "$(cat "$ENV_FILE")"
      printf '%s\\n' "$PDPP_VANA_OWNER_ADDRESS_DERIVED"
    `;
    const r = spawnSync("bash", ["-c", script], { env: { ...process.env, PDPP_VANA_STATE_DIR: state }, encoding: "utf8", cwd: state });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.stdout.split("\n").slice(0, 2), ["0", "0x1d4c4b2f2addc08a58e69c0c08b73bd0da96513b"]);
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});

test("the address derivation prints nothing when the key or viem is missing", () => {
  const state = scratch("vsh derive ");
  try {
    const script = `
      source "${SCRIPT}"
      RUN_DIR="${state}"
      unset PDPP_VANA_OWNER_KEY
      printf '[%s]\\n' "$(derive_owner_address)"
      PDPP_VANA_OWNER_KEY=0x${"ab".repeat(32)}
      printf '[%s]\\n' "$(derive_owner_address)"
    `;
    const r = spawnSync("bash", ["-c", script], { env: { ...process.env, PDPP_VANA_STATE_DIR: state }, encoding: "utf8", cwd: state });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, "[]\n[]\n");
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});
