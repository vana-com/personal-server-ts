import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

// A product that starts again on the same store must keep its owner: the connections it stored and the sync tokens it
// sealed are bound to the owner's address, so a new wallet key at every `up` ends every checkpoint with invalid_cursor.
const SCRIPT = fileURLToPath(new URL("../scripts/vana-target.sh", import.meta.url));

const chosen = (state: string): string => {
  const r = spawnSync("bash", ["-c", `source "${SCRIPT}"; owner_key_for_boot`], {
    env: { ...process.env, PDPP_VANA_STATE_DIR: state },
    encoding: "utf8",
    cwd: state,
  });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
};

test("a restart of the same state dir signs with the owner key the first boot recorded", () => {
  mkdirSync(tmpdir(), { recursive: true });
  const state = mkdtempSync(path.join(tmpdir(), "vsh key "));
  try {
    const fresh = chosen(state);
    assert.match(fresh, /^0x[0-9a-f]{64}$/u);
    assert.equal(chosen(state), fresh, "a state dir that booted once keeps its key for the next boot");
    assert.equal(statSync(path.join(state, "owner.key")).mode & 0o077, 0, "the record is owner-only");
    const recorded = `0x${"ab".repeat(32)}`;
    writeFileSync(path.join(state, "owner.key"), `${recorded}\n`);
    assert.equal(chosen(state), recorded);
    writeFileSync(path.join(state, "owner.key"), "not-a-key\n");
    assert.match(chosen(state), /^0x[0-9a-f]{64}$/u, "a record that is no key is not used");
  } finally {
    rmSync(state, { force: true, recursive: true });
  }
});
