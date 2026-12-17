import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/vana-target.sh", import.meta.url));
const OWNER = "0xA323D59Bbf7B58Af867d08d1DE0FAAB872799C52";

function pick(ids: string[], owner: string) {
  const review = JSON.stringify({ review: { data: { streams: [{ instance_ids: ids }] } } });
  return spawnSync("bash", ["-c", `source "${SCRIPT}"\nowner_instance "$1"`, "pick", owner], {
    input: review,
    encoding: "utf8",
  });
}

test("seeding picks the owner's own instance even when another sorts first", () => {
  const mine = `spotify:${OWNER.toLowerCase()}`;
  const result = pick(["spotify:0x148aeb6b96037f67396393bdde332176ff8a8aa3", mine], OWNER);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), mine);
});

test("seeding refuses a review without the owner's instance and names what it listed", () => {
  const other = "spotify:0x148aeb6b96037f67396393bdde332176ff8a8aa3";
  const result = pick([other], OWNER);
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, "");
  assert.ok(result.stderr.includes(other), result.stderr);
  assert.ok(result.stderr.includes(OWNER.toLowerCase()), result.stderr);
});

test("with no owner recorded, seeding takes a single listed instance and refuses two", () => {
  assert.equal(pick(["spotify:0x1"], "").stdout.trim(), "spotify:0x1");
  assert.notEqual(pick(["spotify:0x1", "spotify:0x2"], "").status, 0);
});
