// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { proseDigest } from "@pdpp/conformance-suite";
import { loadProseReadings, runProseReadings } from "../src/vana-ps-readings.ts";
import { vanaErasureEvidence } from "../src/vana-w3-tail2.ts";

it("reads a reader's verdicts from the named file and drops a reading with no reader", () => {
  const dir = mkdtempSync(join(tmpdir(), "readings-"));
  const file = join(dir, "readings.json");
  const lines = ["a", "b"];
  writeFileSync(
    file,
    JSON.stringify({
      "durability-statement": { reader: "r1", proseDigest: proseDigest(lines), findings: { x: "affirmed" } },
      "pending-history-statement": { reader: "", proseDigest: "d", findings: {} },
    })
  );
  const readings = loadProseReadings(file);
  assert.deepEqual(Object.keys(readings ?? {}), ["durability-statement"]);
  assert.equal(loadProseReadings(join(dir, "missing.json")), undefined);
  assert.equal(loadProseReadings(undefined), undefined);
});

it("a run with no readings file named uses the kit's recorded readings; a named file replaces them", () => {
  const recorded = runProseReadings({});
  assert.equal(
    recorded?.["pending-history-statement"]?.proseDigest,
    "b7bf79864034645bf22d617305aa6232851dbe08eaefe96792c5cc0da20d3e93"
  );
  assert.deepEqual(Object.keys(recorded ?? {}).sort(), ["durability-statement", "pending-history-statement", "recovery-review-statement"]);
  assert.equal(runProseReadings({ PDPP_CONFORMANCE_READINGS: join(tmpdir(), "no-such-readings.json") }), undefined);
});

const reply = (json: unknown) =>
  ({
    status: 200,
    json,
    headers: {},
    evidence: { request: { method: "GET", url: "https://x.invalid/" } },
  }) as never;

it("returns the durability words and the pending statement exactly as the history route served them", async () => {
  const evidence = vanaErasureEvidence(async (path) =>
    reply(
      path.endsWith("/history")
        ? { current: false, durability_statement: ["one", "two"], statement: "pending words" }
        : { grants: [] }
    )
  );
  const notice = await evidence.durabilityNotice?.();
  assert.deepEqual(notice && "prose" in notice && [notice.prose, notice.pending], [["one", "two"], ["pending words"]]);
});

it("a history route that serves no durability words is not read as prose", async () => {
  const evidence = vanaErasureEvidence(async () => reply({ current: true }));
  const notice = await evidence.durabilityNotice?.();
  assert.ok(notice && "absent" in notice);
});
