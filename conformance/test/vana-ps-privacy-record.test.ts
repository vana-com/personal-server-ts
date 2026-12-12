// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { it } from "node:test";
import { PRIVACY_RECORD_FILE, readPrivacyRecord, readPublishedPrivacyRecord } from "../src/vana-ps-privacy-record.ts";

const record = () => readFileSync(PRIVACY_RECORD_FILE, "utf8");

it("the product's published record is read as one exercised direct row and one unverified pushed row", () => {
  const [direct, pushed, ...rest] = readPublishedPrivacyRecord();
  assert.equal(rest.length, 0);
  assert.equal(direct?.entryPoint, "direct");
  assert.equal(direct?.status, "exercised");
  assert.deepEqual(direct?.variants, ["declaration-acceptance", "temporal-capability", "view-availability"]);
  assert.match(direct?.timingMethod ?? "", /In-process/u);
  assert.match(direct?.observationLimits ?? "", /consent broker is not observed/u);
  assert.match(direct?.timingMethod ?? "", /not served at a URL/u);
  assert.equal(pushed?.entryPoint, "pushed");
  assert.equal(pushed?.status, "unverified");
  assert.deepEqual(pushed?.variants, []);
});

it("a changed record is never read as the old one", () => {
  const text = record();
  assert.throws(() => readPrivacyRecord(text.replace("with the owner token", "with a broker token")), /does not map/u);
  assert.throws(
    () => readPrivacyRecord(text.replace("view availability", "view presence")),
    /does not map|no longer has/u
  );
  assert.throws(() => readPrivacyRecord(text.replace("## Timing method", "## Timings")), /Timing method/u);
  assert.throws(
    () => readPrivacyRecord(text.replace("| `GET /mcp/oauth/authorize` ", "| `GET /mcp/oauth/other` ")),
    /does not map/u
  );
  assert.throws(
    () =>
      readPrivacyRecord(
        text
          .split("\n")
          .filter((line) => !line.includes("Pushed authorization requests"))
          .join("\n")
      ),
    /no longer has the entry-point row/u
  );
});

it("a direct row the record does not say it exercised is unverified", () => {
  const changed = record()
    .split("\n")
    .map((line) => (line.includes("with the owner token") ? line.replace("| yes ", "| no  ") : line))
    .join("\n");
  const [direct] = readPrivacyRecord(changed);
  assert.equal(direct?.status, "unverified");
});
