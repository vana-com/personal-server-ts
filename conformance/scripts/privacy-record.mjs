// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The kit's copy of the product's published authorization-privacy record (AS item 55), written into
// v3/parts/privacy.json. The product's own record is packages/server/src/routes/pdpp-auth-privacy.md. It is not served,
// and a remote run has no product tree, so the kit carries the rows it needs. conformance/test/kit-privacy-record.test.ts
// reads the record again and fails when the part no longer says what the record says.
//
// A client reaches this product through Account's pushed authorization request. The record has no row for that route and
// says the consent broker is not observed, so the entry point is listed as `unverified` with no variant. The suite checks
// that against what it observed itself.
//
//   node conformance/scripts/privacy-record.mjs > conformance/v3/parts/privacy.json

import { readFileSync } from "node:fs";

const RECORD = new URL("../../packages/server/src/routes/pdpp-auth-privacy.md", import.meta.url);
const SOURCE_NOTE = "Read from packages/server/src/routes/pdpp-auth-privacy.md in the product tree at the measured commit (the record is not served at a URL).";
const PUSHED_ROW = "Pushed authorization requests, noninteractive requests, front-channel `GET /authorize`";

/** The text of one `## ` section, without its heading, table lines left out, lines joined by single spaces. */
function sectionText(lines, heading) {
  const start = lines.findIndex((line) => line === `## ${heading}`);
  if (start < 0) throw new Error(`The privacy record has no "## ${heading}" section.`);
  const end = lines.findIndex((line, index) => index > start && line.startsWith("## "));
  return lines
    .slice(start + 1, end < 0 ? undefined : end)
    .filter((line) => line.trim() && !line.startsWith("|"))
    .join(" ")
    .replace(/\s+/gu, " ")
    .trim();
}

export function privacyRecordPart(markdown) {
  const lines = markdown.split("\n");
  if (!lines.some((line) => line.startsWith("|") && line.includes(PUSHED_ROW))) {
    throw new Error("The privacy record no longer has the row for pushed authorization requests; read it again before copying.");
  }
  const limits = sectionText(lines, "Observation limits");
  if (!/consent broker is not observed/iu.test(limits)) {
    throw new Error("The privacy record no longer says the consent broker is not observed; the pushed row cannot stay `unverified`.");
  }
  return {
    privacyRecord: {
      supportedEntryPoints: ["pushed"],
      published: [
        {
          entryPoint: "pushed",
          timingMethod: `${SOURCE_NOTE} ${sectionText(lines, "Timing method")}`,
          observationLimits: `${SOURCE_NOTE} The record has no row for Account's pushed-request route and says the consent broker is not observed. ${limits}`,
          variants: [],
          status: "unverified",
        },
      ],
    },
  };
}

if (process.argv[1] && new URL(`file://${process.argv[1]}`).href === import.meta.url) {
  process.stdout.write(`${JSON.stringify(privacyRecordPart(readFileSync(RECORD, "utf8")), null, 2)}\n`);
}
