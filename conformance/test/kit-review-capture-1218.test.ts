// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// What the kit lets the suite read of the owner's consent page. The suite reads the final review from the page's named
// regions and from the review route, and compares them; a region the kit does not name is a term the suite cannot read.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// Read as text: an import would put the product's sources under this kit's compiler options.
const envelopeStatement = (() => {
  const source = readFileSync(
    new URL("../../packages/core/src/pdpp/review.ts", import.meta.url),
    "utf8",
  );
  const literal = /ENVELOPE_DISCLOSURE_STATEMENT =\s*([^;]+);/u.exec(
    source,
  )?.[1];
  assert.ok(literal, "review.ts declares ENVELOPE_DISCLOSURE_STATEMENT");
  return [...literal.matchAll(/"([^"]*)"/gu)].map(([, text]) => text).join("");
})();

type Command = readonly [string, ...string[]];
const part = (name: string) =>
  JSON.parse(
    readFileSync(new URL(`../v3/parts/${name}.json`, import.meta.url), "utf8"),
  );
const show = (
  part("pages") as { pages: { task: string; commands: Command[] }[] }
).pages.find(({ task }) => task === "show");
const captures = new Map(
  (show?.commands ?? [])
    .filter(([action]) => action === "capture")
    .map(([, name, selector]) => [name, selector]),
);

test("the consent page's show task names the regions the suite reads of the final review", () => {
  for (const name of [
    "purposeDescription",
    "purposeCode",
    "accessMode",
    "expiresAt",
    "retention",
    "timeExplanation",
  ]) {
    assert.ok(captures.has(name), `no capture named ${name}`);
  }
  // One stream's row at a time: the suite fills {stream} for each stream the review route lists.
  for (const name of ["fields", "instances", "requiredFields", "resources"]) {
    const selector = captures.get(`stream.{stream}.${name}`);
    assert.ok(selector?.includes("{stream}"), `no per-stream capture ${name}`);
  }
});

test("the page names the requester, so the kit captures that name and maps the requester from the review route", () => {
  // Account shows the app's name in its own region; the review route answers with the requester the owner reviews.
  assert.equal(
    captures.get("requesterLabel"),
    '[data-testid="pdpp-requester-name"]',
  );
  const returns = (
    part("auth") as {
      routes: { reviewRead: { returns: Record<string, string> } };
    }
  ).routes.reviewRead.returns;
  assert.equal(returns.clientId, "$.review.requester.client_id");
  assert.equal(returns.retention, "$.review.policy.retention");
});

test("the show task also waits for Account's recovery review, which has its own root", () => {
  const wait = (show?.commands ?? []).find(([action]) => action === "wait");
  assert.ok(wait?.[2]?.includes('[data-testid="pdpp-recovery"]'));
});

// A merge once dropped this wording, and four rules went back to "not run" without a failing test.
test("the kit declares the wording of the identifying envelope, and it is the Personal Server's own", () => {
  const { envelopeConsent, privacyStatusChannels } = JSON.parse(
    readFileSync(
      new URL("../v3/parameters.base.json", import.meta.url),
      "utf8",
    ),
  ) as {
    envelopeConsent: { restrictedStream: string; statementPatterns: string[] };
    privacyStatusChannels: { source: string; channels: unknown[] };
  };
  for (const pattern of envelopeConsent.statementPatterns) {
    assert.match(envelopeStatement, new RegExp(pattern, "iu"));
  }
  assert.equal(
    captures.get("envelopeIdentifiers"),
    `[data-testid="pdpp-stream-envelope-${envelopeConsent.restrictedStream}"]`,
  );
  assert.ok(captures.has("envelopeStatement"));
  assert.deepEqual(privacyStatusChannels.channels, []);
});

test("the access mode is read from the request's own row, not from its closed details", () => {
  // Account repeats the access mode inside "View details", which is closed when the owner first sees the review. The suite
  // counts only words the owner can see. The row's info button tells the loaded row from its loading placeholder.
  const selector = captures.get("accessMode");
  assert.ok(selector?.includes("pdpp-row-info-toggle"));
  assert.ok(selector?.includes("settings-row-description"));
  assert.ok(!selector?.includes("pdpp-access-mode"));
});
