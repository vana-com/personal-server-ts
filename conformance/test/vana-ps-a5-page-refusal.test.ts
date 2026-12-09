// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Area A5, row k2pagerefusal: a decision the page ended on its own error is the decision's outcome, not a stop.

import assert from "node:assert/strict";
import { test } from "node:test";
import { pageEndedWithoutReturn } from "../src/vana-ps-a5-page-refusal.ts";

const STOPPED =
  "the page stopped on its own error (invalid_request) with no way back to the app: Request could not be completed Start the request again from the app.";

test("a page that stopped on its own error is an outcome with that code and no redirect to the app", async () => {
  const response = pageEndedWithoutReturn({ kind: "refused", reason: STOPPED });
  assert.ok(response);
  assert.equal(response.status, 400);
  assert.equal(response.headers.get("location"), null);
  const body = (await response.json()) as { error: string; error_description: string };
  assert.equal(body.error, "invalid_request");
  assert.match(body.error_description, /Start the request again from the app/u);
});

test("the status the Account route answered is kept", () => {
  const reason = STOPPED.replace(
    "from the app.",
    'from the app. [the Account route answered HTTP 409 {"error":"stale_review"}]'
  );
  assert.equal(pageEndedWithoutReturn({ kind: "refused", reason })?.status, 409);
});

test("a page error with the code access_denied never reads as the refusal the app receives", () => {
  assert.equal(pageEndedWithoutReturn({ kind: "refused", reason: STOPPED.replace("invalid_request", "access_denied") }), null);
});

test("every other way a decision ends stays a stop", () => {
  assert.equal(pageEndedWithoutReturn({ kind: "blocked", reason: "the page's approve button was disabled" }), null);
  assert.equal(pageEndedWithoutReturn({ kind: "refused", reason: "the page did not return the owner to the app" }), null);
  assert.equal(pageEndedWithoutReturn({ kind: "answered", status: 400, body: "{}" }), null);
  assert.equal(pageEndedWithoutReturn({ kind: "redirect", location: "https://app.example.com/cb" }), null);
});
