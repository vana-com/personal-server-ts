// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { clientFanInRefusalReceipt, type ClientFanInAnswer } from "../src/vana-ps-lookup-capture.ts";

const buildAlias = "a".repeat(64);
const typed: ClientFanInAnswer = { provenance: "typed-product-answer", status: 422, code: "invalid_request" };

test("an independently supplied typed refusal retains just code, status and bound aliases", () => {
  assert.deepEqual(clientFanInRefusalReceipt(buildAlias, false, typed), {
    buildAlias,
    requestAlias: createHash("sha256").update("client-fan-in-refusal:invalid_request", "utf8").digest("hex"),
    status: 422,
    code: "invalid_request",
  });
});

test("granted, missing, non-client, malformed and untyped outcomes cannot become fan-in refusals", () => {
  assert.equal(clientFanInRefusalReceipt(buildAlias, true, typed), undefined);
  assert.equal(clientFanInRefusalReceipt(buildAlias, false, undefined), undefined);
  for (const value of [
    { ...typed, status: 200 }, { ...typed, status: 500 }, { ...typed, status: 400.5 },
    { ...typed, code: "" }, { ...typed, code: "raw fixture text must not leave" },
    { status: 422, code: "invalid_request" } as ClientFanInAnswer,
  ]) assert.equal(clientFanInRefusalReceipt(buildAlias, false, value), undefined);
});
