// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { it } from "node:test";
import { callbackErrorOutcome } from "../src/vana-ps-a5-callback-error.ts";

const REDIRECT = "https://client.example/cb";

it("reads the product's error from the registered callback redirect", () => {
  assert.deepEqual(callbackErrorOutcome(`${REDIRECT}?error=access_denied&error_description=no&state=x`, REDIRECT), {
    status: 302,
    errorCode: "access_denied",
    body: { error: "access_denied", error_description: "no" },
  });
  assert.equal(callbackErrorOutcome(`${REDIRECT}?error=access_denied`, REDIRECT)?.errorCode, "access_denied");
});

it("invents nothing: other locations, no error, or no location give null", () => {
  assert.equal(callbackErrorOutcome("https://other.example/cb?error=access_denied", REDIRECT), null);
  assert.equal(callbackErrorOutcome(`${REDIRECT}?code=abc`, REDIRECT), null);
  assert.equal(callbackErrorOutcome(null, REDIRECT), null);
  assert.equal(callbackErrorOutcome("not a url", REDIRECT), null);
});
