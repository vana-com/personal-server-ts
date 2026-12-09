// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { refreshTokenRequired } from "../src/vana-ps-tokens-lifeissue.ts";

test("a refresh token is required only for a requested non-single-use grant", () => {
  assert.equal(refreshTokenRequired({ refresh: true }), true);
  assert.equal(refreshTokenRequired({ refresh: true, accessMode: "continuous" }), true);
  assert.equal(refreshTokenRequired({ refresh: true, accessMode: "single_use" }), false);
  assert.equal(refreshTokenRequired({ accessMode: "continuous" }), false);
  assert.equal(refreshTokenRequired({ refresh: false }), false);
});
