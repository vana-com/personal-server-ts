// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { requestClientIdFrom } from "../src/vana-ps-a1-clientmeta.ts";

it("reports the client the kit named in the authorization request it sent", () => {
  assert.deepEqual(requestClientIdFrom({ client_id: "kit-client", redirect_uri: "https://x.test/cb" }), {
    requestClientId: "kit-client",
  });
});

it("reports nothing when the sent request named no client", () => {
  assert.deepEqual(requestClientIdFrom({}), {});
  assert.deepEqual(requestClientIdFrom({ client_id: "" }), {});
  assert.deepEqual(requestClientIdFrom({ client_id: 7 }), {});
});
