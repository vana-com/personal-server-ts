// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Which server Account treats as the owner's: the Gateway fake's origins file names one `only` line while a throwaway
// server's page is in use, and none when the measured server's page is.

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { grantIdOfToken, selectGatewayServer } from "../src/vana-account-routes.ts";

it("selectGatewayServer replaces any `only` line by one for the named server and keeps the plain lines", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "gateway-")), "origins");
  writeFileSync(file, "http://127.0.0.1:1111\nonly http://127.0.0.1:2222\n");
  await selectGatewayServer(file, "http://127.0.0.1:3333");
  assert.equal(readFileSync(file, "utf8"), "http://127.0.0.1:1111\nonly http://127.0.0.1:3333\n");
  await selectGatewayServer(file, null);
  assert.equal(readFileSync(file, "utf8"), "http://127.0.0.1:1111\n");
});

it("grantIdOfToken reads the grant a token answer names", () => {
  assert.equal(grantIdOfToken({ authorization_details: [{ type: "x" }, { grant: { grant_id: "grt_1" } }] }), "grt_1");
  assert.equal(grantIdOfToken({}), "");
});
