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
import { ProductAnswer } from "@pdpp/conformance-suite";
import { grantIdOfToken, grantThroughAccount, registerOwnerPage, selectGatewayServer, unregisterOwnerPage } from "../src/vana-account-routes.ts";
import type { OwnerPage, PageRefusal } from "../src/vana-ps-page.ts";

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

// Account names a server refusal of the review with its own few codes; the page hands the refusal back as it received it.
const SERVER = "http://127.0.0.1:18420";
const flattened: PageRefusal = {
  body: JSON.stringify({ error: "invalid_request", error_description: "Select one connection per stream" }),
  member: "authorization.review",
  method: "GET",
  status: 400,
  url: `http://127.0.0.1:3184/api/pdpp-consent/as_1/review`,
};
const pageRefusing = {
  personalServerOrigin: SERVER,
  open: async () => ({ kind: "unreachable", reason: "the page showed no review", refusal: flattened }),
} as unknown as OwnerPage;
const request = { client_id: "c", redirect_uri: "http://127.0.0.1/cb", code_challenge: "x", authorization_details: [{ source: { id: "s" } }] };

it("a refusal the page was given instead of a review stops the case as a setup step unless the caller takes it as the answer", async () => {
  registerOwnerPage(pageRefusing);
  try {
    await assert.rejects(grantThroughAccount(SERVER, fetch, request, "v", "resources grant"), (error: Error) => !(error instanceof ProductAnswer));
    await assert.rejects(
      grantThroughAccount(SERVER, fetch, request, "v", "resources grant", { onRefusal: async () => undefined }),
      (error: unknown) => error instanceof ProductAnswer && error.status === 400 && error.errorCode === "invalid_request"
    );
    await assert.rejects(
      grantThroughAccount(SERVER, fetch, request, "v", "resources grant", {
        onRefusal: async () => {
          throw new ProductAnswer("authorization.review", { status: 400, body: { error: "unsupported_instance_fan_in" } });
        },
      }),
      (error: unknown) => error instanceof ProductAnswer && error.errorCode === "unsupported_instance_fan_in"
    );
  } finally {
    unregisterOwnerPage(SERVER);
  }
});
