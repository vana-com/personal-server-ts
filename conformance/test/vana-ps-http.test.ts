// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The HTTP deployment facts come from configuration, never from a response, and a member with no configured
// source is left out so the case that needs it names it.

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaOperatorHttpFixture } from "../src/vana-ps-http.ts";

test("the resource identifier is the configured origin, without a trailing slash", async () => {
  const fixture = await vanaOperatorHttpFixture({ baseUrl: "http://127.0.0.1:8431/" })();
  assert.equal(fixture?.resourceId, "http://127.0.0.1:8431");
});

test("a separate loopback origin is offered as the any-origin, uncredentialed browser", async () => {
  const fixture = await vanaOperatorHttpFixture({
    baseUrl: "http://127.0.0.1:8431",
    browserOrigin: "http://127.0.0.1:3194/some/path",
  })();
  assert.deepEqual(fixture?.browser, { credentialed: false, origin: "http://127.0.0.1:3194", policyAllowsAnyOrigin: true });
});

test("no browser origin is offered when there is none, it is not loopback, or it is the server's own", async () => {
  for (const browserOrigin of [undefined, "https://account.example", "http://127.0.0.1:8431", "not a url"]) {
    const fixture = await vanaOperatorHttpFixture({ baseUrl: "http://127.0.0.1:8431", browserOrigin })();
    assert.equal(fixture?.browser, undefined, String(browserOrigin));
  }
});

test("Account's page origin, named localhost, is a separate loopback browser origin", async () => {
  // Account's dev server, started on 127.0.0.1, names itself localhost (scripts/vana-account.sh `env`); a browser
  // sends that name as its origin, and RFC 6761 section 6.3 reserves it for the loopback interface.
  const fixture = await vanaOperatorHttpFixture({
    baseUrl: "http://127.0.0.1:8431",
    browserOrigin: "http://localhost:3184",
  })();
  assert.deepEqual(fixture?.browser, { credentialed: false, origin: "http://localhost:3184", policyAllowsAnyOrigin: true });
});
