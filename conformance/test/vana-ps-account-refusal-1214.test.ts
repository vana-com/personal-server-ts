// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Under Account entry, when the Personal Server refuses the owner's request, Account's page shows the owner its refusal and
// one action, "Return to the app". The refusal the page was given is the product's answer to the owner step (the suite
// then ends the session through the page's own "Return to the app"), and the owner's choice of an instance is made on
// the page's own step. Before, the step was reported as a control Account's page lacks.

import assert from "node:assert/strict";
import { test } from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies } from "../src/vana-ps-families.ts";
import type { OwnerPage, PageOutcome } from "../src/vana-ps-page.ts";
import { stoppedWith } from "./stops.ts";

const SOURCE = "https://pdpp-conformance.invalid/source/selection";
const CALLBACK = "https://app.example.com/callback";

interface Opened {
  readonly choice: unknown;
  readonly returnToApp: boolean;
}

function deployment(outcome: (opened: Opened) => PageOutcome) {
  const opened: Opened[] = [];
  const page = {
    openPushed: (_uri: string, _parameters: unknown, choice: unknown, returnToApp: boolean) => {
      const call = { choice, returnToApp };
      opened.push(call);
      return Promise.resolve(outcome(call));
    },
    note: () => undefined,
  } as unknown as OwnerPage;
  const config: VanaFamilyConfig = {
    baseUrl: "http://ps.test",
    clientId: "music_recommendations",
    redirectUri: CALLBACK,
    ownerBootstrapToken: "boot-secret",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    stream: { name: "top_artists", fields: ["id", "name"] },
    account: { origin: "http://account.test", sessionCookie: "account-session" },
    page,
  };
  let pushes = 0;
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    if (request.url === "http://account.test/api/pdpp/par") {
      pushes += 1;
      return Response.json({ request_uri: `urn:ietf:params:oauth:request_uri:entry-${pushes}`, expires_in: 60 }, { status: 201 });
    }
    if (request.method === "GET" && request.url.startsWith("http://account.test/pdpp/authorize?")) {
      const next = new URL(request.url);
      return new Response(null, {
        status: 307,
        headers: { location: `/login?${new URLSearchParams({ next: next.pathname + next.search })}` },
      });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  }) as typeof fetch;
  return { families: vanaFamilies(config, http), opened };
}

/** The client pushes its request to Account and sends the owner there; the owner is sent to sign in. The location names the step. */
async function enter(families: ReturnType<typeof vanaFamilies>): Promise<string> {
  const authorization = families.authorization;
  assert.ok(authorization?.request);
  const pushed = await authorization.request(
    new Request("http://account.test/api/pdpp/par", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "music_recommendations",
        response_type: "code",
        redirect_uri: CALLBACK,
        state: "s1",
        authorization_details: JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: SOURCE } }]),
      }).toString(),
    })
  );
  const { request_uri } = (await pushed.json()) as { request_uri: string };
  const entry = await authorization.request(
    new Request(`http://account.test/pdpp/authorize?${new URLSearchParams({ client_id: "music_recommendations", request_uri })}`)
  );
  return new URL(entry.headers.get("location") ?? "", "http://account.test").href;
}

const refusedReview: PageOutcome = {
  kind: "unreachable",
  reason: "the page showed no review (This request cannot be approved)",
  refusal: {
    body: JSON.stringify({ error: "access_denied", error_description: "stream 'fixture_optional' is required" }),
    member: "authorization.review",
    method: "GET",
    status: 403,
    url: "http://account.test/api/pdpp-consent/as_1/review",
  },
};

test("a review the server refused to the page is the owner step's product answer, as the page received it", async () => {
  const { families, opened } = deployment(() => refusedReview);
  const location = await enter(families);
  await assert.rejects(
    () => families.authorization?.review?.(location) ?? Promise.resolve(),
    (error: unknown) => {
      assert.ok(error instanceof ProductAnswer);
      assert.equal(error.member, "authorization.review");
      assert.equal(error.status, 403);
      assert.equal(error.errorCode, "access_denied");
      return true;
    }
  );
  assert.deepEqual(opened.map(({ returnToApp }) => returnToApp), [false]);
});

test("the same refusal, followed through the page's own Return to the app, is the app's callback answer", async () => {
  const { families, opened } = deployment(({ returnToApp }) =>
    returnToApp ? { ...refusedReview, returned: `${CALLBACK}?error=access_denied&state=s1` } : refusedReview
  );
  const location = await enter(families);
  const reply = await families.authorization?.observeReviewEntry?.(location);
  assert.ok(reply instanceof Response);
  assert.equal(reply.status, 302);
  assert.equal(reply.headers.get("location"), `${CALLBACK}?error=access_denied&state=s1`);
  assert.deepEqual(opened.map(({ returnToApp }) => returnToApp), [true]);
});

test("a page that showed no review and no refusal is still a control the run could not use", async () => {
  const { families } = deployment(() => ({ kind: "unreachable", reason: "the page showed no review (Sign in to Vana)" }));
  const location = await enter(families);
  await assert.rejects(
    () => families.authorization?.review?.(location) ?? Promise.resolve(),
    stoppedWith("control:owner-review.account-page")
  );
});

test("an owner's pick of instances is made on the page's own step, not reported as a control the page lacks", async () => {
  const choice = { streams: { fixture_stream: { instanceIds: ["inst_a", "inst_b"] } } };
  const { families, opened } = deployment(() => refusedReview);
  const location = await enter(families);
  await assert.rejects(() => families.authorization?.review?.(location, choice) ?? Promise.resolve(), ProductAnswer);
  assert.deepEqual(opened.map((call) => call.choice), [choice], "the page was asked to make the pick");
});

test("a proposed retention has no control on Account's page; the page's refusal of the request still stops the choice", async () => {
  const { families, opened } = deployment(() => refusedReview);
  const location = await enter(families);
  await assert.rejects(
    () => families.authorization?.review?.(location, { retention: { max_duration: "P1D", on_expiry: "delete" } } as never) ?? Promise.resolve(),
    stoppedWith("control:owner-review.account-page")
  );
  // The page is opened without the choice (it has no control for it) to find the session the choice would be made on.
  assert.deepEqual(opened.map((call) => call.choice), [undefined]);
});
