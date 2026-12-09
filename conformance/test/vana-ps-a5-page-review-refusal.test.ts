// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { it } from "node:test";
import { answeredBy } from "./stops.ts";
import { vanaSelectionFixture, type VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { pageRefusalResponse } from "../src/vana-ps-a5-page-review-refusal.ts";
import type { PageOutcome } from "../src/vana-ps-page.ts";

const config = {
  baseUrl: "https://ps.example",
  clientId: "client",
  ownerBootstrapToken: "bootstrap",
  purposeCode: "https://pdpp.dev/purpose/test",
  redirectUri: "https://client.example/callback",
  sourceId: "https://source.example",
  stream: { name: "items", fields: ["id"] },
};

/** A server that opens one session and refuses every other call, noting the paths it was asked. */
function server(asked: string[]): typeof fetch {
  return ((input: string | URL | Request) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    asked.push(url.pathname);
    if (url.pathname === "/pdpp/v1/authorize") {
      return Promise.resolve(Response.json({ session_id: "s1" }, { status: 201 }));
    }
    if (url.pathname.endsWith("/review")) {
      return Promise.resolve(Response.json({ error: "json-route-asked" }, { status: 400 }));
    }
    return Promise.resolve(Response.json({ access_token: "owner", token: "owner" }));
  }) as typeof fetch;
}

const page = (outcome: PageOutcome, opened: unknown[]): NonNullable<VanaFamilyConfig["page"]> =>
  ({
    note: () => undefined,
    open: (parameters: unknown) => {
      opened.push(parameters);
      return Promise.resolve(outcome);
    },
  }) as unknown as NonNullable<VanaFamilyConfig["page"]>;

const choice = { streams: [{ name: "items", fields: ["id"] }] };

async function choose(outcome: PageOutcome, asked: string[]) {
  const opened: unknown[] = [];
  const fixture = await vanaSelectionFixture({ ...config, page: page(outcome, opened) }, server(asked), () => "instance")();
  const submitted = await fixture?.submit([{ type: "https://pdpp.dev/authorization-detail" }]);
  return { chosen: await submitted?.choose?.(choice), opened };
}

it("answers from the page's own refused review and never asks the JSON route", async () => {
  const asked: string[] = [];
  const refused = { status: 400, contentType: "application/json", body: JSON.stringify({ error: "access_denied", error_description: "minimum: fields outside the field ceiling" }) };
  const { chosen, opened } = await choose({ kind: "unreachable", reason: "the page showed no review", refused }, asked);
  assert.equal(opened.length, 1);
  assert.ok(chosen && "refusal" in chosen);
  assert.equal(chosen.refusal.outcome.status, 400);
  assert.equal(chosen.refusal.outcome.errorCode, "access_denied");
  assert.deepEqual(asked.filter((path) => path.endsWith("/review")), []);
});

it("keeps the JSON route when the page was unreachable without a refusal", async () => {
  const asked: string[] = [];
  // Today's fallback, unchanged: the JSON route is asked, and its own refusal ends the step as a product answer.
  await assert.rejects(() => choose({ kind: "unreachable", reason: "the page showed no review" }, asked), answeredBy("authorization.review", 400));
  assert.equal(asked.filter((path) => path.endsWith("/review")).length, 1);
});

it("rebuilds the page's refused answer with its status, content type and body", async () => {
  const response = pageRefusalResponse({ status: 403, contentType: "application/json", body: '{"error":"x"}' });
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("content-type"), "application/json");
  assert.deepEqual(await response.json(), { error: "x" });
});
