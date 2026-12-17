// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Vana's owner page shows every minimum field ticked, disabled and labelled Required. An owner choice that would have to
// untick one is not a missing control: it is the outcome `locked, required`, with the saved page it was read on, and the
// case that asked for it receives it. Any other caller keeps the stop it always had.

import assert from "node:assert/strict";
import { test } from "node:test";
import { stop } from "@pdpp/conformance-suite";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaSelectionFixture } from "../src/vana-ps-families.ts";
import type { LockedField, OwnerPage, PageOutcome } from "../src/vana-ps-page.ts";
import { planFieldChoice } from "../src/vana-ps-page.ts";
import type { PageObservation } from "../src/vana-ps-page-read.ts";

const REVIEW = {
  requester: { client_id: "music_recommendations", display_name: "Music" },
  data: {
    access_mode: "continuous",
    streams: [{ name: "fixture_items", instance_ids: ["selection:0xowner"], fields: ["id", "title", "note"] }],
    expires_at: "2027-01-01T00:00:00Z",
  },
  policy: { purpose_code: "https://pdpp.dev/purpose/personalization" },
  review_digest: "digest-1",
};

const OBSERVED: PageObservation = {
  accessMode: null,
  accessEnds: null,
  firstViewHeldDataLine: null,
  heldDataStatements: [],
  language: "en",
  onwardDisclosure: null,
  purpose: { code: null, text: null },
  requesterName: null,
  sourceName: null,
  timeExplanations: {},
  trust: { state: null, text: null },
};

const LOCKED: LockedField = { stream: "fixture_items", field: "title", outcome: "locked, required", page: "0007.html" };

const asked: boolean[] = [];

const config = (notes: unknown[]): VanaFamilyConfig => {
  const page = {
    // The real page returns a review with the lock only when the caller asked for it as an outcome; otherwise the owner's
    // choice stops the case as a control the page does not offer.
    open: (_parameters: unknown, choice: unknown, _return: unknown, lockedIsOutcome: unknown): Promise<PageOutcome> => {
      if (choice !== undefined) {
        asked.push(lockedIsOutcome === true);
        if (lockedIsOutcome !== true) {
          throw stop.control("owner-page.control", "An owner narrowing control for the field title of fixture_items (the page shows it as required)");
        }
      }
      return Promise.resolve({
        kind: "review",
        requested: { body: { request_uri: "urn:request:1" }, requestUri: "urn:request:1", status: 201 },
        review: {
          decide: () => Promise.resolve({ kind: "blocked", reason: "not used" }),
          envelope: { review: REVIEW },
          html: "<main></main>",
          observed: OBSERVED,
          render: {} as never,
          record: { alert: null, controls: [], path: "page", seq: 7, session: "as_1" },
          session: "as_1",
          ...(choice === undefined ? {} : { locked: [LOCKED] }),
        },
      });
    },
    note: (entry: unknown) => notes.push(entry),
    counts: () => ({ page: 0, fallback: 0 }),
  } as unknown as OwnerPage;
  return {
    baseUrl: "http://ps.test",
    clientId: "music_recommendations",
    otherClientId: "music_recommendations_other",
    redirectUri: "https://app.example.com/callback",
    ownerBootstrapToken: "boot-secret",
    purposeCode: "https://pdpp.dev/purpose/personalization",
    sourceId: "https://registry.pdpp.dev/connectors/spotify",
    stream: { name: "top_artists", fields: ["id", "name"] },
    account: { origin: "http://account.test", sessionCookie: "account-session" },
    page,
  };
};

const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
  const request = new Request(input, init);
  if (request.url.endsWith("/pdpp/v1/owner/token")) {
    return Promise.resolve(Response.json({ access_token: "owner-bearer" }));
  }
  if (request.url === "http://ps.test/pdpp/v1/authorize") {
    return Promise.resolve(Response.json({ session_id: "as_1", expires_at: "x" }, { status: 201 }));
  }
  if (request.url === "http://account.test/api/pdpp-consent/as_1/review") {
    return Promise.resolve(Response.json({ review: REVIEW }));
  }
  return Promise.resolve(Response.json({ error: "not_found" }, { status: 404 }));
}) as typeof fetch;

const dropTitle = { streams: [{ name: "fixture_items", fields: ["note"] }] };

async function staged(notes: unknown[] = []) {
  const fixture = await vanaSelectionFixture(config(notes), http, () => "selection:0xowner")();
  assert.ok(fixture);
  const submission = await fixture.submit([{ type: "https://pdpp.dev/data-access" }]);
  assert.ok(submission?.choose && submission.chooseOrLocked);
  return submission;
}

test("a case that asks for locked controls as an outcome is given the locked field and its saved page", async () => {
  asked.length = 0;
  const notes: unknown[] = [];
  const submission = await staged(notes);
  const result = await submission.chooseOrLocked?.(dropTitle);
  assert.deepEqual(result, { locked: [{ stream: "fixture_items", field: "title", outcome: "locked, required", page: "0007.html" }] });
  assert.deepEqual(asked, [true]);
  assert.ok(notes.some((note) => JSON.stringify(note).includes("locked, required")));
});

test("a caller that does not ask keeps the stop on a control the page does not offer", async () => {
  asked.length = 0;
  const submission = await staged();
  await assert.rejects(() => submission.choose?.(dropTitle) as Promise<unknown>, /the page shows it as required/u);
  assert.deepEqual(asked, [false]);
});

const offered = [
  { field: "title", disabled: true, checked: true },
  { field: "note", disabled: false, checked: true },
  { field: "id", disabled: false, checked: true },
];

test("a disabled, ticked control the owner would have to untick is locked; enabled ones are set", () => {
  const plan = planFieldChoice("fixture_items", offered, ["note"]);
  assert.deepEqual(plan.locked, [{ stream: "fixture_items", field: "title", outcome: "locked, required" }]);
  assert.deepEqual(plan.set, [{ field: "id", checked: false }]);
  assert.equal(plan.unoffered, undefined);
});

test("a disabled control that cannot be put where the owner wants it is a control the page does not offer", () => {
  const plan = planFieldChoice("fixture_items", [{ field: "title", disabled: true, checked: false }], ["title"]);
  assert.deepEqual(plan.locked, []);
  assert.match(plan.unoffered ?? "", /field title of fixture_items \(the page shows it as required\)/u);
});

test("an enabled control, or one already as wanted, is never locked", () => {
  const plan = planFieldChoice("fixture_items", offered, ["title", "note", "id"]);
  assert.deepEqual(plan, { locked: [], set: [] });
  const unticked = planFieldChoice("fixture_items", [{ field: "note", disabled: false, checked: true }], []);
  assert.deepEqual(unticked.set, [{ field: "note", checked: false }]);
  assert.deepEqual(unticked.locked, []);
});
