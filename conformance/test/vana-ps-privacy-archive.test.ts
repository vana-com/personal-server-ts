// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaPrivacyObservations } from "../src/vana-ps-privacy.ts";
import { vanaPrivacyArchive, withPrivacyArchive } from "../src/vana-ps-privacy-archive.ts";

const config = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  redirectUri: "https://app.example.com/callback",
};

/**
 * A stand-in for the routes' wire shapes: the owner's review is refused unless the owner state is "eligible", the way a
 * private selection variant refuses it. It checks what the kit sends and keeps; it is not evidence about the server.
 */
function fakeServer(refuses: (state: string) => boolean = (state) => state !== "eligible") {
  const state = { owner: "eligible", sent: [] as string[], streams: [] as unknown[] };
  const http = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const body = await request.text();
    state.sent.push(`${request.method} ${url.pathname}`);
    if (url.pathname === "/pdpp/v1/owner/token") {
      return Response.json({ access_token: "owner" });
    }
    if (url.pathname === "/pdpp/v1/authorize") {
      const sent = JSON.parse(body);
      state.streams.push(sent.authorization_details[0].streams[0]);
      return Response.json({ session_id: `s${state.sent.length}`, redirect: sent.redirect_uri }, { status: 201 });
    }
    const step = url.pathname.split("/")[5];
    if (step === "review") {
      return refuses(state.owner)
        ? Response.json({ error: "access_denied", error_description: `private reason for ${state.owner}` }, { status: 403 })
        : Response.json({ review: {} });
    }
    return Response.json({ redirect_uri: `${config.redirectUri}?error=access_denied&state=synthetic-privacy-state` });
  }) as typeof fetch;
  const arrange = async (value: string) => {
    state.owner = value;
  };
  return { http, state, arrange };
}

test("a decline and each private variant are archived as the same request with the same callback", async () => {
  const { http, state, arrange } = fakeServer();
  const seen: string[] = [];
  const observed = await vanaPrivacyObservations(config, http, async (value) => {
    seen.push(value);
    await arrange(value);
  });
  assert.equal(observed.entryPoint, "direct");
  assert.deepEqual(Object.keys(observed.variants ?? {}), ["declaration-acceptance", "temporal-capability", "view-availability"]);
  assert.match(observed.decline.publicContextSha256 ?? "", /^[a-f0-9]{64}$/u);
  for (const trial of Object.values(observed.variants ?? {})) {
    assert.equal(trial.publicContextSha256, observed.decline.publicContextSha256);
    assert.equal(trial.channelsComplete, true);
    assert.equal(trial.response.callback?.error, "access_denied");
  }
  // The private reasons are the owner-only diagnostics; the owner's state is restored.
  assert.equal(observed.unapprovedDiagnostics.length, 3);
  assert.equal(seen.at(-1), "eligible");
  // One request in every owner state: a required stream named by its view, over a time range.
  assert.equal(state.streams.length, 4);
  assert.deepEqual(new Set(state.streams.map((entry) => JSON.stringify(entry))).size, 1);
  assert.deepEqual(state.streams[0], {
    name: "fixture_items",
    view: "summary",
    time_range: { since: "2026-01-01", until: "2026-02-01" },
    necessity: "required",
  });
  assert.equal(state.owner, "eligible");
});

test("a variant the server did not refuse stops the archive with the variant named, and the owner's state is still restored", async () => {
  const { http, state, arrange } = fakeServer((value) => value !== "eligible" && value !== "declaration-acceptance");
  await assert.rejects(() => vanaPrivacyObservations(config, http, arrange), /declaration-acceptance: the owner's review was not refused/u);
  assert.equal(state.owner, "eligible");
});

test("the archive pairs the published rows with the observations and names every published entry point", async () => {
  const { http, arrange } = fakeServer();
  const archive = await vanaPrivacyArchive(config, http, arrange);
  assert.deepEqual(archive?.supportedEntryPoints, ["direct", "pushed"]);
  assert.equal(archive?.observations.length, 1);
  assert.equal(archive?.published.find((row) => row.entryPoint === "pushed")?.status, "unverified");
  assert.equal(await vanaPrivacyArchive(config, http, undefined), undefined);
});

test("a fixture without an archive is returned as it was, and the capture runs once", async () => {
  const { http, arrange, state } = fakeServer();
  let reads = 0;
  const inner = async () => {
    reads += 1;
    return null;
  };
  const read = withPrivacyArchive(inner, config, () => arrange, http);
  const first = await read();
  const authorizes = state.sent.filter((line) => line === "POST /pdpp/v1/authorize").length;
  await read();
  assert.equal(first?.archive?.observations.length, 1);
  assert.equal(reads, 2);
  assert.equal(state.sent.filter((line) => line === "POST /pdpp/v1/authorize").length, authorizes);
  const none = withPrivacyArchive(async () => null, config, () => undefined, http);
  assert.equal(await none(), null);
});
