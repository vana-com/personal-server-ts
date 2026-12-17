// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The handle a client is served comes from its token response (Core 1398, 1429), checked against the server's own
// RS-side bindings (Core 2002), and maps to the cast instance through the stored instance both name.

import assert from "node:assert/strict";
import { test } from "node:test";
import { ObservedConformanceFailure } from "@pdpp/conformance-suite";
import { VANA_RESOURCES_SOURCE_ID, vanaResources } from "../src/vana-ps-resources.ts";

const OWNER = "owner-bearer";
const OWNER_HANDLE = "conformance-notes:0xowner";
const STORED = "store-7f3a";
const config = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
};

interface Served {
  /** The client token's RS-side bindings. */
  readonly bound: readonly Record<string, unknown>[];
  /** The owner token's own RS-side bindings; none when undefined. */
  readonly owner?: readonly Record<string, unknown>[];
  /** The handles the token response names for the `notes` stream. */
  readonly told: readonly string[];
}

/** A fake Personal Server whose stored instance is named `STORED`, not by the owner's handle. */
function fakeServer(served: Served) {
  let sessions = 0;
  return (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const body = await request.text();
    const path = new URL(request.url).pathname;
    if (path === "/pdpp/v1/owner/token") {
      return Response.json({ access_token: OWNER });
    }
    if (path === "/pdpp/connections") {
      return Response.json({ connections: [{ connection_id: OWNER_HANDLE }] });
    }
    if (path.startsWith("/pdpp/connections/") && request.method === "PUT") {
      return Response.json({ connection_id: path.split("/").at(-1) });
    }
    if (path === "/pdpp/v1/authorize") {
      sessions += 1;
      return Response.json({ session_id: `s${sessions}` }, { status: 201 });
    }
    if (path.endsWith("/review")) {
      return Response.json({
        review: {
          review_digest: "digest",
          data: { streams: [{ name: "notes", fields: ["id"], instance_ids: [OWNER_HANDLE] }] },
        },
      });
    }
    if (path.endsWith("/approve")) {
      return Response.json({ redirect_uri: "https://app.example.com/callback?code=the-code", grant_id: "g1" });
    }
    if (path === "/pdpp/v1/token") {
      return Response.json({
        access_token: "client-token",
        authorization_details: [
          {
            type: "https://pdpp.dev/data-access",
            grant: { streams: [{ name: "notes", fields: ["id"], instance_ids: served.told }] },
          },
        ],
      });
    }
    if (path === "/pdpp/v1/introspect") {
      const token = new URLSearchParams(body).get("token");
      if (token === OWNER) {
        return Response.json({
          active: true,
          pdpp_token_kind: "owner",
          ...(served.owner ? { pdpp_instance_bindings: served.owner } : {}),
        });
      }
      return Response.json({ active: true, pdpp_token_kind: "client", pdpp_instance_bindings: served.bound });
    }
    if (path === "/v1/blobs/ingest") {
      return Response.json({ blob_id: "blob_server_minted" });
    }
    if (path.endsWith("/records/ingest")) {
      return Response.json({ accepted: (JSON.parse(body) as unknown[]).length, rejected: [] });
    }
    return Response.json({}, { status: 404 });
  }) as typeof fetch;
}

async function grantNotes(served: Served) {
  const { family, prepare } = vanaResources(config, fakeServer(served));
  await prepare();
  const { cast } = family.fixture;
  return family.grant([{ name: cast.streams.primary, fields: ["id"], instanceIds: [cast.instances.first] }]);
}

const ownerBinding = { source_id: VANA_RESOURCES_SOURCE_ID, instance_id: OWNER_HANDLE, rs_instance: STORED };
const clientBinding = (handle: string) => ({
  source_id: VANA_RESOURCES_SOURCE_ID,
  stream: "notes",
  instance_id: handle,
  rs_instance: STORED,
});

test("the client is served the handle its token response names when the server's binding agrees", async () => {
  const granted = await grantNotes({ told: ["pwi_told"], bound: [clientBinding("pwi_told")], owner: [ownerBinding] });
  assert.deepEqual(granted.handles, { [OWNER_HANDLE]: "pwi_told" });
});

test("a token response handle the server's own binding does not name is an observed failure", async () => {
  await assert.rejects(
    grantNotes({ told: ["pwi_told"], bound: [clientBinding("pwi_bound")], owner: [ownerBinding] }),
    (error: unknown) =>
      error instanceof ObservedConformanceFailure &&
      error.message.includes("token response") &&
      // The evidence carries counts, never the client's handles.
      !JSON.stringify(error.evidence).includes("pwi_")
  );
});

test("a token response that names no handle for a bound stream is an observed failure", async () => {
  await assert.rejects(
    grantNotes({ told: [], bound: [clientBinding("pwi_bound")], owner: [ownerBinding] }),
    (error: unknown) => error instanceof ObservedConformanceFailure
  );
});

test("a stored instance named apart from the owner's handle resolves through the owner token's own bindings", async () => {
  // `rs_instance` is STORED, never the owner's handle; only the owner binding joins the two.
  const joined = await grantNotes({ told: ["pwi_told"], bound: [clientBinding("pwi_told")], owner: [ownerBinding] });
  assert.deepEqual(joined.handles, { [OWNER_HANDLE]: "pwi_told" });
  const unjoined = await grantNotes({ told: ["pwi_told"], bound: [clientBinding("pwi_told")] });
  assert.equal(unjoined.handles, undefined);
  const claimedTwice = await grantNotes({
    told: ["pwi_told"],
    bound: [clientBinding("pwi_told")],
    owner: [ownerBinding, { ...ownerBinding, instance_id: "conformance-notes:0xother" }],
  });
  assert.equal(claimedTwice.handles, undefined);
});
