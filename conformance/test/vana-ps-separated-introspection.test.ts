// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaSeparatedIntrospection } from "../src/vana-ps-separated-introspection.ts";
import { VANA_SEED_SOURCE_ID } from "../src/vana-ps-seed-fixtures.ts";

const BASE = "http://vana.test";
const json = (body: unknown, status = 200, url = "") => {
  const response = new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  Object.defineProperty(response, "url", { value: url });
  return response;
};

interface Product {
  /** The handle the token response carries. */
  readonly tokenHandle: string;
  /** The binding the introspection reports, or undefined for none. */
  readonly binding?: { readonly handle: string; readonly stored?: string };
  readonly redirectIntrospect?: boolean;
}

/** A product double that answers each route of the issuance journey; the kit's own requests are all it records. */
function product({ tokenHandle, binding, redirectIntrospect }: Product): typeof fetch {
  let connection = "";
  return async (input, init) => {
    const url = String(input);
    const path = url.slice(BASE.length).split("?")[0] as string;
    const method = init?.method ?? "GET";
    if (path === "/pdpp/v1/owner/token") {
      return json({ access_token: "owner-token" });
    }
    if (path.startsWith("/pdpp/connections/") && method === "PUT") {
      connection = path.split("/").pop() as string;
      return json({});
    }
    if (path.endsWith("/records/ingest")) {
      return json({ accepted: 2, unchanged: 0, rejected: [] });
    }
    if (path === "/pdpp/v1/authorize") {
      return json({ session_id: "s1" }, 201);
    }
    if (path.endsWith("/review")) {
      return json({ review: { review_digest: "d" } });
    }
    if (path.endsWith("/approve")) {
      return json({ redirect_uri: "http://app.test/cb?code=c1", grant_id: "g1" });
    }
    if (path === "/pdpp/v1/token") {
      return json({
        access_token: "client-token",
        expires_in: 3600,
        authorization_details: [
          { type: "https://pdpp.dev/data-access", grant: { streams: [{ name: "x", instance_ids: [tokenHandle] }] } },
        ],
      });
    }
    if (path === "/pdpp/v1/introspect") {
      const token = new URLSearchParams(String(init?.body)).get("token");
      if (token === "owner-token") {
        return json({ active: true, subject_id: "subj" });
      }
      return json(
        {
          active: true,
          grant_id: "g1",
          client_id: "client-a",
          pdpp_instance_bindings: binding
            ? [
                {
                  source_id: VANA_SEED_SOURCE_ID,
                  stream: "",
                  instance_id: binding.handle,
                  rs_instance: binding.stored ?? connection,
                },
              ]
            : [],
        },
        200,
        redirectIntrospect ? `${BASE}/elsewhere` : url
      );
    }
    return json({ data: [] });
  };
}

const config = {
  baseUrl: BASE,
  clientId: "client-a",
  ownerBootstrapToken: "boot",
  purposeCode: "p",
  redirectUri: "http://app.test/cb",
};

/** The seed stream name is read by the kit from its declaration, so patch the binding's stream to it. */
async function capture(options: Product) {
  const { VANA_SEED_STREAM } = await import("../src/vana-ps-seed-fixtures.ts");
  const fetcher = product(options);
  const patched: typeof fetch = async (input, init) => {
    const response = await fetcher(input, init);
    if (String(input).endsWith("/pdpp/v1/introspect")) {
      const body = (await response.clone().json()) as { pdpp_instance_bindings?: { stream: string }[] };
      for (const row of body.pdpp_instance_bindings ?? []) {
        row.stream = VANA_SEED_STREAM;
      }
      const next = json(body, 200, response.url);
      return next;
    }
    return response;
  };
  return vanaSeparatedIntrospection(config, patched)();
}

test("the approved handle comes from the introspection's binding to the stored connection, not the token response", async () => {
  const fixture = await capture({ tokenHandle: "h_from_token", binding: { handle: "h_bound" } });
  const handle = fixture?.client?.approved.streams[0]?.instances[0]?.handle;
  assert.equal(handle, "h_bound");
  const delivered = JSON.stringify(fixture?.client?.tokenResult.body);
  assert.match(delivered, /h_from_token/u, "the token response is kept as the product sent it");
});

test("no binding to the connection the kit registered leaves the issuance out, so the cases stay Not run", async () => {
  assert.equal(await capture({ tokenHandle: "h1" }), null);
  assert.equal(
    await capture({ tokenHandle: "h1", binding: { handle: "h1", stored: "conn_someone-else" } }),
    null
  );
});

test("an answer that comes from a different URL than the requested route is not recorded", async () => {
  assert.equal(await capture({ tokenHandle: "h1", binding: { handle: "h1" }, redirectIntrospect: true }), null);
});
