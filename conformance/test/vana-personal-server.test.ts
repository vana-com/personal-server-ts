// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  assessFamilies,
  FAMILY_CASES,
  runFamilyAssertions,
  runFamilyCase,
  SELECTION_FIXTURE,
  TOKEN_LIFECYCLE_CASES,
} from "@pdpp/conformance-suite";
import { createVanaTarget, resolvePlaceholders, VANA_TARGET_CONFIG } from "../src/vana-personal-server.ts";
import type { VanaFamilyConfig } from "../src/vana-ps-families.ts";
import { vanaFamilies, vanaFamiliesWithSetup } from "../src/vana-ps-families.ts";
import { answeredBy, stoppedWith } from "./stops.ts";

const placeholder = (name: string) => `$\u007b${name}}`;
const SET_NOT_SET = /Set NOT_SET/u;

const config: VanaFamilyConfig = {
  baseUrl: "http://ps.test",
  clientId: "music_recommendations",
  redirectUri: "https://app.example.com/callback",
  operatorToken: "operator-secret",
  ownerBootstrapToken: "boot-secret",
  purposeCode: "https://pdpp.dev/purpose/personalization",
  sourceId: "https://registry.pdpp.dev/connectors/spotify",
  stream: { name: "top_artists", fields: ["id", "name"] },
};

interface Call {
  readonly body: string;
  readonly headers: Headers;
  readonly method: string;
  readonly url: string;
}

/** A fake server: records every call and answers by route. */
function fakeServer(answer: (call: Call) => Response) {
  const calls: Call[] = [];
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    return request.text().then((body) => {
      const call = { url: request.url, method: request.method, headers: request.headers, body };
      calls.push(call);
      return answer(call);
    });
  }) as typeof fetch;
  return { calls, http };
}

const json = (body: unknown, status = 200) => Response.json(body, { status });

test("introspection mints an owner bearer from the boot credential, then asks the co-located route", async () => {
  const { calls, http } = fakeServer((call) =>
    call.url.endsWith("/pdpp/v1/owner/token") ? json({ access_token: "owner-bearer" }) : json({ active: true })
  );
  const { tokens } = vanaFamilies(config, http);
  assert.deepEqual(await tokens?.introspect("client-token"), { active: true });
  assert.equal(calls[0]?.headers.get("authorization"), "Bearer boot-secret");
  assert.equal(calls[1]?.url, "http://ps.test/pdpp/v1/introspect");
  assert.equal(calls[1]?.headers.get("authorization"), "Bearer owner-bearer");
  assert.equal(new URLSearchParams(calls[1]?.body).get("token"), "client-token");
});

test("introspection asks with the owner token of the source the token under test was issued for", async () => {
  const other = "https://registry.pdpp.dev/connectors/other";
  const { calls, http } = fakeServer((call) => {
    if (call.url.endsWith("/pdpp/v1/owner/token")) {
      return json({ access_token: `owner-for-${JSON.parse(call.body).source_id}` });
    }
    if (call.url.endsWith("/pdpp/v1/authorize")) {
      return json({ session_id: "s1" }, 201);
    }
    return json({ active: call.headers.get("authorization") === `Bearer owner-for-${other}` });
  });
  const { tokens } = vanaFamilies(config, http);
  assert.ok(tokens);
  assert.ok(tokens.request);
  const authorization = new URL("http://ps.test/pdpp/v1/authorize");
  authorization.searchParams.set(
    "authorization_details",
    JSON.stringify([{ type: "https://pdpp.dev/data-access", source: { id: other }, streams: [] }])
  );
  await tokens.request(new Request(authorization));
  assert.deepEqual(await tokens.introspect("other-token"), { active: true });
  const asked = calls.filter((call) => call.url.endsWith("/pdpp/v1/introspect"));
  assert.deepEqual(
    asked.map((call) => call.headers.get("authorization")),
    [`Bearer owner-for-${config.sourceId}`, `Bearer owner-for-${other}`]
  );
});

test("an owner credential the server refuses is the server's answer passed through, not an inactive token", async () => {
  const { http } = fakeServer(() => json({ error: "invalid_token" }, 401));
  const { tokens } = vanaFamilies(config, http);
  await assert.rejects(
    tokens?.introspect("t") ?? Promise.reject(new Error("no tokens family")),
    answeredBy("ownerToken", 401)
  );
});

test("the token family reads with the token over the server's own stream route and names the ordinary selection", async () => {
  const { calls, http } = fakeServer(() => json({ data: [] }));
  const { tokens } = vanaFamilies(config, http);
  assert.ok(tokens);
  await tokens.read("client-token");
  assert.equal(calls[0]?.url, "http://ps.test/v1/streams/top_artists/records?limit=1");
  assert.equal(calls[0]?.headers.get("authorization"), "Bearer client-token");
  assert.equal(calls[0]?.headers.get("PDPP-Version"), "0.1");
  assert.equal(tokens.metadataUrl, "http://ps.test/.well-known/oauth-authorization-server/pdpp/v1");
  assert.deepEqual(tokens.ordinaryDetail, {
    type: "https://pdpp.dev/data-access",
    source: { id: "https://registry.pdpp.dev/connectors/spotify" },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "continuous",
    streams: [{ name: "top_artists", fields: ["id", "name"] }],
  });
});

test("the token family gets a callback through the server's owner review for that transaction", async () => {
  const callback = `${config.redirectUri}?code=synthetic-code&state=synthetic-state`;
  const { calls, http } = fakeServer(({ method, url }) => {
    switch (`${method} ${new URL(url).pathname}`) {
      case "POST /pdpp/v1/owner/token":
        return json({ access_token: "owner-bearer" });
      case "POST /pdpp/v1/authorize":
        return json({ session_id: "synthetic-session" }, 201);
      case "GET /pdpp/v1/authorize/synthetic-session/review":
        return json({ review: { review_digest: "server-review" } });
      case "POST /pdpp/v1/authorize/synthetic-session/approve":
        return json({ redirect_uri: callback });
      default:
        return json({ error: "not_found" }, 404);
    }
  });
  const { tokens } = vanaFamilies(config, http);
  assert.ok(tokens?.approve);
  const authorization = new URL("/pdpp/v1/authorize", config.baseUrl);
  const parameters = {
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    response_type: "code",
    state: "synthetic-state",
    code_challenge: "synthetic-challenge",
    code_challenge_method: "S256",
  };
  authorization.search = new URLSearchParams({
    ...parameters,
    authorization_details: JSON.stringify([tokens.ordinaryDetail]),
  }).toString();
  assert.equal(await tokens.approve(authorization.href), callback);
  const at = (route: string) => calls.filter(({ method, url }) => `${method} ${new URL(url).pathname}` === route);
  assert.deepEqual(JSON.parse(at("POST /pdpp/v1/authorize")[0]?.body ?? ""), {
    ...parameters,
    authorization_details: [tokens.ordinaryDetail],
  });
  assert.equal(at("GET /pdpp/v1/authorize/synthetic-session/review").length, 1);
  assert.deepEqual(JSON.parse(at("POST /pdpp/v1/authorize/synthetic-session/approve")[0]?.body ?? ""), {
    review_digest: "server-review",
  });
  assert.ok(
    calls
      .filter(({ url }) => !url.endsWith("/owner/token"))
      .every(({ headers }) => headers.get("authorization") === "Bearer owner-bearer")
  );
  assert.equal(tokens.legacyGrantIdForSetup?.({ grant_id: "issued-id" }), "issued-id");
  assert.equal(tokens.legacyGrantIdForSetup?.({ grant_id: 7 }), undefined);
  // The review's own three requests. The two owner grants listings around the approval are how the kit finds the grant
  // the approval wrote, to read its consent record; they are not part of the review.
  const review = calls.filter(({ url }) => !url.endsWith("/owner/token") && new URL(url).pathname !== "/pdpp/v1/grants");
  assert.equal(review.length, 3);
});

test("declaration admission posts the operator credential and maps the server's decision", async () => {
  const { calls, http } = fakeServer((call) =>
    call.body.includes("bad")
      ? json({ error: "invalid_document", error_description: "invalid" }, 400)
      : json({
          source_id: "https://source.example",
          source_kind: "connector",
          version: "r1",
          digest: createHash("sha256").update(call.body).digest("hex"),
          streams: ["items"],
        })
  );
  const registry = vanaFamilies(config, http).authorization?.declarations;
  assert.ok(registry);
  // Acceptance requires the retained snapshot to name the submitted document's own source and version (470039449).
  const good = { declaration_version: "r1", source: { id: "https://source.example" } };
  assert.equal(await registry.admit(good), "accepted");
  assert.equal(await registry.admit({ declaration_version: "bad" }), "rejected");
  assert.equal(calls[0]?.url, "http://ps.test/pdpp/declarations");
  assert.equal(calls[0]?.headers.get("authorization"), "Bearer operator-secret");
  assert.equal(calls[0]?.body, JSON.stringify(good));
});

test("only a structured refusal of the document is a declaration refusal; any other answer is missing input", async () => {
  const answers: readonly [number, unknown][] = [
    [401, { error: "invalid_token" }],
    [403, { error: "forbidden" }],
    [404, { error: "not_found" }],
    [405, { error: "method_not_allowed" }],
    [429, { error: "rate_limited" }],
    [500, { error: "server_error" }],
    [502, {}],
    [400, undefined],
    [400, {}],
  ];
  await Promise.all(
    answers.map(async ([status, body]) => {
      const { http } = fakeServer(() => json(body ?? {}, status));
      const registry = vanaFamilies(config, http).authorization?.declarations;
      assert.ok(registry);
      await assert.rejects(registry.admit({ declaration_version: "bad" }), answeredBy("declarations.admit", status), `HTTP ${status}`);
    })
  );
  const { http } = fakeServer(() => json({ error: "declaration_equivocation" }, 409));
  const admit = vanaFamilies(config, http).authorization?.declarations?.admit;
  assert.ok(admit);
  await assert.rejects(
    admit({}),
    answeredBy("declarations.admit", 409),
    "a conflict status alone does not establish document refusal"
  );
});

test("controls the server lacks stay named unbound controls rather than guesses", async () => {
  const { http } = fakeServer(() => json({}));
  const { authorization } = vanaFamilies(config, http);
  assert.ok(authorization?.declarations?.read);
  await assert.rejects(authorization.declarations.read(SELECTION_FIXTURE.source, "r"), stoppedWith("control:declarations.read"));
  // A source the server did not boot with has no served streams until a restart, which the launcher cannot do: the
  // readback reports that (no streams), it does not stop the case.
  assert.deepEqual(await authorization.declarations.read("s", "r"), { source: { id: "s" }, streams: [] });
  await assert.rejects(
    authorization.declarations.admit({}, "https://other.example"),
    stoppedWith("control:declarations.protected-resource")
  );
  // The declared shape controls read the owner metadata of the synthetic boot fixture. Owner eligibility is the owner's real connections (vana-ps-eligibility.ts); no identity or state control is supplied.
  assert.equal(typeof authorization.review, "function");
  assert.deepEqual(Object.keys(authorization.controls ?? {}).sort(), [
    "declareEmptyRequiredFloor", "declareFieldsOnlySelection", "declareNullableConsentTime", "identityClient", "otherSourceInstance", "publishNextDeclaration", "setDeclarationLabel", "setEligibility", "setLocalizedDeclarationName",
  ]);
});

test("no operator credential means no declaration admission control", () => {
  const { operatorToken: _omitted, ...withoutOperator } = config;
  assert.equal(vanaFamilies(withoutOperator).authorization?.declarations, undefined);
});

test("the families are offered; the source declaration is the publisher's, so none is offered", () => {
  const offered = vanaFamilies(config);
  assert.deepEqual(
    Object.keys(offered).sort((a, b) => a.localeCompare(b)),
    ["authorization", "resources", "tokens"]
  );
  // Owner revocation (one grant or several in one owner request) and the owner's lifecycle disable route are the token controls the server has.
  assert.deepEqual(Object.keys(offered.tokens?.controls ?? {}), ["endGrant", "endGrants", "disableLifecycleToken"]);
});

test("no token case passes or fails, each with a reason in words, when the server lacks the control", async () => {
  const { http } = fakeServer(() => json({}));
  const families = vanaFamilies(config, http);
  const results = await Promise.all(TOKEN_LIFECYCLE_CASES.map((testCase) => runFamilyCase(testCase, { families })));
  for (const result of results) {
    // No verdict on the product: an unbound control, the server's answer to a setup step, or a case the suite cannot run.
    assert.ok(result.outcome !== "pass" && result.outcome !== "fail", JSON.stringify(result));
    assert.ok("reason" in result && result.reason.text.length > 0, JSON.stringify(result));
  }
});

test("environment placeholders resolve, and a missing one is an error", () => {
  assert.deepEqual(resolvePlaceholders({ a: [placeholder("X_TOKEN")], b: "plain" }, { X_TOKEN: "v" }), {
    a: ["v"],
    b: "plain",
  });
  assert.throws(() => resolvePlaceholders(placeholder("NOT_SET"), {}), SET_NOT_SET);
});

test("the standard command loads the committed target configuration and reads its role", () => {
  const scratch = mkdtempSync(join(tmpdir(), "pdpp-vana-target-"));
  try {
    const run = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        // The suite's CLI, through the link test.sh and run.sh make.
        fileURLToPath(new URL("../node_modules/@pdpp/conformance-suite/src/cli.ts", import.meta.url)),
        "--target",
        fileURLToPath(new URL("../src/vana-personal-server.ts", import.meta.url)),
        "--check-target",
        "resource-server",
      ],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          PDPP_VANA_CONFIG: VANA_TARGET_CONFIG,
          PDPP_VANA_BASE_URL: "http://127.0.0.1:8420",
          PDPP_VANA_TARGET_VERSION: "abc123",
          PDPP_VANA_OWNER_TOKEN: "owner",
          PDPP_VANA_OPERATOR_TOKEN: "operator",
          PDPP_VANA_BLOB_ID: "blob",
          PDPP_VANA_OUT_OF_GRANT_BLOB_ID: "other",
          PDPP_VANA_BLOB_SHA256: "0".repeat(64),
          PDPP_VANA_BLOB_SIZE: "1",
          // The launcher exports the disposable stream's instance since 2365c2723; the config names it six times.
          PDPP_VANA_DISPOSABLE_INSTANCE: "disposable-instance",
        },
      }
    );
    assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("a target that supplies its source declaration is assessed on the source-declaration records", async () => {
  const subject = { targetId: "t", targetVersion: "v" };
  const without = await assessFamilies({ ...subject, families: {} }, ["resource-server"]);
  const supplied = await assessFamilies(
    {
      ...subject,
      families: { sourceArtifacts: { kind: "sourceArtifacts", limits: [], declaration: { streams: [] } } },
    },
    ["resource-server"]
  );
  const scoped = (report: typeof without) =>
    report.records.filter(({ record }) => record.role === "source-declaration");
  // Without the family no source-declaration record applies to the target; with it, records are selected and run.
  assert.ok(scoped(without).every(({ state }) => state === "not-applicable"));
  assert.ok(scoped(supplied).some(({ state }) => state === "selected"));
});

test("the committed target configuration loads as an adapter that supplies the families", () => {
  const scratch = mkdtempSync(join(tmpdir(), "pdpp-vana-config-"));
  try {
    const path = VANA_TARGET_CONFIG;
    const env = {
      PDPP_VANA_BASE_URL: "http://127.0.0.1:8420",
      PDPP_VANA_TARGET_VERSION: "abc123",
      PDPP_VANA_OWNER_TOKEN: "owner",
      PDPP_VANA_OPERATOR_TOKEN: "operator",
      PDPP_VANA_BLOB_ID: "blob",
      PDPP_VANA_OUT_OF_GRANT_BLOB_ID: "other",
      PDPP_VANA_BLOB_SHA256: "0".repeat(64),
      PDPP_VANA_BLOB_SIZE: "1",
      PDPP_VANA_DISPOSABLE_INSTANCE: "disposable-instance",
    };
    const previous = { ...process.env };
    Object.assign(process.env, env);
    try {
      const adapter = createVanaTarget(path);
      assert.deepEqual(adapter?.roles, ["resource-server", "authorization-server"]);
      assert.equal(adapter.providerNativeResourceId, undefined);
      assert.equal(adapter.readProviderNativeResourceMetadata, true);
      assert.deepEqual(
        Object.keys(adapter?.families ?? {}).sort((a, b) => a.localeCompare(b)),
        ["authorization", "resources", "tokens"]
      );
    } finally {
      process.env = previous;
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("the resources family uses its own source even when the target config names another", async () => {
  const sources: string[] = [];
  const { prepare } = vanaFamiliesWithSetup(config, (url, init) => {
    const target = String(url);
    if (target.endsWith("/pdpp/v1/owner/token")) {
      return Promise.resolve(Response.json({ access_token: "owner" }));
    }
    if (target.endsWith("/pdpp/v1/authorize")) {
      const body = JSON.parse(String(init?.body)) as { authorization_details: { source: { id: string } }[] };
      sources.push(body.authorization_details[0]?.source.id ?? "");
    }
    return Promise.resolve(new Response("{}", { status: 400 }));
  });
  await assert.rejects(prepare(), answeredBy("authorization.submit", 400));
  // The authorization cases' selection fixture is seeded first, under its own synthetic source.
  assert.deepEqual(sources, [
    "https://pdpp-conformance.invalid/source/selection",
    "https://registry.pdpp.dev/connectors/conformance-notes",
  ]);
});

test("a declaration admission the server did not judge is the server's answer passed through, not a refusal", async () => {
  const answers = [
    [401, { error: "invalid_token" }],
    [403, { error: "forbidden" }],
    [404, { error: "not_found" }],
    [500, { error: "server_error" }],
    [502, undefined],
  ] as const;
  await Promise.all(
    answers.map(async ([status, body]) => {
      const { http } = fakeServer(() =>
        body === undefined ? new Response("bad gateway", { status }) : json(body, status)
      );
      const registry = vanaFamilies(config, http).authorization?.declarations;
      assert.ok(registry);
      await assert.rejects(registry.admit({ declaration_version: "bad" }), answeredBy("declarations.admit", status), `status ${status}`);
    })
  );
});

test("a declaration refusal needs a structured 4xx document error body", async () => {
  const { http } = fakeServer(() => new Response("<html>nope</html>", { status: 400 }));
  const registry = vanaFamilies(config, http).authorization?.declarations;
  assert.ok(registry);
  await assert.rejects(registry.admit({ declaration_version: "bad" }), answeredBy("declarations.admit", 400));
});

test("an introspection the server refused is the server's answer passed through, not an observed token state", async () => {
  await Promise.all(
    [401, 404, 500].map(async (status) => {
      const { http } = fakeServer((call) =>
        call.url.endsWith("/pdpp/v1/owner/token")
          ? json({ access_token: "owner-bearer" })
          : json({ error: "x" }, status)
      );
      const { tokens } = vanaFamilies(config, http);
      await assert.rejects(
        tokens?.introspect("t") ?? Promise.reject(new Error("no tokens family")),
        answeredBy("introspect", status)
      );
    })
  );
});

test("without a publisher's declaration the suite reports the source-declaration records not applicable", async () => {
  const offered = vanaFamilies(config);
  assert.equal(offered.sourceArtifacts, undefined);
  const report = await assessFamilies({ targetId: "t", targetVersion: "v", families: offered }, ["resource-server", "authorization-server"]);
  const scoped = report.records.filter(({ record }) => record.role === "source-declaration");
  assert.ok(scoped.length > 0);
  for (const row of scoped) {
    assert.equal(row.state, "not-applicable", row.record.id);
  }
});
