// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import type { TargetAdapter } from "@pdpp/conformance-suite";
import { vanaF35IssueGrant, vanaF35PrivacyFixture, vanaF35StageApproval } from "../src/vana-fan-f35.ts";

const DATA_ACCESS = "https://pdpp.dev/data-access";
const request = { streams: [{ name: "s", fields: ["f"] }] };

test("f35 stageApproval wrapper adds requestClientId and format", async () => {
  const stage = (approvalArtifact: boolean) =>
    ({
      handle: "s",
      approve: async () => null,
      ...(approvalArtifact ? { approvalArtifact: async () => ({}) } : {}),
    }) as Awaited<ReturnType<NonNullable<TargetAdapter["stageApproval"]>>>;
  const adapter = { stageApproval: async () => stage(true) } as never;
  const wrapped = vanaF35StageApproval(adapter, "client-x");
  const staged = await wrapped(request);
  assert.equal(staged?.requestClientId, "client-x");
  assert.equal(staged?.approvalArtifactFormat, "consent-review-model-v1");

  const bare = vanaF35StageApproval({ stageApproval: async () => stage(false) } as never, "client-x");
  const noArtifact = await bare(request);
  assert.equal(noArtifact?.requestClientId, "client-x");
  assert.equal("approvalArtifactFormat" in (noArtifact ?? {}), false);

  const none = vanaF35StageApproval({ stageApproval: async () => null } as never, "client-x");
  assert.equal(await none(request), null);
});

test("f35 issueGrant wrapper reads rawGrant from the token response", async () => {
  const tokenRequest = { method: "POST", url: "http://ps.test/token", headerNames: ["content-type"] };
  const base = {
    accessToken: "t",
    grantId: "g",
    tokenRequest,
    tokenResponseStatus: 200,
    tokenResponseBody: { authorization_details: [{ type: DATA_ACCESS, grant: { grant_id: "g" } }] },
  };
  const issue = (issued: unknown) => vanaF35IssueGrant({ issueGrant: async () => issued as never });

  const read = await issue(base)(request);
  assert.deepEqual(read?.rawGrant, { grant_id: "g" });
  assert.deepEqual(read?.rawGrantExchange, { request: tokenRequest, status: 200 });

  const existing = { rawGrant: { kept: true }, rawGrantExchange: undefined, ...base };
  assert.deepEqual((await issue(existing)(request))?.rawGrant, { kept: true });

  const noEntry = { ...base, tokenResponseBody: { authorization_details: [{ type: "other", grant: {} }] } };
  assert.equal((await issue(noEntry)(request))?.rawGrant, undefined);

  assert.equal(await issue(null)(request), null);
});

test("f35 privacy fixture maps the approved instance to the client handle", async () => {
  const fixture = (instanceId: string) =>
    ({
      successful: {
        tokenResponse: { access_token: "tok" },
        approved: { sourceId: "src", stream: "s", instanceId },
        unapproved: [],
      },
    }) as never;
  const config = { baseUrl: "http://ps.test", clientId: "c", ownerBootstrapToken: "boot", purposeCode: "p", redirectUri: "r" };
  const stubHttp = (bindings: unknown[]) =>
    (async (url: string | URL | Request) => {
      if (String(url).endsWith("/pdpp/v1/owner/token")) {
        return new Response(JSON.stringify({ access_token: "owner" }), { status: 200 });
      }
      return new Response(JSON.stringify({ pdpp_instance_bindings: bindings }), { status: 200 });
    }) as typeof fetch;
  const bindings = [{ stream: "s", instance_id: "h1", rs_instance: "i1" }];

  const mapped = await vanaF35PrivacyFixture(config, async () => fixture("i1"), stubHttp(bindings))();
  assert.equal(mapped?.successful?.approved.instanceId, "h1");

  const inner = fixture("i9");
  const unchanged = await vanaF35PrivacyFixture(config, async () => inner, stubHttp(bindings))();
  assert.equal(unchanged, inner);
});
