// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { vanaErasureConfirmation, vanaNarrowing } from "../src/vana-ps-owner-ending.ts";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function routes(answer: (url: URL) => Response, ended: string[] = []) {
  return {
    baseUrl: "http://ps.test",
    end: (id: string, disposition: "keep" | "delete") => {
      ended.push(`${id}:${disposition}`);
      return Promise.resolve();
    },
    http: ((input: unknown) => Promise.resolve(answer(new URL(String(input))))) as typeof fetch,
    ownerFor: (source: string) => Promise.resolve(`owner-${source}`),
    sources: () => ["a", "b"],
  };
}

test("narrowing reads the server's keep and delete statements and ends through the owner ending", async () => {
  const ended: string[] = [];
  const open = vanaNarrowing(
    routes((url) => {
      assert.equal(url.pathname, "/pdpp/v1/owner/grants/affected");
      assert.equal(url.searchParams.get("action"), "narrowing");
      return json({
        grants: [
          {
            grant_id: "g1",
            preselected: null,
            options: { keep: { surviving_use: "Keep text.", retention_limit: "Limit." }, delete: { statements: ["Delete one.", "Two."] } },
          },
        ],
      });
    }, ended)
  );
  const review = await open("g1");
  assert.equal(review?.keep, "Keep text.\nLimit.");
  assert.equal(review?.delete, "Delete one.\nTwo.");
  assert.equal(review?.preselected, null);
  await review?.finish("keep");
  assert.deepEqual(ended, ["g1:keep"]);
});

test("narrowing gives no review when the server shows no entry or no option text", async () => {
  assert.equal(await vanaNarrowing(routes(() => json({ grants: [] })))("g1"), null);
  assert.equal(await vanaNarrowing(routes(() => json({ grants: [{ grant_id: "g1", options: {} }] })))("g1"), null);
});

test("a source whose token the server does not serve is skipped; another refusal is the product's answer", async () => {
  let calls = 0;
  const open = vanaNarrowing(
    routes(() => {
      calls += 1;
      return calls === 1
        ? json({}, 403)
        : json({ grants: [{ grant_id: "g1", options: { keep: { surviving_use: "k" }, delete: { statements: ["d"] } } }] });
    })
  );
  assert.equal((await open("g1"))?.keep, "k");
  await assert.rejects(vanaNarrowing(routes(() => json({}, 500)))("g1"));
});

test("erasure confirmation reads duties and the no-proof statement from the grant's delete statements", async () => {
  const view = (statements: string[]) =>
    routes(() => json({ grants: [{ grant_id: "g1", lifecycle: { erasure: { statements } } }] }));
  assert.deepEqual(
    await vanaErasureConfirmation(
      view(["The app must stop using covered data as soon as practicable.", "These are duties of a conforming app, not proof of remote deletion."])
    )("g1"),
    { clientDutiesShown: true, remoteDeletionUnproven: true }
  );
  assert.deepEqual(await vanaErasureConfirmation(view(["The app learns of this request later."]))("g1"), {
    clientDutiesShown: false,
    remoteDeletionUnproven: false,
  });
  assert.equal(await vanaErasureConfirmation(view([]))("g1"), null);
});
