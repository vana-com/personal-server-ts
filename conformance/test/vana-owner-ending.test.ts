// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { WHY } from "../src/vana-owner-action-path.ts";
import { finishNarrowing, vanaErasureConfirmation, vanaNarrowing } from "../src/vana-ps-owner-ending.ts";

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
      view([
        "The app must stop using the data this request covers as soon as practicable after it receives this request: within 48 hours after this access ends if it receives the request by then, and at once if it receives it later.",
        "These are duties the app must follow. They are not proof of remote deletion, and your server cannot check that the app followed them.",
      ])
    )("g1"),
    { clientDutiesShown: true, remoteDeletionUnproven: true }
  );
  // Near-miss: the duties are stated, but nothing says they are not proof that the app deleted.
  assert.deepEqual(
    await vanaErasureConfirmation(
      view(["It must delete that data within 30 days of receiving the request.", "These are duties the app must follow."])
    )("g1"),
    { clientDutiesShown: true, remoteDeletionUnproven: false }
  );
  assert.deepEqual(await vanaErasureConfirmation(view(["The app learns of this request later."]))("g1"), {
    clientDutiesShown: false,
    remoteDeletionUnproven: false,
  });
  assert.equal(await vanaErasureConfirmation(view([]))("g1"), null);
});

test("the ending after a narrowing carries the reason the screen path decided on, and is not made twice when the screen pressed it", async () => {
  const calls: string[] = [];
  const base = {
    ...routes(() => json({})),
    end: (id: string, disposition: "keep" | "delete", _by?: string, why?: string) => {
      calls.push(`end ${id}:${disposition}:${why ?? "no reason given"}`);
      return Promise.resolve();
    },
  };
  await finishNarrowing({ ...base, narrow: async () => ({ route: WHY.timed }) }, "g1", "keep", "a", true);
  await finishNarrowing({ ...base, narrow: async () => ({ route: WHY.noControl }) }, "g2", "delete", "a", true);
  await finishNarrowing({ ...base, narrow: async () => true }, "g3", "keep", "a", true);
  await finishNarrowing(base, "g4", "keep", "a", false);
  assert.deepEqual(calls, [`end g1:keep:${WHY.timed}`, `end g2:delete:${WHY.noControl}`, "end g4:keep:no reason given"]);
});
