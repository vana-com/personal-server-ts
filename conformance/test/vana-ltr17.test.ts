import assert from "node:assert/strict";
import { test } from "node:test";
import { ProductAnswer } from "@pdpp/conformance-suite";
import type { SelectionFixture } from "@pdpp/conformance-suite";
import { narrowingDisclosureReview, withNarrowingDisclosureReview, withOwnerReviewRefusal } from "../src/vana-ltr17.ts";

const DELETE =
  "Delete: the app must delete its copy from the old grant, subject to the stated exclusions. Only what the new grant covers can come back, by being read again under the new grant.";
const KEEP =
  "Keep: the app's existing copy stays usable under the old grant's terms after it ends, including data that the new grant does not cover.";

test("narrowing review is true only when the text states each Core 1530 effect, and never false", () => {
  assert.equal(narrowingDisclosureReview("delete", DELETE), true);
  assert.equal(narrowingDisclosureReview("keep", KEEP), true);
  assert.equal(narrowingDisclosureReview("delete", "Delete: the app deletes data."), null);
  assert.equal(narrowingDisclosureReview("keep", DELETE), null);
});

test("the review member is added on the authorization family and its own members stay reachable", async () => {
  const family = { get limits() { return ["a"]; } } as never;
  const wrapped = withNarrowingDisclosureReview({ authorization: family });
  const authorization = wrapped.authorization as unknown as {
    limits: string[];
    reviewNarrowingDisclosure: (id: string, option: "keep" | "delete", text: string) => Promise<boolean | null>;
  };
  assert.deepEqual(authorization.limits, ["a"]);
  assert.equal(await authorization.reviewNarrowingDisclosure("g", "keep", KEEP), true);
  assert.deepEqual(withNarrowingDisclosureReview({}), {});
});

function fixtureChoosing(choose: () => Promise<never>): () => Promise<SelectionFixture | null> {
  return async () =>
    ({
      submit: async () => ({ outcome: { status: 201 }, choose }),
    }) as unknown as SelectionFixture;
}

test("a 400 from the owner review becomes a refusal decision carrying the product's own status and code", async () => {
  const answer = new ProductAnswer("authorization.review", { status: 400, body: { error: "access_denied" } });
  const fixture = await withOwnerReviewRefusal(fixtureChoosing(() => Promise.reject(answer)))();
  const staged = await fixture?.submit([]);
  const chosen = await staged?.choose?.({ streams: [] });
  assert.deepEqual(chosen, { refusal: { outcome: { status: 400, errorCode: "access_denied", body: { error: "access_denied" } } } });
});

test("a 403 from the owner review and a non-product error still throw", async () => {
  const forbidden = new ProductAnswer("authorization.review", { status: 403, body: { error: "access_denied" } });
  const fixture = await withOwnerReviewRefusal(fixtureChoosing(() => Promise.reject(forbidden)))();
  await assert.rejects(async () => (await fixture?.submit([]))?.choose?.({ streams: [] }), forbidden);
  const broken = new Error("boom");
  const other = await withOwnerReviewRefusal(fixtureChoosing(() => Promise.reject(broken)))();
  await assert.rejects(async () => (await other?.submit([]))?.choose?.({ streams: [] }), broken);
});
