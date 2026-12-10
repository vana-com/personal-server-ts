import assert from "node:assert/strict";
import { test } from "node:test";
import { finalApprovalReview, type PageReview } from "./vana-ps-page.ts";

const redirect = { kind: "redirect", location: "https://client.invalid/callback" } as const;

test("a refreshed approval can only use the terms captured on its final review", () => {
  const capture = {
    envelope: { review: { streams: ["fixture_items"] } },
    html: "<main>fixture_items</main>",
    observed: {} as PageReview["observed"],
  };
  assert.equal(finalApprovalReview(redirect), undefined, "no refresh leaves the original review as the source");
  assert.equal(finalApprovalReview({ ...redirect, approvedRefreshedReview: true }), null, "a missing refreshed review has no fallback");
  assert.deepEqual(finalApprovalReview({ ...redirect, approvedRefreshedReview: true, finalReview: capture }), capture);

  const unchanged = { ...capture, html: "<main>fixture_items and declined_items</main>" };
  assert.equal(
    finalApprovalReview({ ...redirect, approvedRefreshedReview: true, finalReview: unchanged })?.html,
    unchanged.html,
    "keep a genuinely unchanged final review so the conformance verdict can fail"
  );
});
