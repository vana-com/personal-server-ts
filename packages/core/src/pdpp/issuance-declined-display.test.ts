/**
 * Core 7.2-13: declaration display text shown on an earlier consent step that
 * affected an owner choice is recorded in retained consent evidence, or shown
 * again on final review and bound there.
 *
 * The review before the owner chooses shows every requested stream with its
 * declared label. A stream the owner declines is listed by name only on the
 * review the owner approves, so its label is recorded in the consent evidence.
 */

import { describe, expect, it } from "vitest";
import { issueGrant } from "./issuance.js";
import { buildConsentReview, type RequesterIdentity } from "./review.js";
import { resolveSelection, type InstanceInventory } from "./resolve.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  type DeclarationSnapshot,
  type OwnerChoices,
  type SelectionRequest,
} from "./index.js";

const snapshot: DeclarationSnapshot = {
  source_id: "https://data.example.com/chat",
  source_kind: "connector",
  version: "1",
  digest: "b".repeat(64),
  display: { name: "Chat" },
  streams: [
    {
      name: "messages",
      display: { label: { en: "Your messages", fr: "Vos messages" } },
      fields: ["id", "body"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
    {
      name: "contacts",
      description: "People you chat with",
      display: {
        label: { en: "Who you chat with", fr: "Vos contacts" },
        detail: { en: "Names and handles", fr: "Noms et pseudos" },
      },
      fields: ["id", "name"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};

const inventory: InstanceInventory = { eligibleFor: () => ["account_a"] };

const requester: RequesterIdentity = {
  client_id: "app_example",
  display_name: "App Example",
  app_approved: false,
};

const request: SelectionRequest = {
  type: PDPP_DATA_ACCESS_TYPE,
  source: { id: snapshot.source_id },
  purpose_code: "https://pdpp.dev/purpose/personalization",
  access_mode: "single_use",
  streams: [
    { name: "messages", necessity: "required", fields: ["id", "body"] },
    { name: "contacts", necessity: "optional", fields: ["id", "name"] },
  ],
};

/** Approve the review that the owner's choices produce, as the Account does. */
function approve(ownerChoices?: OwnerChoices, languagePriority?: string[]) {
  const resolution = resolveSelection(
    request,
    snapshot,
    inventory,
    ownerChoices,
  );
  if (!resolution.ok) throw new Error(resolution.failure.code);
  const review = buildConsentReview({
    subjectId: "subject_example",
    request,
    snapshot,
    resolvedStreams: resolution.streams,
    omittedStreams: resolution.omittedStreams,
    requester,
    languagePriority,
  });
  const result = issueGrant({
    subjectId: "subject_example",
    request,
    snapshot,
    inventory,
    ownerChoices,
    requester,
    approvedReviewDigest: review.review_digest,
    languagePriority,
    now: new Date("2026-12-11T18:00:00Z"),
  });
  if (!result.ok) throw new Error(result.failure.code);
  return { result, review };
}

const retained = (evidence: unknown) =>
  (
    evidence as {
      displayed?: {
        display_values: { id: string; value: string; language?: string }[];
      };
    }
  ).displayed?.display_values;

describe("display text of a declined stream (Core 7.2-13)", () => {
  it("is recorded in retained consent evidence, in the language the review chose", () => {
    const { result, review } = approve({ declined_streams: ["contacts"] }, [
      "fr",
    ]);
    const values = retained(result.consentEvidence);
    expect(values).toContainEqual({
      id: "streams[contacts].display.label",
      value: "Vos contacts",
      language: "fr",
    });
    expect(values).toContainEqual({
      id: "streams[contacts].display.detail",
      value: "Noms et pseudos",
      language: "fr",
    });
    expect(values).toContainEqual(
      expect.objectContaining({ id: "streams[contacts].description" }),
    );
    // The approved review keeps naming the declined stream only by name.
    expect(review.data.omitted_streams).toEqual(["contacts"]);
    expect(
      review.display_values?.some(({ id }) =>
        id.startsWith("streams[contacts]"),
      ),
    ).toBe(false);
  });

  it("does not repeat the source name or a kept stream's text", () => {
    const { result } = approve({ declined_streams: ["contacts"] }, ["en"]);
    const ids = (retained(result.consentEvidence) ?? []).map(({ id }) => id);
    expect(ids.filter((id) => id === "display.name")).toHaveLength(1);
    expect(
      ids.filter((id) => id === "streams[messages].display.label"),
    ).toHaveLength(1);
  });

  it("adds nothing when the owner narrows fields and declines no stream", () => {
    const { result, review } = approve({ fields: { messages: ["id"] } }, [
      "en",
    ]);
    expect(retained(result.consentEvidence)).toEqual(review.display_values);
  });
});
