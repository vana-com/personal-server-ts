/**
 * AS-28: an instant-type time boundary the owner reviewed is kept exactly —
 * same string, no rounding, no zone change — in the review, the issued grant
 * and the retained consent evidence. The window sits beside the required
 * fields in `ConsentEvidence.streams`, copied from the reviewed model that
 * `review_digest` binds.
 */
import { describe, expect, it } from "vitest";
import { issueGrant } from "./issuance.js";
import { resolveSelection, type InstanceInventory } from "./resolve.js";
import { buildConsentReview, type RequesterIdentity } from "./review.js";
import {
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_DATA_ACCESS_TYPE_V02,
  type DeclarationSnapshot,
  type OwnerChoices,
  type SelectionRequest,
} from "./types.js";

const snapshot: DeclarationSnapshot = {
  source_id: "s",
  source_kind: "connector",
  version: "D1",
  digest: "d",
  streams: [
    {
      name: "events",
      fields: ["id", "at", "note"],
      required_fields: ["id"],
      consent_time_field: "at",
      schema: { properties: { at: { type: "string", format: "date-time" } } },
      primary_key: ["id"],
    },
    {
      name: "days",
      fields: ["id", "day"],
      required_fields: ["id"],
      consent_time_field: "day",
      schema: { properties: { day: { type: "string", format: "date" } } },
      primary_key: ["id"],
    },
    {
      name: "unbounded",
      fields: ["id", "at"],
      required_fields: ["id"],
      consent_time_field: "at",
      schema: { properties: { at: { type: "string", format: "date-time" } } },
      primary_key: ["id"],
    },
    {
      name: "plain",
      fields: ["id", "name"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};
const inventory: InstanceInventory = { eligibleFor: () => ["i"] };
const requester: RequesterIdentity = {
  client_id: "c",
  display_name: "C",
  app_approved: false,
};

// Sub-second and offset forms the product accepts; none is already in UTC
// whole seconds, so any rounding or zone change would show.
const SINCE = "2025-01-01T00:00:00.123456789+05:30";
const UNTIL = "2026-01-01T12:00:00.5-08:00";

const request = (
  type: string,
  streams: SelectionRequest["streams"],
): SelectionRequest =>
  ({
    type,
    source: { id: "s" },
    purpose_code: "https://pdpp.dev/purpose/analytics",
    access_mode: "continuous",
    streams,
  }) as SelectionRequest;

function approve(selection: SelectionRequest, ownerChoices?: OwnerChoices) {
  const resolved = resolveSelection(
    selection,
    snapshot,
    inventory,
    ownerChoices,
  );
  if (!resolved.ok) throw Error("the ordinary selection did not resolve");
  const review = buildConsentReview({
    subjectId: "sub",
    request: selection,
    snapshot,
    resolvedStreams: resolved.streams,
    requester,
  });
  const issued = issueGrant({
    subjectId: "sub",
    request: selection,
    snapshot,
    inventory,
    ownerChoices,
    requester,
    approvedReviewDigest: review.review_digest,
  });
  if (!issued.ok) throw Error("the reviewed selection was not issued");
  return { review, issued };
}

describe("AS-28 retained time window", () => {
  it("keeps an instant window byte-for-byte from the reviewed model", () => {
    const { review, issued } = approve(
      request(PDPP_DATA_ACCESS_TYPE_CANDIDATE, [
        {
          name: "events",
          necessity: "required",
          fields: ["note"],
          time_range: { since: SINCE, until: UNTIL },
        },
      ]),
    );
    expect(review.data.streams[0]?.time_constraint).toMatchObject({
      since: SINCE,
      until: UNTIL,
    });
    expect(issued.consentEvidence.streams).toEqual([
      {
        name: "events",
        required_fields: ["id"],
        time_window: { type: "date-time", since: SINCE, until: UNTIL },
      },
    ]);
    // The string survives a store round trip unchanged too.
    const stored = JSON.parse(JSON.stringify(issued.consentEvidence));
    expect(stored.streams[0].time_window.since).toBe(SINCE);
    expect(stored.streams[0].time_window.until).toBe(UNTIL);
  });

  it("keeps a date window and a one-sided window as reviewed", () => {
    const { issued } = approve(
      request(PDPP_DATA_ACCESS_TYPE_CANDIDATE, [
        {
          name: "days",
          necessity: "required",
          time_range: { since: "2025-02-03", until: "2025-03-04" },
        },
        {
          name: "events",
          necessity: "required",
          time_range: { until: UNTIL },
        },
      ]),
    );
    expect(issued.consentEvidence.streams).toEqual([
      {
        name: "days",
        required_fields: ["id"],
        time_window: { type: "date", since: "2025-02-03", until: "2025-03-04" },
      },
      {
        name: "events",
        required_fields: ["id"],
        time_window: { type: "date-time", until: UNTIL },
      },
    ]);
  });

  it("keeps no window for a stream the owner reviewed without one", () => {
    const { issued } = approve(
      request(PDPP_DATA_ACCESS_TYPE_CANDIDATE, [
        {
          name: "events",
          necessity: "required",
          time_range: { since: SINCE },
        },
        // A time-capable stream and a stream with no time field, both unbounded.
        { name: "unbounded", necessity: "required" },
        { name: "plain", necessity: "required" },
      ]),
    );
    const byName = Object.fromEntries(
      (issued.consentEvidence.streams ?? []).map((s) => [s.name, s]),
    );
    expect(byName.events?.time_window).toEqual({
      type: "date-time",
      since: SINCE,
    });
    for (const name of ["unbounded", "plain"]) {
      expect(byName[name]).toBeDefined();
      expect(byName[name]).not.toHaveProperty("time_window");
    }
  });

  it("keeps exactly the window the issued grant carries, including an owner's narrowing", () => {
    const narrowed = {
      since: "2025-06-01T08:30:00.25+02:00",
      until: "2025-09-01T00:00:00Z",
    };
    const { issued } = approve(
      request(PDPP_DATA_ACCESS_TYPE_CANDIDATE, [
        {
          name: "events",
          necessity: "required",
          time_range: { since: SINCE, until: UNTIL },
        },
      ]),
      { time_ranges: { events: narrowed } },
    );
    const granted = issued.grant.streams[0]?.time_constraint;
    expect(granted).toMatchObject(narrowed);
    expect(issued.consentEvidence.streams?.[0]?.time_window).toEqual({
      type: granted?.type,
      since: granted?.since,
      until: granted?.until,
    });
    expect(issued.consentEvidence.streams?.[0]?.time_window?.since).toBe(
      narrowed.since,
    );
  });

  it("keeps the window of a private-v0.2 approval, which has no declared type", () => {
    const { issued } = approve(
      request(PDPP_DATA_ACCESS_TYPE_V02, [
        {
          name: "events",
          necessity: "required",
          time_range: { since: "2025-01-01T00:00:00Z", until: UNTIL },
        },
      ]),
    );
    expect(issued.consentEvidence.streams?.[0]?.time_window).toEqual({
      since: "2025-01-01T00:00:00Z",
      until: UNTIL,
    });
    expect(issued.consentEvidence.streams?.[0]).not.toHaveProperty(
      "required_fields",
    );
    // The v0.2 review shows the declared format, but the grant carries none
    // and the retained window follows the grant.
    expect(issued.grant.streams[0]?.time_constraint).not.toHaveProperty("type");
  });

  it("shows a v0.2 reviewer the declared format of the time field", () => {
    const { review } = approve(
      request(PDPP_DATA_ACCESS_TYPE_V02, [
        {
          name: "days",
          necessity: "required",
          time_range: { since: "2025-02-03" },
        },
      ]),
    );
    expect(review.data.streams[0]?.time_constraint?.type).toBe("date");
  });
});
