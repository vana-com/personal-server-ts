/**
 * The candidate freezes each stream's schema-required fields in the grant
 * (`StreamGrant.required_fields`), and the RS takes the sparse-read floor from
 * that frozen set, never from a later declaration (request-resolution audit F3).
 */
import { expect, it } from "vitest";
import { resolveSelection } from "./resolve.js";
import { issueGrant } from "./issuance.js";
import { buildConsentReview } from "./review.js";
import {
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
  PDPP_DATA_ACCESS_TYPE_V02,
  PDPP_GRANT_VERSION_CANDIDATE,
  type DeclarationSnapshot,
  type SelectionRequest,
} from "./types.js";
import { resolveReadScope } from "../storage/pdpp-records/enforcement.js";
import type { StreamDeclaration } from "../storage/pdpp-records/stream-declaration.js";
import type { Grant } from "../ports/pdpp-auth.js";

const snapshot: DeclarationSnapshot = {
  source_id: "s",
  source_kind: "connector",
  version: "D1",
  digest: "d",
  streams: [
    {
      name: "contacts",
      fields: ["id", "name", "secret"],
      required_fields: ["id"],
      primary_key: ["id"],
    },
  ],
};
const request = (type: string): SelectionRequest =>
  ({
    type,
    source: { id: "s" },
    purpose_code: "https://pdpp.dev/purpose/analytics",
    access_mode: "continuous",
    streams: [
      { name: "contacts", necessity: "required", fields: ["name", "secret"] },
    ],
  }) as SelectionRequest;

it("issues the candidate grant with its frozen required-field floor", () => {
  const resolved = resolveSelection(
    request(PDPP_DATA_ACCESS_TYPE_CANDIDATE),
    snapshot,
    { eligibleFor: () => ["i"] },
  );
  expect(resolved.ok).toBe(true);
  if (!resolved.ok) return;
  expect(resolved.streams[0]).toMatchObject({
    fields: ["name", "secret", "id"],
    required_fields: ["id"],
  });
});

it("leaves current and private-v0.2 grants without the candidate member", () => {
  const resolved = resolveSelection(
    request(PDPP_DATA_ACCESS_TYPE_V02),
    snapshot,
    { eligibleFor: () => ["i"] },
  );
  expect(resolved.ok && resolved.streams[0]).not.toHaveProperty(
    "required_fields",
  );
});

// D2: the current declaration now also requires `secret`.
const d2: StreamDeclaration = {
  name: "contacts",
  semantics: "mutable_state",
  primaryKey: ["id"],
  requiredFields: ["id", "secret"],
  declaredFields: ["id", "name", "secret"],
};
const candidateGrant = (stream: Record<string, unknown>): Grant => ({
  version: PDPP_GRANT_VERSION_CANDIDATE,
  grant_id: "g",
  issued_at: "2026-01-01T00:00:00Z",
  subject: { id: "sub" },
  client: { client_id: "c" },
  source: { kind: "connector", id: "s" },
  source_declaration: { version: "D1" },
  purpose_code: "https://pdpp.dev/purpose/test",
  access_mode: "continuous",
  streams: [
    {
      name: "contacts",
      instance_ids: ["i"],
      fields: ["id", "name", "secret"],
      ...stream,
    } as Grant["streams"][number],
  ],
});
const read = (grant: Grant, fields?: string[]) =>
  resolveReadScope(
    { active: true, tokenKind: "client", subjectId: "sub", grant },
    "contacts",
    d2,
    fields,
  );

it("takes a candidate sparse-read floor from the grant, not a newer declaration", () => {
  expect(
    read(candidateGrant({ required_fields: ["id"] }), ["name"]).fields,
  ).toEqual(["name", "id"]);
});

it("refuses a candidate grant that froze no required-field floor", () => {
  expect(() => read(candidateGrant({}), ["name"])).toThrow(
    expect.objectContaining({ code: "grant_invalid" }),
  );
});

it("keeps the floor when an owner choice leaves a required field out", () => {
  const resolved = resolveSelection(
    request(PDPP_DATA_ACCESS_TYPE_CANDIDATE),
    snapshot,
    { eligibleFor: () => ["i"] },
    { fields: { contacts: ["name"] } },
  );
  expect(resolved.ok && resolved.streams[0]).toMatchObject({
    fields: ["name", "id"],
    required_fields: ["id"],
  });
});

it("shows each review stream's required fields, as resolution freezes them", async () => {
  const { buildConsentReview } = await import("./review.js");
  const resolved = resolveSelection(
    request(PDPP_DATA_ACCESS_TYPE_CANDIDATE),
    snapshot,
    { eligibleFor: () => ["i"] },
  );
  expect(resolved.ok).toBe(true);
  if (!resolved.ok) return;
  const review = buildConsentReview({
    commitments: {
      purpose_code: "https://pdpp.dev/purpose/analytics",
      retention: undefined,
      evidence: {},
    } as never,
    subjectId: "sub",
    request: request(PDPP_DATA_ACCESS_TYPE_CANDIDATE),
    snapshot,
    resolvedStreams: resolved.streams,
    requester: { client_id: "c", display_name: "C", app_approved: false },
  } as never);
  expect(review.data.streams[0]?.required_fields).toEqual(["id"]);
});

it.each([false, true])(
  "retains the exact per-stream floor from final review, including an empty set (multiple: %s)",
  (multiple) => {
    const streams = [
      ...snapshot.streams,
      ...(multiple
        ? [
            {
              name: "albums",
              fields: ["id", "title"],
              required_fields: ["title"],
              primary_key: ["id"],
            },
            {
              name: "artists",
              fields: ["id", "name"],
              required_fields: [],
              primary_key: ["id"],
            },
          ]
        : []),
    ];
    const declared = { ...snapshot, streams };
    const selected: SelectionRequest = {
      ...request(PDPP_DATA_ACCESS_TYPE_CANDIDATE),
      streams: streams.map(({ name, fields }) => ({
        name,
        necessity: "required",
        fields,
      })),
    };
    const requester = {
      client_id: "c",
      display_name: "C",
      app_approved: false,
    };
    const inventory = { eligibleFor: () => ["i"] };
    const resolve = resolveSelection(selected, declared, inventory);
    if (!resolve.ok) throw Error("the ordinary selection did not resolve");
    const review = buildConsentReview({
      subjectId: "sub",
      request: selected,
      snapshot: declared,
      resolvedStreams: resolve.streams,
      requester,
    });
    const expected = [
      { name: "contacts", required_fields: ["id"] },
      ...(multiple
        ? [
            { name: "albums", required_fields: ["title"] },
            { name: "artists", required_fields: [] },
          ]
        : []),
    ];
    const floors = (
      rows: readonly { name: string; required_fields?: string[] }[],
    ) => rows.map(({ name, required_fields }) => ({ name, required_fields }));
    expect(floors(review.data.streams)).toEqual(expected);
    const issue = {
      subjectId: "sub",
      request: selected,
      snapshot: declared,
      inventory,
      requester,
      approvedReviewDigest: review.review_digest,
    };
    const issued = issueGrant(issue);
    if (!issued.ok) throw Error("the reviewed selection was not issued");
    expect(floors(issued.grant.streams)).toEqual(expected);
    expect(issued.consentEvidence.streams).toEqual(expected);
    expect(issued.consentEvidence.review_digest).toBe(review.review_digest);

    // Change just the resolved floor, keeping names, selected field set, and
    // the synthetic declaration ID fixed. The approval cannot be reused.
    const shifted = {
      ...declared,
      streams: declared.streams.map((stream) =>
        stream.name === "contacts"
          ? { ...stream, required_fields: ["id", "name"] }
          : stream,
      ),
    };
    expect(issueGrant({ ...issue, snapshot: shifted })).toMatchObject({
      ok: false,
      failure: { code: "stale_approval" },
    });
  },
);
