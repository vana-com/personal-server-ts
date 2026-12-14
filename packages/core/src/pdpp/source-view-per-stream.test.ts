/**
 * A source-level view applies to each stream through the fields that stream
 * declares. Admission accepts a source-level view when SOME stream declares
 * each of its fields (declaration.ts); this file shows the three places that
 * later resolve such a view agree with that rule, using a snapshot that came
 * out of `parseDeclaration` itself:
 *
 *   - consent expansion       (resolve.ts / selection.ts expandedRequestFields)
 *   - owner stream metadata   (pdpp-http/stream-declarations.ts)
 *   - owner-token view reads  (api/pdpp-records-list.ts ownerViewFields)
 *
 * and that a view naming a field no stream declares never reaches them. The
 * request check (selection.ts validateSelectionRequest) applies the same
 * per-stream filter, so a client asking one stream for the shared view is
 * accepted and gets that stream's own fields.
 */

import { describe, expect, it } from "vitest";
import { ownerViewFields } from "../api/pdpp-records-list.js";
import { toStreamDeclarations } from "../pdpp-http/stream-declarations.js";
import { parseDeclaration } from "./declaration.js";
import { resolveSelection, type InstanceInventory } from "./resolve.js";
import { validateSelectionRequest } from "./selection.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  type DeclarationSnapshot,
  type SelectionRequest,
} from "./types.js";

const SOURCE_ID = "https://registry.pdpp.dev/connectors/shared-views";

function declaration(views: unknown[]): string {
  return JSON.stringify({
    source_id: SOURCE_ID,
    source_kind: "connector",
    version: "2026-12-11",
    streams: [
      {
        name: "tracks",
        fields: ["id", "title", "artist"],
        required_fields: ["id"],
        primary_key: ["id"],
      },
      {
        name: "notes",
        fields: ["id", "body"],
        required_fields: ["id"],
        primary_key: ["id"],
      },
      {
        name: "tags",
        fields: ["id"],
        required_fields: ["id"],
        primary_key: ["id"],
      },
      // Shares no field with the view below: the empty-intersection case.
      {
        name: "audit",
        fields: ["ts"],
        required_fields: ["ts"],
        primary_key: ["ts"],
      },
    ],
    views,
  });
}

function admit(views: unknown[]): DeclarationSnapshot {
  const parsed = parseDeclaration(declaration(views), SOURCE_ID);
  if (!parsed.ok) throw Error(parsed.failure.message);
  return parsed.snapshot;
}

// `title` exists only on tracks, `body` only on notes, `id` on all three.
const sharedViews = [{ id: "summary", fields: ["id", "title", "body"] }];

const inventory: InstanceInventory = { eligibleFor: () => ["account-a"] };

function request(stream: string): SelectionRequest {
  return {
    type: PDPP_DATA_ACCESS_TYPE,
    source: { id: SOURCE_ID },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "single_use",
    streams: [{ name: stream, view: "summary" }],
  };
}

describe("a source-level view naming fields only some streams have", () => {
  const snapshot = admit(sharedViews);

  it("is admitted", () => {
    expect(snapshot.views?.map((view) => view.name)).toEqual(["summary"]);
  });

  it.each([
    ["tracks", ["id", "title"]],
    ["notes", ["id", "body"]],
    ["tags", ["id"]],
  ])("consent expands it on %s to that stream's own fields", (stream, want) => {
    const result = resolveSelection(request(stream), snapshot, inventory);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect([...result.streams[0].fields].sort()).toEqual([...want].sort());
  });

  it.each([
    ["tracks", ["id", "title"]],
    ["notes", ["id", "body"]],
  ])(
    "owner metadata lists it on %s as that stream's own fields",
    (stream, want) => {
      const metadata = toStreamDeclarations(snapshot).find(
        (s) => s.name === stream,
      );
      expect(metadata?.views).toEqual([{ id: "summary", fields: want }]);
    },
  );

  it("owner metadata leaves it off a stream that has none of its fields", () => {
    const only = admit([{ id: "narrow", fields: ["title"] }]);
    const tags = toStreamDeclarations(only).find((s) => s.name === "tags");
    expect(tags?.views).toEqual([]);
  });

  it.each([
    ["tracks", ["id", "title"]],
    ["notes", ["id", "body"]],
  ])(
    "an owner token reading %s with view=summary gets that stream's fields",
    (stream, want) => {
      const metadata = toStreamDeclarations(snapshot).find(
        (s) => s.name === stream,
      );
      const fields = ownerViewFields(metadata, "summary");
      expect([...(fields ?? [])].sort()).toEqual([...want].sort());
    },
  );
});

describe("a source-level view naming a field no stream declares", () => {
  it("is refused at admission, so no later step ever sees it", () => {
    const parsed = parseDeclaration(
      declaration([{ id: "summary", fields: ["id", "title", "subtitle"] }]),
      SOURCE_ID,
    );
    if (parsed.ok) throw Error("a view over an undeclared field was admitted");
    expect(parsed.failure.code).toBe("invalid_document");
    expect(parsed.failure.message).toContain(
      "view 'summary' names fields no stream declares: subtitle",
    );
  });
});

describe("request validation of a source-level view on one stream", () => {
  const snapshot = admit(sharedViews);

  it.each([
    ["tracks", ["id", "title"]],
    ["notes", ["id", "body"]],
    ["tags", ["id"]],
  ])(
    "accepts the shared view on %s and resolves it to that stream's fields",
    (stream, want) => {
      const request_ = request(stream);
      expect(validateSelectionRequest(request_, snapshot)).toEqual({
        ok: true,
      });
      const result = resolveSelection(request_, snapshot, inventory);
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect([...result.streams[0].fields].sort()).toEqual([...want].sort());
    },
  );

  it("refuses it, as an unknown view, on a stream that has none of its fields", () => {
    // Owner metadata lists no such view for the stream, so the client cannot
    // have been offered it: the same answer as a view that does not exist.
    const result = validateSelectionRequest(request("audit"), snapshot);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("unknown_view");
    expect(result.failure.message).toContain(
      "names no field of stream 'audit'",
    );
  });

  it("still refuses a view name the source does not define", () => {
    const missing: SelectionRequest = {
      ...request("notes"),
      streams: [{ name: "notes", view: "nonexistent" }],
    };
    const result = validateSelectionRequest(missing, snapshot);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("unknown_view");
  });

  it("still refuses a stream-local view naming a field its stream lacks", () => {
    // Not reachable through parseDeclaration (admission refuses it), so the
    // snapshot is built by hand: the check must hold for a retained one too.
    const local: DeclarationSnapshot = {
      ...snapshot,
      streams: snapshot.streams.map((stream) =>
        stream.name === "notes"
          ? { ...stream, views: [{ name: "summary", fields: ["id", "title"] }] }
          : stream,
      ),
    };
    const result = validateSelectionRequest(request("notes"), local);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("unknown_field");
    expect(result.failure.message).toContain(
      "absent from stream 'notes': title",
    );
  });

  it("still refuses a retained source-level view naming a field no stream declares", () => {
    const retained: DeclarationSnapshot = {
      ...snapshot,
      views: [{ name: "summary", fields: ["id", "subtitle"] }],
    };
    const result = validateSelectionRequest(request("notes"), retained);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.failure.code).toBe("unknown_field");
    expect(result.failure.message).toContain("subtitle");
  });
});
