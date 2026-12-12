/**
 * Core L1189 / AS item 11: a `resources` value is a canonical key string,
 * "the RFC 8785 serialization of the component array for compound keys". A
 * value is refused unless it is byte-equal to its own canonical encoding, on
 * both the public request check and the selection parser.
 */

import { describe, expect, it } from "vitest";
import { parseResourceKey } from "./resource-key.js";
import { validatePublicDetail } from "./public-validation.js";
import { validateSelectionRequest } from "./selection.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_V02,
  type DeclarationSnapshot,
  type SelectionRequest,
} from "./types.js";

const CANON = '["Catalogue A","Second"]';

const noncanonical: Array<[string, string]> = [
  ["leading space", ` ${CANON}`],
  ["trailing space", `${CANON} `],
  ["leading tab", `\t${CANON}`],
  ["trailing tab", `${CANON}\t`],
  ["leading line break", `\n${CANON}`],
  ["line break between members", '["Catalogue A",\n"Second"]'],
  ["unicode escape", '["\\u0043atalogue A","Second"]'],
  ["number component", '["Catalogue A",2]'],
];

const snapshot: DeclarationSnapshot = {
  source_id: "https://registry.pdpp.dev/connectors/test",
  source_kind: "connector",
  version: "2026-08-11",
  digest: "d".repeat(64),
  streams: [
    {
      name: "items",
      fields: ["a", "b"],
      required_fields: ["a"],
      consent_time_field: "b",
      schema: {
        properties: { b: { type: "string", format: "date-time" } },
      },
      primary_key: ["a", "b"],
    },
  ],
};

function selectionRequest(resource: string): SelectionRequest {
  return {
    type: PDPP_DATA_ACCESS_TYPE,
    source: { id: snapshot.source_id },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "single_use",
    streams: [{ name: "items", fields: ["*"], resources: [resource] }],
  };
}

describe("parseResourceKey", () => {
  it("accepts its own canonical encoding", () => {
    expect(parseResourceKey(CANON)).toEqual({
      kind: "compound",
      parts: ["Catalogue A", "Second"],
    });
  });
  it("treats a plain string as a simple key", () => {
    expect(parseResourceKey("artist-1")).toEqual({ kind: "simple" });
  });
  it.each(noncanonical)("refuses %s", (_name, raw) => {
    expect(parseResourceKey(raw).kind).toBe("invalid");
  });
});

describe("noncanonical resources refused by both gates", () => {
  it.each(noncanonical)("%s: public request check", (_name, raw) => {
    const result = validatePublicDetail({
      type: PDPP_DATA_ACCESS_TYPE_V02,
      source: "https://registry.pdpp.dev/connectors/test",
      streams: [{ name: "items", resources: [raw] }],
    });
    expect(result.ok).toBe(false);
  });
  it.each(noncanonical)("%s: selection parser", (_name, raw) => {
    const result = validateSelectionRequest(
      selectionRequest(raw),
      snapshot,
    );
    expect(result.ok).toBe(false);
  });
  it("the selection parser still accepts the canonical key", () => {
    const result = validateSelectionRequest(
      selectionRequest(CANON),
      snapshot,
    );
    expect(result.ok).toBe(true);
  });
});
