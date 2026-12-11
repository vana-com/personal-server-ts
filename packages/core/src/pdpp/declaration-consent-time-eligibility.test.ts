/**
 * Core §5 `consent_time_field` "Field type" and §9 AS item 27 (AS-27a): the
 * field must be a top-level field whose schema declares format `date` or
 * `date-time` and whose non-null values are strings. "A field of any other
 * type, such as an epoch integer or a timestamp without an offset, is not
 * eligible. The AS MUST reject a declaration that names an ineligible
 * `consent_time_field`; a publisher may omit the field to offer the stream
 * without time-range selection."
 */

import { describe, expect, it } from "vitest";
import { parseDeclaration } from "./declaration.js";

const SOURCE_ID = "https://registry.pdpp.dev/connectors/conformance";

function normativeDocument(dateProperty?: Record<string, unknown>): string {
  return JSON.stringify({
    protocol_version: "0.1.0",
    source: { kind: "connector", id: SOURCE_ID },
    declaration_version: "2026-12-09",
    publisher: { id: "https://pdpp.dev/conformance-suite" },
    display: { name: "Conformance" },
    streams: [
      {
        name: "records",
        semantics: "mutable_state",
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            id: { type: "string" },
            ...(dateProperty === undefined ? {} : { day: dateProperty }),
          },
          additionalProperties: false,
        },
        primary_key: ["id"],
        ...(dateProperty === undefined ? {} : { consent_time_field: "day" }),
        selection: { fields: true, resources: false },
      },
    ],
    extensions: {},
  });
}

describe("AS-27a: a declaration naming an ineligible consent_time_field is refused", () => {
  it.each([
    [
      "an integer field carrying a date annotation",
      { type: "integer", format: "date" },
    ],
    ["an epoch integer", { type: "integer" }],
    ["a string with no temporal format", { type: "string" }],
    [
      "a string with a non-temporal format",
      { type: "string", format: "email" },
    ],
    ["a field with no type or format", {}],
    [
      "a number that allows null",
      { type: ["number", "null"], format: "date-time" },
    ],
  ])("refuses %s", (_name, property) => {
    const parsed = parseDeclaration(normativeDocument(property), SOURCE_ID);
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.failure.message).toMatch(/consent_time_field/);
  });

  it.each([
    ["a date-time string", { type: "string", format: "date-time" }],
    ["a date string", { type: "string", format: "date" }],
    [
      "a date-time string that allows null",
      { type: ["string", "null"], format: "date-time" },
    ],
  ])("accepts %s", (_name, property) => {
    const parsed = parseDeclaration(normativeDocument(property), SOURCE_ID);
    expect(parsed.ok).toBe(true);
  });

  it("accepts a stream that omits consent_time_field", () => {
    expect(parseDeclaration(normativeDocument(), SOURCE_ID).ok).toBe(true);
  });
});
