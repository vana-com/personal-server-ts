import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { StreamDeclaration } from "../storage/pdpp-records/stream-declaration.js";
import { resolveOwnerRangeFilters } from "./pdpp-owner-range-filter.js";

const DECLARATIONS = join(
  dirname(fileURLToPath(import.meta.url)),
  "../legacy-projection/declarations",
);

const SAMPLES = {
  "date-time": "2020-01-01T00:00:00Z",
  date: "2020-01-01",
  number: "1",
} as const;

/**
 * A valid sample of the kind the stream's own schema gives `field`, or
 * `undefined` when the schema gives it no kind a range comparison is defined
 * for. Read from the schema here, not from the code under test, so the two
 * cannot agree by sharing a mistake.
 */
function sampleFor(
  stream: StreamDeclaration,
  field: string,
): string | undefined {
  const property = (
    stream.schema?.properties as
      Record<string, Record<string, unknown>> | undefined
  )?.[field];
  if (!property) return undefined;
  const types = [property.type].flat().filter((t) => t !== "null");
  if (types.length !== 1) return undefined;
  if (types[0] === "integer" || types[0] === "number") return SAMPLES.number;
  if (types[0] === "string" && property.format === "date") return SAMPLES.date;
  if (types[0] === "string" && property.format === "date-time")
    return SAMPLES["date-time"];
  return undefined;
}

function serves(
  stream: StreamDeclaration,
  field: string,
  op: string,
  value: string,
): boolean {
  try {
    resolveOwnerRangeFilters([{ field, op: op as "gte", value }], stream);
    return true;
  } catch {
    return false;
  }
}

/** The (stream, field, operator) triples a declaration promises, that the owner read refuses. */
function refusedPromises(streams: StreamDeclaration[]): string[] {
  const refused: string[] = [];
  for (const stream of streams) {
    const declared = stream.query?.range_filters ?? {};
    for (const [field, operators] of Object.entries(declared)) {
      const sample = sampleFor(stream, field);
      for (const op of operators as string[]) {
        if (sample === undefined || !serves(stream, field, op, sample))
          refused.push(`${stream.name}.${field}[${op}]`);
      }
    }
  }
  return refused;
}

function declaredFilterCount(streams: StreamDeclaration[]): number {
  return streams.reduce(
    (total, stream) =>
      total + Object.keys(stream.query?.range_filters ?? {}).length,
    0,
  );
}

describe("shipped range_filters declarations", () => {
  const profiles = readdirSync(DECLARATIONS).filter((f) =>
    f.endsWith(".collection-profile.json"),
  );

  it("ships profiles", () => {
    expect(profiles.length).toBeGreaterThan(0);
  });

  it("declares at least one range filter across the shipped profiles", () => {
    const streams = profiles.flatMap(
      (file) =>
        JSON.parse(readFileSync(join(DECLARATIONS, file), "utf8")).streams ??
        [],
    );
    expect(declaredFilterCount(streams)).toBeGreaterThan(0);
  });

  it.each(profiles)(
    "%s declares no range filter the owner read refuses",
    (file) => {
      const profile = JSON.parse(
        readFileSync(join(DECLARATIONS, file), "utf8"),
      );
      expect(refusedPromises(profile.streams ?? [])).toEqual([]);
    },
  );

  it("catches a declared range filter on a plain string", () => {
    const stream = {
      name: "notes",
      schema: {
        type: "object",
        properties: { title: { type: "string" } },
      },
      query: { range_filters: { title: ["gte"] } },
    } as unknown as StreamDeclaration;
    expect(refusedPromises([stream])).toEqual(["notes.title[gte]"]);
  });

  it("checks each declared field with a sample of its own kind", () => {
    const stream = {
      name: "events",
      schema: {
        type: "object",
        properties: {
          at: { type: "string", format: "date-time" },
          day: { type: ["string", "null"], format: "date" },
          count: { type: "integer" },
        },
      },
      query: {
        range_filters: {
          at: ["gte"],
          day: ["lt"],
          count: ["gt"],
        },
      },
    } as unknown as StreamDeclaration;
    expect(sampleFor(stream, "at")).toBe(SAMPLES["date-time"]);
    expect(sampleFor(stream, "day")).toBe(SAMPLES.date);
    expect(sampleFor(stream, "count")).toBe(SAMPLES.number);
    expect(refusedPromises([stream])).toEqual([]);
    // A sample of another kind is refused, so the check tells kinds apart.
    expect(serves(stream, "at", "gte", SAMPLES.date)).toBe(false);
    expect(serves(stream, "day", "lt", SAMPLES["date-time"])).toBe(false);
    expect(serves(stream, "count", "gt", SAMPLES.date)).toBe(false);
  });

  it("counts a declared field with no schema property as refused", () => {
    const stream = {
      name: "events",
      schema: { type: "object", properties: {} },
      query: { range_filters: { at: ["gte"] } },
    } as unknown as StreamDeclaration;
    expect(refusedPromises([stream])).toEqual(["events.at[gte]"]);
  });
});
