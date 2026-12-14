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

/** One value valid for each kind the owner read serves. */
const SAMPLE_VALUES = ["2020-01-01T00:00:00Z", "2020-01-01", "1"];

/** The (stream, field, operator) triples a declaration promises, that the owner read refuses. */
function refusedPromises(streams: StreamDeclaration[]): string[] {
  const refused: string[] = [];
  for (const stream of streams) {
    const declared = stream.query?.range_filters ?? {};
    for (const [field, operators] of Object.entries(declared)) {
      for (const op of operators as string[]) {
        const served = SAMPLE_VALUES.some((value) => {
          try {
            resolveOwnerRangeFilters(
              [{ field, op: op as "gte", value }],
              stream,
            );
            return true;
          } catch {
            return false;
          }
        });
        if (!served) refused.push(`${stream.name}.${field}[${op}]`);
      }
    }
  }
  return refused;
}

describe("shipped range_filters declarations", () => {
  const profiles = readdirSync(DECLARATIONS).filter((f) =>
    f.endsWith(".collection-profile.json"),
  );

  it("ships profiles", () => {
    expect(profiles.length).toBeGreaterThan(0);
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
});
