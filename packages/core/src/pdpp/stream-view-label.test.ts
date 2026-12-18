/**
 * Core §5 `streams[].views`: "Each view has `id`, a localizable `label`, and
 * `fields`". Owner stream metadata (§8) serves a stream's own views as the
 * declaration authored them, label included.
 */

import { describe, expect, it } from "vitest";
import { toStreamDeclarations } from "../pdpp-http/stream-declarations.js";
import { parseDeclaration } from "./declaration.js";

const SOURCE_ID = "https://registry.pdpp.dev/connectors/view-labels";

function declaration(views: unknown[]): string {
  return JSON.stringify({
    source_id: SOURCE_ID,
    source_kind: "connector",
    version: "2026-12-18",
    streams: [
      {
        name: "tracks",
        fields: ["id", "title"],
        required_fields: ["id"],
        primary_key: ["id"],
        views,
      },
    ],
  });
}

describe("stream view label", () => {
  it("keeps a declared label and serves it with the view id", () => {
    const parsed = parseDeclaration(
      declaration([{ id: "titles", label: "Titles", fields: ["id", "title"] }]),
      SOURCE_ID,
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.snapshot.streams[0]?.views?.[0]?.label).toBe("Titles");
    expect(toStreamDeclarations(parsed.snapshot)[0]?.views).toEqual([
      { id: "titles", label: "Titles", fields: ["id", "title"] },
    ]);
  });

  it("serves a language-map label unchanged", () => {
    const label = { en: "Titles", fr: "Titres" };
    const parsed = parseDeclaration(
      JSON.stringify({
        ...JSON.parse(
          declaration([{ id: "titles", label, fields: ["id", "title"] }]),
        ),
        display: { name: "Tracks", default_language: "en" },
      }),
      SOURCE_ID,
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(toStreamDeclarations(parsed.snapshot)[0]?.views).toEqual([
      { id: "titles", label, fields: ["id", "title"] },
    ]);
  });

  it("serves a view that declares no label without inventing one", () => {
    const parsed = parseDeclaration(
      declaration([{ id: "titles", fields: ["id", "title"] }]),
      SOURCE_ID,
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(toStreamDeclarations(parsed.snapshot)[0]?.views).toEqual([
      { id: "titles", fields: ["id", "title"] },
    ]);
  });
});
