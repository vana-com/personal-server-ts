// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import type { TargetAdapter } from "@pdpp/conformance-suite";

type DeclaredStreamHooks = Required<Pick<TargetAdapter, "declaredStreams" | "declaredStreamFields">>;

type Json = Record<string, unknown>;

function object(value: unknown): Json | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : undefined;
}

/**
 * The streams the source's boot declaration declares, and the top-level fields each stream's schema carries.
 *
 * The wildcard-expansion check compares the owner's review of a `*` request with what the source declared. The
 * launcher declares more streams than the target file seeds for the other checks (for example the blob-reference pair
 * stream), so the seeded list alone is a strict subset and cannot say what a wildcard should expand to. The hooks read
 * the declaration file the launcher wrote, never the review or the grant they are compared with. A missing or
 * unreadable file yields no inventory, which leaves the check reporting it as unobserved.
 */
export function vanaDeclaredStreamHooks(declarationPath: string | undefined): DeclaredStreamHooks {
  const read = (): { name: string; fields: string[] }[] | null => {
    if (!declarationPath) return null;
    let doc: Json | undefined;
    try {
      doc = object(JSON.parse(readFileSync(declarationPath, "utf8")));
    } catch {
      return null;
    }
    if (!Array.isArray(doc?.streams)) return null;
    const rows: { name: string; fields: string[] }[] = [];
    for (const entry of doc.streams) {
      const stream = object(entry);
      const properties = object(object(stream?.schema)?.properties);
      if (typeof stream?.name !== "string" || !properties) return null;
      rows.push({ name: stream.name, fields: Object.keys(properties) });
    }
    return rows;
  };

  return {
    declaredStreams: async () => read()?.map(({ name }) => name) ?? null,
    declaredStreamFields: async () => read(),
  };
}
