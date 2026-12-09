// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import type { TargetAdapter } from "@pdpp/conformance-suite";

type F04Members = Required<Pick<TargetAdapter, "declaredStreams">>;

/**
 * `declaredStreams` (AS-4 wildcard stream names): the stream names in the boot declaration the launcher wrote
 * for the source under test. The hook is the adapter's own record of what it declared; the product answers the
 * question by expanding "*" in its owner review, and the suite compares that expansion with these names.
 * Returns null when the launch gave no declaration file or it cannot be read, so the case stays not run.
 */
export function vanaFanF04(declarationPath: string | undefined): F04Members {
  return {
    declaredStreams: async () => {
      if (!declarationPath) return null;
      try {
        const doc = JSON.parse(readFileSync(declarationPath, "utf8")) as { streams?: unknown };
        if (!Array.isArray(doc.streams)) return null;
        const names = doc.streams.flatMap((stream: unknown) => {
          const name = typeof stream === "object" && stream !== null ? (stream as { name?: unknown }).name : undefined;
          return typeof name === "string" ? [name] : [];
        });
        return names.length > 0 ? names : null;
      } catch {
        return null;
      }
    },
  };
}
