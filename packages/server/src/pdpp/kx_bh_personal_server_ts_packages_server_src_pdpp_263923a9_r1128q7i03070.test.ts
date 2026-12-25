import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pino from "pino";
import { expect, it, vi } from "vitest";
import { openDeclarationRegistry } from "./declaration-registry.js";

vi.mock("@opendatalabs/personal-server-ts-core/pdpp", () => ({
  parseDeclaration: (document: string, sourceId: string) => {
    const { version } = JSON.parse(document) as { version: string };
    return {
      ok: true,
      snapshot: {
        source_id: sourceId,
        source_kind: "connector",
        version,
        digest: "fixture:" + version,
        streams: [],
      },
    };
  },
}));

it("keeps an explicitly submitted current declaration when boot config changes", () => {
  const dir = mkdtempSync(join(tmpdir(), "pdpp-registry-"));
  const sourceId = "https://registry.pdpp.dev/sources/spotify";
  const document = (version: string) =>
    JSON.stringify({ source_id: sourceId, version });
  const original = document("2026-08-11");
  const replacement = document("2026-08-12");
  const options = {
    path: join(dir, "declarations.db"),
    supportedConnectors: ["spotify"],
    logger: pino({ level: "silent" }),
  };
  try {
    const first = openDeclarationRegistry({
      ...options,
      seed: [{ sourceId, document: original }],
    });
    try {
      expect(first.resolve(sourceId)?.version).toBe("2026-08-11");
      expect(first.submit(original).ok).toBe(true);
    } finally {
      first.close();
    }

    const restarted = openDeclarationRegistry({
      ...options,
      seed: [{ sourceId, document: replacement }],
    });
    try {
      expect(restarted.resolve(sourceId)?.version).toBe("2026-08-11");
      expect(restarted.documentFor(sourceId)).toBe(original);
    } finally {
      restarted.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
