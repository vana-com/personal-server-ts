import { expect, it } from "vitest";
import { computeDataPointId } from "../sync/data-point-id.js";
import { prepareLineage, type PrepareLineageInput } from "./lineage.js";

it("finds an unsynced source after a short page of local scopes", async () => {
  const serverOwner = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const;
  const source = "spotify.top_artists";
  const sourceId = computeDataPointId(serverOwner, source);
  type Page = ReturnType<PrepareLineageInput["storage"]["listScopes"]>;
  const offsets: number[] = [];
  const indexedScopes = ["github.repos", source];
  const storage: PrepareLineageInput["storage"] = {
    listScopes: ({ offset = 0 } = {}) => {
      offsets.push(offset);
      // Mimic an adapter that caps each page at one scope.
      const scopes = indexedScopes
        .slice(offset, offset + 1)
        .map((scope) => ({ scope }));
      return { scopes, total: indexedScopes.length } as Page;
    },
  };

  await expect(
    prepareLineage({
      scope: "music.analysis",
      field: [sourceId],
      serverOwner,
      storage,
      now: () => new Date("2026-08-11T00:00:00.000Z"),
    }),
  ).resolves.toEqual({
    sources: [sourceId],
    writtenAt: "2026-08-11T00:00:00.000Z",
  });
  expect(offsets).toEqual([0, 1]);
});
