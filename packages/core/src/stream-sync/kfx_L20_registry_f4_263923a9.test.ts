import assert from "node:assert/strict";
import { streamScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { test } from "vitest";
import { createGatewayStreamSyncRegistry } from "./registry.js";

test("identifies a malformed in-scope row on a later page without returning partial data", async () => {
  const valid = {
    scope: streamScope("acme", "", "items"),
    expectedVersion: "1",
    dataHash: "0x" + "aa".repeat(32),
    metadataHash: "0x" + "bb".repeat(32),
  };
  const registry = createGatewayStreamSyncRegistry({
    gatewayUrl: "https://gateway.test",
    ownerAddress: "0x" + "11".repeat(20),
    fetch: async (url) => {
      const first = new URL(String(url)).searchParams.get("cursor") === null;
      return Response.json({
        data: {
          dataPoints: first
            ? [valid]
            : [{ scope: "pdpp.acme.old" }, { ...valid, expectedVersion: 0 }],
        },
        pagination: { hasMore: first, nextCursor: first ? "next" : null },
      });
    },
  });

  await assert.rejects(
    registry.listOwnerRows(),
    /registry row has no valid version or hashes \(owner listing page 2, row 2\)/,
  );
});
