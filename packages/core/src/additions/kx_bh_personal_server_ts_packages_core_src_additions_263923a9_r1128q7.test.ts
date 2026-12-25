import { expect, it } from "vitest";
import { encodeAbiParameters, getAddress, keccak256 } from "viem";
import { createVersionInventoryClient } from "./version-inventory.js";

it("continues a version inventory when the same confirmed head becomes finalized", async () => {
  const owner = "0x1111111111111111111111111111111111111111";
  const scope = "example.records";
  const dataPointId = keccak256(
    encodeAbiParameters(
      [{ type: "address" }, { type: "string" }],
      [getAddress(owner), scope],
    ),
  );
  const dataHash = "0x" + "a".repeat(64);
  const metadataHash = "0x" + "b".repeat(64);
  const pages: string[] = [];
  const client = createVersionInventoryClient({
    gatewayUrl: "https://gateway.example",
    ownerAddress: owner,
    ownerSigner: {
      async signRequest() {
        return "synthetic-test";
      },
    } as Parameters<typeof createVersionInventoryClient>[0]["ownerSigner"],
    async fetch(url) {
      const after = new URL(String(url)).searchParams.get("after") ?? "";
      pages.push(after);
      const first = after === "0";
      const expectedVersion = first ? "1" : "2";
      return Response.json({
        data: {
          dataPointId,
          ownerAddress: owner,
          scope,
          head: {
            expectedVersion: "2",
            deletedAt: null,
            dataHash,
            metadataHash,
            status: first ? "confirmed" : "finalized",
          },
          versions: [
            {
              expectedVersion,
              dataHash,
              metadataHash,
              status: "finalized",
              addedAt: "2026-11-29T12:00:00Z",
              isTombstone: false,
            },
          ],
        },
        pagination: {
          limit: 100,
          hasMore: first,
          nextAfter: first ? "1" : null,
        },
      });
    },
  });

  const inventory = await client.list(scope);
  expect(pages).toEqual(["0", "1"]);
  expect(inventory.head?.status).toBe("finalized");
  expect(inventory.versions.map((row) => row.expectedVersion)).toEqual([
    "1",
    "2",
  ]);
});
