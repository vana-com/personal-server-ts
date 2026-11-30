import assert from "node:assert/strict";
import { createMemoryDataStorage } from "./memory-storage.js";

test("memory storage measures saved JSON in UTF-8 bytes", async () => {
  const storage = createMemoryDataStorage();
  const fixture = {
    scope: "sample.records",
    collectedAt: "2026-11-30T00:00:00.000Z",
    data: { label: "café فارسی 🧪" },
  } as unknown as Parameters<typeof storage.writeEnvelope>[0];
  const written = await storage.writeEnvelope(fixture);
  assert.equal(
    written.sizeBytes,
    Buffer.byteLength(JSON.stringify(fixture), "utf8"),
  );
});
