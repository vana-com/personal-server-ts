import { describe, expect, it, vi } from "vitest";
import { createMcpDataReadClient } from "./read-client.js";
import { buildBinaryEnvelopeData } from "../contracts/binary.js";

const NAMES = [
  "budget € report.pdf",
  "budget%20report.pdf",
  "budget%2Freport.pdf",
  "budget%25report.pdf",
  "budget%2520report.pdf",
];

function clientFor(filename: string) {
  const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46]);
  return createMcpDataReadClient({
    serverOrigin: "https://personal-server.test",
    granteeAccount: {
      address: "0x1111111111111111111111111111111111111111" as const,
      publicKey: "0x04deadbeef" as const,
      signTypedData: vi.fn(),
      signMessage: vi.fn().mockResolvedValue(`0x${"11".repeat(65)}`),
    },
    dataApiDeps: {
      accountStorageMode: { owner: "fixture", read: () => "unswitched" },
      storage: {
        kind: "custom",
        listScopes: () => ({ scopes: [], total: 0 }),
        listVersions: vi.fn(),
        countVersions: vi.fn(),
        findEntry: () =>
          ({
            scope: "manual.document",
            collectedAt: "2026-06-05T00:00:00Z",
            fileId: "file-1",
            sizeBytes: bytes.byteLength,
          }) as never,
        findByFileId: vi.fn(),
        findUnsynced: vi.fn(),
        readEnvelope: vi.fn().mockResolvedValue({
          $schema: "https://example.test/schema.json",
          version: "1.0",
          scope: "manual.document",
          schemaId: "schema-1",
          collectedAt: "2026-06-05T00:00:00Z",
          data: buildBinaryEnvelopeData({
            bytes,
            mimeType: "application/pdf",
            filename,
            contentHash: `0x${"1".repeat(64)}`,
          }),
        } as never),
        readScopeBlocks: vi.fn(),
        writeEnvelope: vi.fn(),
        insertEntry: vi.fn(),
        updateFileId: vi.fn(),
        deleteScope: vi.fn(),
        deleteByFileId: vi.fn(),
      },
      auth: {
        authorizeOwner: vi.fn(),
        authorizeBuilderList: vi.fn(),
        authorizeBuilderRead: vi
          .fn()
          .mockResolvedValue({ grantId: "grant-1", builder: "0x2222" }),
      },
      accessLogWriter: { write: vi.fn() },
      now: () => new Date("2026-06-05T00:00:00Z"),
      createLogId: () => "log-1",
    },
  });
}

describe("mcp raw read filename", () => {
  for (const name of NAMES) {
    it(`returns the stored name exactly for ${JSON.stringify(name)}`, async () => {
      const result = await clientFor(name).readRawScopeFile({
        scope: "manual.document",
        grantId: "grant-1",
      });
      expect(result.filename).toBe(name);
    });
  }
});
