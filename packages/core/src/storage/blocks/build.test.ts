import { extractText } from "unpdf";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { buildBinaryEnvelopeData } from "../../contracts/binary.js";
import {
  buildDataBlocks,
  buildDataBlocksAsync,
  type DataBlockPayload,
} from "./build.js";

vi.mock("unpdf", () => ({
  extractText: vi.fn(),
}));

const extractTextMock = vi.mocked(extractText);

describe("buildDataBlocks", () => {
  beforeEach(() => {
    extractTextMock.mockReset();
  });

  it("classifies Vana envelopes and emits metadata plus complete data blocks", () => {
    const envelope = {
      scope: "test.scope",
      collectedAt: "2026-06-05T00:00:00.000Z",
      schemaId: "schema-1",
      data: {
        items: Array.from({ length: 120 }, (_, index) => ({
          id: index,
          value: `item-${index}`,
        })),
      },
    };

    const result = buildDataBlocks({
      scope: envelope.scope,
      collectedAt: envelope.collectedAt,
      content: envelope,
      blockTargetBytes: 450,
      maxBlockBytes: 900,
    });

    expect(result.manifest.contentKind).toBe("vana-envelope");
    expect(result.blocks[0]?.path).toBe("$.__envelope");
    expect(result.blocks.every((block) => block.sizeBytes <= 900)).toBe(true);
    expect(result.manifest.blocks.map((block) => block.id)).toEqual(
      result.blocks.map((block) => block.id),
    );

    const dataBlocks = result.blocks.filter((block) =>
      block.path.startsWith("$.data.items["),
    );
    expect(rebuildArray(dataBlocks, "$.data.items")).toEqual(
      envelope.data.items,
    );
  });

  it("chunks large unknown JSON arrays by deterministic item ranges", () => {
    const value = Array.from({ length: 200 }, (_, index) => ({
      index,
      label: "x".repeat(20),
    }));

    const result = buildDataBlocks({
      scope: "json.array",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: value,
      blockTargetBytes: 700,
      maxBlockBytes: 1_200,
    });

    expect(result.manifest.contentKind).toBe("json");
    expect(result.blocks.length).toBeGreaterThan(1);
    expect(result.blocks.every((block) => block.sizeBytes <= 1_200)).toBe(true);
    expect(rebuildArray(result.blocks, "$")).toEqual(value);
  });

  it("chunks large unknown JSON objects by sorted top-level key groups", () => {
    const value = Object.fromEntries(
      Array.from({ length: 80 }, (_, index) => [
        `key_${String(index).padStart(3, "0")}`,
        { index, text: "value".repeat(12) },
      ]),
    );

    const result = buildDataBlocks({
      scope: "json.object",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: value,
      blockTargetBytes: 750,
      maxBlockBytes: 1_100,
    });

    expect(result.blocks.length).toBeGreaterThan(1);
    expect(result.blocks.every((block) => block.sizeBytes <= 1_100)).toBe(true);
    expect(
      Object.assign({}, ...result.blocks.map((block) => block.value)),
    ).toEqual(value);
    expect(result.blocks.map((block) => block.path)).toEqual(
      [...result.blocks.map((block) => block.path)].sort(),
    );
  });

  it.each([
    ["an array", (items: unknown[]) => items],
    [
      "an object",
      (items: unknown[]) =>
        Object.fromEntries(items.map((item, i) => [`k${1_000 + i}`, item])),
    ],
  ])("fills each block of %s as far as its size allows", (_, shape) => {
    const items = Array.from({ length: 300 }, (_, i) =>
      i % 7 === 0
        ? null
        : i % 11 === 0
          ? undefined
          : { i, text: "é\n😀".repeat(i % 9) },
    );
    const target = 400;
    const { blocks } = buildDataBlocks({
      scope: "test.filled",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: shape(items),
      blockTargetBytes: target,
      maxBlockBytes: target,
    });
    const bytes = (value: unknown) =>
      Buffer.byteLength(JSON.stringify(value) ?? "");
    for (const [index, { value, sizeBytes }] of blocks.entries()) {
      expect(sizeBytes).toBe(bytes(value));
      expect(sizeBytes).toBeLessThanOrEqual(target);
      const next = blocks[index + 1]?.value;
      if (next === undefined) continue;
      const [key, first] = Object.entries(next as object)[0]!;
      const grown = Array.isArray(value)
        ? [...value, first]
        : { ...(value as object), [key]: first };
      expect(bytes(grown)).toBeGreaterThan(target);
    }
    expect(
      blocks.flatMap(({ value }) => Object.values(value as object)),
    ).toHaveLength(300);
  });

  it.each([
    ["an array", (items: unknown[]) => items],
    ["an object", (items: unknown[]) => ({ ...items })],
  ])("serializes %s of many items about once", (_, shape) => {
    const records = shape(
      Array.from({ length: 4_000 }, (_, i) => ({ i, text: "x".repeat(80) })),
    );
    const content = { scope: "s", collectedAt: "c", data: { records } };
    const size = JSON.stringify(content).length;
    const { stringify } = JSON;
    let written = 0;
    vi.spyOn(JSON, "stringify").mockImplementation(((value: unknown) => {
      const text = stringify(value);
      written += text?.length ?? 0;
      return text;
    }) as typeof JSON.stringify);
    try {
      buildDataBlocks({ scope: "s", collectedAt: "c", content });
    } finally {
      vi.mocked(JSON.stringify).mockRestore();
    }
    expect(written).toBeLessThan(2 * size);
  });

  it("recursively chunks a single large object property by the target byte limit", () => {
    const value = {
      profile: Object.fromEntries(
        Array.from({ length: 60 }, (_, index) => [
          `field_${String(index).padStart(3, "0")}`,
          { index, text: "value".repeat(12) },
        ]),
      ),
    };

    const result = buildDataBlocks({
      scope: "json.object.single-property",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: value,
      blockTargetBytes: 750,
      maxBlockBytes: 10_000,
    });

    expect(result.blocks.length).toBeGreaterThan(1);
    expect(result.blocks.every((block) => block.sizeBytes <= 750)).toBe(true);
    expect(
      result.blocks.every((block) => block.path.startsWith("$.profile.")),
    ).toBe(true);
    expect(
      Object.assign({}, ...result.blocks.map((block) => block.value)),
    ).toEqual(value.profile);
  });

  it("chunks huge JSON strings by complete character ranges", () => {
    const value = "abc123".repeat(10_000);

    const result = buildDataBlocks({
      scope: "json.string",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: value,
      blockTargetBytes: 1_024,
      maxBlockBytes: 2_048,
    });

    expect(result.blocks.length).toBeGreaterThan(1);
    expect(result.blocks.every((block) => block.sizeBytes <= 2_048)).toBe(true);
    expect(rebuildString(result.blocks, "$")).toBe(value);
  });

  it("chunks plain text by character ranges", () => {
    const value = Array.from(
      { length: 500 },
      (_, index) => `line ${index}`,
    ).join("\n");

    const result = buildDataBlocks({
      scope: "text",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: value,
      mediaType: "text/markdown",
      blockTargetBytes: 300,
      maxBlockBytes: 500,
    });

    expect(result.manifest.contentKind).toBe("text");
    expect(result.blocks.length).toBeGreaterThan(1);
    expect(result.blocks.every((block) => block.sizeBytes <= 500)).toBe(true);
    expect(rebuildString(result.blocks, "$")).toBe(value);
  });

  it("makes progress when a tiny max byte limit cannot fit one encoded character", () => {
    const result = buildDataBlocks({
      scope: "json.string",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: "🙂🙂🙂",
      blockTargetBytes: 1,
      maxBlockBytes: 1,
    });

    expect(result.blocks.length).toBeGreaterThan(0);
    expect(rebuildString(result.blocks, "$")).toBe("🙂🙂🙂");
  });

  it("represents binary and zip content as metadata-only unsupported payloads", () => {
    const binary = buildDataBlocks({
      scope: "binary",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: new Uint8Array([1, 2, 3]),
    });
    const zip = buildDataBlocks({
      scope: "zip",
      collectedAt: "2026-06-05T00:00:00.000Z",
      content: new Uint8Array([0x50, 0x4b, 3, 4]),
    });

    expect(binary.manifest.contentKind).toBe("binary");
    expect(binary.manifest.warnings[0]?.code).toBe("binary_metadata_only");
    expect(zip.manifest.contentKind).toBe("zip");
    expect(zip.manifest.warnings[0]?.code).toBe("zip_metadata_only");
  });

  it("represents binary Vana envelopes as metadata without indexing base64 content", () => {
    const binaryData = buildBinaryEnvelopeData({
      bytes: new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31]),
      mimeType: "application/pdf",
      filename: "roof-report.pdf",
      contentHash: `0x${"a".repeat(64)}`,
      metadata: { title: "Roof report" },
    });
    const result = buildDataBlocks({
      scope: "manual.document",
      collectedAt: "2026-06-09T16:28:09Z",
      content: {
        scope: "manual.document",
        collectedAt: "2026-06-09T16:28:09Z",
        schemaId: "schema-1",
        data: binaryData,
      },
    });

    expect(result.manifest.contentKind).toBe("binary");
    expect(result.manifest.warnings[0]?.code).toBe("binary_metadata_only");
    expect(result.blocks).toHaveLength(2);
    expect(result.blocks[0]?.path).toBe("$.__envelope");
    expect(result.blocks[1]).toMatchObject({
      path: "$.data",
      mediaType: "application/json",
      value: {
        contentKind: "binary",
        mimeType: "application/pdf",
        filename: "roof-report.pdf",
        sizeBytes: 6,
        contentHash: `0x${"a".repeat(64)}`,
        metadata: { title: "Roof report" },
        searchable: false,
        rawContentAvailable: true,
      },
    });
    expect(JSON.stringify(result.blocks)).not.toContain(binaryData.content);
  });

  it("extracts searchable PDF text from binary Vana envelopes without indexing base64 content", async () => {
    extractTextMock.mockResolvedValueOnce({
      totalPages: 1,
      text: "Roof report\r\nDEXA scan summary\n",
    });
    const binaryData = buildBinaryEnvelopeData({
      bytes: new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31]),
      mimeType: "application/pdf",
      filename: "roof-report.pdf",
      contentHash: `0x${"b".repeat(64)}`,
      metadata: { title: "Roof report" },
    });
    const result = await buildDataBlocksAsync({
      scope: "manual.document",
      collectedAt: "2026-06-09T16:28:09Z",
      content: {
        scope: "manual.document",
        collectedAt: "2026-06-09T16:28:09Z",
        schemaId: "schema-1",
        data: binaryData,
      },
      blockTargetBytes: 40,
      maxBlockBytes: 120,
    });

    const metadataBlock = result.blocks.find(
      (block) => block.path === "$.data",
    );
    const textBlocks = result.blocks.filter((block) =>
      block.path.startsWith("$.data.text"),
    );
    expect(result.manifest.contentKind).toBe("binary");
    expect(metadataBlock).toMatchObject({
      mediaType: "application/json",
      value: {
        contentKind: "binary",
        searchable: true,
        extractedTextAvailable: true,
        rawContentAvailable: true,
      },
    });
    expect(rebuildString(textBlocks, "$.data.text")).toBe(
      "Roof report\nDEXA scan summary",
    );
    expect(
      result.manifest.warnings.map((warning) => warning.code),
    ).not.toContain("binary_metadata_only");
    expect(JSON.stringify(result.blocks)).not.toContain(binaryData.content);
    expect(extractTextMock).toHaveBeenCalledTimes(1);
    expect(extractTextMock.mock.calls[0]?.[0]).toBeInstanceOf(Uint8Array);
  });

  it("falls back to binary metadata when PDF text extraction fails", async () => {
    extractTextMock.mockRejectedValueOnce(new Error("invalid pdf"));
    const binaryData = buildBinaryEnvelopeData({
      bytes: new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31]),
      mimeType: "application/pdf",
      filename: "broken.pdf",
      contentHash: `0x${"c".repeat(64)}`,
    });
    const result = await buildDataBlocksAsync({
      scope: "manual.document",
      collectedAt: "2026-06-09T16:28:09Z",
      content: {
        scope: "manual.document",
        collectedAt: "2026-06-09T16:28:09Z",
        data: binaryData,
      },
    });

    expect(
      result.blocks.some((block) => block.path.startsWith("$.data.text")),
    ).toBe(false);
    expect(result.manifest.warnings.map((warning) => warning.code)).toEqual([
      "binary_metadata_only",
      "pdf_text_extraction_failed",
    ]);
    expect(JSON.stringify(result.blocks)).not.toContain(binaryData.content);
  });
});

function rebuildArray(blocks: DataBlockPayload[], path: string): unknown[] {
  const rebuilt: unknown[] = [];
  for (const block of blocks) {
    const match = block.path.match(
      new RegExp(`^${escapeRegExp(path)}\\[(\\d+):(\\d+)\\]$`),
    );
    expect(match, block.path).not.toBeNull();
    const start = Number(match![1]);
    const end = Number(match![2]);
    expect(end - start).toBe((block.value as unknown[]).length);
    rebuilt.splice(start, end - start, ...(block.value as unknown[]));
  }
  return rebuilt;
}

function rebuildString(blocks: DataBlockPayload[], path: string): string {
  let rebuilt = "";
  let expectedStart = 0;
  for (const block of blocks) {
    const match = block.path.match(
      new RegExp(`^${escapeRegExp(path)}\\[chars (\\d+):(\\d+)\\]$`),
    );
    expect(match, block.path).not.toBeNull();
    const start = Number(match![1]);
    const end = Number(match![2]);
    expect(start).toBe(expectedStart);
    expect(end - start).toBe((block.value as string).length);
    rebuilt += block.value as string;
    expectedStart = end;
  }
  return rebuilt;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
