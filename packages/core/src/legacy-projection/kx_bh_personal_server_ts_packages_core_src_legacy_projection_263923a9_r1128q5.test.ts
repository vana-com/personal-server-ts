import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { decodeClaudeSourceRecord } from "./claude-source-record.js";

test("an unreadable date is not projected as a conversation timestamp", async () => {
  const id = "conversation-1",
    stream = "conversations";
  const good = "2026-11-30T12:01:00.000Z";
  const bytes = new TextEncoder().encode(
    JSON.stringify({
      format: "anthropic-source-record-v1",
      stream,
      record_key: id,
      payload: {
        uuid: id,
        name: "Fixture",
        created_at: "2026-11-30T12:00:00 unknowable",
        updated_at: good,
        chat_messages: [],
      },
    }),
  );
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const blobId = "sha256:" + sha256,
    mimeType = "application/json",
    sizeBytes = bytes.byteLength;
  const row = {
    stream,
    recordKey: id,
    data: {
      id,
      blob_ref: {
        blob_id: blobId,
        mime_type: mimeType,
        sha256,
        size_bytes: sizeBytes,
      },
    },
  } as unknown as Parameters<typeof decodeClaudeSourceRecord>[0];
  const meta = { blobId, mimeType, sha256, sizeBytes } as Parameters<
    typeof decodeClaudeSourceRecord
  >[1]["meta"];
  const [result] = await decodeClaudeSourceRecord(row, { meta, bytes });
  assert.equal(result?.data.create_time, null);
  assert.equal(result?.data.update_time, good);
});
