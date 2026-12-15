import Database from "better-sqlite3";
import { describe, expect, it } from "vitest";
import {
  BINARY_CHUNK_BYTES,
  BINARY_CHUNKS_MIGRATION,
  CANONICAL_INLINE_BYTES,
  readBinary,
  readBinaryRange,
  writeCanonicalBinary,
} from "./pdpp-binary-chunks.js";

const payload = (size: number) =>
  Uint8Array.from({ length: size }, (_, i) => (i * 7 + (i >> 8)) % 256);

function database() {
  const db = new Database(":memory:");
  db.exec(BINARY_CHUNKS_MIGRATION);
  db.exec(
    "CREATE TABLE pdpp_blob_bytes (blob_id TEXT PRIMARY KEY, bytes BLOB NOT NULL)",
  );
  return db;
}

describe.each([
  ["a whole row", 300_000],
  ["64 KiB chunks", CANONICAL_INLINE_BYTES + 3 * BINARY_CHUNK_BYTES + 17],
])("readBinaryRange over %s", (_name, size) => {
  const bytes = payload(size);
  const setup = () => {
    const db = database();
    writeCanonicalBinary(db, "blob", bytes);
    return db;
  };
  const window = (db: Database.Database, start: number, end: number) =>
    readBinaryRange(db, "canonical", "blob", size, start, end);

  it.each([
    ["one byte at the start", 0, 0],
    ["one byte at the end", size - 1, size - 1],
    ["the whole value", 0, size - 1],
    ["across a chunk boundary", BINARY_CHUNK_BYTES - 3, BINARY_CHUNK_BYTES + 3],
    ["a middle window", 70_000, 200_000],
    ["the last bytes", size - 5, size - 1],
  ])("returns exactly the bytes of %s", (_label, start, end) => {
    expect(window(setup(), start, end)).toEqual(bytes.slice(start, end + 1));
  });

  it("agrees with a whole read", () => {
    const db = setup();
    expect(window(db, 0, size - 1)).toEqual(
      readBinary(db, "canonical", "blob"),
    );
  });

  it.each([
    ["negative start", -1, 5],
    ["end before start", 5, 4],
    ["end past the value", 0, size],
    ["a fractional start", 1.5, 5],
  ])("refuses %s", (_label, start, end) => {
    expect(window(setup(), start, end)).toBeUndefined();
  });

  it("refuses when the stored size is not the size asked for", () => {
    expect(
      readBinaryRange(setup(), "canonical", "blob", size + 1, 0, 0),
    ).toBeUndefined();
    expect(
      readBinaryRange(setup(), "canonical", "blob", size - 1, 0, 0),
    ).toBeUndefined();
  });

  it("refuses an absent value", () => {
    expect(
      readBinaryRange(database(), "canonical", "blob", size, 0, 0),
    ).toBeUndefined();
  });
});

describe("readBinaryRange over damaged chunks", () => {
  const size = CANONICAL_INLINE_BYTES + 2 * BINARY_CHUNK_BYTES;
  const setup = () => {
    const db = database();
    writeCanonicalBinary(db, "blob", payload(size));
    return db;
  };
  const ask = (db: Database.Database) =>
    readBinaryRange(db, "canonical", "blob", size, 0, 9);

  it("reads an intact value", () => {
    expect(ask(setup())).toBeDefined();
  });

  it("refuses a missing chunk", () => {
    const db = setup();
    db.prepare("DELETE FROM pdpp_binary_chunks WHERE position = 3").run();
    expect(ask(db)).toBeUndefined();
  });

  it("refuses an empty chunk", () => {
    const db = setup();
    db.prepare(
      "UPDATE pdpp_binary_chunks SET bytes = x'' WHERE position = 4",
    ).run();
    expect(ask(db)).toBeUndefined();
  });

  it("refuses chunks that add up to more than the manifest says", () => {
    const db = setup();
    db.prepare(
      "UPDATE pdpp_binary_manifests SET size_bytes = size_bytes - 1",
    ).run();
    expect(
      readBinaryRange(db, "canonical", "blob", size - 1, 0, 9),
    ).toBeUndefined();
  });
});
