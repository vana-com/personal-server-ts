import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { closeWorldDrivers, sName, world } from "./log-world.test-utils.js";

afterEach(closeWorldDrivers);

// A file sent while its run still collects must be tied to the record that
// names it, whether or not the run publishes while it collects. Real intake,
// real admission, real SQLite: nothing here writes a row by hand.
describe.each([false, true])(
  "a blob uploaded before the run ends (publishWhileCollecting: %s)",
  (publishWhileCollecting) => {
    it("gets a ref to the record that names it and to no other", async () => {
      const w = await world({ streams: 1, publishWhileCollecting });
      const a = await w.device("a");
      const bytes = new Uint8Array(3000).fill(9);
      const hash = createHash("sha256").update(bytes).digest("hex");
      await a.run(
        "first",
        [
          { stream: sName(0), id: "plain" },
          { stream: sName(0), id: "has-file", blobId: `sha256:${hash}` },
          { stream: sName(0), id: "other", blobId: "f".repeat(64) },
        ],
        { blob: { hash, bytes }, full: false },
      );
      const refs = await a.db.query<{ blob_id: string; pk_hash: string }>(
        "SELECT f.blob_id, r.record_key FROM blob_refs f JOIN records r USING (connection_id, stream, pk_hash)",
      );
      expect(refs.map((r) => (r as any).record_key)).toHaveLength(1);
      expect(refs[0]!.blob_id).toBe(hash);
      const [row] = await a.db.query<{ body: string }>(
        "SELECT r.body FROM blob_refs f JOIN records r USING (connection_id, stream, pk_hash)",
      );
      expect(JSON.parse(row!.body)).toMatchObject({ id: "has-file" });
    });
  },
);
