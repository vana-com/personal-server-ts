import assert from "node:assert/strict";
import { it } from "vitest";
import { createGoogleDriveStorageAdapter } from "./gdrive.js";

it("does not issue an unreadable URL for an empty storage key segment", () => {
  const storage = createGoogleDriveStorageAdapter({
    folderId: "unit-folder",
    chainId: 14800,
    credentials: { getAccessToken: async () => "unit-placeholder" },
  });
  for (const key of [
    "/records",
    "records//1",
    "records/",
    "records\\section/1",
  ]) {
    assert.throws(() => storage.urlForKey(key), /invalid segment/);
  }
  assert.equal(
    storage.urlForKey("June files/25%"),
    "gdrive://unit-folder/chains/14800/June%20files/25%25",
  );
});

it("rejects a bad key before calling the credential broker or Drive transport", async () => {
  let attempts = 0;
  const storage = createGoogleDriveStorageAdapter({
    folderId: "unit-folder",
    credentials: {
      getAccessToken: async () => {
        attempts += 1;
        return "unit-placeholder";
      },
    },
    fetch: async () => {
      attempts += 1;
      throw new Error("unexpected transport");
    },
  });
  await assert.rejects(
    storage.upload("records//1", new Uint8Array([1])),
    /invalid segment/,
  );
  assert.equal(attempts, 0);
});
