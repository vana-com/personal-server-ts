import { describe, expect, it } from "vitest";
import { createGoogleDriveStorageAdapter } from "./gdrive.js";
import {
  StorageAuthRevokedError,
  type StorageCredentialProvider,
} from "./interface.js";

/**
 * Regression test for the double revocation notice on a missing Drive token:
 * acquireToken notified onAuthRevoked when the token was missing and then
 * notified again in its own catch branch, so one missing token fired the
 * revocation hook twice for a single operation. The fix removes the notify
 * at the throw site so the catch branch notifies exactly once.
 */
describe("gdrive missing Drive token notifies revocation exactly once", () => {
  it("calls onAuthRevoked once when getAccessToken returns no token", async () => {
    const revoked: Array<{ provider: string; message: string }> = [];
    const credentials: StorageCredentialProvider = {
      async getAccessToken() {
        return undefined;
      },
      onAuthRevoked(provider, message) {
        revoked.push({ provider, message });
      },
    };
    const adapter = createGoogleDriveStorageAdapter({
      folderId: "vana-folder-123",
      credentials,
    });

    await expect(
      adapter.exists(adapter.urlForKey("kfx/missing-token/1")),
    ).rejects.toBeInstanceOf(StorageAuthRevokedError);

    expect(revoked).toHaveLength(1);
    expect(revoked[0]).toEqual({
      provider: "gdrive",
      message: "Google Drive access token is missing",
    });
  });
});
