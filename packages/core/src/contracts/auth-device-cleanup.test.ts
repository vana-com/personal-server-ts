import { expect, it, vi } from "vitest";
import {
  approveDeviceSessionContract,
  createMemoryDeviceSessionStore,
} from "./auth-device.js";

it("removes an undeliverable sign-in credential after transient cleanup failure", async () => {
  const sessionStore = createMemoryDeviceSessionStore();
  const now = Date.parse("2026-12-03T00:00:00Z");
  sessionStore.create({
    sessionId: "session",
    pollToken: "poll",
    requestedServerOrigin: "http://localhost:8080",
    now,
  });
  const saved = new Set<string>();
  const written = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const credential = "test-credential";
  const tokenStore = {
    isValid: async (token: string) => saved.has(token),
    async addToken(token: string) {
      saved.add(token);
      written.resolve();
      await release.promise;
    },
    removeToken: vi
      .fn(async (token: string) => {
        saved.delete(token);
      })
      .mockRejectedValueOnce(new Error("transient persistence error")),
  };

  const approval = approveDeviceSessionContract({
    sessionStore,
    tokenStore,
    sessionId: "session",
    serverOwner: "0x1111111111111111111111111111111111111111",
    accessToken: credential,
    now,
  });
  await written.promise;
  sessionStore.delete("session");
  release.resolve();

  await expect(approval).resolves.toMatchObject({ status: 404 });
  expect(await tokenStore.isValid(credential)).toBe(false);
});
