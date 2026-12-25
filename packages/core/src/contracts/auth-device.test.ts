import { expect, it, vi } from "vitest";
import {
  approveDeviceSessionContract,
  createMemoryDeviceSessionStore,
  pollDeviceSessionContract,
} from "./auth-device.js";

it("persists only the polled token when two approvals enter before persistence completes", async () => {
  const now = Date.parse("2026-12-03T00:00:00Z");
  const serverOwner = "0x1111111111111111111111111111111111111111";
  const sessionStore = createMemoryDeviceSessionStore();
  const { sessionId, pollToken } = sessionStore.create({
    sessionId: "session",
    pollToken: "poll",
    requestedServerOrigin: "http://localhost:8080",
    now,
  });
  const getSession = vi.spyOn(sessionStore, "get");
  const writeStarted = Promise.withResolvers<void>();
  const releaseWrite = Promise.withResolvers<void>();
  const saved = new Set<string>();
  const tokenStore = {
    isValid: async (token: string) => saved.has(token),
    async addToken(token: string) {
      writeStarted.resolve();
      await releaseWrite.promise;
      saved.add(token);
    },
    async removeToken(token: string) {
      saved.delete(token);
    },
  };

  const approve = (accessToken: string) =>
    approveDeviceSessionContract({
      sessionStore,
      tokenStore,
      sessionId,
      serverOwner,
      accessToken,
      now,
    });
  const first = approve("first");
  await writeStarted.promise;
  const second = approve("second");
  const approvalsThatReadTheSession = getSession.mock.calls.length;
  releaseWrite.resolve();
  await Promise.all([first, second]);

  expect(approvalsThatReadTheSession).toBe(2);
  const polled = pollDeviceSessionContract({
    sessionStore,
    pollToken,
    serverOwner,
    now,
  });
  expect(polled.status).toBe(200);
  const { access_token } = polled.body as { access_token: string };
  expect([...saved]).toEqual([access_token]);
  expect(await tokenStore.isValid(access_token)).toBe(true);
});
