import { describe, expect, it, vi } from "vitest";
import { handleWriteSessionRequest } from "./route.js";

vi.mock("../auth/index.js", () => ({
  authenticateRequest: async () => ({
    mechanism: "web3-signed",
    auth: { payload: { grantId: "fixture-grant" }, signer: "0x1111" },
  }),
  isWeb3SignedLifetimeError: () => false,
}));

vi.mock("../auth/proof-id.js", () => ({
  boundedProofExpiry: () => 1_000,
  web3SignedProofId: async () => "fixture-proof",
}));

vi.mock("./session.js", () => ({
  createWriteSession: async () => ({
    accessToken: "synthetic-write-session",
    expiresInSeconds: 60,
    grantId: "fixture-grant",
    writeScopes: ["fixture.scope"],
  }),
}));

describe("write-session response", () => {
  it("marks a successfully issued session credential as not cacheable", async () => {
    const response = await handleWriteSessionRequest(
      new Request("https://example.test/v1/write/session", { method: "POST" }),
      {
        serverOrigin: "https://example.test",
        serverOwner: "0x2222",
        sessionStore: { create: vi.fn(), getByTokenHash: vi.fn() },
        authSessionVerifier: { getBuilder: vi.fn() },
        grantVerifier: { getGrant: vi.fn() },
      },
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      access_token: "synthetic-write-session",
      token_type: "Bearer",
      expires_in: 60,
      scope: "fixture.scope",
    });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });
});
