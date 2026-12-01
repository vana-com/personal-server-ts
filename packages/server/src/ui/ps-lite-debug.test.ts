import { afterEach, beforeEach, expect, it, vi } from "vitest";

const { info, fetch, getSchemaForScope } = vi.hoisted(() => ({
  info: vi.fn(),
  fetch: vi.fn(),
  getSchemaForScope: vi.fn(),
}));

vi.mock("@opendatalabs/personal-server-ts-lite", () => ({
  createBearerTokenPsLiteAuth: vi.fn(),
  startPersonalServer: vi.fn(async () => ({ info, fetch })),
  PersonalServerClientError: class extends Error {},
}));

vi.mock("@opendatalabs/vana-sdk/browser", () => ({
  createGatewayClient: () => ({ getSchemaForScope }),
}));

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubGlobal("window", {
    __PS_LITE_BOOTSTRAP__: { ownerSignature: "0x00" },
  });
  fetch.mockImplementation(async () => Response.json({}));
});

afterEach(() => vi.unstubAllGlobals());

it("distinguishes expected schema absence from an unavailable gateway in storage smoke", async () => {
  info.mockResolvedValue({ urls: {} });
  await import("./ps-lite-debug.js");

  expect(await window.psLiteDebug.storageSmoke()).toMatchObject({
    status: 500,
    ok: false,
    data: {
      schema: { status: 500, outcome: "unavailable" },
      read: { ok: true },
    },
  });

  info.mockResolvedValue({ urls: {}, gatewayUrl: "https://gateway.example" });
  getSchemaForScope.mockResolvedValueOnce(null);
  expect(await window.psLiteDebug.storageSmoke()).toMatchObject({
    status: 200,
    ok: true,
    data: { schema: { status: 404, outcome: "expected-absence" } },
  });

  getSchemaForScope.mockRejectedValueOnce(new Error("gateway unreachable"));
  expect(await window.psLiteDebug.storageSmoke()).toMatchObject({
    status: 500,
    ok: false,
    data: {
      schema: { status: 500, outcome: "unavailable" },
      read: { ok: true },
    },
  });
});
