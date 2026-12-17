import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { startFleetCentral } from "./bootstrap.js";

const { warm } = vi.hoisted(() => ({
  warm: vi.fn(async () => {
    throw new Error("fixture stopped before allocating controller resources");
  }),
}));

vi.mock("../fleet/security-config.js", () => ({
  verifiedFleetEnvironment: async (env: NodeJS.ProcessEnv) => env,
  fleetConfigValidity: () => undefined,
}));

vi.mock("../dstack/info-cache.js", () => ({
  warmDstackInfo: warm,
}));

it.each(["FLEET_CONTROL_PORT", "FLEET_ADMIN_PORT", "FLEET_PEER_PORT"])(
  "rejects an invalid %s before initializing the controller",
  async (key) => {
    warm.mockClear();
    const env = {
      GATEWAY_URL: "https://gateway.invalid",
      FLEET_STATE_PATH: join(tmpdir(), "unused-placement-fixture"),
      FLEET_WORKERS_JSON: "[]",
      FLEET_GATEWAY_TOKEN: "g".repeat(32),
      FLEET_CONTROLLER_ADMIN_TOKEN: "a".repeat(32),
      FLEET_CONTROLLER_GATEWAY_TOKEN: "r".repeat(32),
      [key]: "65536",
    };
    const client = {} as Parameters<typeof startFleetCentral>[1];
    await expect(startFleetCentral(env, client)).rejects.toThrow(
      `${key} is invalid`,
    );
    expect(warm).not.toHaveBeenCalled();
  },
);
