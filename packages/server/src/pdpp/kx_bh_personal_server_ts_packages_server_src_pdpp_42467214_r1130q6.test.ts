import { expect, it, vi } from "vitest";
import { registerTestConnection } from "./test-connections.js";

it.each([{}, { access_token: "  " }, null])(
  "does not register a connection after an unusable owner response",
  async (payload) => {
    const request = vi.fn(async () => Response.json(payload));
    await expect(
      registerTestConnection({ request }, "fixture", "owner", "fixture-source"),
    ).rejects.toThrow(
      "owner token response did not contain a usable access token",
    );
    expect(request).toHaveBeenCalledTimes(1);
  },
);
