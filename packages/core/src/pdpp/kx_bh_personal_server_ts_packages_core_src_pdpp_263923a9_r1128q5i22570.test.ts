import { describe, expect, it } from "vitest";
import { resolveRequesterIdentity } from "./client-metadata.js";

describe("requester display names", () => {
  const client_id = "https://client.example/metadata";

  it("shows the client ID when the registered display name is blank", () => {
    const requester = resolveRequesterIdentity({
      client_id,
      registered: { client_id, display: { name: " \t " }, approved: false },
    });
    expect(requester.display_name).toBe(client_id);
    expect(requester.app_approved).toBe(false);
  });

  it("keeps the text of a nonblank name", () => {
    expect(
      resolveRequesterIdentity({
        client_id,
        inline: { name: "An example app" },
      }).display_name,
    ).toBe("An example app");
  });
});
