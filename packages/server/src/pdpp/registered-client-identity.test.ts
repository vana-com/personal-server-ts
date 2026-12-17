import { describe, expect, it } from "vitest";
import { resolveRequesterIdentity } from "@opendatalabs/personal-server-ts-core/pdpp";
import { registeredClientIdentities } from "./registered-client-identity.js";

const registration = {
  clientId: "notebook",
  redirectUris: ["https://example.test/cb"],
};
const inline = {
  name: "Inline Notebook",
  uri: "https://example.invalid/inline",
  logo_uri: "https://example.invalid/inline.png",
};

describe("registered requester identity at boot", () => {
  it("uses the approved operator display without merging conflicting inline values", () => {
    const registry = registeredClientIdentities([
      {
        ...registration,
        client_name: "Operator Notebook",
        client_uri: "https://example.test/notebook",
        app_approved: true,
      },
    ]);
    const registered = registry.get(registration.clientId);
    expect(
      resolveRequesterIdentity({
        client_id: registration.clientId,
        registered,
        inline,
      }),
    ).toEqual({
      client_id: registration.clientId,
      display_name: "Operator Notebook",
      display: {
        name: "Operator Notebook",
        uri: "https://example.test/notebook",
      },
      app_approved: true,
    });
  });

  it("keeps unregistered and legacy inline identities unapproved", () => {
    const registry = registeredClientIdentities([registration]);
    for (const client_id of [registration.clientId, "not-registered"]) {
      expect(
        resolveRequesterIdentity({
          client_id,
          registered: registry.get(client_id),
          inline,
        }),
      ).toEqual({
        client_id,
        display_name: inline.name,
        display: inline,
        app_approved: false,
      });
    }
    expect(
      resolveRequesterIdentity({ client_id: registration.clientId }),
    ).toEqual({
      client_id: registration.clientId,
      display_name: registration.clientId,
      app_approved: false,
    });
  });

  it("does not mistake a configured name for approval or approve an inline name", () => {
    const unapproved = registeredClientIdentities([
      {
        ...registration,
        client_name: "Operator Notebook",
        logo_uri: "https://example.test/notebook.png",
      },
    ]).get(registration.clientId);
    expect(
      resolveRequesterIdentity({
        client_id: registration.clientId,
        registered: unapproved,
        inline,
      }),
    ).toEqual({
      client_id: registration.clientId,
      display_name: "Operator Notebook",
      display: {
        name: "Operator Notebook",
        logo_uri: "https://example.test/notebook.png",
      },
      app_approved: false,
    });

    const approvedId = registeredClientIdentities([
      { ...registration, app_approved: true },
    ]).get(registration.clientId);
    expect(
      resolveRequesterIdentity({
        client_id: registration.clientId,
        registered: approvedId,
        inline,
      }),
    ).toEqual({
      client_id: registration.clientId,
      display_name: registration.clientId,
      display: { name: registration.clientId },
      app_approved: true,
    });
  });

  it("keeps the first registration and snapshots the operator's values for the boot", () => {
    const later = {
      ...registration,
      client_name: "Different",
      app_approved: true,
    };
    expect(
      registeredClientIdentities([registration, later]).get(
        registration.clientId,
      ),
    ).toBeUndefined();

    const first = {
      ...registration,
      client_name: "Original",
      app_approved: false,
    };
    const registry = registeredClientIdentities([first, later]);
    first.client_name = "Changed";
    first.app_approved = true;
    expect(registry.get(registration.clientId)).toEqual({
      client_id: registration.clientId,
      display: { name: "Original" },
      approved: false,
    });
  });
});
