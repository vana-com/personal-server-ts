import { describe, expect, it } from "vitest";
import { eraseConnectorLeftovers } from "./erase-connector-leftovers.js";

const SOURCE = (key: string) => `https://registry.pdpp.dev/connectors/${key}`;

function fakeStorage() {
  const deleted: string[] = [];
  return {
    deleted,
    storage: {
      deleteScope: async (scope: string) => {
        deleted.push(scope);
        return 0;
      },
      listVersions: () => [],
      listScopes: () => ({ scopes: [], total: 0 }),
    },
  };
}

function fakeRecords(
  connections: Record<string, string[]>,
  sourceIds: string[],
) {
  const erased: string[] = [];
  return {
    erased,
    pdpp: {
      sourceIds,
      store: {
        listConnections: (sourceId: string) =>
          (connections[sourceId] ?? []).map((instance) => ({ instance })),
        deleteConnection: (instance: string) => {
          erased.push(instance);
          return undefined;
        },
      },
    },
  };
}

describe("eraseConnectorLeftovers", () => {
  it("deletes both source-key and connector-key scopes for an Instagram manifest", async () => {
    const deleted: string[] = [];
    const scopes = new Set(["meta.profile", "instagram.profile"]);
    const storage = {
      deleteScope: async (scope: string) => {
        deleted.push(scope);
        scopes.delete(scope);
        return 1;
      },
      listVersions: (scope: string) => (scopes.has(scope) ? [{ id: 1 }] : []),
      listScopes: () => ({
        scopes: [...scopes].map((scope) => ({ scope }) as never),
        total: scopes.size,
      }),
    };
    const manifest = {
      connector_key: "meta",
      version: "1",
      source: { id: "https://registry.pdpp.dev/sources/instagram" },
      streams: [{ name: "profile", primary_key: ["id"] }],
    };

    await eraseConnectorLeftovers("meta", {
      storage,
      pdpp: fakeRecords({}, [manifest.source.id]).pdpp,
      manifests: [JSON.stringify(manifest)],
    });

    expect(deleted).toEqual(
      expect.arrayContaining(["meta.profile", "instagram.profile"]),
    );
    expect(scopes.size).toBe(0);
  });

  it("does not report deletion success while an owned scope remains in raw storage", async () => {
    const manifest = {
      connector_key: "meta",
      version: "1",
      source: { id: "https://registry.pdpp.dev/sources/instagram" },
      streams: [{ name: "profile", primary_key: ["id"] }],
    };
    const storage = {
      deleteScope: async () => 0,
      listVersions: (scope: string) =>
        scope === "meta.profile" ? [{ id: 1 }] : [],
      listScopes: () => ({
        scopes: [{ scope: "meta.profile" } as never],
        total: 1,
      }),
    };

    await expect(
      eraseConnectorLeftovers("meta", {
        storage,
        manifests: [JSON.stringify(manifest)],
      }),
    ).rejects.toThrow("still has stored scopes after deletion: meta.profile");
  });

  it("leaves a stored scope whose prefix no verified manifest claims", async () => {
    const manifest = {
      connector_key: "meta",
      version: "1",
      source: { id: "https://registry.pdpp.dev/sources/instagram" },
      streams: [{ name: "profile", primary_key: ["id"] }],
    };
    const scopes = new Set(["stranger.profile"]);
    const deleted: string[] = [];
    const storage = {
      deleteScope: async (scope: string) => {
        deleted.push(scope);
        scopes.delete(scope);
        return 1;
      },
      listVersions: (scope: string) => (scopes.has(scope) ? [{ id: 1 }] : []),
      listScopes: () => ({
        scopes: [...scopes].map((scope) => ({ scope }) as never),
        total: scopes.size,
      }),
    };

    await eraseConnectorLeftovers("meta", {
      storage,
      manifests: [JSON.stringify(manifest)],
    });

    expect(deleted).not.toContain("stranger.profile");
    expect(scopes.has("stranger.profile")).toBe(true);
  });

  it("erases the live connections of the connector's sources, and no other connector's", async () => {
    const storage = fakeStorage();
    const records = fakeRecords(
      {
        [SOURCE("oura")]: ["oura-1", "oura-2"],
        [SOURCE("oura-browser")]: ["oura-browser-1"],
        [SOURCE("spotify")]: ["spotify-1"],
      },
      [SOURCE("oura"), SOURCE("oura-browser"), SOURCE("spotify")],
    );
    await eraseConnectorLeftovers("oura", {
      storage: storage.storage,
      pdpp: records.pdpp,
    });
    expect(records.erased).toEqual(["oura-1", "oura-2"]);
  });

  it("erases the verified manifest's legacy scopes and no other connector's", async () => {
    const storage = fakeStorage();
    await eraseConnectorLeftovers("oura", {
      storage: storage.storage,
      manifests: [
        JSON.stringify({
          connector_key: "oura",
          version: "1",
          source: { id: "https://registry.pdpp.dev/sources/oura" },
          streams: ["sleep", "activity"].map((name) => ({
            name,
            primary_key: ["id"],
          })),
        }),
      ],
    });
    expect(storage.deleted).toEqual(
      expect.arrayContaining(["oura.sleep", "oura.activity"]),
    );
    expect(storage.deleted).not.toContain("spotify.playlists");
  });

  it("with no PDPP records on this host, erases only the legacy files", async () => {
    const storage = fakeStorage();
    await expect(
      eraseConnectorLeftovers("spotify", {
        storage: storage.storage,
        manifests: [
          JSON.stringify({
            connector_key: "spotify",
            version: "1",
            source: { id: "https://registry.pdpp.dev/sources/spotify" },
            streams: [{ name: "playlists", primary_key: ["id"] }],
          }),
        ],
      }),
    ).resolves.toBeUndefined();
    expect(storage.deleted).toContain("spotify.playlists");
  });
});
