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
  const seal = {
    remove: async <T>(work: () => T | Promise<T>) => work(),
  } as never;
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
      seal,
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
        seal,
        manifests: [JSON.stringify(manifest)],
      }),
    ).rejects.toThrow("still has stored scopes after deletion: meta.profile");
  });

  it("holds the removal seal across the raw re-read and local deletes", async () => {
    const phases: string[] = [];
    let held = false;
    let present = true;
    const storage = {
      deleteScope: async () => {
        expect(held).toBe(true);
        phases.push("delete");
        present = false;
        return 0;
      },
      listVersions: () => {
        expect(held).toBe(true);
        phases.push("verify");
        return [];
      },
      listScopes: () => {
        expect(held).toBe(true);
        phases.push("list");
        return {
          scopes: present ? [{ scope: "meta.profile" } as never] : [],
          total: Number(present),
        };
      },
    };
    const seal = {
      remove: async <T>(work: () => T | Promise<T>) => {
        held = true;
        try {
          return await work();
        } finally {
          held = false;
        }
      },
    } as never;

    await eraseConnectorLeftovers("meta", {
      storage,
      seal,
      manifests: [
        JSON.stringify({
          connector_key: "meta",
          version: "1",
          source: { id: "https://registry.pdpp.dev/sources/instagram" },
          streams: [{ name: "profile", primary_key: ["id"] }],
        }),
      ],
    });

    expect(phases).toContain("delete");
    expect(phases).toContain("verify");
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
      seal,
      manifests: [JSON.stringify(manifest)],
    });

    expect(deleted).not.toContain("stranger.profile");
    expect(scopes.has("stranger.profile")).toBe(true);
  });

  it("connector deletion preserves a source scope shared by verified siblings", async () => {
    const scopes = new Set([
      "oura.sleep",
      "oura-browser.sleep",
      "spotify.playlists",
    ]);
    const storage = {
      deleteScope: async (scope: string) => {
        scopes.delete(scope);
        return 1;
      },
      listVersions: (scope: string) => (scopes.has(scope) ? [{ id: 1 }] : []),
      listScopes: () => ({
        scopes: [...scopes].map((scope) => ({ scope }) as never),
        total: scopes.size,
      }),
    };
    const manifests = ["oura", "oura-browser"].map((connector_key) =>
      JSON.stringify({
        connector_key,
        version: "1",
        source: { id: "https://registry.pdpp.dev/sources/oura" },
        streams: [{ name: "sleep", primary_key: ["id"] }],
      }),
    );

    await eraseConnectorLeftovers("oura-browser", { storage, seal, manifests });

    expect([...scopes].sort()).toEqual(["oura.sleep", "spotify.playlists"]);
  });

  it("does not delete scopes from an unverified declaration", async () => {
    const scopes = new Set(["oura.sleep"]);
    const storage = {
      deleteScope: async (scope: string) => {
        scopes.delete(scope);
        return 1;
      },
      listVersions: (scope: string) => (scopes.has(scope) ? [{ id: 1 }] : []),
      listScopes: () => ({
        scopes: [...scopes].map((scope) => ({ scope }) as never),
        total: scopes.size,
      }),
    };

    await eraseConnectorLeftovers("oura", {
      storage,
      seal,
      manifests: [
        JSON.stringify({
          connector_key: "oura",
          version: "1",
          source: { id: "https://untrusted.invalid/sources/oura" },
          streams: [{ name: "sleep", primary_key: ["id"] }],
        }),
      ],
    });

    expect([...scopes]).toEqual(["oura.sleep"]);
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
      seal,
      seal,
      pdpp: records.pdpp,
    });
    expect(records.erased).toEqual(["oura-1", "oura-2"]);
  });

  it("erases the verified manifest's legacy scopes and no other connector's", async () => {
    const storage = fakeStorage();
    await eraseConnectorLeftovers("oura", {
      storage: storage.storage,
      seal,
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
        seal,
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
