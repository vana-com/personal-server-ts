import { describe, expect, it } from "vitest";
import { sourceStreams } from "../../../core/src/stream-sync-read/declarations/source-streams.generated.test-helper.js";
import { databaseReadFixture } from "./read-fixture.test-utils.js";

const completeStreams = [
  "profile",
  "repositories",
  "events",
  "contributions",
  "history",
];
const githubManifest = JSON.stringify({
  connector_key: "github-browser",
  source: { id: "https://registry.pdpp.dev/sources/github" },
  version: "0.3.11",
  streams: [...completeStreams, "starred"].map((name) => ({
    name,
    primary_key: ["id"],
  })),
});

async function importedGitHub(retained = false) {
  const { remote, local } = await databaseReadFixture(
    "github-browser",
    retained ? [githubManifest] : [],
    retained ? [] : sourceStreams,
  );
  for (const name of completeStreams)
    await remote.head(name, [{ id: name, login: "octocat" }]);
  await local.apply();
  return local;
}

function resolveInput(scope: string, isOwnerView: boolean) {
  return {
    scope,
    isOwnerView,
    connection: null,
    cursor: null,
    legacyFile: false,
  };
}

describe("synced data requested under a public source key", () => {
  it("lists every complete requested stream and leaves the held-back stream missing", async () => {
    const local = await importedGitHub();
    const listing = await local.listing.listScopes({ canRead: () => true });
    const held = new Set(listing.map(({ scope }) => scope));
    const requested = completeStreams.map((stream) => `pdpp.github.${stream}`);
    expect(requested.filter((scope) => !held.has(scope))).toEqual([]);
    expect(
      [...requested, "pdpp.github.starred"].filter((scope) => !held.has(scope)),
    ).toEqual(["pdpp.github.starred"]);
    expect(
      await local.resolver.resolve(resolveInput("pdpp.github.starred", true)),
    ).toMatchObject({ kind: "unavailable", reason: "no_data" });
  });

  it("reads the same imported data as owner and grantee", async () => {
    const local = await importedGitHub(true);
    const scope = "pdpp.github.profile";
    for (const isOwnerView of [true, false]) {
      const read = await local.resolver.resolve(
        resolveInput(scope, isOwnerView),
      );
      expect(read.kind).toBe("view");
      if (read.kind === "view") {
        expect(await new Response(read.body as BodyInit).text()).toContain(
          "octocat",
        );
      }
    }
    const grantListing = await local.listing.listScopes({
      canRead: (requested) => requested === scope,
    });
    expect(grantListing.map((entry) => entry.scope)).toEqual([scope]);
  });

  it("keeps existing connector-key grants readable when the manifest names another source", async () => {
    const local = await importedGitHub(true);
    const scope = "pdpp.github-browser.repositories";
    const read = await local.resolver.resolve(resolveInput(scope, false));
    expect(read.kind).toBe("view");
    if (read.kind === "view") {
      expect(await new Response(read.body as BodyInit).text()).toContain(
        "octocat",
      );
    }
    const grantListing = await local.listing.listScopes({
      canRead: (name) => name === scope,
    });
    expect(grantListing.map((entry) => entry.scope)).toEqual([scope]);
  });
});

it.each([
  ["a different declared source", ["https://registry.pdpp.dev/sources/other"]],
  ["no manifest at cold start", []],
  [
    "a manifest without the stream",
    ["https://registry.pdpp.dev/sources/github"],
  ],
] as const)(
  "does not widen a public grant with %s",
  async (_name, sourceIds) => {
    const { remote, local } = await databaseReadFixture(
      "github-browser",
      sourceIds.map((id) =>
        JSON.stringify({
          connector_key: "github-browser",
          source: { id },
          version: "1",
          streams: [
            {
              name: id.endsWith("/github") ? "repositories" : "profile",
              primary_key: ["id"],
            },
          ],
        }),
      ),
    );
    await remote.head("profile", [{ id: "other-account-data" }]);
    await local.apply();
    const scope = "pdpp.github.profile";
    expect(
      await local.listing.listScopes({
        canRead: (name) => name === scope,
      }),
    ).toEqual([]);
    expect(
      await local.history.versions({
        scope,
        limit: 1,
        offset: 0,
      }),
    ).toEqual({ ok: false, reason: "not_found" });
    for (const input of [
      resolveInput(scope, false),
      { ...resolveInput(scope, true), requireComplete: true },
    ]) {
      const read = await local.resolver.resolve(input);
      if ("body" in read) await read.body.cancel();
      expect(read).toMatchObject({ kind: "unavailable", reason: "no_data" });
    }
  },
);
