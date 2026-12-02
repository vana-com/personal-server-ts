import { describe, expect, it } from "vitest";
import {
  connectorKey,
  connectorStreamReadName,
  sourceKeyFromId,
  sourceStreamReadName,
} from "./routing.js";
import {
  createStreamScopeResolver,
  manifestSourceStreams,
} from "./scope-resolution.js";
import { sourceStreams } from "./declarations/source-streams.generated.test-helper.js";

describe("public source scope conformance", () => {
  const resolver = createStreamScopeResolver(sourceStreams);
  const manifest = (connector_key: string, source: string, stream: string) => ({
    connector_key,
    version: "1",
    source: { id: `https://registry.pdpp.dev/sources/${source}` },
    streams: [{ name: stream, primary_key: ["id"] }],
  });
  it.each(sourceStreams)(
    "resolves every declared stream from $connector",
    (manifest) => {
      const connector = connectorKey(manifest.connector);
      const source = sourceKeyFromId(manifest.sourceId);
      expect(connector).not.toBeNull();
      expect(source).not.toBeNull();
      for (const stream of manifest.streams) {
        const requested = sourceStreamReadName(source!, stream);
        expect(resolver.namesFor(connector!, stream)).toContain(requested);
        expect(resolver.resolve(requested)).toContainEqual({
          connector,
          stream,
        });
      }
    },
  );

  it("includes new connector manifests and only their explicitly named streams", () => {
    const manifest = {
      connector_key: "example-export",
      version: "1",
      source: { id: "https://registry.pdpp.dev/sources/example" },
      streams: [{ name: "activity", primary_key: ["id"] }],
    };
    const declaration = manifestSourceStreams(JSON.stringify(manifest));
    expect(declaration).not.toBeNull();
    const catalog = createStreamScopeResolver([declaration!]);
    expect(catalog.resolve("pdpp.example.activity")).toContainEqual({
      connector: "example-export",
      stream: "activity",
    });
    expect(catalog.resolve("pdpp.example.events")).toEqual([
      { connector: "example", stream: "events" },
    ]);
    expect(catalog.scopeNamesFor("example-export")).toEqual([
      "example-export.activity",
      "example.activity",
    ]);
  });

  it("includes both declared aliases and the native connector when keys collide", () => {
    const catalog = createStreamScopeResolver([
      {
        connector: "first-method",
        sourceId: "https://registry.pdpp.dev/sources/shared",
        streams: ["profile"],
      },
      {
        connector: "shared",
        sourceId: "https://registry.pdpp.dev/sources/other",
        streams: ["profile"],
      },
    ]);
    expect(catalog.resolve("pdpp.shared.profile")).toEqual([
      { connector: "shared", stream: "profile" },
      { connector: "first-method", stream: "profile" },
    ]);
    expect(catalog.resolve("pdpp.shared~.profile")).toEqual([
      { connector: "shared", stream: "profile" },
    ]);
  });

  it("separates connector deletion attribution from whole-source read aliases", () => {
    const resolver = createStreamScopeResolver([
      {
        connector: "oura",
        sourceId: "https://registry.pdpp.dev/sources/oura",
        streams: ["sleep"],
      },
      {
        connector: "oura-browser",
        sourceId: "https://registry.pdpp.dev/sources/oura",
        streams: ["sleep"],
      },
    ]);

    expect(resolver.connectorDeleteScopeNamesFor("oura")).toEqual([]);
    expect(resolver.connectorDeleteScopeNamesFor("oura-browser")).toEqual([
      "oura-browser.sleep",
    ]);
    expect(resolver.wholeSourceDeleteScopeNamesFor("oura")).toEqual([
      "oura.sleep",
      "oura-browser.sleep",
    ]);
  });

  it.each([
    {
      name: "strava connector id shared with sibling source key",
      manifests: [
        manifest("strava", "strava-data", "activity"),
        manifest("strava-browser", "strava", "activity"),
      ],
      connector: "strava",
      wholeSourceConnector: "strava-browser",
      connectorScopes: ["strava-data.activity"],
      sourceScopes: ["strava-browser.activity"],
      storedScopes: [
        "strava-data.activity",
        "strava.activity",
        "strava-browser.activity",
        "spotify.playlists",
      ],
      connectorRemaining: [
        "strava.activity",
        "strava-browser.activity",
        "spotify.playlists",
      ],
      sourceRemaining: [
        "strava-data.activity",
        "strava.activity",
        "spotify.playlists",
      ],
    },
    {
      name: "oura siblings",
      manifests: [
        manifest("oura", "oura", "sleep"),
        manifest("oura-browser", "oura", "sleep"),
      ],
      connector: "oura",
      wholeSourceConnector: "oura",
      connectorScopes: [],
      sourceScopes: ["oura.sleep", "oura-browser.sleep"],
      storedScopes: ["oura.sleep", "oura-browser.sleep", "spotify.playlists"],
      connectorRemaining: [
        "oura.sleep",
        "oura-browser.sleep",
        "spotify.playlists",
      ],
      sourceRemaining: ["spotify.playlists"],
    },
    {
      name: "anthropic siblings",
      manifests: [
        manifest("anthropic", "anthropic", "conversations"),
        manifest("anthropic-live", "anthropic", "conversations"),
      ],
      connector: "anthropic",
      wholeSourceConnector: "anthropic",
      connectorScopes: [],
      sourceScopes: ["anthropic-live.conversations", "anthropic.conversations"],
      storedScopes: [
        "anthropic-live.conversations",
        "anthropic.conversations",
        "spotify.playlists",
      ],
      connectorRemaining: [
        "anthropic-live.conversations",
        "anthropic.conversations",
        "spotify.playlists",
      ],
      sourceRemaining: ["spotify.playlists"],
    },
    {
      name: "Instagram connector and source spellings",
      manifests: [manifest("meta", "instagram", "profile")],
      connector: "meta",
      wholeSourceConnector: "meta",
      connectorScopes: ["instagram.profile", "meta.profile"],
      sourceScopes: ["instagram.profile", "meta.profile"],
      storedScopes: ["instagram.profile", "meta.profile", "spotify.playlists"],
      connectorRemaining: ["spotify.playlists"],
      sourceRemaining: ["spotify.playlists"],
    },
    {
      name: "unverified declaration claims no scope",
      manifests: [
        {
          ...manifest("oura", "oura", "sleep"),
          source: { id: "https://untrusted.invalid/sources/oura" },
        },
      ],
      connector: "oura",
      wholeSourceConnector: "oura",
      connectorScopes: [],
      sourceScopes: [],
      storedScopes: ["oura.sleep", "spotify.playlists"],
      connectorRemaining: ["oura.sleep", "spotify.playlists"],
      sourceRemaining: ["oura.sleep", "spotify.playlists"],
    },
    {
      name: "unknown prefix stays unclaimed",
      manifests: [manifest("spotify", "spotify", "playlists")],
      connector: "spotify",
      wholeSourceConnector: "spotify",
      connectorScopes: ["spotify.playlists"],
      sourceScopes: ["spotify.playlists"],
      storedScopes: ["spotify.playlists", "unknown.profile", "youtube.videos"],
      connectorRemaining: ["unknown.profile", "youtube.videos"],
      sourceRemaining: ["unknown.profile", "youtube.videos"],
    },
  ])("attributes connector and source deletes for $name", (fixture) => {
    const resolver = createStreamScopeResolver(
      fixture.manifests.flatMap(
        (document) => manifestSourceStreams(JSON.stringify(document)) ?? [],
      ),
    );
    const connectorDelete = new Set(
      resolver.connectorDeleteScopeNamesFor(fixture.connector),
    );
    const wholeSourceDelete = new Set(
      resolver.wholeSourceDeleteScopeNamesFor(fixture.wholeSourceConnector),
    );

    expect([...connectorDelete].sort()).toEqual(
      [...fixture.connectorScopes].sort(),
    );
    expect([...wholeSourceDelete].sort()).toEqual(
      [...fixture.sourceScopes].sort(),
    );
    expect(
      fixture.storedScopes
        .filter((scope) => !connectorDelete.has(scope))
        .sort(),
    ).toEqual([...fixture.connectorRemaining].sort());
    expect(
      fixture.storedScopes
        .filter((scope) => !wholeSourceDelete.has(scope))
        .sort(),
    ).toEqual([...fixture.sourceRemaining].sort());
    if (fixture.name === "unknown prefix stays unclaimed") {
      expect(resolver.connectorDeleteScopeNamesFor("unknown")).toEqual([]);
      expect(resolver.wholeSourceDeleteScopeNamesFor("unknown")).toEqual([]);
      expect(resolver.ownsScopeName("spotify", "unknown.profile")).toBe(false);
    }
  });

  it("keeps source and connector names distinct in scope construction", () => {
    const source = sourceKeyFromId(
      "https://registry.pdpp.dev/sources/example",
    )!;
    const connector = connectorKey("example-export")!;
    // @ts-expect-error Source keys cannot be formatted as connector scopes.
    void connectorStreamReadName(source, "activity");
    // @ts-expect-error Connector keys cannot be formatted as source scopes.
    void sourceStreamReadName(connector, "activity");
    // @ts-expect-error Parsing a connector key cannot relabel a typed source key.
    void connectorKey(source);
  });
});
