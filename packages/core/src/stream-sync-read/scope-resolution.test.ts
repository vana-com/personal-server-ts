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
