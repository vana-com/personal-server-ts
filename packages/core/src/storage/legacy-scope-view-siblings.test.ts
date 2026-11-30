import { describe, expect, it } from "vitest";
import { scopesByConnector } from "./legacy-scope-view.js";

// A source delete deletes every bound scope of the connector durably. A scope
// outside the connector's source would delete another source's data, so the
// tables must keep every connector on one source prefix.
const prefix = (scope: string) => scope.split(".")[0];

describe("scopesByConnector over every bound connector", () => {
  const byConnector = scopesByConnector();

  it("covers the bound tables", () => {
    expect(byConnector.size).toBeGreaterThan(5);
  });

  it.each([...byConnector])("%s: scopes stay in one source", (_, scopes) => {
    expect(new Set(scopes.map(prefix)).size).toBe(1);
  });

  it("names the Oura scopes of oura-browser and nothing else", () => {
    expect(byConnector.get("oura-browser")).toEqual([
      "oura.activity",
      "oura.readiness",
      "oura.sleep",
    ]);
  });

  it("has no scopes for an unbound connector", () => {
    expect(byConnector.get("notes")).toBeUndefined();
  });
});
