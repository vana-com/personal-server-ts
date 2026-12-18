import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseFrontSettings } from "./settings.js";

const settings = JSON.parse(
  readFileSync(
    new URL("../../image/test/settings.json", import.meta.url),
    "utf8",
  ),
);

it("parses the guest document without contacting a keeper or upstream", () => {
  expect(parseFrontSettings(settings).gatewayUrl).toBe(settings.gateway.url);
});

for (const path of [[], ["gateway"], ["gateway", "contracts"]]) {
  const fields = path.reduce((obj, key) => obj[key], settings);
  for (const field of Object.keys(fields)) {
    it(`requires ${[...path, field].join(".")} in the guest document`, () => {
      const changed = structuredClone(settings);
      delete path.reduce((obj, key) => obj[key], changed)[field];
      expect(() => parseFrontSettings(changed)).toThrow();
    });
  }
}

it.each([
  { approvalUrl: "http://approval.example" },
  { allowedRedirectUris: [] },
  { tokenSha256: "invalid" },
  { minimumEra: 0 },
  { spare: -1 },
  { dynamo: { region: "local" } },
  { dynamo: { tableName: "fixture" } },
  {
    gateway: {
      ...settings.gateway,
      contracts: { ...settings.gateway.contracts, feeRegistry: "invalid" },
    },
  },
])("rejects invalid guest settings %j", (changes) => {
  expect(() => parseFrontSettings({ ...settings, ...changes })).toThrow();
});
