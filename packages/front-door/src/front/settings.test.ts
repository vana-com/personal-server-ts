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
  { connectionOrigins: "https://mobile.example" },
  { connectionOrigins: [null] },
  { connectionOrigins: ["*"] },
  { connectionOrigins: ["https://*.example"] },
  { connectionOrigins: ["http://mobile.example"] },
  { connectionOrigins: ["https://mobile.example/"] },
  { connectionOrigins: ["https://mobile.example/path"] },
  { connectionOrigins: ["https://MOBILE.example"] },
  { connectionOrigins: ["https://mobile.example:443"] },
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

it("takes connection origins only when the document names them", () => {
  expect(parseFrontSettings(settings).connectionOrigins).toBeUndefined();
  const connectionOrigins = ["https://mobile.example"];
  expect(
    parseFrontSettings({ ...settings, connectionOrigins }).connectionOrigins,
  ).toEqual(connectionOrigins);
});

it("preserves the dev access and storage inputs after operator review", () => {
  const dev = JSON.parse(
    readFileSync(
      new URL("../../image/release/dev/settings.json", import.meta.url),
      "utf8",
    ),
  );
  const dynamo = {
    region: "us-east-1",
    tableName: "example",
    current: "v1." + "A".repeat(196),
  };
  expect(
    parseFrontSettings({
      ...dev,
      approvalUrl: "https://approval.example/mcp",
      tokenSha256: "3".repeat(64),
      minimumEra: 1,
      dynamo,
    }),
  ).toMatchObject({
    origin: "https://mcp-dev.vana.org",
    gatewayConfig: { chainId: 14800 },
    hostedMcpAccess: true,
    connectionOrigins: ["https://mobile-dev.vana.org"],
    dynamo,
  });
});
