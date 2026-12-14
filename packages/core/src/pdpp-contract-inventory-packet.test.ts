import { readFileSync } from "node:fs";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { pdppAsMetadataHandler } from "./pdpp-http/pdpp-auth.js";
import { pdppProtectedResourceMetadata } from "./pdpp-http/pdpp-well-known.js";

const packet = JSON.parse(
  readFileSync(
    new URL(
      "../../../conformance/expected/contract-inventory.json",
      import.meta.url,
    ),
    "utf8",
  ),
) as { lines: { line: string; descriptors: Record<string, unknown>[] }[] };

describe("the conformance kit's inventory of served contracts", () => {
  it("lists exactly the descriptors the discovery documents serve", async () => {
    const app = new Hono();
    app.get(
      "/m",
      pdppAsMetadataHandler(
        "https://issuer.invalid",
        "current",
        false,
        "https://account.invalid",
      ),
    );
    const as = await (await app.request("/m")).json();
    const rs = pdppProtectedResourceMetadata({
      resource: "https://issuer.invalid",
      coreQueryBase: "/v1",
    });
    const served = [
      ...as.pdpp_served_contracts,
      ...rs.pdpp_served_contracts,
    ].map((row: { descriptor: unknown }) => row.descriptor);
    const approved = packet.lines
      .flatMap((line) => line.descriptors)
      .map((template) =>
        JSON.parse(
          JSON.stringify(template)
            .replaceAll("{issuer}", "https://issuer.invalid/pdpp/v1")
            .replaceAll("{account}", "https://account.invalid"),
        ),
      );
    const key = (descriptor: { contract: string }) => descriptor.contract;
    expect([...served].sort((a, b) => (key(a) < key(b) ? -1 : 1))).toEqual(
      [...approved].sort((a, b) => (key(a) < key(b) ? -1 : 1)),
    );
  });
});
