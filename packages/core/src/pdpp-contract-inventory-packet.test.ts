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
) as {
  lines: { line: string; descriptors: Record<string, unknown>[] }[];
  withoutAccount: { remove: string[]; members: Record<string, string> };
};

describe("the conformance kit's inventory of served contracts", () => {
  const key = (descriptor: { contract: string }) => descriptor.contract;
  const byContract = (list: { contract: string }[]) =>
    [...list].sort((a, b) => (key(a) < key(b) ? -1 : 1));
  async function served(accountUrl: string | undefined) {
    const app = new Hono();
    app.get(
      "/m",
      pdppAsMetadataHandler(
        "https://issuer.invalid",
        "current",
        false,
        accountUrl,
      ),
    );
    const as = await (await app.request("/m")).json();
    const rs = pdppProtectedResourceMetadata({
      resource: "https://issuer.invalid",
      coreQueryBase: "/v1",
    });
    return [...as.pdpp_served_contracts, ...rs.pdpp_served_contracts].map(
      (row: { descriptor: unknown }) => row.descriptor as { contract: string },
    );
  }
  const templates = () => packet.lines.flatMap((line) => line.descriptors);
  const issuer = "https://issuer.invalid/pdpp/v1";

  it("lists exactly the descriptors the discovery documents serve with an Account origin", async () => {
    const approved = templates().map((template) =>
      JSON.parse(
        JSON.stringify(template)
          .replaceAll("{issuer}", issuer)
          .replaceAll("{account}", "https://account.invalid"),
      ),
    );
    expect(byContract(await served("https://account.invalid"))).toEqual(
      byContract(approved),
    );
  });

  it("lists exactly the descriptors the discovery documents serve with no Account origin", async () => {
    const approved = templates().map((template) => {
      const own =
        template.role === "authorization_server"
          ? {
              ...Object.fromEntries(
                Object.entries(template).filter(
                  ([name]) => !packet.withoutAccount.remove.includes(name),
                ),
              ),
              ...packet.withoutAccount.members,
            }
          : template;
      return JSON.parse(JSON.stringify(own).replaceAll("{issuer}", issuer));
    });
    expect(JSON.stringify(approved)).not.toContain("{account}");
    expect(byContract(await served(undefined))).toEqual(byContract(approved));
  });
});
