import { describe, it, expect } from "vitest";
import { pdppWellKnownRoutes } from "./pdpp-well-known.js";

describe("pdpp well-known protected-resource metadata", () => {
  it("publishes the RFC 9728 document with the 4 pdpp_ members", async () => {
    const app = pdppWellKnownRoutes({
      resource: "https://ps.example.com",
      coreQueryBase: "/v1",
      authorizationServers: ["https://as.example.com"],
    });
    const res = await app.request("/oauth-protected-resource");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.resource).toBe("https://ps.example.com");
    expect(body.authorization_servers).toEqual(["https://as.example.com"]);
    expect(body.pdpp_core_query_base).toBe("/v1");
    expect(body.pdpp_token_kinds_supported).toEqual(["owner", "client"]);
    expect(body.pdpp_self_export_supported).toBe(true);
    // spec-core §8 PRM table: "the value MUST be \"0.1\"" for a v0.1 RS.
    expect(body.pdpp_provider_connect_version).toBe("0.1");
  });

  it("omits authorization_servers when not enumerable, rather than publishing a partial list", async () => {
    const app = pdppWellKnownRoutes({
      resource: "https://ps.example.com",
      coreQueryBase: "/v1",
    });
    const res = await app.request("/oauth-protected-resource");
    const body = await res.json();
    expect(body).not.toHaveProperty("authorization_servers");
  });

  it("resolves resource and authorization_servers per request, so a tunnel origin set after mount is published", async () => {
    let origin = "http://localhost:8080";
    const app = pdppWellKnownRoutes({
      resource: () => origin,
      coreQueryBase: "/v1",
      authorizationServers: () => [`${origin}/pdpp/v1`],
    });
    origin = "https://0xabc.server.vana.org";
    const body = await (await app.request("/oauth-protected-resource")).json();
    expect(body.resource).toBe("https://0xabc.server.vana.org");
    expect(body.authorization_servers).toEqual([
      "https://0xabc.server.vana.org/pdpp/v1",
    ]);
  });

  it("publishes a nonblank resource_name so a consent surface can name the resource (Core 2052)", async () => {
    const app = pdppWellKnownRoutes({
      resource: "https://ps.example.com",
      coreQueryBase: "/v1",
    });
    const body = await (await app.request("/oauth-protected-resource")).json();
    expect(body.resource_name).toBe("Vana Personal Server");
  });

  it("publishes the deployment's own resource_name when one is set", async () => {
    const app = pdppWellKnownRoutes({
      resource: "https://ps.example.com",
      coreQueryBase: "/v1",
      resourceName: "Tim's server",
    });
    const body = await (await app.request("/oauth-protected-resource")).json();
    expect(body.resource_name).toBe("Tim's server");
  });
});
