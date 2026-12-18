import { privateKeyToAccount } from "viem/accounts";
import { expect, it } from "vitest";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { settings, signIn } from "./oauth.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

const dev = "https://mcp-dev.vana.org";
const claude = "http://localhost:51520/callback";
const codex = "http://127.0.0.1:54279/callback/B5_DOT-5cqsb";

it("allows only the port to change before authorization and pins it at redemption", async () => {
  const host = createFakeHost({ capacity: 1 });
  const keys = createFakeKeyDeriver();
  const gateway = createFakeGateway();
  const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
  await gateway.enrol(keys, owner);
  const door = await createFrontDoor(
    { ...settings, origin: dev },
    {
      host,
      keeper: createFakeFrontKeeper({ host, keys }),
      requestFetch: gateway.fetch,
      report: createReport(() => {}),
    },
  );
  const local: typeof fetch = async (input, init) =>
    door.fetch(new Request(input, init), "192.0.2.1");
  try {
    for (const redirect_uris of [
      [claude, codex],
      [claude + "?query=1"],
      [claude.replace(":51520", ":65536")],
      [codex.replace("127.0.0.1", "127.1")],
      [codex.replace("127.0.0.1", "127.0.0.1@example.org")],
      [codex.replace("/callback/", "/other/")],
    ]) {
      const rejected = await local(dev + "/mcp/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris }),
      });
      expect(rejected.status).toBe(400);
    }
    for (const uri of [claude, codex, "http://[::1]:50123/callback"]) {
      const session = await signIn(
        local,
        gateway,
        owner,
        undefined,
        0n,
        dev,
        uri,
      );
      const client = await session.provider.clientInformation();
      const attempt = async (client_id: string, redirect_uri: string) => {
        const search = new URLSearchParams({
          client_id,
          redirect_uri,
          code_challenge_method: "S256",
          code_challenge: "a".repeat(43),
          response_type: "code",
        });
        const response = await local(dev + "/mcp/oauth/authorize?" + search);
        expect(response.status).toBe(400);
        expect(response.headers.has("location")).toBe(false);
      };
      await attempt(
        client!.client_id,
        uri.replace(
          /http:\/\/[^/]+/,
          uri === claude ? "http://127.0.0.1:51520" : "http://localhost:51520",
        ),
      );
      await attempt(
        client!.client_id,
        uri === codex ? uri.slice(0, -1) + "Z" : uri + "/B5_DOT-5cqsb",
      );
      const newUri = uri.replace(/:\d+\//, uri === claude ? ":55221/" : ":80/");
      let tested = false;
      const reuse: typeof fetch = async (input, init) => {
        const request = new Request(input, init);
        if (request.url.endsWith("/token")) {
          const body = new URLSearchParams(await request.clone().text());
          expect(body.get("client_id")).toBe(client!.client_id);
          expect(body.get("redirect_uri")).toBe(newUri);
          body.set("redirect_uri", uri);
          const wrong = await local(request.url, { method: "POST", body });
          expect(wrong.status).toBe(400);
          expect(await wrong.json()).toMatchObject({ error: "invalid_grant" });
          tested = true;
        }
        return local(request);
      };
      await signIn(reuse, gateway, owner, undefined, 0n, dev, newUri, client);
      expect(tested).toBe(true);
      await attempt("unregistered", uri);
    }
  } finally {
    await door.drain(0);
  }
});
