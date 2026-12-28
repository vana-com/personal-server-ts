import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, expect, it } from "vitest";
import {
  gatewayConfig,
  signedGrant,
} from "../../../server/src/mcp/signed-grants.test-utils.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { origin, ownerHeader, settings, signIn } from "./oauth.test-utils.js";
import {
  answerJson,
  personThat,
  type PersonCall,
} from "./person.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor, type FrontDoor } from "./service.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const stranger = privateKeyToAccount(`0x${"22".repeat(32)}`);
const keys = createFakeKeyDeriver();
let gateway: ReturnType<typeof createFakeGateway>;
let door: FrontDoor;
let id: string;
/** Every request that reached a sandbox, the only place that reads data. */
let sandboxed: PersonCall[];

const local: typeof fetch = async (input, init) =>
  door.fetch(new Request(input, init), "192.0.2.1");

beforeEach(async () => {
  sandboxed = [];
  gateway = createFakeGateway();
  id = await gateway.enrol(keys, owner);
  const host = createFakeHost({
    capacity: 1,
    person: personThat((call) => {
      sandboxed.push(call);
      return answerJson(call, { jsonrpc: "2.0", id: 1, result: {} });
    }),
  });
  door = await createFrontDoor(settings, {
    host,
    keeper: createFakeFrontKeeper({ host, keys }),
    requestFetch: (input, init) => gateway.fetch(input, init),
    report: createReport(() => {}),
  });
});
afterEach(async () => {
  await door.drain(0);
});

const connect = () => signIn(local, gateway, owner, []);
type Client = Awaited<ReturnType<typeof connect>>;

function send(client: Client, message: object) {
  return local(origin + "/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", ...message }),
  });
}

async function callTool(client: Client, name: string, args: object = {}) {
  const response = await send(client, {
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  expect(response.status).toBe(200);
  const { result } = await response.json();
  return result as { isError?: boolean; content: { text: string }[] };
}

/** Adds one signed grant to a connection the owner already approved. */
async function share(client: Client, scope: string) {
  const url = `${origin}/v1/mcp/connections/${client.connectionId}`;
  const list = await local(`${origin}/v1/mcp/connections`, {
    headers: {
      authorization: await ownerHeader(
        owner,
        `${origin}/v1/mcp/connections`,
        "GET",
      ),
    },
  });
  const { connections } = await list.json();
  expect(connections).toMatchObject([
    { id: client.connectionId, status: "approved", grants: [] },
  ]);
  const builder = gateway.builders.get(
    connections[0].granteeAddress.toLowerCase(),
  )!;
  const grant = await signedGrant(gateway.grants.size + 1, owner, builder, [
    scope,
  ]);
  gateway.grants.set(grant.id, grant);
  const body = JSON.stringify({
    grants: [{ grantId: grant.id, scopes: [scope] }],
  });
  const approved = await local(url + "/approve", {
    method: "POST",
    body,
    headers: {
      authorization: await ownerHeader(owner, url + "/approve", "POST", body),
    },
  });
  expect(approved.status).toBe(200);
  return grant;
}

it("connects with nothing shared and reads nothing", async () => {
  const client = await connect();

  const listed = await callTool(client, "list_granted_scopes");
  expect(JSON.parse(listed.content[0]!.text).scopes).toEqual([]);
  const sources = await callTool(client, "list_granted_sources");
  expect(JSON.parse(sources.content[0]!.text).sources).toEqual([]);
  // An empty list is never read as "everything", nor is a wildcard.
  for (const scope of ["github.profile", "github.*", "*"])
    expect((await callTool(client, "read_scope", { scope })).isError).toBe(
      true,
    );
  const search = await callTool(client, "search_personal_context", {
    query: "secret",
  });
  expect(JSON.parse(search.content[0]!.text).results ?? []).toEqual([]);
  // Nothing without a grant may reach a sandbox, whatever the message is.
  expect((await callTool(client, "read_scope", {})).isError).toBe(true);
  const resource = await send(client, {
    id: 2,
    method: "resources/read",
    params: { uri: "vana://scopes/github.profile/raw" },
  });
  expect(await resource.json()).toHaveProperty("error");
  expect((await send(client, { method: "notifications/x" })).status).toBe(202);
  expect(sandboxed).toEqual([]);
  expect(gateway.grants.size).toBe(0);

  expect((await client.refresh()).status).toBe(200);
});

it("reads what the owner shares later without connecting again", async () => {
  const client = await connect();
  const asked = await callTool(client, "request_scope_access", {
    scopes: ["github.profile"],
  });
  expect(asked.isError).toBeFalsy();

  const grant = await share(client, "github.profile");

  expect((await client.call("github.profile")).status).toBe(200);
  expect(sandboxed.map((call) => call.body.connection.grants)).toEqual([
    [{ grantId: grant.id, scopes: ["github.profile"] }],
  ]);
  // Only what was shared: another scope is still refused before a sandbox.
  await client.call("spotify.profile");
  expect(sandboxed).toHaveLength(1);
});

it("ends, and does not fall back to nothing shared, when every grant ends", async () => {
  const client = await connect();
  const grant = await share(client, "github.profile");
  await gateway.revoke(grant.id, owner);
  expect((await client.call()).status).toBe(401);
});

it("ends when the owner's server is retired", async () => {
  const client = await connect();
  gateway.people.get(id)!.state = "retired";
  expect(
    (
      await send(client, {
        id: 1,
        method: "tools/call",
        params: { name: "list_granted_scopes", arguments: {} },
      })
    ).status,
  ).toBe(401);
});

it("takes an approval without grants only from the owner it names", async () => {
  const states: [string, number][] = [];
  const watched: typeof fetch = async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    if (!url.endsWith("/approve")) return local(input, init);
    const body = String(init?.body);
    for (const [name, authorization] of [
      ["unsigned", undefined],
      ["stranger", await ownerHeader(stranger, url, "POST", body)],
      ["other body", await ownerHeader(owner, url, "POST", body + " ")],
    ] as const) {
      const response = await local(url, {
        method: "POST",
        body,
        headers: authorization ? { authorization } : {},
      });
      states.push([name, response.status]);
    }
    const elsewhere = JSON.stringify({
      ...JSON.parse(body),
      chainId: gatewayConfig.chainId + 1,
    });
    const response = await local(url, {
      method: "POST",
      body: elsewhere,
      headers: {
        authorization: await ownerHeader(owner, url, "POST", elsewhere),
      },
    });
    states.push(["other chain", response.status]);
    // None of them spent the request: the owner's own approval still works.
    return local(input, init);
  };
  await signIn(watched, gateway, owner, []);
  expect(states).toEqual([
    ["unsigned", 400],
    ["stranger", 403],
    ["other body", 401],
    ["other chain", 503],
  ]);
});
