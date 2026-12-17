import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { origin, settings, signIn } from "./oauth.test-utils.js";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, expect, it } from "vitest";
import { gatewayConfig } from "../../../server/src/mcp/signed-grants.test-utils.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { deferred, createFakeClock } from "./clock.test-utils.js";
import { createFakeGateway, refused } from "./gateway.test-utils.js";
import {
  answerJson,
  personThat,
  type PersonCall,
} from "./person.test-utils.js";
import { createFrontDoor, type FrontDoor } from "./service.js";
import { createReport } from "./report.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const keys = createFakeKeyDeriver();
let gateway: ReturnType<typeof createFakeGateway>;
let clock: ReturnType<typeof createFakeClock>;
let host: ReturnType<typeof createFakeHost>;
let keeper: ReturnType<typeof createFakeFrontKeeper>;
let service: FrontDoor;
let answer: (call: PersonCall) => void | Promise<void>;
let calls: PersonCall[];
let logs: string[];
let id: string;
const request = (path: string, init?: RequestInit) =>
  service.fetch(new Request(origin + path, init), "192.0.2.1");
const ready = () =>
  request(
    `/v1/mcp/readiness?owner=${owner.address}&chainId=${gatewayConfig.chainId}`,
  ).then((r) => r.json());

beforeEach(async () => {
  calls = [];
  logs = [];
  answer = (call) =>
    answerJson(call, {
      jsonrpc: "2.0",
      id: 1,
      result: { content: [{ type: "text", text: call.secret.owner }] },
    });
  clock = createFakeClock();
  gateway = createFakeGateway();
  id = await gateway.enrol(keys, owner);
  host = createFakeHost({
    person: personThat((call) => {
      calls.push(call);
      return answer(call);
    }),
  });
  keeper = createFakeFrontKeeper({ host, keys });
  service = await createFrontDoor(settings, {
    host,
    keeper,
    clock,
    requestFetch: gateway.fetch,
    report: createReport((line) => logs.push(line)),
  });
});
afterEach(async () => {
  const done = service?.drain(0);
  await clock.advance(0);
  await done;
});

it("requires a confirmed envelope again at each epoch", async () => {
  expect(await ready()).toEqual({ ready: true });
  await gateway.enrol(keys, owner, 2);
  gateway.instead = (_, path) =>
    path.endsWith("/envelope")
      ? refused(409, { code: "SERVER_NOT_CONFIRMED" })
      : undefined;
  expect(await ready()).toEqual({ ready: false });
  gateway.instead = undefined;
  await clock.advance(10_000);
  expect(await ready()).toEqual({ ready: true });
});

const local: typeof fetch = async (input, init) =>
  service.fetch(new Request(input, init), "192.0.2.1");
it("signs in, checks a grant and sends only the public connection to its sandbox", async () => {
  const client = await signIn(local, gateway, owner);
  const response = await client.call();
  expect(response.status).toBe(200);
  expect(await response.text()).toContain(owner.address);
  expect(calls).toHaveLength(1);
  expect(Object.keys(calls[0]!.body.connection).sort()).toEqual([
    "granteeAddress",
    "granteePublicKey",
    "grants",
    "id",
  ]);
  expect(calls[0]!.deadlineMs).toBe(55_000);
});

function revokeGrant(grantId: string) {
  const grant = gateway.grants.get(grantId)!;
  gateway.grants.set(grantId, {
    ...grant,
    revokedAt: new Date().toISOString(),
  });
}
async function expectRevoked(response: Response) {
  expect(response.status).toBe(401);
  expect(response.headers.get("www-authenticate")).toContain(
    'Bearer error="invalid_token", error_description="Access was revoked. Reconnect to continue."',
  );
  expect(response.headers.get("www-authenticate")).toContain(
    `resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
  );
}
it("reconnects after revoke, call, invalid refresh and new sign-in", async () => {
  const client = await signIn(local, gateway, owner);
  revokeGrant(client.grants[0]!.grantId);
  await expectRevoked(await client.call());
  expect(await (await client.refresh()).json()).toMatchObject({
    error: "invalid_grant",
  });
  await expectRevoked(await client.call());
  const replacement = await signIn(local, gateway, owner);
  expect(await (await replacement.call()).text()).toContain(owner.address);
});

it("revoking one connection cancels its read and its refresh, leaving another live", async () => {
  const client = await signIn(local, gateway, owner);
  const other = await signIn(local, gateway, owner);
  const started = deferred<PersonCall>();
  const normal = answer;
  answer = (call) => started.resolve(call);
  const reading = client.call();
  const first = await started.promise;
  const uri = "/v1/mcp/connections/" + client.connectionId;
  const iat = Math.floor(Date.now() / 1000);
  const authorization = await buildWeb3SignedHeader({
    signMessage: (message) => owner.signMessage({ message }),
    aud: origin,
    method: "DELETE",
    uri,
    iat,
    exp: iat + 60,
  });
  expect(
    (await request(uri, { method: "DELETE", headers: { authorization } }))
      .status,
  ).toBe(200);
  await expectRevoked(await reading);
  await expectRevoked(await client.call());
  expect(await (await client.refresh()).json()).toMatchObject({
    error: "invalid_grant",
  });
  answer = normal;
  expect(await (await other.call()).text()).toContain(owner.address);
  expect(first.cancelled.aborted).toBe(true);
});

it.each(["expired", "retired"])(
  "ends a connection when access is %s",
  async (why) => {
    const client = await signIn(local, gateway, owner);
    if (why === "expired")
      Object.assign(gateway.grants.get(client.grants[0]!.grantId)!, {
        expired: true,
      });
    else gateway.people.get(id)!.state = "retired";
    await expectRevoked(await client.call());
    expect(await (await client.refresh()).json()).toMatchObject({
      error: "invalid_grant",
    });
    expect(calls).toHaveLength(0);
  },
);

it("never reuses a grant or signs out on an outage, and still refreshes and lists tools", async () => {
  const client = await signIn(local, gateway, owner);
  await (await client.call()).text();
  gateway.instead = () => new Error("gateway-marker");
  const response = await client.call();
  expect(response.status).toBe(503);
  expect(await response.json()).toMatchObject({ retryable: true });
  expect(calls).toHaveLength(1);
  const tools = await request("/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + client.token,
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  expect(tools.status).toBe(200);
  expect(await tools.text()).not.toContain('"remember"');
  expect((await client.refresh()).status).toBe(200);
  expect(logs.join("")).not.toContain("gateway-marker");
});

it("keeps live scopes and explains a revoked scope in a tool result", async () => {
  const client = await signIn(local, gateway, owner, [
    "github.profile",
    "spotify.profile",
  ]);
  revokeGrant(client.grants[1]!.grantId);
  const refused = await client.call("spotify.profile");
  expect(refused.status).toBe(200);
  expect(await refused.json()).toMatchObject({
    result: {
      isError: true,
      content: [{ text: expect.stringContaining("was revoked") }],
    },
  });
  expect(await (await client.call()).text()).toContain(owner.address);
  expect(calls[0]!.body.connection.grants).toEqual([client.grants[0]]);
  expect((await client.refresh()).status).toBe(200);
});

it("rechecks and retries once in a fresh sandbox before any answer byte", async () => {
  const client = await signIn(local, gateway, owner);
  const normal = answer;
  answer = async (call) => {
    answer = normal;
    await host.kill(call.slotId);
  };
  const response = await client.call();
  expect(await response.text()).toContain(owner.address);
  expect(calls).toHaveLength(2);
  expect(calls[1]!.slotId).not.toBe(calls[0]!.slotId);
  expect(gateway.calls.filter((s) => s.includes("/grants/"))).toHaveLength(3);
});

it("treats a generic JSON 404 as an outage, not a withdrawn identity", async () => {
  const client = await signIn(local, gateway, owner);
  gateway.instead = (_, path) =>
    path === "/v1/identity"
      ? refused(404, { error: "route not found" })
      : undefined;
  expect((await client.call()).status).toBe(503);
  expect((await client.refresh()).status).toBe(200);
});

it("reports numerical counts and stops serving if the keeper loses clock integrity", async () => {
  await request("/healthz");
  await clock.advance(10_000);
  expect(host.reported).toContainEqual(
    expect.objectContaining({
      requests: 1,
      places_total_now: 10,
      clock_drift_ms_now: 0,
    }),
  );
  const status = await keeper.status();
  keeper.status = async () => ({ ...status, clockDriftMs: 5001 });
  await clock.advance(10_000);
  expect((await request("/healthz")).status).toBe(503);
  await service.drained;
});
