import { pino } from "pino";
import { HOSTED_SOURCE_NAMES } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import { createHostedStreamReads } from "@opendatalabs/personal-server-ts-core/hosted-stream-reads";
import {
  READ_ONLY_MCP_PROFILE,
  type McpConnectionRecord,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  createPersonAccess,
  createPersonMcpExecutor,
  hostedStreamSyncRead,
} from "@opendatalabs/personal-server-ts-server/person";
import { createGateway } from "./gateway.js";
import { ACTIVITY_HEADER } from "../contracts/index.js";
import { createActivity } from "../state/activity.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import {
  approval,
  openFrontDoor,
  startSignIn,
  CODEC,
  KEYS,
  TABLE_NAME,
  setEra,
} from "../state/sign-in.test-utils.js";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { origin, settings, signIn } from "./oauth.test-utils.js";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  gatewayConfig,
  signedGrant,
} from "../../../server/src/mcp/signed-grants.test-utils.js";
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
let upstream: typeof fetch;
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
  clock = createFakeClock(3);
  gateway = createFakeGateway();
  upstream = gateway.fetch;
  id = await gateway.enrol(keys, owner);
  host = createFakeHost({
    now: clock.now,
    capacity: 1,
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
    requestFetch: (input, init) => upstream(input, init),
    report: createReport((line) => logs.push(line)),
  });
});
afterEach(async () => {
  vi.restoreAllMocks();
  const done = service?.drain(0);
  await clock.advance(0);
  await done;
});

it("keeps the HTTPS callback allowlist outside the dev fleet", async () => {
  const response = await request("/mcp/oauth/register", {
    method: "POST",
    body: JSON.stringify({
      redirect_uris: ["http://localhost:51520/callback"],
    }),
  });
  expect(response.status).toBe(400);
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
  await gateway.revoke(client.grants[0]!.grantId, owner);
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
    const client = await signIn(
      local,
      gateway,
      owner,
      undefined,
      BigInt(Math.floor(Date.now() / 1000) + 60),
    );
    if (why === "expired")
      vi.spyOn(Date, "now").mockReturnValue(Date.now() + 120000);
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
  await gateway.revoke(client.grants[1]!.grantId, owner);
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
      places_total_now: 1,
      clock_drift_ms_now: 0,
    }),
  );
  const status = await keeper.status();
  keeper.status = async () => ({ ...status, clockDriftMs: 5001 });
  await clock.advance(10_000);
  expect((await request("/healthz")).status).toBe(503);
  await service.drained;
});

it("ends the retry at 55 seconds from the original arrival", async () => {
  const client = await signIn(local, gateway, owner);
  const first = deferred<PersonCall>();
  const second = deferred<PersonCall>();
  answer = (call) => (calls.length === 1 ? first : second).resolve(call);
  const reading = client.call();
  const one = await first.promise;
  await clock.advance(15_000);
  await host.kill(one.slotId);
  const two = await second.promise;
  expect(two.deadlineMs).toBe(40_000);
  await clock.advance(39_999);
  expect(two.cancelled.aborted).toBe(false);
  await clock.advance(1);
  expect((await reading).status).toBe(503);
  expect(two.cancelled.aborted).toBe(true);
});

it("does not retry a stream that already delivered an answer byte", async () => {
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("x");
  };
  const reader = (await client.call()).body!.getReader();
  expect((await reader.read()).value?.[0]).toBe(120);
  await host.kill(calls[0]!.slotId);
  await expect(reader.read()).rejects.toThrow();
  expect(calls).toHaveLength(1);
});

it("returns a clear tool error and holds after a second death", async () => {
  const client = await signIn(local, gateway, owner);
  answer = (call) => host.kill(call.slotId);
  for (let i = 0; i < 2; i++) {
    const result = await client.call();
    expect(
      gateway.calls.filter((path) => path.includes("/grants/")),
    ).toHaveLength(3 + i);
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({
      result: {
        isError: true,
        content: [{ text: expect.stringContaining("60 seconds") }],
      },
    });
  }
  expect(calls).toHaveLength(2);
});

it("answers busy as a tool result after the 20 second queue", async () => {
  const other = privateKeyToAccount(`0x${"33".repeat(32)}`);
  await gateway.enrol(keys, other);
  const a = await signIn(local, gateway, owner);
  const b = await signIn(local, gateway, other);
  await (await a.call()).text();
  const queued = b.call();
  await clock.advance(20_000);
  const response = await queued;
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({
    result: {
      isError: true,
      content: [{ text: "Busy, try again in 15 seconds." }],
    },
  });
  expect(calls).toHaveLength(1);
});

it.each([500, 3000])(
  "reserves the last second of a %i ms drain for cleanup despite a stalled body",
  async (ms) => {
    const client = await signIn(local, gateway, owner);
    answer = ({ response }) => {
      response.writeHead(200);
      response.write("{");
    };
    const reader = (await client.call()).body!.getReader();
    const call = calls[0]!;
    const budget = Math.max(0, ms - 1000);
    const abortObserved = new Promise<void>((resolve) => {
      call.cancelled.addEventListener("abort", () => resolve(), { once: true });
    });
    const drainStarted = clock.now();
    try {
      expect((await reader.read()).value?.[0]).toBe(123);
      host.drain(ms);
      if (budget > 0) {
        await clock.advance(budget - 1);
        expect(call.cancelled.aborted).toBe(false);
        expect(host.drainAcknowledgements).toEqual([]);
      }
      await clock.advance(budget > 0 ? 1 : 0);
      await Promise.all([service.drained, abortObserved]);
      expect(call.cancelled.aborted).toBe(true);
      expect(host.drainAcknowledgements).toEqual([0]);
    } finally {
      await clock.advance(Math.max(0, ms - (clock.now() - drainStarted)));
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    expect(clock.pending()).toBe(0);
  },
);

it("takes the launcher's drain deadline as time left and stops admitting requests", async () => {
  const client = await signIn(local, gateway, owner);
  const first = deferred<PersonCall>();
  answer = (call) => first.resolve(call);
  const reading = client.call();
  const call = await first.promise;
  await clock.advance(2000);
  host.drain(3000);
  await clock.advance(1999);
  expect((await request("/healthz")).status).toBe(503);
  expect((await client.call()).status).toBe(503);
  expect(call.cancelled.aborted).toBe(false);
  await clock.advance(1);
  await service.drained;
  await reading;
  expect((await host.list()).slots).toHaveLength(0);
});

it.each([
  ["register", 100, "POST"],
  ["authorize", 20, "GET"],
] as const)(
  "limits %s by socket address even across alternate path spellings",
  async (path, count, method) => {
    const start = (i: number, address: string) =>
      service.fetch(
        new Request(
          origin + "/mcp/oauth/" + (i % 2 ? path : path.replace("e", "%65")),
          { method, headers: { "x-forwarded-for": "192.0.2." + i } },
        ),
        address,
      );
    for (let i = 0; i < count; i++)
      expect((await start(i, "192.0.2.1")).status).toBe(400);
    const limited = await start(count, "192.0.2.1");
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    expect((await start(count, "192.0.2.2")).status).toBe(400);
  },
);

it("stops at the drain deadline even if the launcher never acknowledges stop", async () => {
  await clock.advance(0);
  host.stop = () => new Promise(() => {});
  let done = false;
  void service.drain(200).then(() => {
    done = true;
  });
  await clock.advance(200);
  expect(done).toBe(true);
});

it.each([
  { expiresAt: "2020-01-01T00:00:00Z" },
  { expired: true },
  { status: "expired" },
  { revokedAt: "2026" },
  { revokedAt: "2026-02-30T12:00:00Z" },
  { revokedAt: "2100-01-01T00:00:00Z" },
  { revokedAt: "2025-01-01T00:00:00Z", grantorAddress: "0x1234" },
  { revokedAt: "2025-01-01T00:00:00Z", granteeId: "0x1234" },
])("keeps access and refresh on inconclusive grant %j", async (patch) => {
  const client = await signIn(local, gateway, owner);
  const grant = gateway.grants.get(client.grants[0]!.grantId)!;
  gateway.grants.set(grant.id, Object.assign({ ...grant }, patch));
  expect((await client.call()).status).toBe(503);
  expect(calls).toHaveLength(0);
  gateway.grants.set(grant.id, grant);
  expect(await (await client.call()).text()).toContain(owner.address);
  expect((await client.refresh()).status).toBe(200);
});

async function ownerConnections(
  uri = "/v1/mcp/connections",
  grants?: unknown[],
  answers: object = {},
) {
  const body = grants && JSON.stringify({ grants, ...answers });
  const method = body ? "POST" : "GET";
  const iat = Math.floor(Date.now() / 1000);
  const authorization = await buildWeb3SignedHeader({
    signMessage: (message) => owner.signMessage({ message }),
    aud: origin,
    method,
    uri,
    iat,
    exp: iat + 60,
    ...(body ? { body: new TextEncoder().encode(body) } : {}),
  });
  return request(uri, {
    method,
    headers: { authorization, "content-type": "application/json" },
    body,
  });
}
function askFor(token: string, scopes: string[]) {
  return request("/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 71,
      method: "tools/call",
      params: { name: "request_scope_access", arguments: { scopes } },
    }),
  });
}

it.each([
  { asked: false, includeDead: true },
  { asked: false, includeDead: false },
  // Asking drops the dead grant from the connection.
  { asked: true, includeDead: false },
])(
  "regains a revoked scope while keeping live access (%j)",
  async ({ asked, includeDead }) => {
    const client = await signIn(local, gateway, owner, [
      "github.profile",
      "spotify.profile",
    ]);
    const [live, dead] = client.grants;
    await gateway.revoke(dead!.grantId, owner);
    if (asked) {
      await (await askFor(client.token, dead!.scopes)).text();
      expect(await (await ownerConnections()).json()).toMatchObject({
        connections: [
          { grants: [live], scopeAccessRequest: { scopes: dead!.scopes } },
        ],
      });
    }
    const replacement = await signedGrant(
      3,
      owner,
      [...gateway.builders.values()][0]!,
      dead!.scopes,
    );
    gateway.grants.set(replacement.id, replacement);
    const fresh = { grantId: replacement.id, scopes: dead!.scopes };
    const path = "/v1/mcp/connections/" + client.connectionId + "/approve";
    expect((await ownerConnections(path, [fresh])).status).toBe(400);
    const proposed = includeDead ? [live, dead, fresh] : [live, fresh];
    if (!asked) {
      const previous = gateway.grants.get(dead!.grantId)!;
      gateway.grants.set(dead!.grantId, { ...previous, revokedAt: "2026" });
      expect((await ownerConnections(path, proposed)).status).toBe(503);
      gateway.grants.set(dead!.grantId, previous);
    }
    expect((await ownerConnections(path, proposed)).status).toBe(200);
    expect(await (await client.call("spotify.profile")).text()).toContain(
      owner.address,
    );
    expect(calls.at(-1)?.body.connection.grants).toEqual([live, fresh]);
  },
);

it("answers scope access from the recorded transaction without a person", async () => {
  const client = await signIn(local, gateway, owner);
  for (const [scope, recorded] of [
    ["spotify.profile", true],
    ["github.profile", false],
  ] as const) {
    const response = await askFor(client.token, [scope]);
    const result = await response.json();
    expect(result.id).toBe(71);
    expect(JSON.parse(result.result.content[0].text)).toMatchObject({
      requestRecorded: recorded,
      requestedScopes: [scope],
      approvalRequired: recorded,
    });
  }
  expect(calls).toHaveLength(0);
});

it("links the owner to the request, and lets only the owner decline it", async () => {
  const client = await signIn(local, gateway, owner);
  const asked = await (await askFor(client.token, ["spotify.profile"])).json();
  const answer = JSON.parse(asked.result.content[0].text);
  // The page loads the request as its owner, so the link holds no secret.
  expect(answer.approvalUrl).toBe(
    `${new URL(settings.approvalUrl).origin}/mcp/requests/${client.connectionId}?ps_origin=${encodeURIComponent(origin)}`,
  );
  const path = `/v1/mcp/connections/${client.connectionId}/scope-request/deny`;
  expect((await request(path, { method: "POST" })).status).toBe(401);
  const declined = await ownerConnections(path, []);
  expect(declined.status).toBe(200);
  expect(await declined.json()).toMatchObject({
    connection: {
      grants: client.grants,
      scopeAccessDecision: {
        decision: "denied",
        deniedScopes: ["spotify.profile"],
      },
    },
  });
  expect((await ownerConnections(path, [])).status).toBe(409);
  // The client keeps what it had.
  expect((await client.call()).status).toBe(200);
});

it("keeps reading the approved scopes while their replacement settles", async () => {
  const client = await signIn(local, gateway, owner);
  const grantId = client.grants[0]!.grantId;
  const builder = [...gateway.builders.values()][0]!;
  const both = ["github.profile", "spotify.profile"];
  const path = "/v1/mcp/connections/" + client.connectionId + "/approve";
  await (await askFor(client.token, ["spotify.profile"])).text();
  const row = await signedGrant(1, owner, builder, both, 0n, 2n);
  const become = (status: string) =>
    gateway.grants.set(grantId, {
      ...row,
      id: grantId,
      status,
      paymentStatus: "paid",
    } as never);
  for (const status of ["pending", "submitting"]) {
    become(status);
    expect(await (await client.call()).text()).toContain(owner.address);
    expect(calls.at(-1)!.body.connection.grants).toEqual(client.grants);
    // The new scope waits for the settlement and for `/approve`.
    const wider = await ownerConnections(path, [{ grantId, scopes: both }]);
    expect(wider.status).toBe(503);
  }
  become("failed");
  expect((await client.call()).status).toBe(503);
  become("confirmed");
  expect(
    (await ownerConnections(path, [{ grantId, scopes: both }])).status,
  ).toBe(200);
  become("pending");
  await gateway.revoke(grantId, owner);
  expect((await client.call()).status).toBe(401);
});

/** One grant for two scopes, of which the owner then takes the second back. */
async function narrowedClient(narrow = true) {
  const client = await signIn(local, gateway, owner);
  const grantId = client.grants[0]!.grantId;
  const builder = [...gateway.builders.values()][0]!;
  const path = "/v1/mcp/connections/" + client.connectionId;
  let version = 1n;
  const both = ["github.profile", "spotify.profile"];
  const sign = async (scopes: string[], status = "confirmed") => {
    const row = await signedGrant(1, owner, builder, scopes, 0n, ++version);
    gateway.grants.set(grantId, {
      ...row,
      id: grantId,
      status,
      paymentStatus: "paid",
    } as never);
  };
  const connection = async () =>
    (await (await ownerConnections()).json()).connections[0];
  const approve = async (scopes: string[], answers?: object) =>
    (await ownerConnections(path + "/approve", [{ grantId, scopes }], answers))
      .status;
  const decline = async () =>
    (await ownerConnections(path + "/scope-request/deny", [])).status;
  const reads = async (scope: string) => {
    const before = calls.length;
    const text = await (await client.call(scope)).text();
    return calls.length > before && text.includes(owner.address);
  };
  const ask = async (scopes = ["spotify.profile"]) =>
    (await askFor(client.token, scopes)).status;
  await sign(both);
  expect(await approve(both)).toBe(200);
  expect(await reads("spotify.profile")).toBe(true);
  if (narrow) await sign(["github.profile"]);
  return { sign, connection, approve, decline, reads, ask, both };
}

it.each(["pending", "submitting", "confirmed"])(
  "never reads a scope that was removed, signed again (%s) and then declined",
  async (status) => {
    const { sign, connection, approve, decline, reads, ask, both } =
      await narrowedClient();
    expect(await ask()).toBe(200);
    await sign(both, status);
    // Signed is not approved: only `/approve` brings the scope back.
    expect(await reads("spotify.profile")).toBe(false);
    expect(await reads("github.profile")).toBe(true);
    expect(await decline()).toBe(200);
    expect(await reads("spotify.profile")).toBe(false);
    expect(await reads("github.profile")).toBe(true);
    // Another request and another answer must not lift the denial.
    expect(await ask(["reddit.profile"])).toBe(200);
    expect(await decline()).toBe(200);
    expect(await reads("spotify.profile")).toBe(false);

    await sign(both);
    expect(await ask()).toBe(200);
    const { requestedAt } = (await connection()).scopeAccessRequest;
    expect(await approve(both, { requestedAt })).toBe(200);
    expect(await reads("spotify.profile")).toBe(true);
  },
);

it("keeps out a scope that was removed after another request was recorded", async () => {
  const { sign, decline, reads, ask, both } = await narrowedClient(false);
  expect(await ask(["reddit.profile"])).toBe(200);
  await sign(["github.profile"]);
  expect(await ask()).toBe(200);
  await sign([...both, "reddit.profile"], "pending");
  expect(await reads("spotify.profile")).toBe(false);
  expect(await decline()).toBe(200);
  for (const scope of ["spotify.profile", "reddit.profile"])
    expect(await reads(scope)).toBe(false);
  expect(await reads("github.profile")).toBe(true);
});

it("records no request while the Gateway cannot say what is live", async () => {
  const { connection, ask } = await narrowedClient();
  const before = await connection();
  gateway.instead = (_, path) =>
    path.includes("/grants/") ? refused(503) : undefined;
  expect(await ask()).toBe(503);
  gateway.instead = undefined;
  expect(await connection()).toEqual(before);
});

it("refuses an approval that arrives after the owner declined the request", async () => {
  const { sign, connection, approve, decline, reads, ask, both } =
    await narrowedClient();
  await ask();
  const first = (await connection()).scopeAccessRequest.requestedAt;
  await sign(both);
  expect(await decline()).toBe(200);
  // This page, and one from before it named the request.
  expect(await approve(both, { requestedAt: first })).toBe(409);
  expect(await approve(both)).toBe(409);
  // The same question again is a new request.
  await ask();
  expect(await approve(both, { requestedAt: first })).toBe(409);
  expect(await approve(both)).toBe(409);
  expect(await reads("spotify.profile")).toBe(false);
  await decline();
  await ask(["reddit.profile"]);
  await decline();
  expect(await approve(both)).toBe(409);
  expect((await connection()).scopeAccessDecision).toMatchObject({
    decision: "denied",
    deniedScopes: ["reddit.profile", "spotify.profile"],
  });
});

it("answers a repeated approval with the connection as it is", async () => {
  const { sign, connection, approve, reads, ask, both } =
    await narrowedClient();
  await ask(["spotify.profile", "reddit.profile"]);
  const { requestedAt } = (await connection()).scopeAccessRequest;
  await sign(both);
  const answer = {
    requestedAt,
    reviewedScopes: ["spotify.profile", "reddit.profile"],
  };
  expect(await approve(both, answer)).toBe(200);
  await ask(["reddit.profile"]);
  const before = await connection();
  expect(before.scopeAccessRequest.scopes).toEqual(["reddit.profile"]);
  expect(await approve(both, answer)).toBe(200);
  expect(await connection()).toEqual(before);
  // Also once the client has more than that approval gave.
  const all = [...both, "x.y"];
  await sign(all);
  expect(await approve(all)).toBe(200);
  const wider = await connection();
  expect(await approve(both, answer)).toBe(200);
  expect(await connection()).toEqual(wider);
  expect(await reads("x.y")).toBe(true);
});

it("adds access from settings, also after a decline that settings showed", async () => {
  const { sign, connection, approve, decline, reads, ask, both } =
    await narrowedClient();
  await sign(["github.profile", "x.y"]);
  // Never declined: an older settings page names nothing.
  expect(await approve(["github.profile", "x.y"])).toBe(200);
  await ask();
  await decline();
  await sign([...both, "x.y"]);
  const { decidedAt } = (await connection()).scopeAccessDecision;
  const all = [...both, "x.y"];
  expect(await approve(all, { decidedAt: null })).toBe(409);
  expect(await approve(all, { decidedAt })).toBe(200);
  expect(await reads("spotify.profile")).toBe(true);
});

it("exposes the reconnect challenge and front-door errors to the approval origin", async () => {
  const page = new URL(settings.approvalUrl).origin;
  const fromPage: typeof fetch = (input, init) => {
    const asked = new Request(input, init);
    asked.headers.set("origin", page);
    return service.fetch(asked, "192.0.2.1");
  };
  const client = await signIn(fromPage, gateway, owner);
  await gateway.revoke(client.grants[0]!.grantId, owner);
  const first = await client.call();
  const again = await client.call();
  await service.drain(0);
  for (const response of [
    first,
    again,
    await fromPage(origin + "/v1/mcp/connections"),
  ]) {
    expect(response.status).toBeGreaterThanOrEqual(400);
    expect(response.headers.get("access-control-allow-origin")).toBe(page);
    expect(response.headers.get("access-control-expose-headers")).toContain(
      "WWW-Authenticate",
    );
    expect(response.headers.get("vary")).toBe("Origin");
  }
});

it("lets a connection origin read only list and revoke, errors included", async () => {
  await service.drain(0);
  const mobile = "https://mobile.example";
  service = await createFrontDoor(
    { ...settings, connectionOrigins: [mobile] },
    {
      host,
      keeper,
      clock,
      requestFetch: (input, init) => upstream(input, init),
    },
  );
  const allowed = async (
    method: string,
    path: string,
    from: string | undefined,
    status: number,
  ) => {
    const response = await request(path, {
      method,
      headers: from ? { origin: from } : {},
    });
    expect(response.status).toBe(status);
    expect(response.headers.get("vary")).toBe("Origin");
    return response.headers.get("access-control-allow-origin");
  };
  const list = "/v1/mcp/connections";
  const oversized = "/mcp/oauth/authorize?state=" + "x".repeat(20_000);
  expect(await allowed("GET", list, mobile, 401)).toBe(mobile);
  expect(await allowed("DELETE", list + "/one", mobile, 401)).toBe(mobile);
  expect(await allowed("POST", list + "/one/approve", mobile, 401)).toBeNull();
  expect(await allowed("GET", oversized, mobile, 414)).toBeNull();
  expect(await allowed("POST", "/mcp", mobile, 401)).toBeNull();
  expect(await allowed("GET", list, "https://x.example", 401)).toBeNull();
  expect(await allowed("GET", list, undefined, 401)).toBeNull();
  // Answers made without the ingress follow the same rule.
  await service.drain(0);
  expect(await allowed("GET", list, mobile, 503)).toBe(mobile);
  expect(await allowed("POST", "/mcp", mobile, 503)).toBeNull();
  expect(await allowed("GET", list, "https://x.example", 503)).toBeNull();
  expect(await allowed("GET", list, undefined, 503)).toBeNull();
});

it("opens an envelope only once a slot is available", async () => {
  const other = privateKeyToAccount(`0x${"33".repeat(32)}`);
  await gateway.enrol(keys, other);
  const a = await signIn(local, gateway, owner);
  const b = await signIn(local, gateway, other);
  await (await a.call()).text();
  const derive = vi.spyOn(keeper, "deriveKey");
  const opened = () =>
    derive.mock.calls.filter(([path]) =>
      path.includes("/secrets/master-signature/"),
    );
  const waiting = b.call();
  await clock.advance(20000);
  expect(await (await waiting).text()).toContain("Busy");
  expect(opened()).toHaveLength(0);
  await clock.advance(11000);
  expect(await (await b.call()).text()).toContain(other.address);
  expect(opened()).toHaveLength(1);
});

it("stops on a keeper clock refusal even with stale zero drift and a ready seed", async () => {
  const status = await keeper.status();
  keeper.status = async () => ({
    ...status,
    seed: "ready",
    clockDriftMs: 0,
    refusal: "clock",
  });
  await clock.advance(10000);
  expect((await request("/healthz")).status).toBe(503);
  await expect(
    createFrontDoor(settings, { keeper, host, clock }),
  ).rejects.toThrow("Keeper unavailable");
});

const sign = (call: PersonCall) =>
  call.callback("POST", "/v1/storage-reads/sign", {
    method: "GET",
    uri: `/v1/chains/${gatewayConfig.chainId}/blobs/${owner.address.toLowerCase()}/pdpp.github~/h-${"1".repeat(64)}`,
  });
it("revokes signing immediately when a half-read body is cancelled", async () => {
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const reader = (await client.call()).body!.getReader();
  await reader.read();
  const call = calls[0]!;
  expect((await sign(call)).status).toBe(200);
  const original = keeper.deriveKey.bind(keeper);
  const deriving = deferred<void>();
  const resume = deferred<void>();
  keeper.deriveKey = async (...args) => {
    deriving.resolve();
    await resume.promise;
    return original(...args);
  };
  const pending = sign(call);
  await deriving.promise;
  await reader.cancel();
  resume.resolve();
  expect(await pending).toEqual({ status: 403, body: "" });
  expect((await sign(call)).status).toBe(403);
  expect(call.cancelled.aborted).toBe(true);
});
it("denies signing on a completed read while its sandbox remains warm", async () => {
  const client = await signIn(local, gateway, owner);
  await (await client.call()).text();
  expect((await sign(calls[0]!)).status).toBe(403);
});

it("rechecks delayed live answers after an overlapping withdrawal", async () => {
  const client = await signIn(local, gateway, owner, [
    "github.profile",
    "spotify.profile",
  ]);
  const id = client.grants[1]!.grantId;
  const started = deferred<void>(),
    resume = deferred<void>();
  let checks = 0;
  upstream = async (input, init) => {
    const result = await gateway.fetch(input, init);
    if (String(input).endsWith(id) && ++checks === 1) {
      started.resolve();
      await resume.promise;
    }
    return result;
  };
  const old = client.call("spotify.profile");
  await started.promise;
  await gateway.revoke(id, owner);
  await (await client.call()).text();
  resume.resolve();
  expect(await (await old).text()).toContain("was revoked");
  expect(checks).toBe(3);
  expect(calls).toHaveLength(1);
  expect(calls[0]!.body.connection.grants).toEqual(client.grants.slice(0, 1));
});

it("cancels upstream identity and grant checks and skips subsequent batches", async () => {
  const stop = new AbortController();
  const client = await signIn(
    (input, init) => local(input, { ...init, signal: stop.signal }),
    gateway,
    owner,
    Array(9).fill("github.profile"),
  );
  const waiting = deferred<void>(),
    resume = deferred<void>();
  const signals: AbortSignal[] = [];
  upstream = async (input, init) => {
    if (
      String(input).includes("/identity?") ||
      String(input).includes("/grants/")
    ) {
      signals.push(init!.signal!);
      if (signals.length === 9) waiting.resolve();
      await resume.promise;
    }
    return gateway.fetch(input, init);
  };
  const result = client.call();
  await waiting.promise;
  stop.abort();
  await result;
  resume.resolve();
  await clock.advance(0);
  expect(signals).toHaveLength(9);
  expect(signals.every((signal) => signal.aborted)).toBe(true);
});

it("bounds a silent startup status and resumes metrics after a lost acknowledgement", async () => {
  const stalled = { ...keeper, status: () => new Promise<never>(() => {}) };
  const startup = createFrontDoor(settings, {
    host,
    keeper: stalled,
    clock,
  }).then(
    () => false,
    () => true,
  );
  let stopped = false;
  void startup.then((result) => (stopped = result));
  let reports = 0;
  host.metrics = async () => {
    if (++reports === 1) await new Promise(() => {});
  };
  await clock.advance(31000);
  expect(stopped).toBe(true);
  expect(reports).toBeGreaterThan(1);
});

it("keeps a concurrent stream alive without retrying a reset", async () => {
  const client = await signIn(local, gateway, owner);
  const first = deferred<PersonCall>();
  answer = (call) => {
    if (calls.length === 1) first.resolve(call);
    else call.response.stream.close(8);
  };
  const waiting = client.call();
  const call = await first.promise;
  const failed = await client.call();
  expect(failed.status).toBe(503);
  expect(call.cancelled.aborted).toBe(false);
  answerJson(call, { result: "intact" });
  expect(await (await waiting).json()).toEqual({ result: "intact" });
  expect(calls).toHaveLength(2);
});
it("keeps tool errors and 504 deadlines on the original session and activity private", async () => {
  const client = await signIn(local, gateway, owner);
  answer = (call) => {
    if (calls.length === 1) {
      call.response.writeHead(504);
      call.response.end();
      return;
    }
    call.response.setHeader(
      "x-vana-activity",
      Buffer.from(
        JSON.stringify({
          tool: "read_scope",
          sources: ["marker-private"],
          count: null,
          outcome: "failed",
        }),
      ).toString("base64url"),
    );
    answerJson(call, { jsonrpc: "2.0", id: 1, result: { isError: true } });
  };
  expect((await client.call()).status).toBe(504);
  const response = await client.call();
  expect(response.status).toBe(200);
  expect(response.headers.has("x-vana-activity")).toBe(false);
  expect((await response.json()).result.isError).toBe(true);
  expect(logs.join("")).not.toContain("marker-private");
  expect(calls.map((c) => c.slotId)).toEqual([
    calls[0]!.slotId,
    calls[0]!.slotId,
  ]);
});

it("drains admitted grant checks through the answer and rejects new agent work", async () => {
  const client = await signIn(local, gateway, owner);
  const checking = deferred<void>(),
    resume = deferred<void>();
  upstream = async (input, init) => {
    if (String(input).includes("/grants/")) {
      checking.resolve();
      await resume.promise;
    }
    return gateway.fetch(input, init);
  };
  const response = client.call();
  await checking.promise;
  let finished = false;
  void service.drain(60000).then(() => (finished = true));
  await clock.advance(5);
  expect(finished).toBe(false);
  expect((await request("/agent/v1/health")).status).toBe(503);
  resume.resolve();
  const body = await response;
  await clock.advance(5);
  expect(finished).toBe(false);
  expect(await body.text()).toContain(owner.address);
  await service.drained;
  expect((await host.list()).slots).toEqual([]);
  expect(clock.pending()).toBe(0);
});
it("aborts verification at the remaining drain deadline", async () => {
  const client = await signIn(local, gateway, owner);
  const checking = deferred<AbortSignal>();
  upstream = async (input, init) => {
    if (String(input).includes("/grants/")) {
      checking.resolve(init!.signal!);
      return new Promise(() => {});
    }
    return gateway.fetch(input, init);
  };
  const response = client.call();
  const signal = await checking.promise;
  void service.drain(500);
  await clock.advance(500);
  await service.drained;
  expect(signal.aborted).toBe(true);
  expect((await response).status).toBe(503);
  expect(clock.pending()).toBe(0);
});

it("ends a running read and refresh on a versioned Gateway revocation", async () => {
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const result = await client.call();
  const call = calls[0]!;
  expect((await sign(call)).status).toBe(200);
  await gateway.revoke(client.grants[0]!.grantId, owner);
  await expectRevoked(await client.call());
  expect((await sign(call)).status).toBe(403);
  expect(await (await client.refresh()).json()).toMatchObject({
    error: "invalid_grant",
  });
  await result.body!.cancel().catch(() => {});
});

it("keeps the signed subset, stops a narrowed read and permits reapproval under the same id", async () => {
  const client = await signIn(local, gateway, owner);
  const grantId = client.grants[0]!.grantId;
  const builder = [...gateway.builders.values()][0]!;
  const path = "/v1/mcp/connections/" + client.connectionId + "/approve";
  const both = ["github.profile", "spotify.profile"];
  const update = async (version: bigint, scopes: string[]) => {
    const row = await signedGrant(1, owner, builder, scopes, 0n, version);
    gateway.grants.set(grantId, { ...row, id: grantId });
  };
  await update(2n, both);
  expect(
    (await ownerConnections(path, [{ grantId, scopes: both }])).status,
  ).toBe(200);
  const normal = answer;
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const reading = await client.call();
  const active = calls[0]!;
  expect((await sign(active)).status).toBe(200);
  answer = normal;
  await update(3n, ["spotify.profile", "reddit.profile"]);
  const retained = await client.call("spotify.profile");
  expect(retained.status).toBe(200);
  await retained.text();
  expect(calls.at(-1)!.body.connection.grants).toEqual([
    { grantId, scopes: ["spotify.profile"] },
  ]);
  expect((await sign(active)).status).toBe(403);
  await reading.body!.cancel().catch(() => {});
  expect(await (await client.call()).text()).toContain("was revoked");
  expect(
    (await ownerConnections(path, [{ grantId, scopes: ["spotify.profile"] }]))
      .status,
  ).toBe(200);
  const asked = await (await askFor(client.token, ["github.profile"])).json();
  expect(JSON.parse(asked.result.content[0].text).requestRecorded).toBe(true);
  await update(4n, both);
  expect(
    (await ownerConnections(path, [{ grantId, scopes: both }])).status,
  ).toBe(200);
  expect(await (await client.call()).text()).toContain(owner.address);
});

it.each(["missing", "outage", "approval"])(
  "withdraws known permissions during %s even when other checks cannot finish",
  async (mode) => {
    const client = await signIn(local, gateway, owner, [
      "github.profile",
      "spotify.profile",
    ]);
    answer = ({ response }) => {
      response.writeHead(200);
      response.write("{");
    };
    const reading = await client.call();
    const active = calls[0]!;
    expect((await sign(active)).status).toBe(200);
    await gateway.revoke(client.grants[0]!.grantId, owner);
    const other = client.grants[1]!.grantId;
    if (mode === "approval") {
      expect(
        (
          await ownerConnections(
            "/v1/mcp/connections/" + client.connectionId + "/approve",
            client.grants.slice(1),
          )
        ).status,
      ).toBe(200);
    } else {
      if (mode === "missing") gateway.grants.delete(other);
      else
        gateway.instead = (_, path) =>
          path.endsWith(other) ? refused(503) : undefined;
      expect((await client.call()).status).toBe(503);
    }
    expect((await sign(active)).status).toBe(403);
    expect(active.cancelled.aborted).toBe(true);
    expect((await client.refresh()).status).toBe(200);
    await reading.body!.cancel().catch(() => {});
  },
);

it.each(["timer", "wall clock"])(
  "ends storage permission at the earliest signed expiry by %s",
  async (mode) => {
    const start = Math.floor(Date.now() / 1000) * 1000;
    const now = vi.spyOn(Date, "now").mockReturnValue(start);
    const client = await signIn(
      local,
      gateway,
      owner,
      ["github.profile", "spotify.profile"],
      BigInt(start / 1000 + 30),
    );
    const builder = [...gateway.builders.values()][0]!;
    const shorter = await signedGrant(
      1,
      owner,
      builder,
      ["github.profile"],
      BigInt(start / 1000 + 2),
      2n,
    );
    gateway.grants.set(shorter.id, shorter);
    answer = ({ response }) => {
      response.writeHead(200);
      response.write("{");
    };
    const reading = await client.call();
    const active = calls[0]!;
    await clock.advance(1999);
    expect((await sign(active)).status).toBe(200);
    if (mode === "timer") await clock.advance(1);
    else now.mockReturnValue(start + 2000);
    expect((await sign(active)).status).toBe(403);
    if (mode === "timer") expect(active.cancelled.aborted).toBe(true);
    await reading.body!.cancel().catch(() => {});
    expect((await client.refresh()).status).toBe(200);
  },
);

it("cancels shared envelope backoff at drain without another fetch", async () => {
  gateway.instead = (_, path) =>
    path.endsWith("/envelope") ? refused(503) : undefined;
  const pending = ready();
  await clock.advance(1);
  const done = service.drain(0);
  await clock.advance(1);
  await done;
  expect(clock.pending()).toBe(0);
  await clock.advance(2000);
  expect(await pending).toEqual({ ready: false });
  expect(
    gateway.calls.filter((path) => path.endsWith("/envelope")),
  ).toHaveLength(1);
});

it("rejects oversized activity headers before any answer data", async () => {
  const client = await signIn(local, gateway, owner);
  const sent = deferred<void>();
  answer = ({ response }) => {
    response.writeHead(200, { "x-vana-activity": "a".repeat(8200) });
    sent.resolve();
  };
  let status = 0;
  const pending = client.call().then((result) => (status = result.status));
  await sent.promise;
  await clock.advance(1000);
  expect(status).toBe(503);
  expect(calls[0]!.cancelled.aborted).toBe(true);
  expect(calls).toHaveLength(1);
  await pending;
});

it("acknowledges launcher drain once after stopping all person sandboxes", async () => {
  const client = await signIn(local, gateway, owner);
  await (await client.call()).text();
  const pending = deferred<void>();
  const stop = host.stop;
  host.stop = async (id) => {
    await pending.promise;
    await stop(id);
  };
  host.drain(3000);
  await clock.advance(10);
  expect(host.drainAcknowledgements).toEqual([]);
  pending.resolve();
  await clock.advance(10);
  await service.drained;
  expect(host.drainAcknowledgements).toEqual([0]);
  expect(clock.pending()).toBe(0);
});

it("retries failed stops before acknowledging and bounds a silent drain acknowledgement", async () => {
  await clock.advance(0);
  const stop = host.stop;
  let attempts = 0;
  host.stop = async (id) => {
    if (!attempts++) throw new Error("busy");
    await stop(id);
  };
  const acknowledge = host.drained;
  host.drained = async () => {
    await acknowledge();
    return new Promise(() => {});
  };
  host.drain(1500);
  let done = false;
  void service.drained.then(() => (done = true));
  await clock.advance(999);
  expect(host.drainAcknowledgements).toEqual([]);
  await clock.advance(1);
  expect(host.drainAcknowledgements).toEqual([0]);
  expect(done).toBe(false);
  await clock.advance(500);
  expect(done).toBe(true);
  expect(clock.pending()).toBe(0);
});

it("ends signing when the sandbox finishes even if the caller has not read its answer", async () => {
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const response = await client.call();
  calls[0]!.response.end('"done":true}');
  await clock.advance(100);
  const finished = calls[0]!;
  expect(finished.cancelled.aborted).toBe(true);
  expect((await sign(finished)).status).toBe(403);
  expect(await response.json()).toEqual({ done: true });
});

it("cancels an outstanding launch and stops its listed slot before acknowledging drain", async () => {
  await service.drain(0);
  const launched = deferred<void>();
  const release = deferred<void>();
  const start = host.start;
  host.start = async () => {
    const slot = await start();
    launched.resolve();
    await release.promise;
    return slot;
  };
  service = await createFrontDoor(settings, {
    host,
    keeper,
    clock,
    requestFetch: gateway.fetch,
    report: createReport(() => {}),
  });
  await launched.promise;
  host.drain(3000);
  await clock.advance(10);
  const early = host.drainAcknowledgements.slice();
  release.resolve();
  await clock.advance(10);
  await service.drained;
  expect(early).toEqual([0]);
  expect(host.drainAcknowledgements).toEqual([0]);
});

it("checks a running read's own scopes when a wildcard narrows twice", async () => {
  const client = await signIn(local, gateway, owner, ["github.*"]);
  const builder = [...gateway.builders.values()][0]!;
  const narrow = async (version: bigint, scopes: string[]) => {
    const grant = await signedGrant(1, owner, builder, scopes, 0n, version);
    gateway.grants.set(grant.id, grant);
  };
  await narrow(2n, ["github.profile", "github.events"]);
  const normal = answer;
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const reading = await client.call();
  const active = calls[0]!;
  answer = normal;
  await (await client.call("github.events")).text();
  expect((await sign(active)).status).toBe(200);
  await narrow(3n, ["github.events"]);
  expect(await (await client.call("github.events")).text()).toContain(
    owner.address,
  );
  expect((await sign(active)).status).toBe(403);
  expect(active.cancelled.aborted).toBe(true);
  await reading.body!.cancel().catch(() => {});
});

it("stops forwarding buffered bytes when wall time jumps past expiry", async () => {
  const start = Math.floor(Date.now() / 1000) * 1000;
  const now = vi.spyOn(Date, "now").mockReturnValue(start);
  const client = await signIn(
    local,
    gateway,
    owner,
    undefined,
    BigInt(start / 1000 + 30),
  );
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const reader = (await client.call()).body!.getReader();
  expect((await reader.read()).done).toBe(false);
  const pending = reader.read();
  now.mockReturnValue(start + 31000);
  calls[0]!.response.write('"private":true}');
  await expect(pending).rejects.toThrow();
  await clock.advance(1);
  expect(calls[0]!.cancelled.aborted).toBe(true);
  expect((await sign(calls[0]!)).status).toBe(403);
});

it.each(["revoked", "outage"])(
  "guarded owner approval ends refresh only for a conclusive lookup (%s)",
  async (mode) => {
    const client = await signIn(local, gateway, owner);
    if (mode === "revoked")
      await gateway.revoke(client.grants[0]!.grantId, owner);
    else
      gateway.instead = (_, path) =>
        path.includes("/grants/") ? refused(503) : undefined;
    const approval = await ownerConnections(
      "/v1/mcp/connections/" + client.connectionId + "/approve",
      client.grants,
    );
    expect(approval.status).toBe(mode === "revoked" ? 403 : 503);
    const refresh = await client.refresh();
    if (mode === "revoked") {
      expect(await refresh.json()).toMatchObject({ error: "invalid_grant" });
      await expectRevoked(await client.call());
    } else expect(refresh.status).toBe(200);
  },
);

it.each([true, false])(
  "acknowledges a timed-out launch only after its listed slot is gone (late reply %s)",
  async (reply) => {
    await service.drain(0);
    const started = deferred<void>(),
      release = deferred<void>();
    const start = host.start;
    host.start = async () => {
      const slot = await start();
      started.resolve();
      await release.promise;
      return slot;
    };
    service = await createFrontDoor(settings, {
      host,
      keeper,
      clock,
      requestFetch: gateway.fetch,
      report: createReport(() => {}),
    });
    await started.promise;
    await clock.advance(10010);
    host.drain(5000);
    let done = false;
    void service.drained.then(() => (done = true));
    await clock.advance(500);
    const early = done;
    const remaining = (await host.list()).slots;
    if (reply) release.resolve();
    await clock.advance(4500);
    expect(early).toBe(true);
    expect(remaining).toEqual([]);
    expect(done).toBe(true);
    expect(host.drainAcknowledgements).toEqual([0]);
    release.resolve();
    await clock.advance(1);
    expect((await host.list()).slots).toHaveLength(0);
    expect(clock.pending()).toBe(0);
  },
);

it.each(["shorten", "renew"])(
  "follows a new signed expiry during a read (%s)",
  async (mode) => {
    const start = Math.floor(Date.now() / 1000);
    vi.spyOn(Date, "now").mockReturnValue(start * 1000);
    const client = await signIn(
      local,
      gateway,
      owner,
      undefined,
      BigInt(start + (mode === "renew" ? 2 : 30)),
    );
    const normal = answer;
    answer = ({ response }) => {
      response.writeHead(200);
      response.write("{");
    };
    const reading = await client.call();
    answer = normal;
    const row = await signedGrant(
      1,
      owner,
      [...gateway.builders.values()][0]!,
      ["github.profile"],
      BigInt(start + (mode === "renew" ? 90 : 2)),
      2n,
    );
    gateway.grants.set(row.id, row);
    await (await client.call()).text();
    await clock.advance(2000);
    expect((await sign(calls[0]!)).status).toBe(mode === "renew" ? 200 : 403);
    expect(calls[0]!.cancelled.aborted).toBe(mode === "shorten");
    await clock.advance(53000);
    expect((await sign(calls[0]!)).status).toBe(403);
    await reading.body!.cancel().catch(() => {});
  },
);

it.each(["same version", "older version"])(
  "does not publish a delayed request's selection over a widened read (%s)",
  async (mode) => {
    const client = await signIn(local, gateway, owner);
    const scopes = ["github.profile", "spotify.profile"];
    const wide = await signedGrant(
      1,
      owner,
      [...gateway.builders.values()][0]!,
      scopes,
      0n,
      2n,
    );
    if (mode === "same version") gateway.grants.set(wide.id, wide);
    const started = deferred<void>(),
      resume = deferred<void>();
    upstream = async (input, init) => {
      const result = await gateway.fetch(input, init);
      if (String(input).endsWith(wide.id)) {
        upstream = gateway.fetch;
        started.resolve();
        await resume.promise;
      }
      return result;
    };
    const old = client.call();
    await started.promise;
    gateway.grants.set(wide.id, wide);
    const path = "/v1/mcp/connections/" + client.connectionId + "/approve";
    expect(
      (await ownerConnections(path, [{ grantId: wide.id, scopes }])).status,
    ).toBe(200);
    answer = ({ response }) => {
      response.writeHead(200);
      response.write("{");
    };
    const reading = await client.call("spotify.profile");
    resume.resolve();
    expect((await old).status).toBe(503);
    expect((await sign(calls[0]!)).status).toBe(200);
    await reading.body!.cancel();
  },
);

it("reconciles a broken launch reply during drain before acknowledging", async () => {
  await service.drain(0);
  const start = host.start,
    launched = deferred<void>(),
    fail = deferred<void>();
  host.start = async () => {
    await start();
    launched.resolve();
    await fail.promise;
    throw Error("lost");
  };
  service = await createFrontDoor(settings, {
    host,
    keeper,
    clock,
    requestFetch: gateway.fetch,
    report: createReport((line) => logs.push(line)),
  });
  await launched.promise;
  host.drain(3000);
  await clock.advance(1);
  fail.resolve();
  await clock.advance(2999);
  expect(host.drainAcknowledgements).toEqual([0]);
  expect((await host.list()).slots).toHaveLength(0);
});

it("never reports a clean drain when its deadline timer fires early with a live sandbox", async () => {
  await clock.advance(0);
  const after = clock.after;
  clock.after = (ms, task) => after(Math.max(0, ms - 1), task);
  host.stop = async () => new Promise(() => {});
  host.drain(500);
  await clock.advance(500);
  expect(host.drainAcknowledgements).toEqual([]);
  expect(await service.drained).toBe(false);
  expect(logs.map((line) => JSON.parse(line).event)).not.toContain("drained");
  expect(clock.pending()).toBe(0);
});

it("lists again after a refused acknowledgement and retries until accepted", async () => {
  await clock.advance(0);
  const list = host.list,
    drained = host.drained;
  const history: string[] = [];
  host.list = async () => {
    history.push("list");
    return list();
  };
  let tries = 0;
  host.drained = async () => {
    history.push("ack");
    if (!tries++) throw Error("refused");
    await drained();
  };
  host.drain(2000);
  await clock.advance(2000);
  expect(history.slice(-4)).toEqual(["list", "ack", "list", "ack"]);
  expect(host.drainAcknowledgements).toEqual([0]);
  expect(clock.pending()).toBe(0);
});

it("keeps an ended version final when a matching signed row reappears", async () => {
  const client = await signIn(local, gateway, owner, [
    "github.profile",
    "spotify.profile",
  ]);
  const id = client.grants[1]!.grantId;
  await gateway.revoke(id, owner);
  await (await client.call()).text();
  const builder = [...gateway.builders.values()][0]!;
  gateway.grants.set(
    id,
    await signedGrant(2, owner, builder, ["spotify.profile"], 0n, 2n),
  );
  expect((await client.call("spotify.profile")).status).toBe(503);
  expect(calls).toHaveLength(1);
  gateway.grants.set(
    id,
    await signedGrant(2, owner, builder, ["spotify.profile"], 0n, 3n),
  );
  expect(await (await client.call("spotify.profile")).text()).toContain(
    owner.address,
  );
});

it("ends an old read when a newer signed grant expires during verification", async () => {
  const start = Math.floor(Date.now() / 1000);
  const now = vi.spyOn(Date, "now").mockReturnValue(start * 1000);
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const reading = await client.call();
  const row = await signedGrant(
    1,
    owner,
    [...gateway.builders.values()][0]!,
    ["github.profile"],
    BigInt(start + 1),
    2n,
  );
  gateway.grants.set(row.id, { ...row, expired: false });
  upstream = async (input, init) => {
    const reply = await gateway.fetch(input, init);
    if (String(input).endsWith(row.id)) now.mockReturnValue((start + 1) * 1000);
    return reply;
  };
  expect((await client.call()).status).toBe(503);
  expect((await sign(calls[0]!)).status).toBe(403);
  expect((await client.refresh()).status).toBe(200);
  await reading.body!.cancel().catch(() => {});
});

it("retires an older read on readiness and ignores a delayed lower epoch", async () => {
  const client = await signIn(local, gateway, owner);
  answer = ({ response }) => {
    response.writeHead(200);
    response.write("{");
  };
  const first = await client.call();
  const old = calls[0]!;
  expect((await sign(old)).status).toBe(200);
  const held = deferred<void>(),
    release = deferred<void>();
  upstream = async (input, init) => {
    const reply = await gateway.fetch(input, init);
    if (String(input).includes("/identity?")) {
      upstream = gateway.fetch;
      held.resolve();
      await release.promise;
    }
    return reply;
  };
  const delayed = client.call();
  await held.promise;
  await gateway.enrol(keys, owner, 2);
  expect(await ready()).toEqual({ ready: true });
  await clock.advance(0);
  expect(
    await sign(old).then(
      (r) => r.status,
      () => 0,
    ),
  ).not.toBe(200);
  expect(old.cancelled.aborted).toBe(true);
  await vi.waitFor(async () =>
    expect((await host.list()).slots.map((s) => s.slotId)).not.toContain(
      old.slotId,
    ),
  );
  const second = await client.call();
  release.resolve();
  expect((await delayed).status).toBe(503);
  expect(calls).toHaveLength(2);
  expect(calls[1]!.secret.epoch).toBe(2);
  expect((await sign(calls[1]!)).status).toBe(200);
  await first.body!.cancel().catch(() => {});
  await second.body!.cancel();
});

it("sweeps unreferenced grant facts but keeps versions held by approved connections", async () => {
  const first = await signIn(local, gateway, owner);
  const retained = await signIn(local, gateway, owner);
  const id = first.grants[0]!.grantId;
  await gateway.revoke(id, owner);
  await expectRevoked(await first.call());
  const other = retained.grants[0]!.grantId;
  const older = gateway.grants.get(other)!;
  const builder = [...gateway.builders.values()][1]!;
  gateway.grants.set(
    other,
    await signedGrant(2, owner, builder, older.scopes, 0n, 2n),
  );
  await (await retained.call()).text();
  await clock.advance(30000);
  gateway.grants.set(other, older);
  expect((await retained.call()).status).toBe(503);
  // The fake allocates by map size. Reuse the first ID with a fresh builder
  // to observe whether the departed connection's version is still pinned.
  gateway.grants.clear();
  const fresh = await signIn(local, gateway, owner);
  expect(fresh.grants[0]!.grantId).toBe(id);
  expect((await fresh.call()).status).toBe(200);
});

it("pins a proposed grant through a pending lookup and sweeps it after refusal", async () => {
  const client = await signIn(local, gateway, owner);
  const path = "/v1/mcp/connections/" + client.connectionId + "/approve";
  const builder = [...gateway.builders.values()][0]!;
  const scopes = ["spotify.profile"];
  const row = await signedGrant(2, owner, builder, scopes, 0n, 2n);
  gateway.grants.set(row.id, row);
  const propose = (scopes: string[]) =>
    ownerConnections(path, [...client.grants, { grantId: row.id, scopes }]);
  expect((await propose(["spotify.events"])).status).toBe(403);
  gateway.grants.set(row.id, await signedGrant(2, owner, builder, scopes));
  await clock.advance(29900);
  const started = deferred<void>(),
    resume = deferred<void>();
  upstream = async (input, init) => {
    if (String(input).endsWith(row.id)) {
      started.resolve();
      await resume.promise;
    }
    return gateway.fetch(input, init);
  };
  const pending = propose(scopes);
  await started.promise;
  await clock.advance(100);
  resume.resolve();
  expect((await pending).status).toBe(503);
  await clock.advance(30000);
  expect((await propose(scopes)).status).toBe(200);
});

async function meteredClient(scopes?: string[]) {
  const table = createMemoryStateTable();
  const counter = vi.spyOn(table, "add");
  await setEra(table, 1);
  await service.drain(0);
  service = await createFrontDoor(
    {
      ...settings,
      dynamo: { region: "local", tableName: TABLE_NAME, current: "test" },
    },
    {
      host,
      keeper,
      clock,
      requestFetch: gateway.fetch,
      report: createReport((line) => logs.push(line)),
      openDynamo: () => ({ table, buckets: table, close: () => {} }),
    },
  );
  const history = createActivity(table, CODEC, KEYS.lookup);
  return {
    table,
    client: await signIn(local, gateway, owner, scopes),
    counter,
    charges: () => counter.mock.calls.map(([, by]) => by),
    activity: () => history.list(owner.address),
  };
}

it.each(["sandbox death", "deadline", "client cancellation"])(
  "settles activity and charges once after mid-stream %s",
  async (end) => {
    const { client, charges, activity } = await meteredClient();
    answer = ({ response }) => {
      response.writeHead(200, {
        [ACTIVITY_HEADER]: Buffer.from(
          JSON.stringify({
            tool: "read_scope",
            sources: ["github"],
            outcome: "ok",
            count: 1,
          }),
        ).toString("base64url"),
      });
      response.write("x");
    };
    const reader = (await client.call()).body!.getReader();
    await reader.read();
    expect(await activity()).toEqual([]);
    if (end === "client cancellation") await reader.cancel();
    else {
      if (end === "deadline") await clock.advance(55_000);
      else await host.kill(calls[0]!.slotId);
      await expect(reader.read()).rejects.toThrow();
    }
    await expect
      .poll(activity)
      .toMatchObject([{ outcome: "failed", count: null }]);
    expect(charges()).toEqual(end === "client cancellation" ? [1] : [1, -1]);
  },
);

it.each([1, 200, null])(
  "rejects batches without charging or dispatching (next charge=%s)",
  async (next) => {
    const { client, charges, counter, activity } = await meteredClient();
    counter.mockResolvedValue(next);
    const dispatched = vi.fn();
    answer = dispatched;
    for (const batch of [
      [],
      [{ jsonrpc: "2.0", id: 1, method: "tools/call" }],
    ]) {
      const response = await request("/mcp", {
        method: "POST",
        headers: {
          authorization: "Bearer " + client.token,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify(batch),
      });
      expect.soft(response.status).toBe(400);
      expect.soft(await response.json()).toMatchObject({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600 },
      });
    }
    expect(charges()).toEqual([]);
    expect(dispatched).not.toHaveBeenCalled();
    expect(await activity()).toMatchObject([
      { outcome: "failed" },
      { outcome: "failed" },
    ]);
  },
);

it("refunds a gateway failure reported in a completed tool response", async () => {
  const { client, charges, activity } = await meteredClient();
  answer = (call) => {
    call.response.setHeader(
      ACTIVITY_HEADER,
      Buffer.from(
        JSON.stringify({
          tool: "read_scope",
          sources: [],
          outcome: "failed",
          count: null,
          reason: "gateway_down",
        }),
      ).toString("base64url"),
    );
    answerJson(call, { jsonrpc: "2.0", id: 1, result: { isError: true } });
  };
  await (await client.call()).json();
  expect(charges()).toEqual([1, -1]);
  // The record is written after the answer ends.
  await expect.poll(activity).toMatchObject([{ outcome: "failed" }]);
});

it.each([false, true])(
  "charges malformed JSON and returns a parse error without a sandbox (exhausted=%s)",
  async (exhausted) => {
    const { client, charges, counter } = await meteredClient();
    if (exhausted) counter.mockResolvedValueOnce(null);
    const response = await request("/mcp", {
      method: "POST",
      headers: {
        authorization: "Bearer " + client.token,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: "{",
    });
    expect.soft(response.status).toBe(400);
    expect.soft(charges()).toEqual([1]);
    expect(await response.json()).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700 },
    });
    expect(calls).toHaveLength(0);
  },
);

it("refunds a delayed charge when the deadline precedes a disconnect", async () => {
  const { client, counter, charges } = await meteredClient();
  const caller = new AbortController();
  const started = deferred<void>();
  const release = deferred<number>();
  counter.mockImplementationOnce(() => {
    started.resolve();
    return release.promise;
  });
  const response = request("/mcp", {
    method: "POST",
    signal: caller.signal,
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "read_scope", arguments: { scope: "github.profile" } },
    }),
  });
  await started.promise;
  await clock.advance(55_000);
  expect((await response).status).toBe(503);
  caller.abort();
  release.resolve(1);
  await clock.advance(0);
  expect(charges()).toEqual([1, -1]);
});

it("keeps the charge when the client cancels before the first byte", async () => {
  const { client, charges } = await meteredClient();
  const caller = new AbortController();
  answer = () => caller.abort();
  await request("/mcp", {
    method: "POST",
    signal: caller.signal,
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "read_scope", arguments: { scope: "github.profile" } },
    }),
  });
  expect(caller.signal.aborted).toBe(true);
  expect(charges()).toEqual([1]);
});

it.each(["ungranted", "revoked"])(
  "refuses %s scopes before quota and placement",
  async (mode) => {
    const revoked = mode === "revoked";
    const { client, charges, counter } = await meteredClient(
      revoked ? ["github.profile", "spotify.profile"] : undefined,
    );
    if (revoked) {
      await gateway.revoke(client.grants[1]!.grantId, owner);
      counter.mockResolvedValue(null);
    }
    const response = await client.call("spotify.profile");
    const { result } = await response.json();
    expect.soft(charges()).toEqual([]);
    expect.soft(calls).toHaveLength(0);
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.content[0].text)).toMatchObject(
      revoked
        ? {
            error: "scope_revoked",
            scopes: ["spotify.profile"],
          }
        : {
            error: "scope_not_granted",
            message:
              "Scope 'spotify.profile' is not covered by any grant on this MCP connection.",
            grantedScopes: ["github.profile"],
          },
    );
  },
);

async function sandboxAnswer(
  message: unknown,
  connection: McpConnectionRecord,
) {
  const logger = pino({ level: "silent" });
  const reads = createHostedStreamReads({
    ...HOSTED_SOURCE_NAMES,
    logger,
    waitMs: 1000,
    async open() {
      throw new Error("A refusal should not open storage");
    },
  });
  try {
    const deps = {
      serverOrigin: origin,
      gateway: createGateway(settings.gatewayUrl, gateway.fetch).client,
    };
    const opened = await createPersonAccess({
      ...deps,
      gatewayConfig,
      owner: owner.address,
      chainId: gatewayConfig.chainId,
    })(connection);
    const execute = createPersonMcpExecutor({
      ...deps,
      logger,
      profile: READ_ONLY_MCP_PROFILE,
      accessLogWriter: { write: async () => {} },
      accountStorageMode: { owner: owner.address, read: () => "switched" },
      streamSyncRead: hostedStreamSyncRead(reads),
    });
    const response = await execute(
      new Request(origin + "/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify(message),
      }),
      opened.connection,
      opened.access,
    );
    return await response.json();
  } finally {
    await reads.close();
  }
}

it.each([
  "read_scope",
  "list_scope_blocks",
  "get_scope_file",
  "search_personal_context",
])("matches the sandbox refusal for ungranted %s", async (name) => {
  const { client, table, charges } = await meteredClient();
  const stored = await openFrontDoor(table).getConnection(client.connectionId);
  const scope = "spotify.profile";
  const args =
    name === "search_personal_context"
      ? { query: "music", scopes: [scope] }
      : { scope };
  const message = {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name, arguments: args },
  };
  // Compare the entire reply, including the search's elapsedMs.
  vi.spyOn(Date, "now").mockReturnValue(Date.now());
  const expected = await sandboxAnswer(message, stored!.connection);
  const response = await request("/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(message),
  });
  expect(await response.json()).toEqual(expected);
  expect(calls).toHaveLength(0);
  expect(charges()).toEqual([]);
});

it("lets the sandbox validate a fractional request ID before refusing a scope", async () => {
  const { client, table, charges } = await meteredClient();
  const stored = await openFrontDoor(table).getConnection(client.connectionId);
  answer = async (call) => {
    answerJson(
      call,
      await sandboxAnswer(call.body.message, stored!.connection),
    );
  };
  const response = await request("/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2.5,
      method: "tools/call",
      params: { name: "read_scope", arguments: { scope: "spotify.profile" } },
    }),
  });
  expect(await response.json()).toMatchObject({
    jsonrpc: "2.0",
    id: null,
    error: { code: -32700 },
  });
  expect(charges()).toEqual([1]);
});

it("records scope denials without charging an empty search", async () => {
  const { client, activity, charges } = await meteredClient();
  await (await client.call("spotify.profile")).text();
  const response = await request("/mcp", {
    method: "POST",
    headers: {
      authorization: "Bearer " + client.token,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "search_personal_context",
        arguments: { query: "music", scopes: ["spotify.profile"] },
      },
    }),
  });
  const { result } = await response.json();
  expect(JSON.parse(result.content[0].text)).toMatchObject({
    errors: [{ scope: "spotify.profile", error: "scope_not_granted" }],
  });
  expect(charges()).toEqual([]);
  expect(calls).toHaveLength(0);
  expect(await activity()).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        tool: "read_scope",
        outcome: "refused",
        sources: [],
      }),
    ]),
  );
});

it("lists the active connection before 100 revoked connections with higher IDs", async () => {
  const { client, table } = await meteredClient();
  const other = openFrontDoor(table);
  const ids = [client.connectionId];
  for (let i = 0; i < 100; i++) {
    const { authorizationId, connectionId } = await startSignIn(other);
    await other.approve(approval(authorizationId, owner.address));
    ids.push(connectionId);
  }
  ids.sort();
  for (const id of ids.slice(1)) await other.revoke(id);

  const response = await ownerConnections();
  const { connections } = await response.json();
  expect(connections).toHaveLength(100);
  expect(connections[0]).toMatchObject({ id: ids[0], status: "approved" });
  expect(
    connections.slice(1).map((row: { status: string }) => row.status),
  ).toEqual(Array(99).fill("revoked"));
  expect(response.headers.get("x-vana-connections-truncated")).toBe("true");
});

it("bounds owner connection reads and signals a truncated list", async () => {
  const { table } = await meteredClient();
  const other = openFrontDoor(table);
  for (let i = 0; i < 100; i++) {
    const { authorizationId } = await startSignIn(other);
    await other.approve(approval(authorizationId, owner.address));
  }
  let active = 0,
    peak = 0,
    count = 0;
  const get = table.get;
  table.get = async (key) => {
    if (key.sk !== "conn") return get(key);
    count++;
    peak = Math.max(peak, ++active);
    const row = await get(key);
    active--;
    return row;
  };
  const response = await ownerConnections();
  expect.soft(peak).toBeLessThanOrEqual(8);
  expect.soft(count).toBe(100);
  expect.soft((await response.json()).connections).toHaveLength(100);
  expect(response.headers.get("x-vana-connections-truncated")).toBe("true");
});

it("stops reading owner links after 1,024 and signals a truncated list", async () => {
  const { table } = await meteredClient();
  const other = openFrontDoor(table);
  const ids: string[] = [];
  for (let i = 0; i < 32; i++) {
    const { authorizationId, connectionId } = await startSignIn(other);
    await other.approve(approval(authorizationId, owner.address));
    ids.push(connectionId);
  }
  for (const id of ids) await other.revoke(id);
  // The client's own connection stays active; the rest repeat without end.
  const query = table.query.bind(table);
  const [pk, page] = await (async () => {
    let seen: [string, Awaited<ReturnType<typeof table.query>>] | undefined;
    const spy = vi.spyOn(table, "query").mockImplementation(async (...args) => {
      const rows = await query(...args);
      if (args[1] === "C#") seen ??= [args[0], rows];
      return rows;
    });
    await ownerConnections();
    spy.mockRestore();
    return seen!;
  })();
  let pages = 0;
  vi.spyOn(table, "query").mockImplementation(async (...args) => {
    if (args[0] !== pk || args[1] !== "C#") return query(...args);
    pages++;
    return page;
  });
  const response = await ownerConnections();
  expect(pages).toBe(32);
  expect(response.headers.get("x-vana-connections-truncated")).toBe("true");
});

it("waits for activity capacity before dispatch and drops expired waiters", async () => {
  const { client, table, counter } = await meteredClient();
  counter.mockResolvedValue(1); // Isolate host capacity from the daily owner limit.
  const resume = deferred<void>();
  const write = table.write;
  let pending = 0;
  vi.spyOn(table, "write").mockImplementation(async (ops) => {
    const [op] = ops;
    if (op?.op === "put" && op.item.sk.startsWith("L#")) {
      pending++;
      await resume.promise;
      pending--;
    }
    await write(ops);
  });
  answer = ({ response }) => {
    response.writeHead(200, {
      [ACTIVITY_HEADER]: Buffer.from(
        JSON.stringify({
          tool: "read_scope",
          sources: ["github"],
          outcome: "ok",
          count: 1,
        }),
      ).toString("base64url"),
    });
    response.end("{}");
  };
  try {
    for (let i = 0; i < 200; i++) await (await client.call()).text();
    expect(pending).toBe(200);
    const expired = client.call();
    await clock.advance(55_000);
    expect.soft((await expired).status).toBe(503);
    const waiting = client.call();
    await clock.advance(1000);
    expect.soft(calls).toHaveLength(200);
    expect.soft(pending).toBe(200);
    resume.resolve();
    expect(await (await waiting).text()).toBe("{}");
    expect(calls).toHaveLength(201);
    expect(calls.at(-1)!.deadlineMs).toBe(54_000);
  } finally {
    resume.resolve();
  }
}, 30_000);

it("closes a completed stream at 54s while drain waits for activity", async () => {
  const { client, table, charges, activity } = await meteredClient();
  answer = ({ response }) => {
    response.writeHead(200, {
      [ACTIVITY_HEADER]: Buffer.from(
        JSON.stringify({
          tool: "read_scope",
          sources: ["github"],
          outcome: "ok",
          count: 1,
        }),
      ).toString("base64url"),
    });
    response.write("{}");
  };
  const reader = (await client.call()).body!.getReader();
  await reader.read();
  await clock.advance(54000);
  const writing = deferred<void>(),
    resume = deferred<void>();
  const write = table.write;
  vi.spyOn(table, "write").mockImplementationOnce(async (ops) => {
    writing.resolve();
    await resume.promise;
    await write(ops);
  });
  let closed = false,
    drained = false;
  const eof = reader.read().then((chunk) => {
    closed = chunk.done;
  });
  void service.drain(5000).then(() => {
    drained = true;
  });
  calls[0]!.response.end();
  await writing.promise;
  await clock.advance(1);
  expect.soft(closed).toBe(true);
  await clock.advance(1999);
  expect.soft(drained).toBe(false);
  resume.resolve();
  await eof;
  await service.drained;
  expect(charges()).toEqual([1]);
  expect(await activity()).toMatchObject([{ outcome: "ok", count: 1 }]);
});

it("releases a grant version after another host revokes the connection", async () => {
  const { client, table } = await meteredClient();
  const grant = client.grants[0]!;
  const builder = [...gateway.builders.values()][0]!;
  gateway.grants.set(
    grant.grantId,
    await signedGrant(1, owner, builder, grant.scopes, 0n, 2n),
  );
  const reading = await client.call();
  await openFrontDoor(table).revoke(client.connectionId);
  await clock.advance(30000);
  // A remote revoke does not tear down this host's in-flight stream.
  expect(await reading.text()).toContain(owner.address);
  await clock.advance(30000);

  // Reusing the ID at version 1 only works once both pins are gone.
  gateway.grants.clear();
  const fresh = await signIn(local, gateway, owner);
  expect(fresh.grants[0]!.grantId).toBe(grant.grantId);
  expect(await (await fresh.call()).text()).toContain(owner.address);
});

it("checks shared grant pins in bounded batches and retries unavailable reads", async () => {
  const { table, client } = await meteredClient();
  for (let i = 0; i < 8; i++) await signIn(local, gateway, owner);
  const checked: string[] = [];
  let active = 0,
    peak = 0;
  const get = table.get;
  table.get = async (key) => {
    if (key.sk !== "conn") return get(key);
    checked.push(key.pk);
    peak = Math.max(peak, ++active);
    const row = await get(key);
    active--;
    if (key.pk === "C#" + client.connectionId) throw Error("Unavailable");
    return row;
  };
  await clock.advance(60000);
  expect(peak).toBeLessThanOrEqual(8);
  expect(new Set(checked).size).toBe(9);
  expect(
    checked.filter((pk) => pk === "C#" + client.connectionId),
  ).toHaveLength(2);
});

it("switches to next at startup, then keeps that key after promotion", async () => {
  const table = createMemoryStateTable();
  await setEra(table, 1);
  const region = "us-east-1";
  const openDynamo = vi.fn(() => ({ table, buckets: table, close: () => {} }));
  const unseal = vi.fn(async ({ blob }: { blob: string }) => {
    if (blob === "invalid") throw new Error("refused");
    return { accessKeyId: blob, secretAccessKey: "local-test" };
  });
  for (const [current, next, expected] of [
    ["old", undefined, "old"],
    ["old", "new", "new"],
    ["new", undefined, "new"],
    ["new", "invalid", undefined],
  ] as const) {
    await service.drain(0);
    openDynamo.mockClear();
    const start = createFrontDoor(
      { ...settings, dynamo: { region, tableName: TABLE_NAME, current, next } },
      {
        host,
        clock,
        keeper: { ...keeper, openDynamo: unseal },
        openDynamo,
        report: createReport(() => {}),
      },
    );
    if (!expected) {
      await expect(start).rejects.toThrow("refused");
      expect(openDynamo).not.toHaveBeenCalled();
    } else {
      service = await start;
      expect(openDynamo).toHaveBeenCalledWith(region, TABLE_NAME, {
        accessKeyId: expected,
        secretAccessKey: "local-test",
      });
      expect(unseal).toHaveBeenLastCalledWith({
        region,
        tableName: TABLE_NAME,
        blob: expected,
      });
    }
  }
});
