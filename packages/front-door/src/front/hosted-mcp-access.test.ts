import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { recoverMessageAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it, vi } from "vitest";
import { signedGrant } from "../../../server/src/mcp/signed-grants.test-utils.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { setEra, TABLE_NAME } from "../state/sign-in.test-utils.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { deferred } from "./clock.test-utils.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { settings, signIn } from "./oauth.test-utils.js";
import {
  personThat,
  answerJson,
  type PersonCall,
} from "./person.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

const origin = "https://mcp-dev.vana.org";
const endpoint = "https://account-dev.vana.org/api/v1/hosted/mcp-access";

async function openHostedDoor() {
  const keys = createFakeKeyDeriver();
  const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
  const gateway = createFakeGateway();
  const id = await gateway.enrol(keys, owner, 2);
  const plan = { allowed: true };
  const account = vi.fn(async (_request: Request) => Response.json(plan));
  const table = createMemoryStateTable();
  await setEra(table, 1);
  const charges = vi.spyOn(table, "add");
  const read = vi.fn((call: PersonCall) => answerJson(call, { read: true }));
  const host = createFakeHost({
    capacity: 1,
    person: personThat(read),
  });
  const door = await createFrontDoor(
    {
      ...settings,
      origin,
      hostedMcpAccess: true,
      dynamo: { region: "local", tableName: TABLE_NAME, current: "test" },
    },
    {
      host,
      keeper: createFakeFrontKeeper({ host, keys }),
      requestFetch: (input, init) =>
        String(input) === endpoint
          ? account(new Request(input, init))
          : gateway.fetch(input, init),
      openDynamo: () => ({ table, buckets: table, close: () => {} }),
      report: createReport(() => {}),
    },
  );
  return { door, owner, id, gateway, plan, account, charges, read };
}

it.each(["headers", "body"])(
  "returns a retryable 503 without charging when Account stalls on %s",
  async (phase) => {
    const { door, owner, gateway, account, charges, read } =
      await openHostedDoor();
    const local: typeof fetch = async (input, init) =>
      door.fetch(new Request(input, init), "192.0.2.1");
    const deadline = new AbortController();
    const stalled = deferred<void>();
    const cancel = vi.fn();
    const timeout = AbortSignal.timeout;
    try {
      const client = await signIn(local, gateway, owner, undefined, 0n, origin);
      const timer = vi
        .spyOn(AbortSignal, "timeout")
        .mockImplementation((ms) =>
          ms === 5000 ? deadline.signal : timeout(ms),
        );
      account.mockImplementationOnce(async () => {
        if (phase === "headers") {
          stalled.resolve();
          return new Promise<Response>(() => {});
        }
        return new Response(
          new ReadableStream(
            {
              pull() {
                stalled.resolve();
              },
              cancel,
            },
            { highWaterMark: 0 },
          ),
        );
      });
      const pending = client.call();
      await stalled.promise;
      expect(timer).toHaveBeenCalledWith(5000);
      deadline.abort(new DOMException("Timed out", "TimeoutError"));
      const response = await pending;
      expect(response.status).toBe(503);
      expect(await response.json()).toMatchObject({ retryable: true });
      if (phase === "body") expect(cancel).toHaveBeenCalledOnce();
      expect(charges).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();
    } finally {
      vi.restoreAllMocks();
      await door.drain(0);
    }
  },
);

it("checks the plan at approval and on each call without ending OAuth at expiry", async () => {
  const { door, owner, id, gateway, plan, account, charges, read } =
    await openHostedDoor();
  plan.allowed = false;
  const local: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const send = () => door.fetch(request.clone(), "192.0.2.1");
    if (
      request.url.includes("/oauth/authorizations/") &&
      request.method === "POST"
    ) {
      const denied = await send();
      expect(denied.status).toBe(403);
      expect(await denied.json()).toMatchObject({
        error: "HOSTED_MCP_PLAN_REQUIRED",
      });
      plan.allowed = true;
    }
    return send();
  };
  async function manage(
    uri: string,
    method: "GET" | "POST" | "DELETE",
    body?: string,
  ) {
    const iat = Math.floor(Date.now() / 1000);
    const authorization = await buildWeb3SignedHeader({
      signMessage: (message) => owner.signMessage({ message }),
      aud: origin,
      method,
      uri,
      iat,
      exp: iat + 60,
      body: body ? new TextEncoder().encode(body) : undefined,
    });
    return local(origin + uri, { method, headers: { authorization }, body });
  }
  try {
    const client = await signIn(local, gateway, owner, undefined, 0n, origin);
    const [request] = account.mock.calls[0]!;
    expect(request.method).toBe("POST");
    expect(request.redirect).toBe("error");
    expect(request.cache).toBe("no-store");
    const { signature, issuedAt, ...identity } = await request.json();
    expect(identity).toEqual({
      owner: owner.address.toLowerCase(),
      chainId: 14800,
      epoch: 2,
    });
    expect(Number.isSafeInteger(issuedAt)).toBe(true);
    const message = [
      "vana.hosted-mcp.v1",
      endpoint,
      "14800",
      owner.address.toLowerCase(),
      "2",
      String(issuedAt),
    ].join("\n");
    expect(await recoverMessageAddress({ message, signature })).toBe(
      gateway.people.get(id)!.address,
    );
    expect(await (await client.call()).json()).toEqual({ read: true });
    expect(charges).toHaveBeenCalledTimes(1);
    plan.allowed = false;
    expect(await (await client.call()).json()).toMatchObject({
      result: {
        isError: true,
        content: [{ text: expect.stringMatching(/plan/i) }],
      },
    });
    const path = "/v1/mcp/connections/" + client.connectionId;
    const builder = [...gateway.builders.values()][0]!;
    const scopes = ["spotify.profile"];
    const ask = await local(origin + "/mcp", {
      method: "POST",
      headers: {
        authorization: "Bearer " + client.token,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "request_scope_access", arguments: { scopes } },
      }),
    });
    expect(await ask.json()).toMatchObject({ result: { isError: true } });
    const grant = await signedGrant(2, owner, builder, scopes);
    gateway.grants.set(grant.id, grant);
    const widen = () =>
      manage(
        path + "/approve",
        "POST",
        JSON.stringify({
          grants: [...client.grants, { grantId: grant.id, scopes }],
        }),
      );
    expect((await widen()).status).toBe(403);
    const list = await manage("/v1/mcp/connections", "GET");
    const { connections } = await list.json();
    expect(connections).toMatchObject([{ grantedScopes: ["github.profile"] }]);
    expect(connections[0].scopeAccessRequest).toBeUndefined();
    for (const invalid of [
      Response.json({ allowed: true }, { status: 503 }),
      Response.json({ allowed: "true" }),
      new Response(" ".repeat(1024) + '{"allowed":true}'),
    ]) {
      account.mockResolvedValueOnce(invalid);
      const failed = await client.call();
      expect(failed.status).toBe(503);
      expect(await failed.json()).toMatchObject({ retryable: true });
    }
    account.mockRejectedValueOnce(new Error("network offline"));
    expect((await widen()).status).toBe(503);
    expect(charges).toHaveBeenCalledTimes(1);
    expect(read).toHaveBeenCalledTimes(1);
    plan.allowed = true;
    expect(await (await client.call()).json()).toEqual({ read: true });
    expect((await widen()).status).toBe(200);
    expect(charges).toHaveBeenCalledTimes(2);
    plan.allowed = false;
    expect((await manage(path, "DELETE")).status).toBe(200);
    expect((await client.call()).status).toBe(401);
  } finally {
    await door.drain(0);
  }
});

it.each([
  { origin: settings.origin },
  { gatewayConfig: { ...settings.gatewayConfig, chainId: 1480 } },
  { hostedMcpAccess: JSON.parse("false") },
])("rejects unsupported hosted access settings %j", async (invalid) => {
  const host = createFakeHost({ capacity: 1 });
  await expect(
    createFrontDoor(
      { ...settings, origin, hostedMcpAccess: true, ...invalid },
      {
        host,
        keeper: createFakeFrontKeeper({ host, keys: createFakeKeyDeriver() }),
      },
    ),
  ).rejects.toThrow(/hostedMcpAccess/);
});
