/** Who a person is, and their sealed secret, from a Gateway that may fail. */
import { McpOwnerAccessRevokedError } from "@opendatalabs/personal-server-ts-server/mcp/tee";
import { privateKeyToAccount } from "viem/accounts";
import { beforeEach, expect, it, vi } from "vitest";
import { createFakeKeyDeriver, FAKE_CHAIN_ID } from "../testing/fake-keys.js";
import { createFakeClock, type FakeClock } from "./clock.test-utils.js";
import {
  createEnvelopes,
  EnvelopeRefused,
  type Envelopes,
} from "./envelope.js";
import { createGateway, GatewayUnavailable } from "./gateway.js";
import {
  createFakeGateway,
  GATEWAY_URL,
  refused,
  secretOfEpoch,
  type FakeGateway,
} from "./gateway.test-utils.js";
import {
  createIdentities,
  IdentityNotReady,
  type Identities,
} from "./identity.js";

const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const binding = { owner: owner.address, chainId: FAKE_CHAIN_ID };
const keys = createFakeKeyDeriver();
let gateway: FakeGateway;
let clock: FakeClock;
let identities: Identities;
let envelopes: Envelopes;
let id: string;
const onEnded = vi.fn();
const report = Object.assign(vi.fn(), { takeCounts: () => ({}) });

beforeEach(async () => {
  onEnded.mockClear();
  gateway = createFakeGateway();
  id = await gateway.enrol(keys, owner);
  clock = createFakeClock();
  const client = createGateway(GATEWAY_URL, gateway.fetch);
  identities = createIdentities({
    keys,
    gateway: client,
    chainId: FAKE_CHAIN_ID,
    onEnded,
  });
  envelopes = createEnvelopes({
    keys,
    gateway: client,
    gatewayUrl: GATEWAY_URL,
    clock,
    report,
  });
});
const envelopeCalls = () =>
  gateway.calls.filter((call) => call.endsWith("/envelope")).length;
/** Lets the pauses between tries pass. */
async function settled<T>(work: Promise<T>): Promise<T> {
  work.catch(() => undefined);
  await clock.advance(2_000);
  return work;
}

it("knows a person by owner, chain and the epoch of the moment", async () => {
  const first = await identities.current(binding);
  expect(first).toMatchObject({ id, epoch: 1, owner: owner.address });
  await gateway.enrol(keys, owner, 2);
  const second = await identities.current(binding);
  expect(second.epoch).toBe(2);
  expect(second.serverAddress).not.toBe(first.serverAddress);
  expect(onEnded).toHaveBeenCalledExactlyOnceWith(id);
});

it("calls access ended only when the Gateway says so", async () => {
  const person = gateway.people.get(id)!;
  gateway.people.delete(id);
  await expect(identities.current(binding)).rejects.toThrow(
    McpOwnerAccessRevokedError,
  );
  expect(onEnded).toHaveBeenCalledExactlyOnceWith(id);
  gateway.people.set(id, { ...person, state: "retired" });
  await expect(identities.current(binding)).rejects.toThrow(
    McpOwnerAccessRevokedError,
  );
});

it("calls an unfinished epoch, or another server, not ready, and ends what ran before", async () => {
  const person = gateway.people.get(id)!;
  for (const now of [
    { ...person, epoch: 2, state: "registered" },
    { ...person, address: owner.address },
  ]) {
    onEnded.mockClear();
    gateway.people.set(id, now);
    await expect(identities.current(binding)).rejects.toThrow(IdentityNotReady);
    expect(onEnded).toHaveBeenCalledExactlyOnceWith(id);
  }
});

it.each([
  ["an outage", () => new Error("secret text")],
  ["a fault", () => refused(500)],
  ["a 404 that is not the route's", () => new Response("no", { status: 404 })],
  ["nonsense", () => Response.json({ state: "sealed", sealed: true })],
])("cannot tell after %s, and says nothing about the person", async (_, f) => {
  gateway.instead = f;
  const error = await identities.current(binding).catch((e: unknown) => e);
  expect(error).toBeInstanceOf(GatewayUnavailable);
  expect(String(error)).not.toContain("secret");
  expect(onEnded).not.toHaveBeenCalled();
});

it("opens the envelope into the handoff, and asks once in ten minutes", async () => {
  const identity = await identities.current(binding);
  const position = {
    connector: "github",
    namespace: "",
    controlVersion: 1,
    logPosition: 1,
  };
  const [handoff] = await Promise.all([
    envelopes.handoff(identity, [position]),
    envelopes.get(identity),
  ]);
  expect(handoff).toEqual({
    v: 1,
    owner: owner.address,
    chainId: FAKE_CHAIN_ID,
    epoch: 1,
    serverAddress: identity.serverAddress,
    serverPublicKey: identity.serverPublicKey,
    secretVersion: 1,
    secret: secretOfEpoch(1),
    positions: [position],
  });
  await clock.advance(599_000);
  await envelopes.get(identity);
  expect(envelopeCalls()).toBe(1);
  await clock.advance(2_000);
  await envelopes.get(identity);
  expect(envelopeCalls()).toBe(2);
});

it("keeps each epoch apart, and refuses an envelope of another one", async () => {
  const first = await identities.current(binding);
  await envelopes.get(first);
  await gateway.enrol(keys, owner, 2);
  const second = await identities.current(binding);
  expect((await envelopes.handoff(second, [])).secret).toBe(secretOfEpoch(2));

  envelopes.drop(id);
  gateway.people.get(id)!.epoch = 3;
  await expect(envelopes.get(second)).rejects.toThrow(EnvelopeRefused);
});

it("refuses a version 2 envelope", async () => {
  const identity = await identities.current(binding);
  const { envelope } = gateway.people.get(id)!;
  gateway.instead = () =>
    Response.json({ epoch: 1, envelopeVersion: 2, envelope });
  await expect(envelopes.get(identity)).rejects.toThrow(EnvelopeRefused);
});

it("signs again after a spent signature or a fault, three times at most", async () => {
  const identity = await identities.current(binding);
  const answers = [refused(401, { reason: "REPLAYED" }), refused(503)];
  gateway.instead = () => answers.shift();
  await settled(envelopes.get(identity));
  expect(envelopeCalls()).toBe(3);

  envelopes.drop(id);
  gateway.instead = () => refused(503);
  await expect(settled(envelopes.get(identity))).rejects.toThrow(
    GatewayUnavailable,
  );
  expect(envelopeCalls()).toBe(6);
  // An outage is not held against the person.
  gateway.instead = undefined;
  await envelopes.get(identity);
});

it("waits as long as the Gateway asks for a registration, and not for ever", async () => {
  const identity = await identities.current(binding);
  gateway.instead = () =>
    refused(409, { code: "SERVER_NOT_CONFIRMED" }, { "retry-after": "10" });
  const ask = () => envelopes.get(identity).catch((e: EnvelopeRefused) => e);
  expect(await ask()).toMatchObject({ waiting: true });
  await ask();
  expect(envelopeCalls()).toBe(1);
  for (let i = 0; i < 40; i++) {
    await clock.advance(10_000);
    await ask();
  }
  expect(envelopeCalls()).toBe(30);
  expect(await ask()).toMatchObject({ waiting: false });
  await clock.advance(3_600_000);
  gateway.instead = undefined;
  expect(await ask()).toMatchObject({ v: 1 });
});

it.each(["SERVER_NOT_REGISTERED", "SERVER_REGISTRATION_FAILED", undefined])(
  "does not ask again at once after %s",
  async (code) => {
    const identity = await identities.current(binding);
    gateway.instead = () => refused(code ? 409 : 403, { code });
    await expect(envelopes.get(identity)).rejects.toMatchObject({
      waiting: false,
    });
    await envelopes.get(identity).catch(() => undefined);
    expect(envelopeCalls()).toBe(1);
    await clock.advance(60_000);
    gateway.instead = undefined;
    await envelopes.get(identity);
  },
);

it("drops an envelope that does not open, and does not hand it over", async () => {
  const identity = await identities.current(binding);
  const person = gateway.people.get(id)!;
  const { envelope } = person;
  gateway.people.set(id, {
    ...person,
    envelope: { ...envelope, tag: Buffer.alloc(16).toString("base64") },
  });
  await expect(envelopes.handoff(identity, [])).rejects.toThrow();
  gateway.people.set(id, person);
  await expect(envelopes.handoff(identity, [])).resolves.toMatchObject({
    secret: secretOfEpoch(1),
  });
});
