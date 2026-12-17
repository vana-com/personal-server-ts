import { createHash } from "node:crypto";
import {
  MASTER_KEY_MESSAGE,
  NodeECIESProvider,
} from "@opendatalabs/vana-sdk/node";
import {
  buildMasterSignatureDelivery,
  encryptMasterSignatureDelivery,
  verifyEnclaveIdentityEvidence,
  type EnclaveIdentityEvidence,
} from "@opendatalabs/vana-sdk/protocol/identity";
import { toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it, vi } from "vitest";
import { KeeperRefused } from "../contracts/index.js";
import { unsealOwnerSecret, userPsId } from "../keys/index.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver, FAKE_CHAIN_ID } from "../testing/fake-keys.js";
import { createAgentRoutes } from "./agent-routes.js";

const TOKEN = "t".repeat(40);
const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
const request = {
  ownerAddress: owner.address,
  chainId: FAKE_CHAIN_ID,
  epoch: 2,
  minEpoch: 2,
};
const keys = createFakeKeyDeriver();
const keeper = createFakeFrontKeeper({ host: createFakeHost(), keys });
const report = Object.assign(vi.fn(), { takeCounts: () => ({}) });
const routes = (over: Partial<typeof keeper> = {}) => {
  const used = { ...keeper, ...over };
  return createAgentRoutes({
    tokenSha256: createHash("sha256").update(TOKEN).digest("hex"),
    chainId: FAKE_CHAIN_ID,
    keys: used,
    keeper: used,
    health: () => ({ draining: false, activeSandboxes: 3 }),
    report,
  });
};
const app = routes();
const ask = (path: string, body?: unknown, token = TOKEN, from = app) =>
  from.request(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { authorization: `Bearer ${token}` },
    ...(body === undefined
      ? {}
      : { body: typeof body === "string" ? body : JSON.stringify(body) }),
  });
const identity = async (body: object = request) =>
  (await (
    await ask("/agent/v1/identity", body)
  ).json()) as EnclaveIdentityEvidence;

it("gives evidence that the Gateway's verifier accepts", async () => {
  const evidence = await identity();
  await expect(
    verifyEnclaveIdentityEvidence(evidence, keys.anchors, request),
  ).resolves.not.toThrow();
  expect(evidence).toMatchObject({ epoch: 2, ownerAddress: owner.address });
});

async function delivery() {
  const evidence = await identity();
  const masterSignature = await owner.signMessage({
    message: MASTER_KEY_MESSAGE,
  });
  const ciphertext = await encryptMasterSignatureDelivery(
    await buildMasterSignatureDelivery(evidence, masterSignature),
    evidence.publicKey,
    new NodeECIESProvider(),
  );
  return {
    masterSignature,
    body: { ...request, enclaveAddress: evidence.address, ciphertext },
  };
}

it("seals a delivered secret so that only this identity opens it", async () => {
  const { masterSignature, body } = await delivery();
  const response = await ask("/agent/v1/secrets/seal", body);
  expect(response.status).toBe(200);
  const { envelope } = await response.json();
  const opened = await unsealOwnerSecret(keys, {
    userPsId: userPsId(FAKE_CHAIN_ID, owner.address),
    epoch: 2,
    sealedEnvelope: envelope,
  });
  expect(toHex(opened)).toBe(masterSignature);
});

it.each([
  ["a later minimum epoch", { minEpoch: 3 }, 409, "EPOCH_RETIRED"],
  [
    "another enclave",
    { enclaveAddress: owner.address },
    422,
    "ENCLAVE_MISMATCH",
  ],
  ["nonsense", { ciphertext: "0x1234" }, 400, "DELIVERY_INVALID"],
  ["version 2", { envelopeVersion: 2 }, 400, "ENVELOPE_VERSION_MISMATCH"],
  ["another chain", { chainId: 1 }, 400, "BAD_REQUEST"],
  ["an epoch no key exists for", { epoch: 1e9 }, 400, "BAD_REQUEST"],
  ["no owner", { ownerAddress: "me" }, 400, "BAD_REQUEST"],
])("refuses to seal %s, with a code only", async (_, change, status, code) => {
  const { body } = await delivery();
  const response = await ask("/agent/v1/secrets/seal", { ...body, ...change });
  expect(response.status).toBe(status);
  expect(await response.json()).toEqual({ error: code, code });
});

it("answers nothing without the Gateway's token", async () => {
  for (const token of ["", "x", `${TOKEN}x`]) {
    const response = await ask("/agent/v1/identity", request, token);
    expect(response.status).toBe(401);
  }
  expect((await app.request("/agent/v1/health")).status).toBe(401);
});

it("has no other agent route", async () => {
  for (const path of [
    "drain",
    "sandboxes",
    "sandboxes/prewarm",
    "storage/reads/sign",
    "cutover/reads/sign",
    "access-records",
    "job-results/sign",
  ])
    expect((await ask(`/agent/v1/${path}`, {})).status).toBe(404);
});

it("says how it is, in names and numbers", async () => {
  expect(await (await ask("/agent/v1/health")).json()).toEqual({
    ok: true,
    role: "front",
    seed: "ready",
    draining: false,
    activeSandboxes: 3,
  });
});

it("never repeats what went wrong inside", async () => {
  const failing = routes({
    info: async () => {
      throw new Error(`inner ${owner.address}`);
    },
  });
  const response = await ask("/agent/v1/identity", request, TOKEN, failing);
  expect(response.status).toBe(503);
  expect(await response.text()).toBe(
    '{"error":"UNAVAILABLE","code":"UNAVAILABLE"}',
  );
  const locked = routes({
    deriveKey: async () => {
      throw new KeeperRefused("no-seed");
    },
  });
  expect((await ask("/agent/v1/identity", request, TOKEN, locked)).status).toBe(
    503,
  );
});

it("refuses a body that is too large or not JSON", async () => {
  const route = "/agent/v1/identity";
  expect((await ask(route, "x".repeat(70_000))).status).toBe(413);
  expect((await ask(route, "{")).status).toBe(400);
  expect((await ask(route, "[]")).status).toBe(400);
});
