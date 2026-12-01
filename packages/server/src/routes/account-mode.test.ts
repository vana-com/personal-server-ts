/**
 * `POST /v1/account-mode/evidence`: the one door a host uses to tell the
 * server what the Account said. Every case goes through the mounted app, the
 * real owner auth and the real module; the data route shows what the answer
 * does to a legacy write.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { createServerSigner } from "@opendatalabs/personal-server-ts-core/signing";
import type { ServerAccount } from "@opendatalabs/personal-server-ts-core/keys";
import { pino } from "pino";
import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  authorityHearing,
  buildWeb3SignedHeader,
  createTestWallet,
  fixedAccountStorageMode,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import {
  createMemoryModeRecordStore,
  createModeAuthority,
  type ModeAuthority,
} from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  createLegacyWriteSeal,
  type LegacyWriteSeal,
} from "@opendatalabs/personal-server-ts-core/storage/legacy-write-seal";
import { createApp } from "../app.js";
import { unwiredLegacyWriteSeal } from "../storage/unwired-legacy-write-seal.js";
import { initializeDatabase } from "../storage/index-schema.js";
import {
  createIndexManager,
  type IndexManager,
} from "../storage/index-manager.js";

const ORIGIN = "http://localhost:8080";
const owner = createTestWallet(0);
const stranger = createTestWallet(1);
const PATH = "/v1/account-mode/evidence";

describe("POST /v1/account-mode/evidence", () => {
  let dir: string;
  let index: IndexManager;
  let authority: ModeAuthority;
  let app: ReturnType<typeof createApp>;
  const store = () => createMemoryModeRecordStore();

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "account-mode-route-"));
    index = createIndexManager(initializeDatabase(":memory:"));
    authority = createModeAuthority({ store: store() });
    await authority.ready;
    app = createApp({
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager: index,
      hierarchyOptions: { dataDir: join(dir, "data") },
      serverOrigin: ORIGIN,
      serverOwner: owner.address,
      gateway: {} as GatewayClient,
      accessLogWriter: { write: async () => undefined },
      accountModeAuthority: authority,
      serverSigner: createServerSigner(
        privateKeyToAccount(`0x${"11".repeat(32)}`) as unknown as ServerAccount,
        {
          chainId: 14800,
          contracts: {
            dataRegistry: "0x1111111111111111111111111111111111111111",
            dataPortabilityPermissions:
              "0x2222222222222222222222222222222222222222",
            dataPortabilityServer: "0x3333333333333333333333333333333333333333",
          },
        },
      ),
    });
  });
  afterEach(async () => {
    index.close();
    await rm(dir, { recursive: true, force: true });
  });

  async function post(
    body: unknown,
    wallet: ReturnType<typeof createTestWallet> | null = owner,
  ) {
    const text = JSON.stringify(body);
    return app.request(PATH, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(wallet
          ? {
              authorization: await buildWeb3SignedHeader({
                wallet,
                aud: ORIGIN,
                method: "POST",
                uri: PATH,
                body: new TextEncoder().encode(text),
              }),
            }
          : {}),
      },
      body: text,
    });
  }

  const evidence = (state: string, extra: Record<string, unknown> = {}) => ({
    owner: owner.address,
    state,
    ...extra,
  });

  const legacyWrite = async () =>
    app.request("/v1/data/github.events", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: await buildWeb3SignedHeader({
          wallet: owner,
          aud: ORIGIN,
          method: "POST",
          uri: "/v1/data/github.events",
          body: new TextEncoder().encode('{"v":1}'),
        }),
      },
      body: '{"v":1}',
    });

  it("mounts the owner-only cutover signer with the server signing capability", async () => {
    const path = "/v1/account-mode/cutover-signature";
    const text = JSON.stringify({
      owner: owner.address,
      policyVersion: 3,
      deadline: String(Math.floor(Date.now() / 1000) + 600),
    });
    const response = await app.request(path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: await buildWeb3SignedHeader({
          wallet: owner,
          aud: ORIGIN,
          method: "POST",
          uri: path,
          body: new TextEncoder().encode(text),
        }),
      },
      body: text,
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      ownerAddress: owner.address,
      policyVersion: 3,
      signature: expect.stringMatching(/^0x[0-9a-f]{130}$/),
    });
  });

  // UNKNOWN_AS_OFF
  it("answers 503 to a legacy write before the Account has answered", async () => {
    expect((await legacyWrite()).status).toBe(503);
  });

  // NEVER_SEEN_OWNER_ADMITS, OFF_WAITS_FOR_SAVE
  it("takes the first launch's explicit Off as the very first call, and legacy work proceeds", async () => {
    const res = await post(evidence("off"));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ decision: "legacy" });
    expect((await legacyWrite()).status).toBe(201);
  });

  it("takes the first launch's On and answers streams, then refuses a legacy write with 426", async () => {
    const res = await post(evidence("on"));
    expect(await res.json()).toEqual({ decision: "streams" });
    expect((await legacyWrite()).status).toBe(426);
  });

  it("answers an unknown state with the decision and changes nothing", async () => {
    const before = await post(evidence("unknown"));
    expect(before.status).toBe(503);
    expect(before.headers.get("retry-after")).toBe("5");
    expect(await before.json()).toEqual({
      decision: "refuse",
      code: "ACCOUNT_MODE_UNKNOWN",
      status: 503,
    });
    expect((await legacyWrite()).status).toBe(503);
  });

  // A failed read of the Account changes nothing: the last answer stands.
  it("keeps legacy writes open at a failed read after an Off, and a fresh On refuses them", async () => {
    await post(evidence("off"));
    expect((await legacyWrite()).status).toBe(201);
    const failed = await post(evidence("unknown"));
    expect(failed.status).toBe(200);
    expect(await failed.json()).toEqual({ decision: "legacy" });
    // The same answer from a host that sends what it saw instead of a state.
    const sawFailure = await post({ owner: owner.address, rawStatus: 502 });
    expect(sawFailure.status).toBe(200);
    expect(await sawFailure.json()).toEqual({ decision: "legacy" });
    expect((await legacyWrite()).status).toBe(201);
    const switched = await post(evidence("on"));
    expect(await switched.json()).toEqual({ decision: "streams" });
    expect((await legacyWrite()).status).toBe(426);
    // A failed read never lowers it again.
    expect(await (await post(evidence("unknown"))).json()).toEqual({
      decision: "streams",
    });
    expect((await legacyWrite()).status).toBe(426);
  });

  it("accepts and ignores the fetchStartedAt and rawStatus fields older hosts send", async () => {
    const res = await post(
      evidence("off", { fetchStartedAt: Date.now(), rawStatus: 200 }),
    );
    expect(await res.json()).toEqual({ decision: "legacy" });
  });

  it("reads what a host saw when the body names no state", async () => {
    const seen = (extra: Record<string, unknown>) => ({
      owner: owner.address,
      fetchStartedAt: Date.now(),
      ...extra,
    });
    // No response, a 5xx and the Account's own failure body (no generation)
    // are unknown: nothing is stored.
    for (const failed of [
      { rawStatus: null },
      { rawStatus: 502, streamSync: false, generation: 1 },
      { rawStatus: 200, streamSync: false },
    ]) {
      expect((await post(seen(failed))).status).toBe(503);
    }
    expect((await legacyWrite()).status).toBe(503);
    const res = await post(
      seen({ rawStatus: 200, streamSync: true, generation: 4 }),
    );
    expect(await res.json()).toEqual({ decision: "streams" });
    expect((await legacyWrite()).status).toBe(426);
  });

  it("keeps an Off with no expiry", async () => {
    await post(evidence("off"));
    const later = createModeAuthority({
      store: createMemoryModeRecordStore([
        ["x", { answer: "off", generation: 0, receivedAt: 1 }],
      ]),
      now: () => 1e15,
    });
    await later.ready;
    expect(later.read("x").kind).toBe("legacy");
  });

  // OFF_AFTER_ON_LOWERS
  it("never lowers an On with a later Off", async () => {
    await post(evidence("on"));
    const res = await post(evidence("off"));
    expect((await res.json()).decision).toBe("streams");
    expect((await legacyWrite()).status).toBe(426);
  });

  // RESET_ACCEPTS_EQUAL_GENERATION, OFF_AFTER_ON_WITHOUT_GENERATION
  it("lowers an On only for an Off at a higher generation, then lets legacy work proceed", async () => {
    await post(evidence("on", { generation: 3 }));
    for (const body of [
      evidence("off"),
      evidence("off", { generation: 2 }),
      evidence("off", { generation: 3 }),
    ]) {
      const res = await post(body);
      expect((await res.json()).decision, JSON.stringify(body)).toBe("streams");
      expect((await legacyWrite()).status).toBe(426);
    }
    const reset = await post(evidence("off", { generation: 4 }));
    expect(reset.status).toBe(200);
    expect(await reset.json()).toEqual({ decision: "legacy" });
    expect((await legacyWrite()).status).toBe(201);
  });

  it("rejects a generation that is not a non-negative integer with a 400", async () => {
    for (const generation of [-1, 1.5, "2", null, true, 2 ** 60]) {
      const res = await post(evidence("on", { generation }));
      expect(res.status, JSON.stringify(generation)).toBe(400);
    }
    expect(authority.read(owner.address).kind).toBe("refuse");
  });

  // OWNERLESS_READ_ANSWERS, CROSS_OWNER_READ_ANSWERS
  it("answers evidence about another owner with 403 and changes nothing", async () => {
    const res = await post(evidence("on", { owner: stranger.address }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: {
        code: 403,
        errorCode: "ACCOUNT_MODE_OWNER_MISMATCH",
        message: "This server only takes account mode for its own owner",
      },
    });
    expect(authority.read(stranger.address).kind).toBe("refuse");
  });

  it("rejects a caller that is not the owner", async () => {
    const res = await post(evidence("on"), stranger);
    expect(res.status).toBe(401);
    expect(authority.read(owner.address).kind).toBe("refuse");
  });

  it("rejects a call with no credentials", async () => {
    const res = await post(evidence("on"), null);
    expect(res.status).toBe(401);
    expect(authority.read(owner.address).kind).toBe("refuse");
  });

  it("rejects a body that is not evidence with a 400", async () => {
    for (const body of [
      {},
      { owner: owner.address, state: "maybe" },
      { owner: 7, state: "on" },
    ]) {
      const res = await post(body);
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    expect(authority.read(owner.address).kind).toBe("refuse");
  });
});

describe("the app's mode comes from the module and nothing else", () => {
  let dir: string;
  let index: IndexManager;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "account-mode-one-source-"));
    index = createIndexManager(initializeDatabase(":memory:"));
  });
  afterEach(async () => {
    index.close();
    await rm(dir, { recursive: true, force: true });
  });

  // How many times a write reached the seal. The route's own early check sits
  // before it, so a request the module's mode refuses never gets this far.
  let sealReached = 0;

  async function legacyWrite(extra: Record<string, unknown>) {
    sealReached = 0;
    const authority = extra.accountModeAuthority as ModeAuthority | undefined;
    const sealed: LegacyWriteSeal = authority
      ? createLegacyWriteSeal({ authority, owner: owner.address })
      : unwiredLegacyWriteSeal();
    const countingSeal: LegacyWriteSeal = {
      ...sealed,
      commit: (write) => {
        sealReached += 1;
        return sealed.commit(write);
      },
    };
    const app = createApp({
      logger: pino({ level: "silent" }),
      version: "0.0.1",
      startedAt: new Date(),
      indexManager: index,
      hierarchyOptions: { dataDir: join(dir, "data") },
      serverOrigin: ORIGIN,
      serverOwner: owner.address,
      gateway: {} as GatewayClient,
      accessLogWriter: { write: async () => undefined },
      legacyWriteSeal: countingSeal,
      ...extra,
    } as never);
    return app.request("/v1/data/github.events", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: await buildWeb3SignedHeader({
          wallet: owner,
          aud: ORIGIN,
          method: "POST",
          uri: "/v1/data/github.events",
          body: new TextEncoder().encode('{"v":1}'),
        }),
      },
      body: '{"v":1}',
    });
  }

  // INDEPENDENT_APP_MODE_PORT
  it("ignores a mode passed beside the module: an On in the module refuses a legacy write", async () => {
    const authority = await authorityHearing(owner.address, "on");
    const res = await legacyWrite({
      accountModeAuthority: authority,
      accountStorageMode: fixedAccountStorageMode("unswitched"),
    });
    expect(res.status).toBe(426);
    expect(sealReached).toBe(0);
    expect(index.countByScope("github.events")).toBe(0);
  });

  // INDEPENDENT_APP_MODE_PORT
  it("ignores a mode passed with no module: legacy writes stay refused with 503", async () => {
    const res = await legacyWrite({
      accountStorageMode: fixedAccountStorageMode("unswitched"),
    });
    expect(res.status).toBe(503);
    expect(sealReached).toBe(0);
    expect(index.countByScope("github.events")).toBe(0);
  });

  it("follows the module: an Off writes, and a later On refuses", async () => {
    const authority = await authorityHearing(owner.address, "off");
    expect(
      (await legacyWrite({ accountModeAuthority: authority })).status,
    ).toBe(201);
    await authority.submitEvidence({ owner: owner.address, state: "on" });
    expect(
      (await legacyWrite({ accountModeAuthority: authority })).status,
    ).toBe(426);
  });
});
