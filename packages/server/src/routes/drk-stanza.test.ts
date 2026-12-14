/**
 * `PUT /v1/owner/drk-stanza` (DRK Minimum spec 4.9) through the mounted app,
 * the real owner auth, the real key.json unwrap and the real state file. Keys
 * and wraps come from the SDK wrap vectors (`../drk/__fixtures__`).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex, getAddress, hexToBytes, type Hex } from "viem";
import { pino } from "pino";
import {
  NodeECIESProvider,
  createKeyring,
  deriveMasterKey,
  signKeyState,
  wrapCapsule,
  wrapToDelegate,
  type GatewayClient,
  type KeyState,
} from "@opendatalabs/vana-sdk/node";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import { createApp } from "../app.js";
import { initializeDatabase } from "../storage/index-schema.js";
import {
  createIndexManager,
  type IndexManager,
} from "../storage/index-manager.js";
import { openDelegateWrapWithKeyFile } from "../keys/server-account.js";
import { createDrkStanzaService } from "../drk/stanza.js";
import {
  KeyStateUnavailable,
  createGatewayKeyStateFetch,
  type FetchedKeyState,
} from "../drk/key-state-source.js";
import {
  createLiveOwnerKeys,
  type LiveOwnerKeys,
} from "../drk/live-owner-keys.js";
import wraps from "../drk/__fixtures__/drk-v1.wraps.json";

const ORIGIN = "http://localhost:8080";
const PATH = "/v1/owner/drk-stanza";
/** Key index 1 of the vectors is the owner; createTestWallet(0) holds it. */
const owner = createTestWallet(0);
const stranger = createTestWallet(1);
/** Key index 2 of the vectors: this server's key.json key. */
const SERVER_PRIVATE_KEY = `0x${"00".repeat(31)}02` as Hex;
const DRK = hexToBytes(`0x${wraps.inputs.drk}`);
const DRK_ID = wraps.drkId.value;
const SIGNATURE = wraps.capsule.signature as Hex;
const CAPSULE = { nonce: wraps.capsule.wrap.nonce, ct: wraps.capsule.wrap.ct };
const WRAP = { ...wraps.delegate.server.wrap, ct: wraps.delegate.server.ct };
const GATEWAY = (() => {
  const { chainId, contracts } = ServerConfigSchema.parse({}).gateway;
  return { chainId, contracts };
})();

/** The owner's key_state for the vector DRK: this server's wrap and the capsule. */
function record(extra: Partial<KeyState> = {}): KeyState {
  return {
    v: 1,
    owner: owner.address.toLowerCase() as `0x${string}`,
    rootVer: 1,
    drkId: DRK_ID,
    streamRoot: "legacy-v1",
    createdAt: "2026-12-01T00:00:00.000Z",
    wraps: [
      wraps.delegate.server.wrap as KeyState["wraps"][number],
      { kind: "legacy-v1", id: "legacy-v1", ...CAPSULE },
    ],
    ...extra,
  };
}

/** `record` signed by `signer` (the owner by default), as the gateway serves it. */
async function signed(
  keyState: KeyState = record(),
  signer = owner,
): Promise<FetchedKeyState> {
  return {
    keyState,
    signature: await signKeyState(
      privateKeyToAccount(signer.privateKey),
      GATEWAY,
      keyState,
    ),
  };
}

describe("PUT /v1/owner/drk-stanza", () => {
  let dir: string;
  let index: IndexManager;
  let live: LiveOwnerKeys;
  let app: ReturnType<typeof createApp>;
  /** What the gateway answers to the key_state read; a function may throw. */
  let gatewayKeyState: () => Promise<FetchedKeyState | null>;
  let keyStateReads: number;
  const statePath = () => join(dir, "drk-stanza.json");

  beforeEach(async () => {
    expect(wraps.version).toBe(3);
    expect(getAddress(wraps.inputs.owner)).toBe(owner.address);
    dir = await mkdtemp(join(tmpdir(), "drk-stanza-route-"));
    const account = privateKeyToAccount(SERVER_PRIVATE_KEY);
    const keyPath = join(dir, "key.json");
    await writeFile(
      keyPath,
      JSON.stringify({
        address: account.address,
        publicKey: account.publicKey,
        privateKey: SERVER_PRIVATE_KEY,
      }),
    );
    index = createIndexManager(initializeDatabase(":memory:"));
    const served = await signed();
    gatewayKeyState = async () => served;
    keyStateReads = 0;
    // The server runs on the owner's signature until the stanza arrives.
    mount(
      createLiveOwnerKeys(
        createOwnerKeyring({ legacySignature: SIGNATURE }),
        false,
      ),
    );
  });

  /** Mounts the app over `keys`, the server's live owner keys. */
  function mount(keys: LiveOwnerKeys, logger?: { warn: () => void }) {
    live = keys;
    const keyPath = join(dir, "key.json");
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
      drkStatus: () => live.status(),
      drkStanza: createDrkStanzaService({
        owner: owner.address,
        path: statePath(),
        writeFile: (path, content) => writeFile(path, content),
        openWrap: (wrap, ct, expected) =>
          openDelegateWrapWithKeyFile(keyPath, wrap, ct, expected),
        live: keys,
        keyState: {
          fetch: async (who) => {
            keyStateReads += 1;
            expect(who.toLowerCase()).toBe(owner.address.toLowerCase());
            return gatewayKeyState();
          },
          config: GATEWAY,
        },
        ...(logger ? { logger } : {}),
      }),
    });
  }
  afterEach(async () => {
    index.close();
    await rm(dir, { recursive: true, force: true });
  });

  async function put(
    body: unknown,
    wallet: ReturnType<typeof createTestWallet> = owner,
  ) {
    const text = JSON.stringify(body);
    return app.request(PATH, {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        authorization: await buildWeb3SignedHeader({
          wallet,
          aud: ORIGIN,
          method: "PUT",
          uri: PATH,
          body: new TextEncoder().encode(text),
        }),
      },
      body: text,
    });
  }

  const stanza = (extra: Record<string, unknown> = {}) => ({
    owner: owner.address,
    drkId: DRK_ID,
    streamRoot: "legacy-v1",
    wrap: WRAP,
    active: false,
    capsule: CAPSULE,
    ...extra,
  });

  async function errorCode(response: Response): Promise<string> {
    const body = (await response.json()) as { error: { errorCode: string } };
    return body.error.errorCode;
  }

  it("takes the first delivery: stores it without the DRK and swaps the live keys", async () => {
    const response = await put(stanza());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      drkId: DRK_ID,
      active: false,
      streamRoot: "legacy-v1",
      restartRequired: false,
    });

    const text = await readFile(statePath(), "utf8");
    expect(text).not.toContain(wraps.inputs.drk);
    expect(JSON.parse(text)).toMatchObject({
      v: 1,
      owner: owner.address.toLowerCase(),
      drkId: DRK_ID,
      streamRoot: "legacy-v1",
      wrap: WRAP,
      active: false,
      capsule: CAPSULE,
    });
    expect(live.keyring.drkId).toBe(DRK_ID);
    expect(bytesToHex(live.keyring.drk!)).toBe(bytesToHex(DRK));
    expect(bytesToHex(live.keyring.legacyMasterSig!)).toBe(
      bytesToHex(deriveMasterKey(SIGNATURE)),
    );
    expect(live.drkActive).toBe(false);

    const health = (await (await app.request("/health")).json()) as {
      drk: unknown;
    };
    expect(health.drk).toEqual({
      drkId: DRK_ID,
      active: false,
      streamRoot: "legacy-v1",
      restartRequired: false,
    });
  });

  it("re-sends without the wrap and flips active, keeping the stored wrap", async () => {
    expect((await put(stanza())).status).toBe(200);
    const { wrap: _wrap, ...withoutWrap } = stanza({ active: true });
    const response = await put(withoutWrap);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ active: true });
    expect(live.drkActive).toBe(true);
    expect(JSON.parse(await readFile(statePath(), "utf8"))).toMatchObject({
      wrap: WRAP,
      active: true,
    });
  });

  it("keeps the signature as legacy key when the stanza carries no capsule", async () => {
    const { capsule: _capsule, ...noCapsule } = stanza();
    expect((await put(noCapsule)).status).toBe(200);
    expect(bytesToHex(live.keyring.legacyMasterSig!)).toBe(
      bytesToHex(deriveMasterKey(SIGNATURE)),
    );
  });

  it("requires the wrap on the first delivery", async () => {
    const { wrap: _wrap, ...withoutWrap } = stanza();
    const response = await put(withoutWrap);
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("WRAP_REQUIRED");
  });

  it("refuses a body that names another owner", async () => {
    const response = await put(stanza({ owner: stranger.address }));
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("OWNER_MISMATCH");
  });

  it("refuses another wallet's session", async () => {
    // authorizeOwner answers another signer with 401 NOT_OWNER, as on every
    // owner route.
    const response = await put(stanza(), stranger);
    expect(response.status).toBe(401);
    expect(await errorCode(response)).toBe("NOT_OWNER");
    expect(live.status()).toBeNull();
  });

  it("refuses a wrap addressed to another key", async () => {
    const other = await wrapToDelegate(new NodeECIESProvider(), {
      owner: owner.address,
      drkId: DRK_ID,
      drk: DRK,
      pub: hexToBytes(privateKeyToAccount(`0x${"00".repeat(31)}09`).publicKey),
      role: "server",
      label: "Other server",
    });
    const response = await put(
      stanza({ wrap: { ...other.wrap, ct: other.ct } }),
    );
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("WRAP_INVALID");
  });

  it("refuses a wrap whose ciphertext was altered", async () => {
    const response = await put(
      stanza({ wrap: { ...WRAP, ct: `${WRAP.ct.slice(0, -2)}00` } }),
    );
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("WRAP_INVALID");
  });

  it("refuses a wrap that opens to another DRK than drkId names", async () => {
    const otherDrk = new Uint8Array(32).fill(7);
    // Built with the claimed drkId embedded but another key inside.
    const forged = await wrapToDelegate(new NodeECIESProvider(), {
      owner: owner.address,
      drkId: DRK_ID,
      drk: otherDrk,
      pub: hexToBytes(privateKeyToAccount(SERVER_PRIVATE_KEY).publicKey),
      role: "server",
      label: "Test server",
    });
    const response = await put(
      stanza({ wrap: { ...forged.wrap, ct: forged.ct }, capsule: undefined }),
    );
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("DRK_ID_MISMATCH");
  });

  it("refuses a wrap whose plaintext names another owner", async () => {
    const forged = await wrapToDelegate(new NodeECIESProvider(), {
      owner: stranger.address,
      drkId: DRK_ID,
      drk: DRK,
      pub: hexToBytes(privateKeyToAccount(SERVER_PRIVATE_KEY).publicKey),
      role: "server",
      label: "Test server",
    });
    const response = await put(
      stanza({ wrap: { ...forged.wrap, ct: forged.ct }, capsule: undefined }),
    );
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("DRK_ID_MISMATCH");
    expect(live.status()).toBeNull();
  });

  it("refuses a capsule that does not open under the DRK", async () => {
    const otherDrk = new Uint8Array(32).fill(7);
    const capsule = await wrapCapsule({
      owner: owner.address,
      drkId: createKeyring({ drk: otherDrk }).drkId!,
      drk: otherDrk,
      signature65: hexToBytes(SIGNATURE),
    });
    const response = await put(
      stanza({ capsule: { nonce: capsule.nonce, ct: capsule.ct } }),
    );
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("DRK_ID_MISMATCH");
    expect(live.status()).toBeNull();
  });

  it("refuses to change the stream-sync root", async () => {
    expect((await put(stanza())).status).toBe(200);
    const response = await put(stanza({ streamRoot: "drk" }));
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("STREAM_ROOT_CHANGED");
  });

  it("refuses a first stanza with the drk root on a server that holds the signature", async () => {
    // A signature server serves a migrated owner, whose root is legacy-v1.
    const response = await put(stanza({ streamRoot: "drk" }));
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("STREAM_ROOT_CHANGED");
    expect(live.status()).toBeNull();
  });

  it("requires the capsule for a legacy-v1 root on a server without the signature", async () => {
    mount(createLiveOwnerKeys(createKeyring({}), false));
    const { capsule: _capsule, ...noCapsule } = stanza();
    const response = await put(noCapsule);
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("CAPSULE_REQUIRED");
    expect(live.status()).toBeNull();
  });

  it("takes a stanza on a keyless boot but says a restart is required, warning once", async () => {
    const warn = vi.fn();
    mount(
      createLiveOwnerKeys(createKeyring({}), false, { servicesStarted: false }),
      { warn },
    );
    const response = await put(stanza());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ restartRequired: true });
    const health = (await (await app.request("/health")).json()) as {
      drk: { restartRequired: boolean };
    };
    expect(health.drk.restartRequired).toBe(true);

    const { wrap: _wrap, ...resend } = stanza({ active: true });
    expect((await put(resend)).status).toBe(200);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]![1]).toContain("restart");
  });

  /** A wrap to this server of another DRK, under that DRK's own drkId. */
  async function otherDrkStanza(extra: Record<string, unknown> = {}) {
    const otherDrk = new Uint8Array(32).fill(7);
    const otherId = createKeyring({ drk: otherDrk }).drkId!;
    const other = await wrapToDelegate(new NodeECIESProvider(), {
      owner: owner.address,
      drkId: otherId,
      drk: otherDrk,
      pub: hexToBytes(privateKeyToAccount(SERVER_PRIVATE_KEY).publicKey),
      role: "server",
      label: "Test server",
    });
    return stanza({
      drkId: otherId,
      wrap: { ...other.wrap, ct: other.ct },
      capsule: undefined,
      ...extra,
    });
  }

  /** A capsule under the vector DRK holding `signature65`. */
  async function capsuleHolding(signature65: Uint8Array) {
    const capsule = await wrapCapsule({
      owner: owner.address,
      drkId: DRK_ID,
      drk: DRK,
      signature65,
    });
    return { nonce: capsule.nonce, ct: capsule.ct };
  }

  async function stateFileExists(): Promise<boolean> {
    return stat(statePath()).then(
      () => true,
      () => false,
    );
  }

  describe("the DRK cannot change", () => {
    it("refuses another drkId once a stanza is stored, with or without a wrap", async () => {
      // No capsule stored, so nothing but the drkId rule stands in the way.
      expect((await put(stanza({ capsule: undefined }))).status).toBe(200);
      const before = await readFile(statePath(), "utf8");

      const withWrap = await put(await otherDrkStanza());
      expect(withWrap.status).toBe(400);
      expect(await errorCode(withWrap)).toBe("DRK_ID_MISMATCH");
      const { wrap: _wrap, ...withoutWrap } = await otherDrkStanza();
      const bare = await put(withoutWrap);
      expect(bare.status).toBe(400);
      expect(await errorCode(bare)).toBe("DRK_ID_MISMATCH");

      expect(await readFile(statePath(), "utf8")).toBe(before);
      expect(live.keyring.drkId).toBe(DRK_ID);
    });

    it("refuses another drkId on a server booted with a DRK and no stanza", async () => {
      mount(
        createLiveOwnerKeys(
          createOwnerKeyring({ drk: DRK, legacySignature: SIGNATURE }),
          false,
        ),
      );
      const response = await put(await otherDrkStanza());
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("DRK_ID_MISMATCH");
      expect(await stateFileExists()).toBe(false);
      expect(live.keyring.drkId).toBe(DRK_ID);
      expect(keyStateReads).toBe(0);
    });
  });

  describe("the capsule must hold the owner's signature", () => {
    it("refuses a capsule holding another wallet's signature", async () => {
      mount(createLiveOwnerKeys(createKeyring({}), false));
      const other = await privateKeyToAccount(stranger.privateKey).signMessage({
        message: "vana-master-key-v1",
      });
      const response = await put(
        stanza({ capsule: await capsuleHolding(hexToBytes(other)) }),
      );
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("CAPSULE_INVALID");
      expect(await stateFileExists()).toBe(false);
      expect(live.status()).toBeNull();
    });

    it("refuses a capsule holding 65 random bytes", async () => {
      const response = await put(
        stanza({
          capsule: await capsuleHolding(new Uint8Array(65).fill(0x42)),
        }),
      );
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("CAPSULE_INVALID");
      expect(await stateFileExists()).toBe(false);
      expect(bytesToHex(live.keyring.legacyMasterSig!)).toBe(
        bytesToHex(deriveMasterKey(SIGNATURE)),
      );
    });

    it("refuses the owner's signature in another encoding than the one held", async () => {
      // Same r and s, v = 0/1 instead of 27/28: it recovers to the owner, but
      // the legacy key is the raw bytes, so it would be another key.
      const bytes = hexToBytes(SIGNATURE);
      bytes[64] = bytes[64]! - 27;
      const response = await put(
        stanza({ capsule: await capsuleHolding(bytes) }),
      );
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("CAPSULE_INVALID");
      expect(await stateFileExists()).toBe(false);
    });
  });

  describe("bound to the owner's signed key_state", () => {
    it("answers 409 KEY_STATE_NOT_FOUND when the owner has no record yet", async () => {
      gatewayKeyState = async () => null;
      const response = await put(stanza());
      expect(response.status).toBe(409);
      expect(await errorCode(response)).toBe("KEY_STATE_NOT_FOUND");
      expect(await stateFileExists()).toBe(false);
      expect(live.status()).toBeNull();
    });

    it("answers 503 KEY_STATE_UNAVAILABLE when the gateway cannot be read", async () => {
      gatewayKeyState = async () => {
        throw new KeyStateUnavailable("down");
      };
      const response = await put(stanza());
      expect(response.status).toBe(503);
      expect(await errorCode(response)).toBe("KEY_STATE_UNAVAILABLE");
      expect(await stateFileExists()).toBe(false);
      expect(live.status()).toBeNull();
    });

    it("answers 503 KEY_STATE_UNAVAILABLE with the gateway's Retry-After when the read is rate limited", async () => {
      const limited = (headers: Record<string, string>) =>
        createGatewayKeyStateFetch(
          "http://gateway.test",
          async () =>
            new Response('{"success":false}', { status: 429, headers }),
        );
      gatewayKeyState = () => limited({ "retry-after": "30" })(owner.address);
      const response = await put(stanza());
      expect(response.status).toBe(503);
      expect(await errorCode(response)).toBe("KEY_STATE_UNAVAILABLE");
      expect(response.headers.get("retry-after")).toBe("30");
      expect(await stateFileExists()).toBe(false);
      expect(live.status()).toBeNull();

      gatewayKeyState = () => limited({})(owner.address);
      const bare = await put(stanza());
      expect(bare.status).toBe(503);
      expect(await errorCode(bare)).toBe("KEY_STATE_UNAVAILABLE");
      expect(bare.headers.get("retry-after")).toBeNull();
    });

    it("refuses a stanza the record does not match with 400 KEY_STATE_MISMATCH", async () => {
      const base = record();
      const [serverWrap, legacyWrap] = base.wraps as [
        KeyState["wraps"][number],
        KeyState["wraps"][number],
      ];
      const cases: Array<[string, () => Promise<FetchedKeyState | null>]> = [
        ["another drkId", () => signed(record({ drkId: "ab".repeat(16) }))],
        ["another stream root", () => signed(record({ streamRoot: "drk" }))],
        [
          "no wrap for this server",
          () => signed(record({ wraps: [legacyWrap] })),
        ],
        [
          "another ciphertext for this server",
          () =>
            signed(
              record({
                wraps: [{ ...serverWrap, ctHash: "00".repeat(32) }, legacyWrap],
              }),
            ),
        ],
        [
          "another capsule",
          () =>
            signed(
              record({
                wraps: [
                  serverWrap,
                  {
                    kind: "legacy-v1",
                    id: "legacy-v1",
                    nonce: "00".repeat(12),
                    ct: CAPSULE.ct,
                  },
                ],
              }),
            ),
        ],
        ["a signature by another wallet", () => signed(record(), stranger)],
        [
          "a record of another owner",
          () =>
            signed(
              record({
                owner: stranger.address.toLowerCase() as `0x${string}`,
              }),
              stranger,
            ),
        ],
        [
          "a malformed record",
          async () => ({
            keyState: { v: 1 },
            signature: (await signed()).signature,
          }),
        ],
      ];
      for (const [name, answer] of cases) {
        gatewayKeyState = answer;
        const response = await put(stanza());
        expect(response.status, name).toBe(400);
        expect(await errorCode(response), name).toBe("KEY_STATE_MISMATCH");
        expect(await stateFileExists(), name).toBe(false);
        expect(live.status(), name).toBeNull();
      }
    });

    it("reads the record only when a wrap or capsule is new to the server", async () => {
      const { capsule: _capsule, ...noCapsule } = stanza();
      expect((await put(noCapsule)).status).toBe(200);
      expect(keyStateReads).toBe(1);

      // The same wrap again, or no wrap, changing only active: no read.
      expect((await put({ ...noCapsule, active: true })).status).toBe(200);
      const { wrap: _wrap, ...bare } = noCapsule;
      expect((await put({ ...bare, active: false })).status).toBe(200);
      expect(keyStateReads).toBe(1);

      // A capsule the server does not hold yet is checked against the record.
      gatewayKeyState = async () => null;
      const response = await put(stanza());
      expect(response.status).toBe(409);
      expect(await errorCode(response)).toBe("KEY_STATE_NOT_FOUND");
      expect(keyStateReads).toBe(2);
      expect(
        JSON.parse(await readFile(statePath(), "utf8")),
      ).not.toHaveProperty("capsule");
    });

    it("checks a new wrap for the same DRK against the record", async () => {
      expect((await put(stanza())).status).toBe(200);
      const rewrapped = await wrapToDelegate(new NodeECIESProvider(), {
        owner: owner.address,
        drkId: DRK_ID,
        drk: DRK,
        pub: hexToBytes(privateKeyToAccount(SERVER_PRIVATE_KEY).publicKey),
        role: "server",
        label: "Test server",
      });
      // The record still commits to the first ciphertext.
      const response = await put(
        stanza({ wrap: { ...rewrapped.wrap, ct: rewrapped.ct } }),
      );
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("KEY_STATE_MISMATCH");
      expect(JSON.parse(await readFile(statePath(), "utf8"))).toMatchObject({
        wrap: WRAP,
      });
    });
  });

  describe("a server holding only the DRK must write under it", () => {
    beforeEach(async () => {
      mount(createLiveOwnerKeys(createKeyring({}), false));
      const drkRoot = await signed(record({ streamRoot: "drk" }));
      gatewayKeyState = async () => drkRoot;
    });

    it("refuses active false with no capsule and no signature", async () => {
      const response = await put(
        stanza({ streamRoot: "drk", capsule: undefined, active: false }),
      );
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("ACTIVE_REQUIRED");
      expect(await stateFileExists()).toBe(false);
      expect(live.status()).toBeNull();
    });

    it("takes active true, then refuses a flip back to false", async () => {
      const first = stanza({
        streamRoot: "drk",
        capsule: undefined,
        active: true,
      });
      expect((await put(first)).status).toBe(200);
      expect(live.drkActive).toBe(true);
      const response = await put({ ...first, active: false });
      expect(response.status).toBe(400);
      expect(await errorCode(response)).toBe("ACTIVE_REQUIRED");
      expect(live.drkActive).toBe(true);
    });
  });

  it("refuses a malformed body", async () => {
    const response = await put(stanza({ active: "yes" }));
    expect(response.status).toBe(400);
    expect(await errorCode(response)).toBe("INVALID_BODY");
  });

  it("answers 405 to other methods", async () => {
    const response = await app.request(PATH, { method: "POST" });
    expect(response.status).toBe(405);
    expect(response.headers.get("Allow")).toBe("PUT");
  });
});
