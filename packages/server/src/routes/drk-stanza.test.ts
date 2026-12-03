/**
 * `PUT /v1/owner/drk-stanza` (DRK Minimum spec 4.9) through the mounted app,
 * the real owner auth, the real key.json unwrap and the real state file. Keys
 * and wraps come from the SDK wrap vectors (`../drk/__fixtures__`).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex, getAddress, hexToBytes, type Hex } from "viem";
import { pino } from "pino";
import {
  NodeECIESProvider,
  createKeyring,
  deriveMasterKey,
  wrapCapsule,
  wrapToDelegate,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/node";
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

describe("PUT /v1/owner/drk-stanza", () => {
  let dir: string;
  let index: IndexManager;
  let live: LiveOwnerKeys;
  let app: ReturnType<typeof createApp>;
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
