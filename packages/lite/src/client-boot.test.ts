import "fake-indexeddb/auto";
import { expect, it, vi } from "vitest";
import type * as Relay from "./relay.js";
import { startPsLiteRelayClient } from "./relay.js";
import { startPersonalServer } from "./client.js";
import { createKeyring } from "@opendatalabs/vana-sdk/browser";
import { keyBoundRelaySessionId } from "./relay-ownership.js";
import {
  createIndexedDbPsLiteStateStore,
  savePsLiteRelayState,
} from "./state.js";

vi.mock("./relay.js", async (original) => ({
  ...(await original<typeof Relay>()),
  startPsLiteRelayClient: vi.fn(() => ({ close: vi.fn() })),
}));
const signature =
  "0xedbb7743cce459345238442dcfb291f234a321d253485eaa58251aa0f28ea8f1410ab988bae2657b689cd24417b41e315efc22ba333024f4a6269c424ded8d361b";

it.each([false, true])(
  "gates incoming relay on registration commit (stop while pending: %s)",
  async (stopBeforeCommit) => {
    vi.mocked(startPsLiteRelayClient).mockClear();
    let commit!: () => void;
    const held = new Promise<void>((resolve) => {
      commit = resolve;
    });
    let entered!: () => void;
    const submitting = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const getServer = vi.fn(async () => null);
    const registerServer = vi.fn(async () => {
      entered();
      await held;
      return { alreadyRegistered: false, serverId: "server-test" };
    });
    const ps = await startPersonalServer({
      ownerSignature: signature,
      ownerReadBeforeRegistration: true,
      configDefaults: { sync: { enabled: false } },
      gateway: { getServer, registerServer } as never,
      relay: { sessionId: "boot-test", publicSuffix: "relay.example" },
    });
    try {
      expect(startPsLiteRelayClient).not.toHaveBeenCalled();
      expect((await ps.localInfo()).registration.registered).toBe(false);
      expect(getServer).not.toHaveBeenCalled();
      const request = await ps.prepareRegistration();
      const registration = ps.submitRegistration({
        request,
        signature: "0xregistration",
      });
      await submitting;
      expect(startPsLiteRelayClient).not.toHaveBeenCalled();
      if (stopBeforeCommit) await ps.stop();
      commit();
      await registration;
      expect(startPsLiteRelayClient).toHaveBeenCalledTimes(
        stopBeforeCommit ? 0 : 1,
      );
    } finally {
      commit();
      await ps.stop();
    }
  },
);

it("boots from a DRK-only keyring with ownerAddress, without an owner signature", async () => {
  const ownerAddress = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
  const ps = await startPersonalServer({
    ownerAddress,
    dbName: crypto.randomUUID(),
    keyring: createKeyring({ drk: new Uint8Array(32).fill(6) }),
    configDefaults: { sync: { enabled: false } },
    gateway: { getServer: vi.fn(async () => null) } as never,
    relay: false,
  });
  try {
    const info = await ps.localInfo();
    expect(info.ownerAddress).toBe(ownerAddress);
    expect(info.server?.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
  } finally {
    await ps.stop();
  }
});

it("refuses a DRK-only keyring without ownerAddress", async () => {
  await expect(
    startPersonalServer({
      dbName: crypto.randomUUID(),
      keyring: createKeyring({ drk: new Uint8Array(32).fill(6) }),
      configDefaults: { sync: { enabled: false } },
      gateway: { getServer: vi.fn(async () => null) } as never,
      relay: false,
    }),
  ).rejects.toThrow("ownerAddress is required");
});

it("binds a new store's relay session to its server key when the host asks", async () => {
  const boot = async (dbName: string, keyBoundSession?: boolean) => {
    vi.mocked(startPsLiteRelayClient).mockClear();
    const ps = await startPersonalServer({
      ownerSignature: signature,
      dbName,
      configDefaults: { sync: { enabled: false } },
      gateway: { getServer: vi.fn(async () => null) } as never,
      relay: { publicSuffix: "relay.example", keyBoundSession },
    });
    const info = await ps.localInfo();
    await ps.stop();
    const relay = vi.mocked(startPsLiteRelayClient).mock.calls[0][0];
    return { address: info.server!.address, relay, urls: info.urls };
  };
  const save = (dbName: string, sessionId: string) =>
    savePsLiteRelayState(createIndexedDbPsLiteStateStore({ dbName }), {
      sessionId,
      publicSuffix: "relay.example",
    });

  // Off by default.
  const plain = await boot(crypto.randomUUID());
  expect(plain.relay.sessionId).toMatch(/^[0-9a-f]{24}$/);

  const dbName = crypto.randomUUID();
  const bound = await boot(dbName, true);
  const own = await keyBoundRelaySessionId(bound.address);
  expect(bound.relay.sessionId).toBe(own);
  expect(bound.relay.proofSigner).toMatchObject({ address: bound.address });
  expect(bound.urls.public).toBe(`https://${own}.relay.example`);

  // A saved one is kept, also after the host turns the option off.
  await save(dbName, own);
  expect((await boot(dbName)).relay.sessionId).toBe(own);
  // One bound to a key this store does not hold could never open.
  await save(dbName, `k1${"0".repeat(40)}`);
  expect((await boot(dbName, true)).relay.sessionId).toBe(own);
  // A random one stays: the Gateway does not change a registered URL.
  await save(dbName, "0123456789abcdef01234567");
  expect((await boot(dbName, true)).relay.sessionId).toBe(
    "0123456789abcdef01234567",
  );
});
