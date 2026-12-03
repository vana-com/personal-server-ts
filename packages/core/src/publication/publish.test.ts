import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, keccak256 } from "viem";
import {
  createKeyring,
  decryptWithPassword,
  deriveScopeKey,
  encryptWithPassword,
  KeyUnavailableError,
  LegacyKeyUnavailableError,
  openObject,
  type DataFileEnvelope,
  type Keyring,
} from "@opendatalabs/vana-sdk/browser";
import core from "../keys/__fixtures__/drk-v1.core.json";
import type { StorageAdapter } from "../storage/adapters/interface.js";
import { DrkWriterConfigError } from "../keys/owner-keyring.js";
import {
  publicationMetadataHash,
  publishVersion,
  type PublishOptions,
} from "./publish.js";

const OWNER = "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12";
const SCOPE = core.inputs.scope;
const drk = hexToBytes(`0x${core.inputs.drk}`);
const legacyMasterSig = hexToBytes(`0x${core.inputs.legacyMasterSig}`);
const FRAME_PREFIX = core.frames.openpgp.bytes;

const envelope: DataFileEnvelope = {
  version: "1.0",
  scope: SCOPE,
  collectedAt: "2026-12-01T00:00:00.000Z",
  data: { hello: "drk" },
};

function memoryStorage() {
  const blobs = new Map<string, Uint8Array>();
  const adapter = {
    urlForKey: (key: string) => `mem://${key}`,
    async upload(key: string, data: Uint8Array) {
      blobs.set(`mem://${key}`, data);
      return `mem://${key}`;
    },
    async download(url: string) {
      const bytes = blobs.get(url);
      if (!bytes) throw new Error(`missing ${url}`);
      return bytes;
    },
    async exists(url: string) {
      return blobs.has(url);
    },
    async delete(url: string) {
      return blobs.delete(url);
    },
  } as unknown as StorageAdapter;
  return { blobs, adapter };
}

function options(
  keyring: Keyring,
  adapter: StorageAdapter,
  over: Partial<PublishOptions> = {},
): PublishOptions {
  return {
    ownerAddress: OWNER,
    envelope,
    preferredVersion: 1n,
    keyring,
    storageAdapter: adapter,
    signer: { signAddData: async () => "0xsig" as `0x${string}` },
    gateway: {
      registerDataPoint: async () => ({
        dataPointId: "0xid",
        expectedVersion: "1",
      }),
    } as unknown as PublishOptions["gateway"],
    readHead: async () => null,
    ...over,
  };
}

describe("publishVersion under a keyring", () => {
  it("writes a framed object under the DRK when the DRK write path is active", async () => {
    const { blobs, adapter } = memoryStorage();
    const keyring = createKeyring({ drk, legacyMasterSig });
    const result = await publishVersion(
      options(keyring, adapter, { drkActive: true }),
    );
    const stored = blobs.get(`mem://${SCOPE}/1`)!;
    expect(bytesToHex(stored.subarray(0, 24)).slice(2)).toBe(FRAME_PREFIX);
    expect(result.sizeBytes).toBe(stored.byteLength);
    const opened = openObject(keyring, SCOPE, stored);
    expect(opened.kind).toBe("framed");
    const clear = await decryptWithPassword(
      opened.inner,
      bytesToHex(opened.key!).slice(2),
    );
    expect(JSON.parse(new TextDecoder().decode(clear))).toEqual(envelope);
  });

  it("writes the unframed legacy ciphertext under the signature when the DRK write path is off", async () => {
    const { blobs, adapter } = memoryStorage();
    const keyring = createKeyring({ drk, legacyMasterSig });
    await publishVersion(options(keyring, adapter));
    const stored = blobs.get(`mem://${SCOPE}/1`)!;
    expect(stored[0]! & 0x80).toBe(0x80);
    // Today's reader: the hex of deriveScopeKey(signature) opens the bytes as stored.
    const clear = await decryptWithPassword(
      stored,
      bytesToHex(deriveScopeKey(legacyMasterSig, SCOPE)).slice(2),
    );
    expect(JSON.parse(new TextDecoder().decode(clear))).toEqual(envelope);
  });

  /** Version 1 already holds `stored` and the registry head commits to our envelope. */
  function occupied(stored: Uint8Array) {
    const { blobs, adapter } = memoryStorage();
    blobs.set(`mem://${SCOPE}/1`, stored);
    const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
    const head = {
      id: "0xid",
      expectedVersion: "1",
      dataHash: keccak256(plaintext),
      metadataHash: publicationMetadataHash(
        SCOPE,
        envelope.collectedAt,
        stored.byteLength,
      ),
    };
    return { adapter, head, plaintext };
  }

  it("adopts a legacy object from a DRK writer that also holds the capsule signature", async () => {
    const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
    const legacy = await encryptWithPassword(
      plaintext,
      bytesToHex(deriveScopeKey(legacyMasterSig, SCOPE)).slice(2),
    );
    const { adapter, head } = occupied(legacy);
    const result = await publishVersion(
      options(createKeyring({ drk, legacyMasterSig }), adapter, {
        drkActive: true,
        head,
      }),
    );
    expect(result.version).toBe(1n);
    expect(result.sizeBytes).toBe(legacy.byteLength);
  });

  it("raises the retryable KeyUnavailableError when a stored frame names a DRK the keyring lacks", async () => {
    const { adapter, head } = occupied(
      hexToBytes(`0x${core.framedOpenpgpVector.bytes}`),
    );
    const error = await publishVersion(
      options(createKeyring({ legacyMasterSig }), adapter, { head }),
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(KeyUnavailableError);
    expect(error).toMatchObject({
      retryable: true,
      drkId: core.framedOpenpgpVector.drkId,
    });
  });

  it("raises the retryable LegacyKeyUnavailableError for an unframed object without a capsule", async () => {
    const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
    const legacy = await encryptWithPassword(
      plaintext,
      bytesToHex(deriveScopeKey(legacyMasterSig, SCOPE)).slice(2),
    );
    const { adapter, head } = occupied(legacy);
    const error = await publishVersion(
      options(createKeyring({ drk }), adapter, { drkActive: true, head }),
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(LegacyKeyUnavailableError);
    expect(error).toMatchObject({ retryable: true });
  });

  it("checks a function flag at the write: refuses when it reads true without a DRK", async () => {
    const { adapter } = memoryStorage();
    const opts = options(createKeyring({ legacyMasterSig }), adapter, {
      drkActive: () => true,
    });
    await expect(publishVersion(opts)).rejects.toBeInstanceOf(
      DrkWriterConfigError,
    );
  });

  it("refuses to write under the DRK when the keyring holds none", async () => {
    const { adapter } = memoryStorage();
    await expect(
      publishVersion(
        options(createKeyring({ legacyMasterSig }), adapter, {
          drkActive: true,
        }),
      ),
    ).rejects.toBeInstanceOf(DrkWriterConfigError);
  });
});
