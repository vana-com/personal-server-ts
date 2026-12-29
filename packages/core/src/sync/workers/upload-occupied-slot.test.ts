/**
 * A memory snapshot whose bytes were stored but never registered holds its
 * version's slot in a write-once store (Google Drive). The next snapshot must
 * get past it, and only past our own.
 */
import { describe, expect, it, vi } from "vitest";
import {
  decryptWithPassword,
  type DataFileEnvelope,
} from "@opendatalabs/vana-sdk/browser";
import { openpgpReadKey } from "../../keys/owner-keyring.js";
import { StoredBlobConflictError } from "../../storage/adapters/interface.js";
import type { IndexEntry } from "../../storage/index/types.js";
import { uploadAll, type UploadWorkerDeps } from "./upload.js";

const SCOPE = "memory.claude";
const KEYRING = { legacyMasterSig: new Uint8Array(65).fill(0xaa) };
const LATER = new Date("2026-02-01T00:00:00Z");

function world() {
  const blobs = new Map<string, Uint8Array>();
  const registry: { version: string; dataHash: string }[] = [];
  const rows: (IndexEntry & { envelope: DataFileEnvelope })[] = [];
  let registryDown = false;
  const save = (text: string, day: number, row: Partial<IndexEntry> = {}) => {
    const collectedAt = `2026-01-0${day}T00:00:00Z`;
    rows.push({
      id: day,
      fileId: null,
      schemaId: null,
      path: `${SCOPE}/${collectedAt}.json`,
      scope: SCOPE,
      collectedAt,
      createdAt: collectedAt,
      sizeBytes: 10,
      version: day,
      dataPointId: null,
      ...row,
      envelope: { version: "1.0", scope: SCOPE, collectedAt, data: { text } },
    });
  };
  const newestFirst = () => [...rows].sort((a, b) => b.id - a.id);
  const deps = {
    storage: {
      findUnsynced: () => rows.filter((row) => row.dataPointId === null),
      findEntry: () => newestFirst()[0],
      listVersions: (_scope: string, page: { offset: number }) =>
        newestFirst().slice(page.offset),
      readEnvelope: async (_scope: string, at: string) =>
        rows.find((row) => row.collectedAt === at)!.envelope,
      deleteVersion: async (_scope: string, at: string) => {
        rows.splice(
          rows.findIndex((row) => row.collectedAt === at),
          1,
        );
        return true;
      },
      updateEntryVersion: (path: string, version: number) => {
        rows.find((row) => row.path === path)!.version = version;
        return true;
      },
      updateDataPointId: (path: string, id: string) => {
        rows.find((row) => row.path === path)!.dataPointId = id;
        return true;
      },
    },
    storageAdapter: {
      urlForKey: (key: string) => key,
      exists: async (key: string) => blobs.has(key),
      download: async (key: string) => blobs.get(key)!,
      upload: async (key: string, bytes: Uint8Array) => {
        if (blobs.has(key)) throw new StoredBlobConflictError(key);
        blobs.set(key, bytes);
        return key;
      },
    },
    dataPointFeed: {
      getDataPoint: async () => {
        const head = registry.at(-1);
        return head
          ? { id: "dp", expectedVersion: head.version, dataHash: head.dataHash }
          : null;
      },
    },
    gateway: {
      registerDataPoint: async (request: {
        dataHash: string;
        expectedVersion: string;
      }) => {
        if (registryDown) throw new Error("registry unreachable");
        registry.push({
          version: request.expectedVersion,
          dataHash: request.dataHash,
        });
        return { dataPointId: "dp" };
      },
    },
    signer: { signAddData: async () => "0xsig" },
    keyring: KEYRING,
    serverOwner: "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12",
    logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
  } as unknown as UploadWorkerDeps;
  const pass = async () => {
    const errors: string[] = [];
    await uploadAll(deps, {
      now: () => LATER,
      onError: (_entry, error) => errors.push(error.message),
    });
    return errors;
  };
  return {
    blobs,
    pass,
    registry,
    rows,
    save,
    async withRegistryDown(work: () => Promise<unknown>) {
      registryDown = true;
      await work();
      registryDown = false;
    },
  };
}

async function textAt(blobs: Map<string, Uint8Array>, version: number) {
  const read = openpgpReadKey(
    KEYRING,
    SCOPE,
    blobs.get(`${SCOPE}/${version}`)!,
  );
  const clear = await decryptWithPassword(read.inner, read.password);
  return JSON.parse(new TextDecoder().decode(clear)).data.text;
}

describe("a memory snapshot after one that was stored but not registered", () => {
  it("is published, over our own earlier snapshot", async () => {
    const { blobs, pass, registry, rows, save, withRegistryDown } = world();
    save("first", 1);
    await withRegistryDown(pass);
    expect(await textAt(blobs, 1)).toBe("first");
    save("second", 2);

    expect(await pass()).toEqual([]);

    expect(registry.map(({ version }) => version)).toEqual(["1", "2"]);
    expect(await textAt(blobs, 2)).toBe("second");
    // Published, and the superseded snapshot is gone from this device.
    expect(rows).toMatchObject([
      { dataPointId: "dp", envelope: { data: { text: "second" } } },
    ]);
  });

  it("does not register bytes this device does not hold", async () => {
    const { blobs, pass, registry, rows, save, withRegistryDown } = world();
    save("someone else's", 1);
    await withRegistryDown(pass);
    rows.length = 0;
    save("first", 1);
    save("second", 2);

    expect(await pass()).toEqual([
      expect.stringContaining("Needs fenced publication"),
    ]);

    expect(registry).toEqual([]);
    expect(await textAt(blobs, 1)).toBe("someone else's");
    expect(rows).toHaveLength(2);
  });

  it("does not register a snapshot from before a deletion the new one came after", async () => {
    const { pass, registry, save, withRegistryDown } = world();
    save("deleted", 1);
    await withRegistryDown(pass);
    save("after the delete", 2, { afterTombstoneVersion: 1 });

    expect(await pass()).toEqual([
      expect.stringContaining("Needs fenced publication"),
    ]);
    expect(registry).toEqual([]);
  });
});
