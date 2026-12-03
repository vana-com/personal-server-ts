import {
  createSourceDeleteAdmission,
  type SourceDeleteIntent,
} from "../localdb/source-delete-admission.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  mkdtemp,
  readFile,
  writeFile,
  rename,
  rm,
  readdir,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hexToBytes, keccak256, stringToHex } from "viem";
import { z } from "zod";
import {
  createDataFileEnvelope,
  createKeyring,
  decryptWithPassword,
  deriveScopeKey,
  encodeFrame,
  encryptWithPassword,
  openObject,
  scopeKeyFromDrk,
  type Keyring,
} from "@opendatalabs/vana-sdk/browser";
import core from "../keys/__fixtures__/drk-v1.core.json";
import { DrkWriterConfigError } from "../keys/owner-keyring.js";
import {
  StoredBlobConflictError,
  type StorageAdapter,
} from "../storage/adapters/interface.js";
import type {
  FencedPublicationPort,
  PublicationFence,
} from "../publication/publish.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import type { ByteBudget } from "./budget.js";
import type { VersionInventoryClient } from "./version-inventory.js";
import {
  additionsLedgerScope,
  ADDITIONS_SUMMARY_SCOPE,
  createDurableAdditions,
  findCheckpointRegistration,
  type DurableAdditionsOptions,
} from "./durable.js";
import {
  InvalidTimezoneError,
  readAdditionsSummaryJson,
  validateTimezone,
} from "./summary.js";

it("reports an unknown display timezone without picking a fallback", () => {
  expect(() => validateTimezone("Fixture/Not_A_Timezone")).toThrow(
    InvalidTimezoneError,
  );
  expect(() => validateTimezone("Fixture/Not_A_Timezone")).toThrow(
    "Unknown timezone: Fixture/Not_A_Timezone",
  );
  expect(() => validateTimezone("UTC")).not.toThrow();
});

it("refuses an impossible calendar day instead of normalizing the display", () => {
  const fixture = {
    version: 1,
    coverage: "complete",
    through: {},
    fineSince: "2026-03-01T00:00:00.000Z",
    daily: [],
    buckets: [],
    timezone: "UTC",
    total: 1,
    trackedSince: null,
    partial: false,
    scopes: [],
  };
  const read = (date: string) =>
    readAdditionsSummaryJson(
      JSON.stringify({ ...fixture, days: [{ date, added: 1 }] }),
    );
  expect(read("2026-02-28")?.days).toEqual([{ date: "2026-02-28", added: 1 }]);
  expect(read("2026-02-30")).toBeNull();
});

const OWNER = "0x1111111111111111111111111111111111111111";
const SOURCE = "test.conversations";
const MASTER_KEY = new Uint8Array(32).fill(17);
const T1 = "2026-10-01T12:00:00.000Z";
const T2 = "2026-10-02T12:00:00.000Z";
const T3 = "2026-10-03T12:00:00.000Z";
const T4 = "2026-10-04T12:00:00.000Z";
const QUERY = { timezone: "UTC", days: 4, now: new Date(T4) };

describe("checkpoint registration matching", () => {
  const slot = {
    expectedVersion: "1",
    dataHash: "0x" + "ab".repeat(32),
    metadataHash: "0x" + "cd".repeat(32),
    status: "confirmed",
    addedAt: T1,
    isTombstone: false,
  };
  const head = {
    expectedVersion: slot.expectedVersion,
    dataHash: slot.dataHash,
    metadataHash: slot.metadataHash,
    status: slot.status,
    deletedAt: null,
  };
  const snapshot = { head, versions: [slot] };

  it("matches the same recorded commitments regardless of hex letter case", () => {
    expect(
      findCheckpointRegistration(snapshot, "1", {
        dataHash: "0x" + "AB".repeat(32),
        metadataHash: "0x" + "CD".repeat(32),
      }),
    ).toBe(slot);
  });

  it("does not treat one matching commitment as a match for the pair", () => {
    const unrelated = "0x" + "ef".repeat(32);
    expect(
      findCheckpointRegistration(snapshot, "1", {
        dataHash: slot.dataHash,
        metadataHash: unrelated,
      }),
    ).toBeUndefined();
    expect(
      findCheckpointRegistration(snapshot, "1", {
        dataHash: unrelated,
        metadataHash: slot.metadataHash,
      }),
    ).toBeUndefined();
  });
});
const slotSchema = z.object({
  expectedVersion: z.string(),
  dataHash: z.string(),
  metadataHash: z.string(),
  status: z.string(),
  addedAt: z.string(),
  isTombstone: z.boolean(),
});
const headSchema = slotSchema
  .omit({ addedAt: true, isTombstone: true })
  .extend({ deletedAt: z.string().nullable() });
const registrySchema = z.record(
  z.string(),
  z.object({ head: headSchema.nullable(), versions: z.array(slotSchema) }),
);
const roots: string[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});

function password(scope: string) {
  return Array.from(deriveScopeKey(MASTER_KEY, scope), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

/** Disk-backed fake Gateway ports, not a SQL/concurrency or real Gateway authentication proof. */
async function fixture(options: { writeOnce?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), "durable-additions-"));
  roots.push(root);
  const registryPath = join(root, "registry.json");
  await writeFile(registryPath, "{}");
  const generations = new Map<string, number>();
  let afterDownload: ((url: string) => Promise<void>) | undefined;
  let registryWrites = Promise.resolve();
  let fileSequence = 0;
  const readRawRegistry = async () =>
    registrySchema.parse(JSON.parse(await readFile(registryPath, "utf8")));
  const readRegistry = async () => {
    await registryWrites;
    return readRawRegistry();
  };
  async function atomicWrite(path: string, bytes: Uint8Array | string) {
    const temporary = `${path}.write-${fileSequence++}`;
    await writeFile(temporary, bytes);
    await rename(temporary, path);
  }
  const blobPath = (key: string) =>
    join(root, `${encodeURIComponent(key)}.encrypted`);
  function storage(): StorageAdapter {
    return {
      urlForKey: blobPath,
      async upload(key, bytes) {
        const path = blobPath(key);
        if (options.writeOnce) {
          const stored = await readFile(path).catch(() => null);
          if (stored && !stored.equals(Buffer.from(bytes)))
            throw new StoredBlobConflictError(key);
        }
        await atomicWrite(path, bytes);
        return path;
      },
      async download(path) {
        const bytes = new Uint8Array(await readFile(path));
        await afterDownload?.(path);
        return bytes;
      },
      async delete(path) {
        try {
          await rm(path);
          return true;
        } catch {
          return false;
        }
      },
      async exists(path) {
        try {
          await readFile(path);
          return true;
        } catch {
          return false;
        }
      },
    };
  }
  async function setSlot(
    scope: string,
    slot: z.infer<typeof slotSchema>,
    deletedAt: string | null = null,
    expectedFence?: PublicationFence,
  ) {
    // Serialize fake DB statements, not actor recovery: independent registrations remain last-writer wins.
    const pending = registryWrites.then(async () => {
      const registry = await readRawRegistry();
      if (
        expectedFence &&
        JSON.stringify(expectedFence) !==
          JSON.stringify(fenceFor(scope, registry))
      )
        throw new Error("Gateway error: 409 PUBLICATION_FENCE_CHANGED");
      if (slot.isTombstone)
        generations.set(scope, (generations.get(scope) ?? 0) + 1);
      const previous = registry[scope]?.versions ?? [];
      const versions = [
        ...previous.filter(
          (row) => row.expectedVersion !== slot.expectedVersion,
        ),
        slot,
      ].sort((a, b) =>
        BigInt(a.expectedVersion) < BigInt(b.expectedVersion) ? -1 : 1,
      );
      registry[scope] = { versions, head: { ...slot, deletedAt } };
      await atomicWrite(registryPath, JSON.stringify(registry));
    });
    registryWrites = pending.catch(() => {});
    return pending;
  }
  function fenceFor(
    scope: string,
    registry: z.infer<typeof registrySchema>,
  ): PublicationFence {
    const head = registry[scope]?.head;
    return {
      generation: String(generations.get(scope) ?? 0),
      head: head
        ? {
            id: computeDataPointId(OWNER, scope),
            ...head,
          }
        : null,
    };
  }
  const fenced: FencedPublicationPort = {
    read: async ({ scope }) => fenceFor(scope, await readRegistry()),
    commit: async (params) => {
      if (params.mode === "register")
        await setSlot(
          params.scope,
          {
            expectedVersion: params.expectedVersion,
            dataHash: params.dataHash,
            metadataHash: params.metadataHash,
            status: "pending",
            addedAt: T4,
            isTombstone: false,
          },
          null,
          params.fence,
        );
      else if (
        JSON.stringify(params.fence) !==
        JSON.stringify(fenceFor(params.scope, await readRegistry()))
      )
        throw new Error("Gateway error: 409 PUBLICATION_FENCE_CHANGED");
      return {
        dataPointId: computeDataPointId(OWNER, params.scope),
        fence: fenceFor(params.scope, await readRegistry()),
      };
    },
  };
  async function put(
    scope: string,
    expectedVersion: string,
    collectedAt: string,
    data: Record<string, unknown>,
  ) {
    const plaintext = new TextEncoder().encode(
      JSON.stringify(createDataFileEnvelope(scope, collectedAt, data)),
    );
    const encrypted = await encryptWithPassword(plaintext, password(scope));
    await storage().upload(`${scope}/${expectedVersion}`, encrypted);
    await setSlot(scope, {
      expectedVersion,
      dataHash: keccak256(plaintext),
      metadataHash: keccak256(
        stringToHex(
          JSON.stringify({
            scope,
            collectedAt,
            sizeBytes: encrypted.byteLength,
          }),
        ),
      ),
      status: "confirmed",
      addedAt: "2026-10-09T00:00:00.000Z",
      isTombstone: false,
    });
    return {
      encryptedBytes: encrypted.byteLength,
      plaintextBytes: plaintext.byteLength,
    };
  }
  async function source(version: string, collectedAt: string, ids: string[]) {
    return put(SOURCE, version, collectedAt, {
      conversations: ids.map((id) => ({ id })),
    });
  }
  async function tombstone(version: string, scope = SOURCE) {
    await setSlot(
      scope,
      {
        expectedVersion: version,
        dataHash:
          "0x30c45ee72fe56d1927701316925ab7ceacd3b6f9267061735d59396f075c6222",
        metadataHash:
          "0xc5255a141acd6a2ae55971b62c0a85977c2511989dc114ad2abc2b7644f57d90",
        status: "confirmed",
        addedAt: T2,
        isTombstone: true,
      },
      T2,
    );
  }
  async function document(scope: string) {
    const registry = await readRegistry();
    const version = registry[scope]?.head?.expectedVersion;
    if (!version) throw new Error("Fixture has no document");
    const bytes = await storage().download(blobPath(`${scope}/${version}`));
    return z
      .record(z.string(), z.unknown())
      .parse(
        JSON.parse(
          new TextDecoder().decode(
            await decryptWithPassword(bytes, password(scope)),
          ),
        ),
      ).data;
  }
  function actor(
    budgets: Partial<DurableAdditionsOptions> = {},
    beforeInventoryRead?: (scope: string) => Promise<void>,
    beforeRegistration?: () => void,
    fencedPublication?: FencedPublicationPort,
    onPublicationBlocked?: DurableAdditionsOptions["onPublicationBlocked"],
  ) {
    // Each actor constructs fresh ports and discovers state solely from the shared files.
    const inventory: VersionInventoryClient = {
      async list(scope) {
        await beforeInventoryRead?.(scope);
        return (await readRegistry())[scope] ?? { head: null, versions: [] };
      },
      async listScopes() {
        return Object.keys(await readRegistry()).filter(
          (scope) => !scope.startsWith("vana.system."),
        );
      },
      async page() {
        throw new Error("Fixture exposes the completed inventory port only");
      },
      async head(scope) {
        const current = ((await readRegistry())[scope] ?? { head: null }).head;
        return current
          ? {
              expectedVersion: current.expectedVersion,
              deletedAt: current.deletedAt,
            }
          : null;
      },
    };
    return createDurableAdditions({
      ownerAddress: OWNER,
      fencedPublication,
      onPublicationBlocked,
      network: "chain:1:https://gateway.example",
      inventory,
      storageAdapter: storage(),
      keyring: { legacyMasterSig: MASTER_KEY },
      signer: {
        async signAddData() {
          return "0x1234";
        },
      },
      gateway: {
        async registerDataPoint(params) {
          beforeRegistration?.();
          await setSlot(params.scope, {
            ...params,
            status: "confirmed",
            addedAt: T4,
            isTombstone: false,
          });
          return {
            dataPointId: computeDataPointId(OWNER, params.scope),
            expectedVersion: params.expectedVersion,
          };
        },
      },
      ...budgets,
    });
  }
  function boundedActor(
    input: {
      beforeDownload?: (key: string, budget: ByteBudget) => Promise<void>;
      proof?: (proof: {
        expectedVersion: string;
        dataHash: string;
        metadataHash: string;
      }) => { expectedVersion: string; dataHash: string; metadataHash: string };
      options?: Partial<DurableAdditionsOptions>;
    } = {},
  ) {
    const events: string[] = [];
    const adapter = storage();
    const service = actor({
      byteBudget: 2 * 1024 * 1024,
      storageAdapter: {
        ...adapter,
        async downloadBounded(key, budget) {
          budget.charge();
          events.push(`download:${key}`);
          await input.beforeDownload?.(key, budget);
          budget.charge();
          const bytes = new Uint8Array(
            await readFile(key, { signal: budget.signal }),
          );
          budget.charge(bytes.byteLength * 2);
          return bytes;
        },
      },
      boundedWork: {
        async decrypt(bytes, key, budget) {
          budget.charge(bytes.byteLength * 8);
          const plaintext = await decryptWithPassword(bytes, key);
          budget.charge(plaintext.byteLength);
          return plaintext;
        },
        async publish(scope, data, budget) {
          budget.charge();
          events.push(`publish:${scope}`);
          const previous =
            (await readRegistry())[scope]?.versions.at(-1)?.expectedVersion ??
            "0";
          const expectedVersion = String(BigInt(previous) + 1n);
          budget.charge(JSON.stringify(data).length * 16);
          await put(scope, expectedVersion, T4, data);
          budget.charge();
          const slot = (await readRegistry())[scope].versions.at(-1)!;
          const proof = {
            expectedVersion,
            dataHash: slot.dataHash,
            metadataHash: slot.metadataHash,
          };
          return input.proof?.(proof) ?? proof;
        },
        async confirmed(scope, budget) {
          budget.charge();
          events.push(`confirmed:${scope}`);
        },
      },
      ...input.options,
    });
    return { service, events };
  }
  return {
    root,
    actor,
    source,
    tombstone,
    put,
    document,
    readRegistry,
    blobPath,
    setSlot,
    fenced,
    boundedActor,
    onDownload: (hook: typeof afterDownload) => {
      afterDownload = hook;
    },
  };
}

describe("durable owner additions recovery", () => {
  it("drains an additions read before erasing its source checkpoints", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    let pending: SourceDeleteIntent[] = [];
    const admission = createSourceDeleteAdmission(() => pending);
    let entered!: () => void;
    let resume!: () => void;
    const paused = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const release = new Promise<void>((resolve) => {
      resume = resolve;
    });
    const reader = f.actor({ sourceAdmission: admission }, async (scope) => {
      if (scope !== SOURCE) return;
      entered();
      await release;
    });
    const reading = reader.summarize(QUERY);
    await paused;
    const intent: SourceDeleteIntent = {
      id: "delete-source",
      connector: "source",
      sourceIds: ["source"],
      scopes: [SOURCE],
      candidates: ["source"],
      instances: [],
    };
    pending = [intent];
    let drained = false;
    const draining = admission.drain(intent).then(() => {
      drained = true;
    });
    try {
      // A read parked at its inventory boundary can still publish derived data.
      await new Promise((resolve) => setImmediate(resolve));
      expect(drained).toBe(false);
    } finally {
      resume();
      await reading;
      await draining;
    }
    expect(drained).toBe(true);
  });

  it("binds portable counts to historical commitments when the head version is unchanged", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    await f.source("2", T2, ["a", "b"]);
    const first = await f.actor().summarize(QUERY);
    expect(first.inventory?.[SOURCE]).toMatch(/^0x[0-9a-f]{64}$/);
    const head = (await f.readRegistry())[SOURCE].versions[1];
    // A reorg permits an older confirmed slot to be replaced and settled again;
    // the later head can retain its exact content and version.
    await f.source("1", T1, ["a", "b"]);
    await f.setSlot(SOURCE, head);
    const next = await f.actor().summarize(QUERY);
    expect(next.through).toEqual(first.through);
    expect(next.inventory?.[SOURCE]).not.toBe(first.inventory?.[SOURCE]);
    expect(next.days.map((day) => day.added)).toEqual([2, 0, 0, 0]);
    expect(await f.document("vana.system.additions")).toMatchObject({
      inventory: next.inventory,
    });
  });

  it("restarts from encrypted remote ledgers with no local sidecar or original source blobs", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    await f.source("2", T2, ["a", "b"]);
    const desktop = f.actor();
    const first = await desktop.summarize(QUERY);
    expect(first).toMatchObject({
      coverage: "complete",
      total: 2,
      through: { [SOURCE]: "2" },
      days: [
        { date: "2026-10-01", added: 1 },
        { date: "2026-10-02", added: 1 },
        { date: "2026-10-03", added: 0 },
        { date: "2026-10-04", added: 0 },
      ],
    });
    await rm(f.blobPath(`${SOURCE}/1`));
    await rm(f.blobPath(`${SOURCE}/2`));
    const teeAfterRestart = f.actor();
    expect(await teeAfterRestart.summarize(QUERY)).toEqual(first);
  });

  it("repairs a stale actor's lower-prefix ledger after another actor advanced it", async () => {
    const f = await fixture();
    const desktop = f.actor();
    const tee = f.actor();
    await f.source("1", T1, ["a"]);
    await desktop.summarize(QUERY);
    const oldDocument = z
      .record(z.string(), z.unknown())
      .parse(await f.document(additionsLedgerScope(SOURCE)));
    await f.source("2", T2, ["a", "b"]);
    expect((await tee.summarize(QUERY)).through).toEqual({ [SOURCE]: "2" });
    await rm(f.blobPath(`${SOURCE}/1`));
    await rm(f.blobPath(`${SOURCE}/2`));
    // Simulate a delayed registration of the older whole-document writer.
    await f.put(additionsLedgerScope(SOURCE), "3", T3, oldDocument);
    const repaired = await desktop.summarize(QUERY);
    expect(repaired).toMatchObject({
      coverage: "complete",
      total: 2,
      through: { [SOURCE]: "2" },
    });
    expect(repaired.days.map((day) => day.added)).toEqual([1, 1, 0, 0]);
    expect(await f.document(additionsLedgerScope(SOURCE))).toMatchObject({
      through: "2",
    });
  });

  it("invalidates cached first-seen dates when commitments change at the same source version", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a", "b"]);
    await f.source("2", T2, ["b", "c"]);
    expect(
      (await f.actor().summarize(QUERY)).days.map((day) => day.added),
    ).toEqual([2, 1, 0, 0]);
    await f.source("1", T1, ["x"]);
    // Replacement of a retained slot need not move the head; restore the current head at v2.
    await f.source("2", T2, ["b", "c"]);
    const repaired = await f.actor().summarize(QUERY);
    expect(repaired).toMatchObject({
      coverage: "complete",
      total: 2,
      through: { [SOURCE]: "2" },
    });
    expect(repaired.days.map((day) => day.added)).toEqual([1, 2, 0, 0]);
  });

  it.each(["missing", "data hash", "metadata hash"])(
    "keeps %s source evidence unresolved",
    async (failure) => {
      const f = await fixture();
      await f.source("1", T1, ["a"]);
      const key = f.blobPath(`${SOURCE}/1`);
      if (failure === "missing") await rm(key);
      else {
        const envelope = createDataFileEnvelope(
          SOURCE,
          failure === "metadata hash" ? T2 : T1,
          { conversations: [{ id: "forged" }] },
        );
        const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
        const encrypted = await encryptWithPassword(
          plaintext,
          password(SOURCE),
        );
        await writeFile(key, encrypted);
        if (failure === "metadata hash") {
          const registry = await f.readRegistry();
          const slot = registry[SOURCE]?.versions[0];
          const head = registry[SOURCE]?.head;
          if (!slot || !head) throw new Error("Fixture missing source");
          slot.dataHash = keccak256(plaintext);
          head.dataHash = slot.dataHash;
          await writeFile(
            join(f.root, "registry.json"),
            JSON.stringify(registry),
          );
        }
      }
      const summary = await f.actor().summarize(QUERY);
      expect(summary).toMatchObject({
        coverage: "partial",
        total: 0,
        through: { [SOURCE]: "0" },
      });
      expect(summary.days.map((day) => day.added)).toEqual([0, 0, 0, 0]);
    },
  );

  it.each([T4, T3, T2])(
    "suppresses reimport baseline identities when the next timestamp is %s",
    async (nextTime) => {
      const f = await fixture();
      await f.source("1", T1, ["old"]);
      await f.actor().summarize(QUERY);
      await f.tombstone("2");
      expect(await f.actor().summarize(QUERY)).toMatchObject({
        coverage: "complete",
        total: 0,
      });
      await f.source("3", T3, ["old", "baseline"]);
      await f.source("4", nextTime, ["old", "baseline", "new"]);
      const summary = await f.actor().summarize(QUERY);
      expect(summary).toMatchObject({
        coverage: "complete",
        total: 3,
        partial: true,
        through: { [SOURCE]: "4" },
      });
      expect(summary.days).toEqual([
        { date: "2026-10-01", added: 0 },
        { date: "2026-10-02", added: nextTime === T2 ? 1 : 0 },
        { date: "2026-10-03", added: nextTime === T3 ? 1 : 0 },
        { date: "2026-10-04", added: nextTime === T4 ? 1 : 0 },
      ]);
    },
  );

  it("refuses budgeted work without cancellable crypto and lets a full actor finish", async () => {
    const f = await fixture();
    const first = await f.source("1", T1, ["a"]);
    await f.source("2", T2, ["a", "b"]);
    const lite = f.actor({
      byteBudget: first.encryptedBytes + first.plaintextBytes + 1,
    });
    const progress = await lite.summarize(QUERY);
    expect(progress).toMatchObject({
      coverage: "unavailable",
      total: 0,
      through: {},
    });
    expect(await f.readRegistry()).not.toHaveProperty(
      additionsLedgerScope(SOURCE),
    );
    expect(progress.days.map((day) => day.added)).toEqual([0, 0, 0, 0]);
    expect(await f.actor().summarize(QUERY)).toMatchObject({
      coverage: "complete",
      total: 2,
      through: { [SOURCE]: "2" },
    });
  });
});

describe("additions under a DRK keyring (blob-marker writer and reader rules)", () => {
  const drk = hexToBytes(`0x${core.inputs.drk}`);
  // The fixture's legacy key is 32 bytes, which createKeyring refuses as a
  // signature; scopeKey only feeds it to HKDF, so a literal keyring is fine.
  const migrated: Keyring = {
    drk,
    drkId: core.drkId.value,
    legacyMasterSig: MASTER_KEY,
  };

  it("reads legacy sources and publishes its ledger framed under the active DRK", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    const summary = await f
      .actor({ keyring: migrated, drkActive: true })
      .summarize(QUERY);
    expect(summary).toMatchObject({ coverage: "complete", total: 1 });
    const ledger = additionsLedgerScope(SOURCE);
    const version = (await f.readRegistry())[ledger]!.head!.expectedVersion;
    const stored = new Uint8Array(
      await readFile(f.blobPath(`${ledger}/${version}`)),
    );
    expect(Buffer.from(stored.subarray(0, 24)).toString("hex")).toBe(
      core.frames.openpgp.bytes,
    );
    const opened = openObject(migrated, ledger, stored);
    expect(opened.kind).toBe("framed");
    await decryptWithPassword(
      opened.inner,
      Buffer.from(opened.key!).toString("hex"),
    );
  });

  /** A source version written by a DRK writer: frame || OpenPGP under the DRK scope key. */
  async function framedSource(
    f: Awaited<ReturnType<typeof fixture>>,
    version: string,
    collectedAt: string,
    ids: string[],
  ) {
    const plaintext = new TextEncoder().encode(
      JSON.stringify(
        createDataFileEnvelope(SOURCE, collectedAt, {
          conversations: ids.map((id) => ({ id })),
        }),
      ),
    );
    const password = Buffer.from(scopeKeyFromDrk(drk, SOURCE)).toString("hex");
    const framed = encodeFrame(
      { payloadKind: "openpgp", drkId: core.drkId.value },
      await encryptWithPassword(plaintext, password),
    );
    await writeFile(f.blobPath(`${SOURCE}/${version}`), framed);
    await f.setSlot(SOURCE, {
      expectedVersion: version,
      dataHash: keccak256(plaintext),
      metadataHash: keccak256(
        stringToHex(
          JSON.stringify({
            scope: SOURCE,
            collectedAt,
            sizeBytes: framed.byteLength,
          }),
        ),
      ),
      status: "confirmed",
      addedAt: "2026-10-09T00:00:00.000Z",
      isTombstone: false,
    });
  }

  it("hands the bounded host decrypt the OpenPGP message without the frame", async () => {
    const f = await fixture();
    await framedSource(f, "1", T1, ["a"]);
    // The fixture's bounded decrypt is plain decryptWithPassword over the
    // bytes it is given: it opens only if the frame was stripped and the
    // password is the DRK scope key.
    const { service, events } = f.boundedActor({
      options: { keyring: migrated },
    });
    expect(await service.summarize(QUERY)).toMatchObject({
      coverage: "complete",
      total: 1,
    });
    expect(events).toContain(`download:${f.blobPath(`${SOURCE}/1`)}`);
  });

  it("leaves a framed source whose DRK the keyring lacks retryable, not undecryptable, and completes once the DRK is held", async () => {
    const f = await fixture();
    await framedSource(f, "1", T1, ["a"]);
    const codes: string[] = [];
    const locked = await f
      .actor({
        keyring: { legacyMasterSig: MASTER_KEY },
        onRecoveryDiagnostic: (event) => codes.push(event.code),
      })
      .summarize(QUERY);
    expect(locked.coverage).toBe("partial");
    expect(codes).not.toContain("decrypt_failed");
    expect(await f.actor({ keyring: migrated }).summarize(QUERY)).toMatchObject(
      { coverage: "complete", total: 1 },
    );
  });

  it("leaves an unframed source retryable for a keyring without a capsule signature", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    const codes: string[] = [];
    const locked = await f
      .actor({
        keyring: createKeyring({ drk }),
        drkActive: true,
        onRecoveryDiagnostic: (event) => codes.push(event.code),
      })
      .summarize(QUERY);
    expect(locked.coverage).toBe("partial");
    expect(codes).not.toContain("decrypt_failed");
  });

  it("reads a live drkActive flag at each publish: the ledger is unframed before the flip and framed after", async () => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    let active = false;
    const service = f.actor({ keyring: migrated, drkActive: () => active });
    const ledger = additionsLedgerScope(SOURCE);
    const storedHead = async () => {
      const version = (await f.readRegistry())[ledger]!.head!.expectedVersion;
      return new Uint8Array(await readFile(f.blobPath(`${ledger}/${version}`)));
    };
    await service.summarize(QUERY);
    expect((await storedHead())[0]! & 0x80).toBe(0x80);
    active = true;
    await f.source("2", T2, ["a", "b"]);
    expect(await service.summarize(QUERY)).toMatchObject({
      coverage: "complete",
      total: 2,
    });
    expect(
      Buffer.from((await storedHead()).subarray(0, 24)).toString("hex"),
    ).toBe(core.frames.openpgp.bytes);
  });

  it("refuses a DRK writer whose keyring holds no DRK at construction", async () => {
    const f = await fixture();
    expect(() =>
      f.actor({ keyring: { legacyMasterSig: MASTER_KEY }, drkActive: true }),
    ).toThrow(DrkWriterConfigError);
  });
});

describe("in-memory receipt diagnostics", () => {
  it("rejects malformed byte receipts without losing an outstanding reservation", async () => {
    const { AdditionsBudget, AdditionsBudgetExceeded } =
      await import("./budget.js");
    const budget = new AdditionsBudget(12);
    const pending = budget.reserve(4);
    for (const invalid of [-1, 0.5]) {
      expect(() => pending.settle(invalid)).toThrow(AdditionsBudgetExceeded);
      expect(budget.remaining).toBe(8);
    }
    pending.settle(3);
    expect(budget.remaining).toBe(9);
  });

  it("rejects duplicate settlement without changing recorded usage", async () => {
    const { AdditionsBudget } = await import("./budget.js");
    const budget = new AdditionsBudget(12);
    const pending = budget.reserve(4);
    pending.settle(2);
    expect(() => pending.settle(2)).toThrow(
      "Additions reservation already settled",
    );
    expect(budget.remaining).toBe(10);
  });
});

it("converges after two independent actors summarize concurrently and a third restarts", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.source("2", T2, ["a", "b"]);
  const desktop = f.actor();
  const tee = f.actor();
  const results = await Promise.all([
    desktop.summarize(QUERY),
    tee.summarize(QUERY),
  ]);
  for (const result of results) {
    expect(result.total).toBe(2);
    expect(result.through).toEqual({ [SOURCE]: "2" });
    expect(result.days.map((day) => day.added)).toEqual([1, 1, 0, 0]);
  }
  const restarted = await f.actor().summarize(QUERY);
  expect(restarted).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(restarted.days.map((day) => day.added)).toEqual([1, 1, 0, 0]);
  expect(await f.document(additionsLedgerScope(SOURCE))).toMatchObject({
    through: "2",
  });
});

it("resumes a publication whose registration failed after its upload to a write-once slot", async () => {
  const f = await fixture({ writeOnce: true });
  await f.source("1", T1, ["a"]);
  const scope = additionsLedgerScope(SOURCE);
  let failed = 0;
  // The ledger upload lands; its registration fails once.
  await f
    .actor({}, undefined, () => {
      if (failed++ === 0) throw new Error("fetch failed");
    })
    .summarize(QUERY);
  expect(failed).toBeGreaterThan(0);
  expect((await f.readRegistry())[scope]).toBeUndefined();

  // New source data changes the document, so the retry cannot re-send the
  // stored bytes; it must resume them instead of conflicting forever.
  await f.source("2", T2, ["a", "b"]);
  const healthy = await f
    .actor({}, undefined, undefined, f.fenced)
    .summarize(QUERY);

  expect(healthy).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(await f.document(scope)).toMatchObject({ through: "2" });
});

it("reports retryable fenced-publication state instead of resuming an orphan on the legacy gateway", async () => {
  const f = await fixture({ writeOnce: true });
  await f.source("1", T1, ["a"]);
  await f
    .actor({}, undefined, () => {
      throw new Error("crash after upload");
    })
    .summarize(QUERY);
  const blocked: string[] = [];
  const result = await f
    .actor({}, undefined, undefined, undefined, (error) => {
      expect(error.retryable).toBe(true);
      blocked.push(error.code);
    })
    .summarize(QUERY);
  expect(blocked).toContain("NEEDS_FENCED_PUBLICATION");
  expect(result.coverage).toBe("behind");
  expect(
    (await f.readRegistry())[additionsLedgerScope(SOURCE)],
  ).toBeUndefined();
});

it("keeps a pending system-scope tombstone when deletion races orphan recovery after download", async () => {
  const f = await fixture({ writeOnce: true });
  await f.source("1", T1, ["a"]);
  await f
    .actor({}, undefined, () => {
      throw new Error("crash after upload");
    })
    .summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  f.onDownload(async (url) => {
    if (url !== f.blobPath(`${scope}/1`)) return;
    f.onDownload(undefined);
    await f.setSlot(
      scope,
      {
        expectedVersion: "1",
        dataHash:
          "0x30c45ee72fe56d1927701316925ab7ceacd3b6f9267061735d59396f075c6222",
        metadataHash:
          "0xc5255a141acd6a2ae55971b62c0a85977c2511989dc114ad2abc2b7644f57d90",
        status: "pending",
        addedAt: T2,
        isTombstone: true,
      },
      T2,
    );
  });
  await f.actor({}, undefined, undefined, f.fenced).summarize(QUERY);
  const state = (await f.readRegistry())[scope]!;
  expect(state.head?.deletedAt).toBe(T2);
  expect(state.versions).toHaveLength(1);
  expect(state.versions[0]?.isTombstone).toBe(true);
});

it("returns behind when source commitments change between inventory validation reads", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  let sourceReads = 0;
  const actor = f.actor({}, async (scope) => {
    if (scope === SOURCE && ++sourceReads === 2)
      await f.source("1", T2, ["b", "c"]);
  });
  const summary = await actor.summarize(QUERY);
  expect(summary).toMatchObject({
    coverage: "behind",
    total: 0,
    through: { [SOURCE]: "0" },
  });
  expect(summary.days.map((day) => day.added)).toEqual([0, 0, 0, 0]);
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "1" },
  });
});

it.each(["pending", "failed"])(
  "keeps %s slots partial and revisits a replaced same-version registration",
  async (status) => {
    const f = await fixture();
    await f.source("1", T1, ["old"]);
    const slot = (await f.readRegistry())[SOURCE]?.versions[0];
    if (!slot) throw new Error("Fixture missing source slot");
    await f.setSlot(SOURCE, { ...slot, status });
    const unresolved = await f.actor().summarize(QUERY);
    expect(unresolved).toMatchObject({
      coverage: "partial",
      total: status === "pending" ? 1 : 0,
      through: { [SOURCE]: status === "pending" ? "1" : "0" },
    });
    await f.source("1", T2, ["replacement", "extra"]);
    const recovered = await f.actor().summarize(QUERY);
    expect(recovered).toMatchObject({
      coverage: "complete",
      total: 2,
      through: { [SOURCE]: "1" },
    });
    expect(recovered.days.map((day) => day.added)).toEqual([0, 2, 0, 0]);
  },
);

it.each(["owner", "network"])(
  "rebuilds rather than trusting a portable ledger from another %s",
  async (field) => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    await f.actor().summarize(QUERY);
    const scope = additionsLedgerScope(SOURCE);
    const doc = z
      .record(z.string(), z.unknown())
      .parse(await f.document(scope));
    const ledger = z.record(z.string(), z.unknown()).parse(doc.ledger);
    await f.put(scope, "2", T2, {
      ...doc,
      [field]:
        field === "owner"
          ? "0x2222222222222222222222222222222222222222"
          : "chain:2:https://elsewhere.example",
      ledger: { ...ledger, latest: { collectedAt: T1, total: 999 } },
    });
    const summary = await f.actor().summarize(QUERY);
    expect(summary).toMatchObject({
      coverage: "complete",
      total: 1,
      through: { [SOURCE]: "1" },
    });
    expect(summary.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
    expect(await f.document(scope)).toMatchObject({
      owner: OWNER,
      network: "chain:1:https://gateway.example",
      ledger: { latest: { total: 1 } },
    });
  },
);

it("backfills more than 200 encrypted retained versions without losing the original baseline", async () => {
  const f = await fixture();
  await f.source("1", T1, ["old"]);
  for (let version = 2; version <= 204; version++)
    await f.source(String(version), T2, ["old"]);
  await f.source("205", T4, ["old", "new"]);
  const summary = await f.actor().summarize(QUERY);
  expect(summary).toMatchObject({
    coverage: "complete",
    total: 2,
    partial: false,
    trackedSince: T1,
    through: { [SOURCE]: "205" },
  });
  expect(summary.days.map((day) => day.added)).toEqual([1, 0, 0, 1]);
  const restarted = await f.actor().summarize(QUERY);
  expect(restarted).toEqual(summary);
}, 30000);

it("retains verified history across confirmed-to-finalized lifecycle promotion after source blob removal", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  const before = await f.actor().summarize(QUERY);
  expect(before).toMatchObject({ coverage: "complete", total: 1 });
  await rm(f.blobPath(`${SOURCE}/1`));
  const slot = (await f.readRegistry())[SOURCE]?.versions[0];
  if (!slot) throw new Error("Fixture missing source");
  await f.setSlot(SOURCE, { ...slot, status: "finalized" });
  const after = await f.actor().summarize(QUERY);
  expect(after).toMatchObject({
    coverage: "complete",
    total: 1,
    through: { [SOURCE]: "1" },
  });
  expect(after.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
});

it("keeps an unsettled deletion tombstone partial on every read", async () => {
  const f = await fixture();
  await f.source("1", T1, ["deleted"]);
  await f.actor().summarize(QUERY);
  await f.tombstone("2");
  const slot = (await f.readRegistry())[SOURCE]?.versions.find(
    (row) => row.expectedVersion === "2",
  );
  if (!slot) throw new Error("Fixture missing tombstone");
  await f.setSlot(SOURCE, { ...slot, status: "pending" }, T2);
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "partial",
    total: 0,
  });
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "partial",
    total: 0,
  });
});

it.each([
  [T2, T2],
  [T3, T2],
])(
  "reports numeric-head totals when version timestamps are %s then %s",
  async (firstTime, headTime) => {
    const f = await fixture();
    await f.source("1", firstTime, ["a", "b", "c"]);
    await f.source("2", headTime, ["a"]);
    const summary = await f.actor().summarize(QUERY);
    expect(summary).toMatchObject({
      coverage: "complete",
      total: 1,
      through: { [SOURCE]: "2" },
      scopes: [{ scope: SOURCE, total: 1 }],
    });
    expect(await f.actor().summarize(QUERY)).toEqual(summary);
  },
);

it("recovers prior durable history after interleaved writers leave current ledger blob and commitments mismatched", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.source("2", T2, ["a", "b"]);
  const before = await f.actor().summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  const doc = z.record(z.string(), z.unknown()).parse(await f.document(scope));
  await rm(f.blobPath(`${SOURCE}/1`));
  await rm(f.blobPath(`${SOURCE}/2`));

  async function candidate(collectedAt: string) {
    const plaintext = new TextEncoder().encode(
      JSON.stringify(createDataFileEnvelope(scope, collectedAt, doc)),
    );
    const encrypted = await encryptWithPassword(plaintext, password(scope));
    return {
      encrypted,
      slot: {
        expectedVersion: "2",
        dataHash: keccak256(plaintext),
        metadataHash: keccak256(
          stringToHex(
            JSON.stringify({
              scope,
              collectedAt,
              sizeBytes: encrypted.byteLength,
            }),
          ),
        ),
        status: "confirmed",
        addedAt: T4,
        isTombstone: false,
      },
    };
  }
  const [candidateA, candidateB] = await Promise.all([
    candidate(T3),
    candidate(T4),
  ]);
  let releaseAUploaded: () => void = () => {};
  let releaseBRegistered: () => void = () => {};
  const aUploaded = new Promise<void>((resolve) => {
    releaseAUploaded = resolve;
  });
  const bRegistered = new Promise<void>((resolve) => {
    releaseBRegistered = resolve;
  });
  // Force A upload, B upload, B registration, A registration at one derived version.
  await Promise.all([
    (async () => {
      await writeFile(f.blobPath(`${scope}/2`), candidateA.encrypted);
      releaseAUploaded();
      await bRegistered;
      await f.setSlot(scope, candidateA.slot);
    })(),
    (async () => {
      await aUploaded;
      await writeFile(f.blobPath(`${scope}/2`), candidateB.encrypted);
      await f.setSlot(scope, candidateB.slot);
      releaseBRegistered();
    })(),
  ]);
  expect((await f.readRegistry())[scope]?.head?.dataHash).toBe(
    candidateA.slot.dataHash,
  );
  expect(new Uint8Array(await readFile(f.blobPath(`${scope}/2`)))).toEqual(
    candidateB.encrypted,
  );
  const restarted = await f.actor().summarize(QUERY);
  expect(restarted).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(restarted.days).toEqual(before.days);
  expect(restarted.buckets).toEqual(before.buckets);
  expect(await f.actor().summarize(QUERY)).toEqual(restarted);
});

it("preserves a durable checkpoint through a one-time inventory failure after originals are pruned", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.source("2", T2, ["a", "b"]);
  const before = await f.actor().summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  const checkpoint = await f.document(scope);
  await rm(f.blobPath(`${SOURCE}/1`));
  await rm(f.blobPath(`${SOURCE}/2`));
  let failed = false;
  const transientFailure = f.actor({}, async (readScope) => {
    if (readScope === scope && !failed) {
      failed = true;
      throw new Error("Temporary Gateway inventory transport failure");
    }
  });
  const unresolved = await transientFailure.summarize(QUERY);
  expect(failed).toBe(true);
  expect(["partial", "unavailable", "behind"]).toContain(unresolved.coverage);
  expect(await f.document(scope)).toEqual(checkpoint);
  const healthy = await f
    .actor({}, undefined, undefined, f.fenced)
    .summarize(QUERY);
  expect(healthy).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(healthy.days).toEqual(before.days);
  expect(healthy.buckets).toEqual(before.buckets);
});

it("persists the on-upload fold from registered in-memory bytes before any source download", async () => {
  const f = await fixture();
  const first = await f.source("1", T1, ["a"]);
  const data = { conversations: [{ id: "a" }] };
  const envelope = createDataFileEnvelope(SOURCE, T1, data);
  await rm(f.blobPath(`${SOURCE}/1`));
  await f
    .actor()
    .recordUpload(
      { scope: SOURCE, collectedAt: T1, data },
      { envelope, encryptedSize: first.encryptedBytes },
    );
  expect(await f.document(additionsLedgerScope(SOURCE))).toMatchObject({
    through: "1",
    currentTotal: 1,
  });
  const restarted = await f.actor().summarize(QUERY);
  expect(restarted).toMatchObject({
    coverage: "complete",
    total: 1,
    through: { [SOURCE]: "1" },
  });
  expect(restarted.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
});

it("keeps Unicode byte-edge names and literal hash-looking sources collision-separated", () => {
  const prefixBytes = new TextEncoder().encode("vana.system.additions.").length;
  const edge = "é".repeat(Math.floor((256 - prefixBytes) / 2));
  expect(
    new TextEncoder().encode(additionsLedgerScope(edge)).length,
  ).toBeLessThanOrEqual(256);
  expect(additionsLedgerScope(edge)).toBe(`vana.system.additions.${edge}`);
  const long = `${edge}é`;
  const hashed = additionsLedgerScope(long);
  expect(hashed).toMatch(/^vana\.system\.additions-hash\.[a-f0-9]{64}$/);
  expect(additionsLedgerScope(`hash.${hashed.split(".").at(-1)}`)).not.toBe(
    hashed,
  );
  expect(additionsLedgerScope(long + " ")).not.toBe(hashed);
});

it.each(["confirmed", "pending"])(
  "keeps the readable checkpoint when a %s tombstone is retained above the authoritative head and sources are pruned",
  async (status) => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    const first = await f.actor().summarize(QUERY);
    expect(first).toMatchObject({ coverage: "complete", total: 1 });
    const ledgerScope = additionsLedgerScope(SOURCE);
    const head = (await f.readRegistry())[ledgerScope]?.versions.at(-1);
    if (!head) throw new Error("Fixture missing checkpoint");
    const before = await f.document(ledgerScope);
    // A rollback leaves the higher tombstone in the inventory but moves the head back.
    await f.setSlot(
      ledgerScope,
      {
        expectedVersion: String(BigInt(head.expectedVersion) + 1n),
        dataHash:
          "0x30c45ee72fe56d1927701316925ab7ceacd3b6f9267061735d59396f075c6222",
        metadataHash:
          "0xc5255a141acd6a2ae55971b62c0a85977c2511989dc114ad2abc2b7644f57d90",
        status,
        addedAt: T2,
        isTombstone: true,
      },
      T2,
    );
    await f.setSlot(ledgerScope, head);
    await rm(f.blobPath(`${SOURCE}/1`));
    const next = await f.actor().summarize(QUERY);
    expect(next).toMatchObject({
      coverage: "complete",
      total: 1,
      through: { [SOURCE]: "1" },
    });
    expect(next.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
    expect(await f.document(ledgerScope)).toEqual(before);
  },
);

it("selects an older compatible checkpoint when the source head rolls back after pruning", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const first = (await f.readRegistry())[SOURCE].versions[0];
  await f.source("2", T2, ["a", "b"]);
  await f.actor().summarize(QUERY);
  await rm(f.blobPath(`${SOURCE}/1`));
  await rm(f.blobPath(`${SOURCE}/2`));
  await f.setSlot(SOURCE, first);
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 1,
    through: { [SOURCE]: "1" },
  });
});

it.each(["failed", "unknown"])(
  "discards a checkpoint contribution when its pending registration becomes %s",
  async (status) => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    await f.actor().summarize(QUERY);
    await f.source("2", T2, ["a", "b"]);
    const slot = (await f.readRegistry())[SOURCE].versions[1];
    await f.setSlot(SOURCE, { ...slot, status: "pending" });
    expect(await f.actor().summarize(QUERY)).toMatchObject({
      total: 2,
      through: { [SOURCE]: "2" },
    });
    await rm(f.blobPath(`${SOURCE}/1`));
    await f.setSlot(SOURCE, { ...slot, status });
    for (let read = 0; read < 2; read++) {
      const summary = await f.actor().summarize(QUERY);
      expect(summary).toMatchObject({
        coverage: "partial",
        total: 1,
        through: { [SOURCE]: "1" },
      });
      expect(summary.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
    }
  },
);

it("bounds retained-checkpoint search without publishing an empty rebuild over deeper history", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  const original = z
    .record(z.string(), z.unknown())
    .parse(await f.document(scope));
  for (let version = 2; version <= 258; version++) {
    await f.put(scope, String(version), T2, {
      ...original,
      owner: "0x2222222222222222222222222222222222222222",
    });
  }
  await rm(f.blobPath(`${SOURCE}/1`));
  const before = await f.readRegistry();
  const files = (await readdir(f.root)).sort();
  let reads = 0;
  f.onDownload(async (url) => {
    if (url.includes(`${encodeURIComponent(scope)}%2F`)) reads++;
  });
  const codes: string[] = [];
  const result = await f
    .actor({
      onRecoveryDiagnostic: (event) => codes.push(event.code),
    })
    .summarize(QUERY);
  expect(result.coverage).toBe("behind");
  expect(reads).toBe(256);
  expect(codes).toContain("checkpoint_search_exhausted");
  expect(await f.readRegistry()).toEqual(before);
  expect((await readdir(f.root)).sort()).toEqual(files);
}, 20_000);

it("does not download a rejected checkpoint twice during one upload recovery", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  const original = z
    .record(z.string(), z.unknown())
    .parse(await f.document(scope));
  await f.put(scope, "2", T2, {
    ...original,
    owner: "0x2222222222222222222222222222222222222222",
  });
  await f.source("2", T2, ["a", "b"]);
  const rejected = f.blobPath(`${scope}/2`);
  let reads = 0;
  f.onDownload(async (url) => {
    if (url === rejected) reads++;
  });
  await f.actor().recordUpload({ scope: SOURCE });
  expect(await f.document(scope)).toMatchObject({
    through: "2",
    currentTotal: 2,
  });
  expect(reads).toBe(1);
});

it("persists a bounded prefix when the next source unit exhausts its allowance and resumes after pruning", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.source("2", T2, ["a", "b"]);
  const first = f.boundedActor({
    beforeDownload: async (key, budget) => {
      if (key === f.blobPath(`${SOURCE}/2`))
        budget.charge(budget.remaining + 1);
    },
  });
  expect(await first.service.summarize(QUERY)).toMatchObject({
    coverage: "behind",
    total: 1,
    through: { [SOURCE]: "1" },
  });
  expect(first.events).toContain(`confirmed:${additionsLedgerScope(SOURCE)}`);
  expect(await f.document(additionsLedgerScope(SOURCE))).toMatchObject({
    through: "1",
    currentTotal: 1,
  });
  await rm(f.blobPath(`${SOURCE}/1`));
  expect(await f.boundedActor().service.summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
});

it("advances bounded recovery without rereading all older checkpoints", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const scope = additionsLedgerScope(SOURCE);
  const document = z
    .record(z.string(), z.unknown())
    .parse(await f.document(scope));
  for (let version = 2; version <= 20; version++)
    await f.put(scope, String(version), T4, document);
  await f.source("2", T2, ["a", "b"]);
  const actor = f.boundedActor({
    beforeDownload: async (key, budget) => {
      if (
        key.startsWith(f.blobPath(`${scope}/`).slice(0, -".encrypted".length))
      )
        budget.charge(150_000);
    },
  });
  expect(await actor.service.summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
});

it("preserves publication capacity on bounded fallback overflow and resumes only from longer evidence", async () => {
  const f = await fixture();
  const scope = additionsLedgerScope(SOURCE);
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const stale = z
    .record(z.string(), z.unknown())
    .parse(await f.document(scope));
  await f.source("2", T2, ["a", "b"]);
  await f.source("3", T3, ["a", "b", "c"]);
  await f.actor().summarize(QUERY);
  await f.source("4", T4, ["a", "b", "c", "d"]);
  await f.put(scope, "3", T4, stale);
  await rm(f.blobPath(`${SOURCE}/1`));
  await rm(f.blobPath(`${SOURCE}/3`));
  const limited = f.boundedActor({
    beforeDownload: async (key, budget) => {
      if (key === f.blobPath(`${scope}/2`)) {
        budget.charge(budget.remaining);
        budget.charge(1);
      }
    },
  });
  expect(await limited.service.summarize(QUERY)).toMatchObject({
    coverage: "behind",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(limited.events).toContain(`confirmed:${scope}`);
  expect(await f.document(scope)).toMatchObject({
    through: "2",
    currentTotal: 2,
  });
  await rm(f.blobPath(`${SOURCE}/2`));
  const downloaded: string[] = [];
  const restarted = f.boundedActor({
    beforeDownload: async (key) => {
      downloaded.push(key);
    },
  });
  expect(await restarted.service.summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 4,
    through: { [SOURCE]: "4" },
  });
  expect(downloaded).not.toContain(f.blobPath(`${SOURCE}/2`));
  expect(
    downloaded.filter((key) => key === f.blobPath(`${SOURCE}/3`)),
  ).toHaveLength(1);
});

it.each(["proof", "content"])(
  "does not confirm bounded publication with mismatched %s",
  async (failure) => {
    const f = await fixture();
    await f.source("1", T1, ["a"]);
    const actor = f.boundedActor({
      proof:
        failure === "proof"
          ? (proof) => ({ ...proof, dataHash: `0x${"ff".repeat(32)}` })
          : undefined,
      beforeDownload: async (key) => {
        if (
          failure === "content" &&
          key === f.blobPath(`${additionsLedgerScope(SOURCE)}/1`)
        )
          await f.put(additionsLedgerScope(SOURCE), "1", T3, { forged: true });
      },
    });
    expect(await actor.service.summarize(QUERY)).toMatchObject({
      coverage: "behind",
      total: 1,
    });
    expect(
      actor.events.filter((event) => event.startsWith("confirmed:")),
    ).toEqual([]);
  },
);

it("settles an aborted bounded source unit before returning and starts no later effects", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  const controller = new AbortController();
  let started!: () => void;
  let release!: () => void;
  const entered = new Promise<void>((resolve) => {
    started = resolve;
  });
  const settling = new Promise<void>((resolve) => {
    release = resolve;
  });
  const actor = f.boundedActor({
    options: { signal: controller.signal },
    beforeDownload: async () => {
      controller.abort(new Error("cancel recovery"));
      started();
      await settling;
      controller.signal.throwIfAborted();
    },
  });
  let returned = false;
  const summary = actor.service.summarize(QUERY).then((result) => {
    returned = true;
    return result;
  });
  await entered;
  try {
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(returned).toBe(false);
  } finally {
    release();
  }
  expect(await summary).toMatchObject({
    coverage: "behind",
    total: 0,
  });
  const completedEvents = [...actor.events];
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(actor.events).toEqual(completedEvents);
  expect(
    actor.events.filter((event) => /^(publish|confirmed):/.test(event)),
  ).toEqual([]);
  expect(await f.readRegistry()).not.toHaveProperty(
    additionsLedgerScope(SOURCE),
  );
});

it("converges after two independent actors summarize concurrently and a third restarts", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.source("2", T2, ["a", "b"]);
  const desktop = f.actor();
  const tee = f.actor();
  const results = await Promise.all([
    desktop.summarize(QUERY),
    tee.summarize(QUERY),
  ]);
  for (const result of results) {
    expect(result.total).toBe(2);
    expect(result.through).toEqual({ [SOURCE]: "2" });
    expect(result.days.map((day) => day.added)).toEqual([1, 1, 0, 0]);
  }
  const restarted = await f.actor().summarize(QUERY);
  expect(restarted).toMatchObject({
    coverage: "complete",
    total: 2,
    through: { [SOURCE]: "2" },
  });
  expect(restarted.days.map((day) => day.added)).toEqual([1, 1, 0, 0]);
  expect(await f.document(additionsLedgerScope(SOURCE))).toMatchObject({
    through: "2",
  });
});

it("replaces a failed portable-summary registration instead of treating its bytes as published", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  await f.actor().summarize(QUERY);
  const slot = (await f.readRegistry())[ADDITIONS_SUMMARY_SCOPE].versions[0];
  await f.setSlot(ADDITIONS_SUMMARY_SCOPE, { ...slot, status: "failed" });
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 1,
  });
  expect((await f.readRegistry())[ADDITIONS_SUMMARY_SCOPE].head).toMatchObject({
    expectedVersion: "2",
    status: "confirmed",
  });
});

it("refuses unsupported durable-only cleanup and honors cancellation before ordinary deletion", async () => {
  const f = await fixture();
  const deleted: string[] = [];
  const service = f.actor({
    deleteSystemScope: async (scope) => {
      deleted.push(scope);
    },
  });
  await expect(
    service.deleteScope(SOURCE, {
      durableOnly: true,
      signal: AbortSignal.abort(new Error("cancel cleanup")),
    }),
  ).rejects.toThrow("cancel cleanup");
  await expect(
    service.deleteScope(SOURCE, { durableOnly: true }),
  ).rejects.toThrow("Bounded additions deletion is unavailable");
  expect(deleted).toEqual([]);
  await service.deleteScope(SOURCE);
  expect(deleted).toEqual([
    additionsLedgerScope(SOURCE),
    ADDITIONS_SUMMARY_SCOPE,
  ]);
});

it.each(["live", "deleted"] as const)(
  "recovers live and retained deleted scopes and rejects a %s replacement",
  async (replacement) => {
    const f = await fixture();
    const scopes = Array.from(
      { length: 30 },
      (_, index) => `notes.${String(index).padStart(2, "0")}`,
    );
    for (const scope of scopes)
      await f.put(scope, "1", T1, { records: [{ id: scope }] });
    const deleted = Array.from({ length: 44 }, (_, i) => `removed.${i}`);
    for (const scope of deleted) await f.tombstone("1", scope);
    expect(await f.actor().summarize(QUERY)).toMatchObject({
      coverage: "complete",
      total: 30,
    });
    // A genuinely cold reader has no original bodies, local sidecars or cached ledgers.
    for (const scope of scopes) await rm(f.blobPath(`${scope}/1`));
    let elapsed = 0;
    vi.spyOn(performance, "now").mockImplementation(() => elapsed);
    async function network(milliseconds: number) {
      const end = elapsed + milliseconds;
      await new Promise<void>((resolve) => setImmediate(resolve));
      elapsed = Math.max(elapsed, end);
    }
    let registry = await f.readRegistry();
    const inventory: VersionInventoryClient = {
      async list(scope) {
        const snapshot = structuredClone(
          registry[scope] ?? { head: null, versions: [] },
        );
        await network(4000);
        return snapshot;
      },
      async listScopes() {
        return Object.keys(registry).filter(
          (scope) => !scope.startsWith("vana.system."),
        );
      },
      async page() {
        throw new Error("Completed inventory port only");
      },
      async head() {
        throw new Error("Completed inventory port only");
      },
    };
    let replaceDuringRead = false;
    let replaced = false;
    const actor = f.boundedActor({
      beforeDownload: async (key) => {
        await network(900);

        if (
          replaceDuringRead &&
          !replaced &&
          key === f.blobPath(`${additionsLedgerScope(scopes.at(-1)!)}/1`)
        ) {
          replaced = true;
          await f.put(
            replacement === "live" ? scopes[0]! : deleted[0]!,
            replacement === "live" ? "1" : "2",
            T2,
            { records: [{ id: "replacement" }] },
          );
          registry = await f.readRegistry();
        }
      },
      options: {
        byteBudget: 256 * 1024 * 1024,
        timeBudgetMs: 120_000,
        inventory,
      },
    });
    const result = await actor.service.summarize(QUERY);
    expect(result).toMatchObject({ coverage: "complete", total: 30 });
    expect(result.days.map((day) => day.added)).toEqual([30, 0, 0, 0]);
    expect(result.through).toEqual(
      Object.fromEntries([...scopes, ...deleted].map((scope) => [scope, "1"])),
    );
    expect(elapsed).toBeLessThan(120_000);
    const portable = await f.document(ADDITIONS_SUMMARY_SCOPE);
    // A different device replaces an early source after its checkpoint was read.
    // Batched final observations must still reject the obsolete evidence.
    replaceDuringRead = true;
    elapsed = 0;
    expect(await actor.service.summarize(QUERY)).toMatchObject({
      coverage: "behind",
    });
    expect(replaced).toBe(true);
    expect(await f.document(ADDITIONS_SUMMARY_SCOPE)).toEqual(portable);
  },
  15_000,
);

it("returns freshly verified history without crossing a deleted portable-summary publication", async () => {
  const f = await fixture();
  await f.source("1", T1, ["a"]);
  expect(await f.actor().summarize(QUERY)).toMatchObject({
    coverage: "complete",
    total: 1,
  });
  await f.tombstone("2", ADDITIONS_SUMMARY_SCOPE);
  const before = (await f.readRegistry())[ADDITIONS_SUMMARY_SCOPE];
  await rm(f.blobPath(`${SOURCE}/1`));
  const cold = await f.actor().summarize(QUERY);
  expect(cold).toMatchObject({
    coverage: "complete",
    total: 1,
    through: { [SOURCE]: "1" },
  });
  expect(cold.days.map((day) => day.added)).toEqual([1, 0, 0, 0]);
  expect((await f.readRegistry())[ADDITIONS_SUMMARY_SCOPE]).toEqual(before);
});

describe("in-process scope scheduling", () => {
  it("lets queued work continue in order after the first task rejects", async () => {
    const { withScopeLock } = await import("./scope-lock.js");
    const order: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const failure = new Error("synthetic first task failed");
    const first = withScopeLock("fixture.lock-order", async () => {
      order.push("first");
      await gate;
      throw failure;
    }).catch((error: unknown) => error);
    const second = withScopeLock("fixture.lock-order", async () => {
      order.push("second");
      return "next";
    });
    try {
      await Promise.resolve();
      expect(order).toEqual(["first"]);
    } finally {
      release();
    }
    await expect(first).resolves.toBe(failure);
    await expect(second).resolves.toBe("next");
    expect(order).toEqual(["first", "second"]);
  });

  it("does not delay an independent scope behind a waiting task", async () => {
    const { withScopeLock } = await import("./scope-lock.js");
    const order: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const first = withScopeLock("fixture.lock-a", async () => {
      await gate;
      order.push("first finished");
    });
    const other = withScopeLock("fixture.lock-b", async () => {
      order.push("other started");
    });
    try {
      await Promise.resolve();
      expect(order).toEqual(["other started"]);
    } finally {
      release();
    }
    await Promise.all([first, other]);
    expect(order).toEqual(["other started", "first finished"]);
  });
});
