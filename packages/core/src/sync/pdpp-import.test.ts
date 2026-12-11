/**
 * Importer tests.
 *
 * These drive the importer through its real public surface against the real
 * in-memory record store — no re-implementation of the validation logic in
 * the test, because a test that recomputes what it is checking only proves
 * the two copies agree. The declaration document here is a real spec-core §5
 * document and its digest is computed with `node:crypto` at setup time, so
 * the digest gate is exercised against a genuinely-derived value rather than
 * a hardcoded string the importer is told to expect.
 */

import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  createMemoryRecordStore,
  type PdppRecordStore,
} from "../storage/pdpp-records/index.js";
import {
  createPdppImporter,
  isPermanentRejection,
  normalizeDigest,
  type ImportableEnvelope,
  type PdppImporter,
  type PdppImportRejectionCode,
  type RetainedDeclaration,
} from "./pdpp-import.js";
import type { Logger } from "../logger/index.js";
import { PdppError } from "../errors/pdpp-catalog.js";
import type { AccountStorageModeValue } from "../api/account-storage-mode.js";
import { createLegacyWriteSeal } from "../storage/legacy-write-seal.js";
import { authorityHearing } from "../test-utils/account-mode.js";
import { fixedLegacyWriteSeal } from "../test-utils/legacy-write-seal.js";

const SCOPE = "instagram.profile";
const COLLECTED_AT = "2026-09-17T10:00:00.000Z";
const SOURCE_ID = "https://registry.pdpp.dev/connectors/instagram";

/** A real declaration document, as a deployment would retain it on disk. */
const DECLARATION_DOCUMENT = JSON.stringify(
  {
    source_id: SOURCE_ID,
    source_kind: "connector",
    version: "0.1.0-local",
    streams: [
      {
        name: "profile",
        fields: ["id", "username", "full_name"],
        required_fields: ["id", "username"],
        primary_key: ["id"],
      },
    ],
  },
  null,
  2,
);

const DOCUMENT_DIGEST = createHash("sha256")
  .update(DECLARATION_DOCUMENT, "utf8")
  .digest("hex");

const RETAINED: RetainedDeclaration = {
  sourceId: SOURCE_ID,
  version: "0.1.0-local",
  documentDigest: DOCUMENT_DIGEST,
  streams: [
    { name: "profile", primaryKey: ["id"], semantics: "mutable_state" },
  ],
};

const INSTANCE = "instagram:0xowner";

function silentLogger(): Logger {
  const noop = () => undefined;
  return {
    info: noop,
    warn: noop,
    error: noop,
    debug: noop,
    trace: noop,
    fatal: noop,
  } as unknown as Logger;
}

function setup(overrides: Partial<RetainedDeclaration> = {}): {
  importer: PdppImporter;
  store: PdppRecordStore;
} {
  const store = createMemoryRecordStore();
  const importer = createPdppImporter({
    legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
    store,
    declarations: [{ ...RETAINED, ...overrides }],
    instanceFor: (sourceId) => (sourceId === SOURCE_ID ? INSTANCE : undefined),
    logger: silentLogger(),
  });
  return { importer, store };
}

/** An envelope shaped exactly as the producer writes it, `$pdpp` inside `data`. */
function envelope(
  options: {
    id?: string;
    username?: string;
    fullName?: string;
    collectedAt?: string;
    scope?: string;
    digest?: string;
    streamName?: string;
    primaryKey?: string[];
    semantics?: string;
    metaVersion?: number;
    declarationVersion?: string;
    recordKey?: Record<string, unknown>;
    op?: string;
    sourceId?: string;
    pdpp?: unknown;
  } = {},
): ImportableEnvelope {
  const data: Record<string, unknown> = {
    id: options.id ?? "235680975",
    username: options.username ?? "callumflack",
    full_name: options.fullName ?? "Callum Flack",
  };
  if (options.pdpp !== undefined) {
    if (options.pdpp !== null) data.$pdpp = options.pdpp;
  } else {
    data.$pdpp = {
      version: options.metaVersion ?? 1,
      sourceId: options.sourceId ?? SOURCE_ID,
      declaration: {
        source: "instagram",
        version: options.declarationVersion ?? "0.1.0-local",
        upstreamCommit: null,
        digest: options.digest ?? `sha256:${DOCUMENT_DIGEST}`,
      },
      stream: {
        name: options.streamName ?? "profile",
        scope: options.scope ?? "instagram.profile",
        semantics: options.semantics ?? "mutable_state",
        primaryKey: options.primaryKey ?? ["id"],
      },
      record: {
        key: options.recordKey ?? { id: options.id ?? "235680975" },
        op: options.op ?? "upsert",
      },
      run: { id: "dp_run_1", source: "instagram" },
    };
  }
  return {
    scope: options.scope ?? "instagram.profile",
    collectedAt: options.collectedAt ?? "2026-09-17T10:00:00.000Z",
    data,
  };
}

describe("normalizeDigest", () => {
  it("accepts a bare hex digest and a sha256-prefixed one identically", () => {
    const hex = "a".repeat(64);
    expect(normalizeDigest(hex)).toBe(hex);
    expect(normalizeDigest(`sha256:${hex}`)).toBe(hex);
    // The producer writes lowercase, but a digest is not case-bearing.
    expect(normalizeDigest(`SHA256:${"A".repeat(64)}`)).toBe(hex);
  });

  it("refuses a non-sha256 algorithm rather than stripping the prefix", () => {
    // The failure mode lenient parsing invites: treating some other
    // algorithm's output as if it were the SHA-256 we computed.
    expect(normalizeDigest(`sha512:${"a".repeat(64)}`)).toBeNull();
    expect(normalizeDigest(`md5:${"a".repeat(32)}`)).toBeNull();
  });

  it("refuses malformed hex", () => {
    expect(normalizeDigest("not-a-digest")).toBeNull();
    expect(normalizeDigest(`sha256:${"a".repeat(63)}`)).toBeNull();
    expect(normalizeDigest(`sha256:${"z".repeat(64)}`)).toBeNull();
  });
});

describe("retry classification", () => {
  it("treats envelope-describing rejections as permanent", () => {
    // These describe the producer's bytes. Re-reading the same envelope on a
    // later cycle cannot change the verdict.
    for (const code of [
      "malformed_metadata",
      "unsupported_metadata_version",
      "digest_mismatch",
      "declaration_version_mismatch",
      "scope_mismatch",
      "unknown_stream",
      "primary_key_mismatch",
      "semantics_mismatch",
      "record_key_mismatch",
      "method_authority",
    ] as const) {
      expect(isPermanentRejection({ code, message: "" })).toBe(true);
    }
  });

  it("treats deployment-state rejections as transient", () => {
    // These describe THIS deployment, not the envelope: a declaration not
    // retained yet, an instance inventory not populated yet, a store that is
    // briefly unhealthy. All three start working later, so calling them
    // permanent is how an envelope gets stranded.
    for (const code of [
      "unknown_source",
      "no_instance",
      "store_rejected",
    ] as const) {
      expect(isPermanentRejection({ code, message: "" })).toBe(false);
    }
  });

  it("treats an unrecognized code as transient", () => {
    // Fail-closed: a new failure mode should be retried visibly rather than
    // silently abandoned because nobody updated a list.
    expect(
      isPermanentRejection({
        code: "something_new" as PdppImportRejectionCode,
        message: "",
      }),
    ).toBe(false);
  });

  it("settles a version once its outcome cannot improve", async () => {
    const { importer } = setup();
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(true);

    expect((await importer.importEnvelope(envelope())).status).toBe("imported");
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
  });

  it("settles a permanently-rejected version", async () => {
    const { importer } = setup();
    await importer.importEnvelope(
      envelope({ digest: `sha256:${"b".repeat(64)}` }),
    );
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
  });

  it("settles a non-PDPP version so it is never re-read", async () => {
    const { importer } = setup();
    const outcome = await importer.importEnvelope({
      scope: SCOPE,
      collectedAt: COLLECTED_AT,
      data: { id: "1" },
    });
    expect(outcome.status).toBe("skipped");
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
  });

  it("leaves a transiently-rejected version open for retry", async () => {
    const store = createMemoryRecordStore();
    // No instance derivable yet — the deployment is still coming up.
    const importer = createPdppImporter({
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      store,
      declarations: [RETAINED],
      instanceFor: () => undefined,
      logger: silentLogger(),
    });

    expect((await importer.importEnvelope(envelope())).status).toBe("rejected");
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(true);
  });

  it("settles a store method-authority refusal and leaves other store refusals open", async () => {
    const refusingWith = async (reason: string) => {
      const store = createMemoryRecordStore();
      const importer = createPdppImporter({
        legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
        store: {
          ...store,
          ingestBatch: (envelopes) => ({
            accepted: 0,
            unchanged: 0,
            rejected: [{ index: 0, reason }],
            results: envelopes.map((_, index) => ({
              index,
              outcome: "rejected" as const,
              reason,
            })),
          }),
        },
        declarations: [RETAINED],
        instanceFor: () => INSTANCE,
        logger: silentLogger(),
      });
      return { importer, outcome: await importer.importEnvelope(envelope()) };
    };

    for (const reason of [
      "method_required",
      "binding_required",
      "blob_unclaimed",
    ]) {
      const { importer, outcome } = await refusingWith(reason);
      expect(outcome).toEqual({
        status: "rejected",
        rejection: { code: "method_authority", message: reason },
      });
      expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
    }
    const { importer, outcome } = await refusingWith("database is locked");
    expect(outcome).toMatchObject({ rejection: { code: "store_rejected" } });
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(true);
  });

  it("tracks versions independently", async () => {
    const { importer } = setup();
    await importer.importEnvelope(envelope());
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
    // A different version of the same scope has its own verdict.
    expect(importer.needsRetry(SCOPE, "2026-09-18T10:00:00.000Z")).toBe(true);
  });
});

describe("createPdppImporter", () => {
  it("imports a verified envelope and strips $pdpp from the stored record", async () => {
    const { importer, store } = setup();

    const outcome = await importer.importEnvelope(envelope());

    expect(outcome).toMatchObject({
      status: "imported",
      instance: INSTANCE,
      stream: "profile",
      recordKey: "235680975",
    });

    const stored = store.getRecord(INSTANCE, "profile", "235680975");
    expect(stored).toBeDefined();
    // The metadata must not survive into the served payload: it is not part
    // of the declared schema, so a field projection would not cover it.
    expect(stored?.data).toEqual({
      id: "235680975",
      username: "callumflack",
      full_name: "Callum Flack",
    });
    expect(stored?.data).not.toHaveProperty("$pdpp");
    expect(stored?.emittedAt).toBe("2026-09-17T10:00:00.000Z");
    expect(stored?.version).toBe(1);
  });

  it("normalizes a legacy numeric key and keeps updates and key-only deletes on the same row", async () => {
    const { importer, store } = setup();
    const original = envelope({ recordKey: { id: 37 } });
    const originalData = original.data as Record<string, unknown>;
    const numeric = { ...original, data: { ...originalData, id: 37 } };
    expect(await importer.importEnvelope(numeric)).toMatchObject({
      status: "imported",
      recordKey: "37",
    });
    expect(store.getRecord(INSTANCE, "profile", "37")?.data).toMatchObject({
      id: "37",
    });
    expect((await importer.importEnvelope(numeric)).status).toBe("unchanged");

    const updated = {
      ...numeric,
      collectedAt: "2026-09-18T10:00:00.000Z",
      data: { ...numeric.data, username: "updated_profile" },
    };
    expect((await importer.importEnvelope(updated)).status).toBe("imported");
    expect(store.getRecord(INSTANCE, "profile", "37")?.data).toMatchObject({
      id: "37",
      username: "updated_profile",
    });

    const deletion = envelope({
      op: "delete",
      recordKey: { id: 37 },
      collectedAt: "2026-09-19T10:00:00.000Z",
    });
    const deletionData = deletion.data as Record<string, unknown>;
    expect(
      await importer.importEnvelope({
        ...deletion,
        data: { $pdpp: deletionData.$pdpp },
      }),
    ).toMatchObject({ status: "imported", recordKey: "37" });
    expect(store.getRecord(INSTANCE, "profile", "37")).toBeUndefined();
  });

  it("does not reinterpret an incomplete record as a key-only legacy tombstone", async () => {
    const { importer } = setup();
    const deletion = envelope({ op: "delete", recordKey: { id: "37" } });
    const data = deletion.data as Record<string, unknown>;
    expect(
      await importer.importEnvelope({
        ...deletion,
        data: { username: "incomplete", $pdpp: data.$pdpp },
      }),
    ).toMatchObject({ status: "rejected" });
  });

  it("leaves standard store admission strict for both legacy shapes", () => {
    const { store } = setup();
    const result = store.ingestBatch(
      [
        {
          instance: INSTANCE,
          stream: "profile",
          key: "37",
          data: { id: 37 },
          emitted_at: COLLECTED_AT,
        },
        {
          instance: INSTANCE,
          stream: "profile",
          key: "37",
          data: null,
          emitted_at: COLLECTED_AT,
          op: "delete",
        },
      ],
      () => "mutable_state",
      () => ["id"],
    );
    expect(result.accepted).toBe(0);
    expect(result.rejected).toHaveLength(2);
  });

  it("updates an already stored numeric identity without forking its key", async () => {
    const origin = createMemoryRecordStore();
    origin.ingestBatch(
      [
        {
          instance: INSTANCE,
          stream: "profile",
          key: "37",
          data: {
            id: "37",
            username: "callumflack",
            full_name: "Callum Flack",
          },
          emitted_at: COLLECTED_AT,
        },
      ],
      () => "mutable_state",
      () => ["id"],
    );
    const snapshot = origin.snapshot();
    const store = createMemoryRecordStore({
      ...snapshot,
      history: snapshot.history.map((entry) =>
        entry.row.deleted
          ? entry
          : {
              ...entry,
              row: {
                ...entry.row,
                data: {
                  id: 37,
                  username: "callumflack",
                  full_name: "Callum Flack",
                },
              },
            },
      ),
    });
    const importer = createPdppImporter({
      legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
      store,
      declarations: [RETAINED],
      instanceFor: (sourceId) =>
        sourceId === SOURCE_ID ? INSTANCE : undefined,
      logger: silentLogger(),
    });
    expect(store.getRecord(INSTANCE, "profile", "37")?.data).toMatchObject({
      id: 37,
    });

    const fixture = envelope({
      recordKey: { id: 37 },
      collectedAt: COLLECTED_AT,
    });
    const data = { ...(fixture.data as Record<string, unknown>), id: 37 };
    expect((await importer.importEnvelope({ ...fixture, data })).status).toBe(
      "unchanged",
    );
    expect(store.getRecord(INSTANCE, "profile", "37")?.version).toBe(1);

    expect(
      await importer.importEnvelope({
        ...fixture,
        collectedAt: "2026-09-18T10:00:00.000Z",
        data: { ...data, username: "updated" },
      }),
    ).toMatchObject({ status: "imported", recordKey: "37" });
    expect(store.getRecord(INSTANCE, "profile", "37")).toMatchObject({
      data: { id: "37", username: "updated" },
      version: 2,
    });
  });

  it("accepts a bare-hex digest as readily as the prefixed form", async () => {
    const { importer } = setup();
    const outcome = await importer.importEnvelope(
      envelope({ digest: DOCUMENT_DIGEST }),
    );
    expect(outcome.status).toBe("imported");
  });

  it("leaves a non-PDPP envelope alone", async () => {
    const { importer, store } = setup();
    const outcome = await importer.importEnvelope({
      scope: "instagram.profile",
      collectedAt: "2026-09-17T10:00:00.000Z",
      data: { id: "235680975", username: "callumflack" },
    });
    expect(outcome).toEqual({ status: "skipped" });
    expect(store.listStreams([INSTANCE])).toEqual([]);
  });

  describe("idempotency and change semantics", () => {
    it("reports an unchanged re-import without allocating a new version", async () => {
      const { importer, store } = setup();
      expect((await importer.importEnvelope(envelope())).status).toBe(
        "imported",
      );

      // The sync worker re-downloads the same data point on any full
      // reconcile. A second ingest here would bump the version and publish a
      // changes_since entry for a record that did not change.
      const second = await importer.importEnvelope(envelope());

      expect(second.status).toBe("unchanged");
      expect(store.getRecord(INSTANCE, "profile", "235680975")?.version).toBe(
        1,
      );
    });

    it("ingests one envelope once when two imports overlap on a deferred seal", async () => {
      // The seal's shared lock does not serialize writers, so two imports can
      // both read the row as absent before either write runs.
      const real = fixedLegacyWriteSeal("unswitched");
      const queued: Array<() => void> = [];
      const seal = {
        ...real,
        commit: <T>(write: Parameters<typeof real.commit<T>>[0]) =>
          new Promise<Awaited<ReturnType<typeof real.commit<T>>>>(
            (resolve, reject) => {
              queued.push(() => {
                real.commit(write).then(resolve, reject);
              });
            },
          ),
      } as typeof real;
      const store = createMemoryRecordStore();
      const ingest = vi.spyOn(store, "ingestBatch");
      const importer = createPdppImporter({
        store,
        declarations: [RETAINED],
        instanceFor: (sourceId) =>
          sourceId === SOURCE_ID ? INSTANCE : undefined,
        legacyWriteSeal: seal,
        logger: silentLogger(),
      });

      const a = importer.importEnvelope(envelope());
      const b = importer.importEnvelope(envelope());
      await vi.waitFor(() => expect(queued).toHaveLength(2));
      queued[0]();
      await a;
      queued[1]();
      await b;

      expect(ingest).toHaveBeenCalledTimes(1);
      expect(store.getRecord(INSTANCE, "profile", "235680975")?.version).toBe(
        1,
      );
    });

    it("treats a key-order-only difference as unchanged", async () => {
      const { importer, store } = setup();
      await importer.importEnvelope(envelope());

      const reordered = envelope();
      const data = reordered.data as Record<string, unknown>;
      const meta = data.$pdpp;
      // Re-serialize the payload with its keys in a different order.
      reordered.data = {
        $pdpp: meta,
        full_name: data.full_name,
        username: data.username,
        id: data.id,
      };

      expect((await importer.importEnvelope(reordered)).status).toBe(
        "unchanged",
      );
      expect(store.getRecord(INSTANCE, "profile", "235680975")?.version).toBe(
        1,
      );
    });

    it("imports a new version when the payload actually changes", async () => {
      const { importer, store } = setup();
      await importer.importEnvelope(envelope());

      const outcome = await importer.importEnvelope(
        envelope({
          username: "callum",
          collectedAt: "2026-09-18T10:00:00.000Z",
        }),
      );

      expect(outcome.status).toBe("imported");
      const stored = store.getRecord(INSTANCE, "profile", "235680975");
      expect(stored?.version).toBe(2);
      expect(stored?.data.username).toBe("callum");
    });

    it("surfaces only real changes through changes_since", async () => {
      const { importer, store } = setup();
      const start = store.changesSince("profile", {
        instanceIds: [INSTANCE],
        limit: 50,
      });
      const anchor = start.nextChangesSince;
      expect(anchor).toBeDefined();

      await importer.importEnvelope(envelope());
      // Three re-syncs of an unchanged record.
      await importer.importEnvelope(envelope());
      await importer.importEnvelope(envelope());
      await importer.importEnvelope(envelope());

      const page = store.changesSince("profile", {
        instanceIds: [INSTANCE],
        changesSince: anchor,
        limit: 50,
      });

      // One real change, not four. This is the honest-changes_since property.
      expect(page.data).toHaveLength(1);
      expect(page.data[0].recordKey).toBe("235680975");
    });

    it("ignores a delete for a record it never held", async () => {
      const { importer, store } = setup();
      const outcome = await importer.importEnvelope(envelope({ op: "delete" }));
      // Writing a tombstone here would announce the removal of something
      // this store never served.
      expect(outcome.status).toBe("unchanged");
      expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
    });

    it("treats a replicating store's append_only delete refusal as a rejection and keeps importing", async () => {
      // A replicating store refuses an append-only delete with
      // `append_only_delete_unsupported` (replication cannot carry it). The
      // importer reports that envelope as rejected; it does not throw, and
      // the next envelope imports.
      const store = createMemoryRecordStore();
      const importer = createPdppImporter({
        legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
        store: {
          ...store,
          ingestBatch: (envelopes, semantics, primaryKey, ...rest) => {
            if (
              envelopes.some(
                (e) =>
                  e.op === "delete" &&
                  semantics(e.stream, e.instance) === "append_only",
              )
            )
              throw new PdppError(
                "append_only_delete_unsupported",
                "replication cannot carry an append-only delete",
              );
            return store.ingestBatch(envelopes, semantics, primaryKey, ...rest);
          },
        },
        declarations: [
          {
            ...RETAINED,
            streams: RETAINED.streams.map((stream) => ({
              ...stream,
              semantics: "append_only" as const,
            })),
          },
        ],
        instanceFor: () => INSTANCE,
        logger: silentLogger(),
      });
      expect(
        (await importer.importEnvelope(envelope({ semantics: "append_only" })))
          .status,
      ).toBe("imported");
      const refused = await importer.importEnvelope(
        envelope({
          op: "delete",
          semantics: "append_only",
          collectedAt: "2026-09-18T10:00:00.000Z",
        }),
      );
      expect(refused).toMatchObject({
        status: "rejected",
        rejection: { code: "store_rejected" },
      });
      expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeDefined();
      const next = await importer.importEnvelope(
        envelope({
          id: "999",
          recordKey: { id: "999" },
          semantics: "append_only",
          collectedAt: "2026-09-19T10:00:00.000Z",
        }),
      );
      expect(next.status).toBe("imported");
      expect(store.getRecord(INSTANCE, "profile", "999")).toBeDefined();
    });

    it("applies a delete for a record it holds", async () => {
      const { importer, store } = setup();
      await importer.importEnvelope(envelope());

      const outcome = await importer.importEnvelope(envelope({ op: "delete" }));

      expect(outcome.status).toBe("imported");
      expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
    });
  });

  describe("fail-closed verification", () => {
    it("rejects a digest that does not match the retained document", async () => {
      const { importer, store } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ digest: `sha256:${"b".repeat(64)}` }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "digest_mismatch" },
      });
      expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
    });

    it("rejects a non-sha256 digest algorithm", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ digest: `sha512:${DOCUMENT_DIGEST}` }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "digest_mismatch" },
      });
    });

    it("rejects a digest taken over a re-serialization of the document", async () => {
      // Guards the exact interop break found against the producer: digesting
      // a canonicalized (key-sorted, minified) form instead of the retained
      // bytes. It is the same document semantically, and it must still fail
      // — the check exists to prove the producer read THESE BYTES.
      const canonicalized = JSON.stringify(JSON.parse(DECLARATION_DOCUMENT));
      const canonicalDigest = createHash("sha256")
        .update(canonicalized, "utf8")
        .digest("hex");
      expect(canonicalDigest).not.toBe(DOCUMENT_DIGEST);

      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ digest: `sha256:${canonicalDigest}` }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "digest_mismatch" },
      });
    });

    it("rejects an unsupported $pdpp version", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ metaVersion: 2 }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "unsupported_metadata_version" },
      });
    });

    it("rejects a source with no retained declaration", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ sourceId: "https://registry.pdpp.dev/connectors/spotify" }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "unknown_source" },
      });
    });

    it("rejects a declaration version that disagrees with the retained one", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ declarationVersion: "9.9.9" }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "declaration_version_mismatch" },
      });
    });

    it("rejects metadata whose scope disagrees with the envelope's", async () => {
      // Metadata for one scope riding on a blob decrypted under another
      // scope's key.
      const { importer } = setup();
      const e = envelope();
      (e.data as Record<string, unknown>).$pdpp = {
        ...((e.data as Record<string, unknown>).$pdpp as object),
        stream: {
          name: "profile",
          scope: "youtube.profile",
          semantics: "mutable_state",
          primaryKey: ["id"],
        },
      };
      const outcome = await importer.importEnvelope(e);
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "scope_mismatch" },
      });
    });

    it("rejects a stream the retained declaration does not declare", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ streamName: "followers" }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "unknown_stream" },
      });
    });

    it("rejects a primary key that disagrees with the declaration", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ primaryKey: ["username"] }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "primary_key_mismatch" },
      });
    });

    it("rejects semantics that disagree with what this deployment derived", async () => {
      const { importer } = setup();
      const outcome = await importer.importEnvelope(
        envelope({ semantics: "append_only" }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "semantics_mismatch" },
      });
    });

    it("rejects a record key that does not describe the payload", async () => {
      const { importer, store } = setup();
      // The producer claims one identity; the payload carries another. Stored
      // under the claimed key, a grant naming it would authorize a row that
      // is not the row it names.
      const outcome = await importer.importEnvelope(
        envelope({ recordKey: { id: "999999999" } }),
      );
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "record_key_mismatch" },
      });
      expect(store.getRecord(INSTANCE, "profile", "999999999")).toBeUndefined();
      expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
    });

    it("rejects when no instance handle can be derived", async () => {
      const store = createMemoryRecordStore();
      const importer = createPdppImporter({
        legacyWriteSeal: fixedLegacyWriteSeal("unswitched"),
        store,
        declarations: [RETAINED],
        instanceFor: () => undefined,
        logger: silentLogger(),
      });
      const outcome = await importer.importEnvelope(envelope());
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "no_instance" },
      });
    });
  });

  describe("malformed metadata", () => {
    it.each([
      ["$pdpp is not an object", "nonsense"],
      ["$pdpp is empty", {}],
      ["version is not a number", { version: "1", sourceId: SOURCE_ID }],
      [
        "declaration is missing",
        { version: 1, sourceId: SOURCE_ID, stream: {}, record: {} },
      ],
      [
        "stream is missing",
        {
          version: 1,
          sourceId: SOURCE_ID,
          declaration: { version: "0.1.0-local", digest: DOCUMENT_DIGEST },
        },
      ],
      [
        "primaryKey is empty",
        {
          version: 1,
          sourceId: SOURCE_ID,
          declaration: { version: "0.1.0-local", digest: DOCUMENT_DIGEST },
          stream: {
            name: "profile",
            scope: "instagram.profile",
            primaryKey: [],
          },
          record: { key: { id: "1" } },
        },
      ],
      [
        "op is not a known directive",
        {
          version: 1,
          sourceId: SOURCE_ID,
          declaration: { version: "0.1.0-local", digest: DOCUMENT_DIGEST },
          stream: {
            name: "profile",
            scope: "instagram.profile",
            primaryKey: ["id"],
          },
          record: { key: { id: "1" }, op: "destroy" },
        },
      ],
    ])("rejects when %s", async (_label, pdpp) => {
      const { importer, store } = setup();
      const outcome = await importer.importEnvelope(envelope({ pdpp }));
      expect(outcome).toMatchObject({
        status: "rejected",
        rejection: { code: "malformed_metadata" },
      });
      expect(store.listStreams([INSTANCE])).toEqual([]);
    });

    it("never throws on hostile metadata shapes", async () => {
      const { importer } = setup();
      for (const pdpp of [
        [],
        null,
        42,
        { version: 1, sourceId: SOURCE_ID, declaration: [], stream: [] },
        { version: 1, sourceId: SOURCE_ID, declaration: { digest: 1 } },
      ]) {
        // `null` means "no $pdpp key at all" in the helper, which is skipped;
        // everything else must be a rejection, and nothing may throw.
        expect(await importer.importEnvelope(envelope({ pdpp }))).toBeDefined();
      }
    });
  });
});

describe("the stream-sync switch refuses canonical publishes", () => {
  function importerWith(mode: AccountStorageModeValue) {
    const store = createMemoryRecordStore();
    const importer = createPdppImporter({
      store,
      declarations: [RETAINED],
      instanceFor: (sourceId) =>
        sourceId === SOURCE_ID ? INSTANCE : undefined,
      legacyWriteSeal: fixedLegacyWriteSeal(mode),
      logger: silentLogger(),
    });
    return { importer, store };
  }

  it("refuses a publish on a switched account, stores nothing, and does not retry it", async () => {
    const { importer, store } = importerWith("switched");
    const ingest = vi.spyOn(store, "ingestBatch");
    const outcome = await importer.importEnvelope(envelope());
    expect(outcome).toMatchObject({
      status: "rejected",
      rejection: { code: "legacy_write_refused" },
    });
    expect(ingest).not.toHaveBeenCalled();
    expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
  });

  // UNKNOWN_AS_OFF
  it("defers a publish while the mode is unknown, and asks for a retry", async () => {
    const { importer, store } = importerWith("unknown");
    const ingest = vi.spyOn(store, "ingestBatch");
    const outcome = await importer.importEnvelope(envelope());
    expect(outcome).toMatchObject({
      status: "rejected",
      rejection: { code: "account_mode_unknown" },
    });
    expect(ingest).not.toHaveBeenCalled();
    expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(true);
  });

  it("defers a publish when no mode is wired", async () => {
    const store = createMemoryRecordStore();
    const importer = createPdppImporter({
      store,
      declarations: [RETAINED],
      instanceFor: (sourceId) =>
        sourceId === SOURCE_ID ? INSTANCE : undefined,
      logger: silentLogger(),
    });
    expect(await importer.importEnvelope(envelope())).toMatchObject({
      status: "rejected",
      rejection: { code: "account_mode_unknown" },
    });
  });

  it("defers a publish when no seal is wired", async () => {
    const store = createMemoryRecordStore();
    const importer = createPdppImporter({
      store,
      declarations: [RETAINED],
      instanceFor: (sourceId) =>
        sourceId === SOURCE_ID ? INSTANCE : undefined,
      logger: silentLogger(),
    });
    expect(await importer.importEnvelope(envelope())).toMatchObject({
      status: "rejected",
      rejection: { code: "account_mode_unknown" },
    });
    expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeUndefined();
  });

  describe("against a real mode authority", () => {
    const OWNER = "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12";
    const onEvidence = () => ({
      owner: OWNER,
      state: "on" as const,
    });
    const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

    // PUBLISH_OUTSIDE_SEAL
    it("lets a publish already in the seal land before the switch is answered", async () => {
      const authority = await authorityHearing(OWNER, "off");
      const real = createLegacyWriteSeal({ authority, owner: OWNER });
      let release!: () => void;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let entered = false;
      // The write runs inside the real lock; the gate holds it open there.
      const seal = {
        ...real,
        commit: <T>(write: Parameters<typeof real.commit<T>>[0]) =>
          real.commit(async (hold) => {
            entered = true;
            await held;
            return write(hold);
          }),
      };
      const store = createMemoryRecordStore();
      const importer = createPdppImporter({
        store,
        declarations: [RETAINED],
        instanceFor: (sourceId) =>
          sourceId === SOURCE_ID ? INSTANCE : undefined,
        legacyWriteSeal: seal,
        logger: silentLogger(),
      });

      const publishing = importer.importEnvelope(envelope());
      await vi.waitFor(() => expect(entered).toBe(true));
      let storedWhenAnswered: unknown = "unset";
      const answered = authority.submitEvidence(onEvidence()).then(() => {
        storedWhenAnswered = store.getRecord(INSTANCE, "profile", "235680975");
      });
      await tick();
      await tick();
      expect(storedWhenAnswered).toBe("unset");
      release();
      expect(await publishing).toMatchObject({ status: "imported" });
      await answered;
      expect(storedWhenAnswered).toBeDefined();
    });

    it("refuses a publish that starts after the switch, and stores nothing", async () => {
      const authority = await authorityHearing(OWNER, "off");
      const store = createMemoryRecordStore();
      const ingest = vi.spyOn(store, "ingestBatch");
      const importer = createPdppImporter({
        store,
        declarations: [RETAINED],
        instanceFor: (sourceId) =>
          sourceId === SOURCE_ID ? INSTANCE : undefined,
        legacyWriteSeal: createLegacyWriteSeal({ authority, owner: OWNER }),
        logger: silentLogger(),
      });
      await authority.submitEvidence(onEvidence());
      expect(await importer.importEnvelope(envelope())).toMatchObject({
        status: "rejected",
        rejection: { code: "legacy_write_refused" },
      });
      expect(ingest).not.toHaveBeenCalled();
      expect(importer.needsRetry(SCOPE, COLLECTED_AT)).toBe(false);
    });
  });

  it("imports the same publish on an unswitched account", async () => {
    const { importer, store } = importerWith("unswitched");
    expect((await importer.importEnvelope(envelope())).status).toBe("imported");
    expect(store.getRecord(INSTANCE, "profile", "235680975")).toBeDefined();
  });
});
