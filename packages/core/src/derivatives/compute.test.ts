import { describe, expect, it, vi } from "vitest";
import { acceptAnyGrantAuthenticityForTests } from "../test-utils/grant-authenticity.js";
import { createMemoryDataStorage } from "../test-utils/memory-storage.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import { readStoredLineage } from "../lineage/lineage.js";
import {
  ingestDataContract,
  VersionSlotTakenError,
} from "../contracts/data.js";
import { computeQuestion, type QuestionComputeDeps } from "./compute.js";
import {
  createFakeInferenceProvider,
  createOpenAiCompatibleInferenceProvider,
  InferenceRequestError,
  type FakeInferenceProviderOptions,
} from "./inference.js";
import { parseAnswerShapeInput } from "./answer-shape.js";
import { createPhalaE2eeEncryption } from "./e2ee/phala.js";
import { createFakeE2eeGateway } from "../test-utils/e2ee-gateway.js";
import { createRecomputeScheduler } from "./scheduler.js";
import type { DataWritePolicyPorts } from "../policy/data-write.js";
import type { ScopeDeletionTracker } from "../sync/scope-deletions.js";
import { createInMemoryQuestionStore } from "./store.js";
import type { QuestionRegistration } from "./types.js";

const OWNER = "0x1111111111111111111111111111111111111111" as const;
const BUILDER = "0x2222222222222222222222222222222222222222" as const;

function registration(
  overrides: Partial<QuestionRegistration> = {},
): QuestionRegistration {
  return {
    questionId: "q-1",
    derivedScope: "coach.weekly",
    sourceScopes: ["oura.sleep", "chatgpt.conversations"],
    question: "How did I sleep?",
    model: null,
    answerShape: null,
    recompute: "on-change",
    registeredBy: { kind: "owner" },
    status: "pending",
    error: null,
    errorCode: null,
    createdAt: "2026-08-27T00:00:00.000Z",
    updatedAt: "2026-08-27T00:00:00.000Z",
    lastComputedAt: null,
    derivedVersion: null,
    derivedCollectedAt: null,
    ...overrides,
  };
}

async function seed(
  storage: ReturnType<typeof createMemoryDataStorage>,
  scope: string,
  body: Record<string, unknown>,
  collectedAt = "2026-08-20T00:00:00Z",
) {
  const result = await ingestDataContract({
    storage,
    scopeParam: scope,
    body,
    collectedAt,
    status: "stored",
  });
  if (!result.ok) throw new Error("seed failed");
}

function deps(
  overrides: Partial<QuestionComputeDeps> = {},
): QuestionComputeDeps & {
  storage: ReturnType<typeof createMemoryDataStorage>;
} {
  const storage = createMemoryDataStorage();
  return {
    storage,
    store: createInMemoryQuestionStore({ initial: [registration()] }),
    provider: createFakeInferenceProvider(),
    serverOwner: OWNER,
    now: () => new Date("2026-08-27T12:00:00.000Z"),
    retryDelaysMs: [0, 0],
    ...overrides,
  };
}

function builderRegistration(): QuestionRegistration {
  return registration({
    registeredBy: { kind: "builder", builder: BUILDER, grantId: "g-1" },
  });
}

/** Gateway stand-in for the write policy: the grant as it is right now. */
function policyPorts(
  scopes: string[],
  options: {
    revokedAt?: string | null;
    getGrant?: () => Promise<unknown>;
  } = {},
): DataWritePolicyPorts {
  const getGrant =
    options.getGrant ??
    (async () => ({
      id: "g-1",
      grantorAddress: OWNER,
      granteeId: "b",
      scopes,
      revokedAt: options.revokedAt ?? null,
      expiresAt: null,
    }));
  return {
    grantAuthenticity: acceptAnyGrantAuthenticityForTests,
    authSessionVerifier: {
      getBuilder: async () => ({ id: "b", granteeAddress: BUILDER }) as never,
    },
    grantVerifier: {
      getGrant: getGrant as DataWritePolicyPorts["grantVerifier"]["getGrant"],
    },
  };
}

function fakeCalls(d: QuestionComputeDeps) {
  return (d.provider as ReturnType<typeof createFakeInferenceProvider>).calls;
}

describe("computeQuestion", () => {
  it("removes the exact written answer when ready persistence rejects after deletion", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    const saving = Promise.withResolvers<void>();
    const releaseSave = Promise.withResolvers<void>();
    vi.spyOn(d.store, "update").mockImplementationOnce(async () => {
      saving.resolve();
      await releaseSave.promise;
      throw new Error("save failed");
    });
    const running = computeQuestion("q-1", d);
    await saving.promise;
    await d.store.delete("q-1");
    releaseSave.resolve();

    await expect(running).resolves.toMatchObject({ status: "skipped" });
    expect(d.storage.countVersions("coach.weekly")).toBe(0);
  });
  it("removes an answer written while its registration was deleted", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    const writing = Promise.withResolvers<void>();
    const releaseWrite = Promise.withResolvers<void>();
    const write = d.storage.writeEnvelope;
    vi.spyOn(d.storage, "writeEnvelope").mockImplementation(
      async (envelope) => {
        writing.resolve();
        await releaseWrite.promise;
        return write(envelope);
      },
    );

    const running = computeQuestion("q-1", d);
    await writing.promise;
    await d.store.delete("q-1");
    releaseWrite.resolve();
    await running;

    expect(d.storage.countVersions("coach.weekly")).toBe(0);
  });

  it("keeps a same-timestamp replacement pending when the old inference finishes", async () => {
    const inferred = Promise.withResolvers<void>();
    const releaseInference = Promise.withResolvers<void>();
    const provider = createFakeInferenceProvider();
    const chat = provider.chat;
    vi.spyOn(provider, "chat").mockImplementation(async (input) => {
      inferred.resolve();
      await releaseInference.promise;
      return chat(input);
    });
    const d = deps({ provider });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});

    const running = computeQuestion("q-1", d);
    await inferred.promise;
    await d.store.delete("q-1");
    await d.store.insert(registration({ question: "Replacement" }));
    releaseInference.resolve();
    await running;

    expect(await d.store.get("q-1")).toMatchObject({
      question: "Replacement",
      status: "pending",
      derivedVersion: null,
    });
    expect(d.storage.countVersions("coach.weekly")).toBe(0);
  });

  it("writes the answer into the derived scope with $lineage = the source data point ids", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", {
      nights: [
        { date: "2026-08-18", score: 70 },
        { date: "2026-08-19", score: 80 },
      ],
    });
    await seed(d.storage, "chatgpt.conversations", { items: [{ title: "x" }] });
    const notify = vi.fn();
    d.syncManager = { notifyNewData: notify };

    const outcome = await computeQuestion("q-1", d);
    expect(outcome.status).toBe("ready");

    const entry = d.storage.findEntry({ scope: "coach.weekly" });
    expect(entry).toBeDefined();
    const envelope = await d.storage.readEnvelope(
      "coach.weekly",
      entry!.collectedAt,
    );
    const expectedIds = [
      computeDataPointId(OWNER, "oura.sleep"),
      computeDataPointId(OWNER, "chatgpt.conversations"),
    ];
    expect(readStoredLineage(envelope.data)).toEqual({
      sources: expectedIds,
      writtenAt: "2026-08-27T12:00:00.000Z",
    });
    expect(envelope.data).toMatchObject({
      questionId: "q-1",
      question: "How did I sleep?",
      answer: "fake answer",
      evidence: "fake evidence",
      model: "fake-model",
      computedAt: "2026-08-27T12:00:00.000Z",
      sources: [
        {
          scope: "oura.sleep",
          version: 1,
          collectedAt: "2026-08-20T00:00:00Z",
        },
        {
          scope: "chatgpt.conversations",
          version: 1,
          collectedAt: "2026-08-20T00:00:00Z",
        },
      ],
      lineage: expectedIds,
      inference: { receiptId: "fake-receipt" },
    });
    expect(envelope.data).not.toHaveProperty("$writtenBy");

    const stored = await d.store.get("q-1");
    expect(stored).toMatchObject({
      status: "ready",
      error: null,
      lastComputedAt: "2026-08-27T12:00:00.000Z",
      derivedVersion: 1,
      derivedCollectedAt: "2026-08-27T12:00:00Z",
    });
    expect(notify).toHaveBeenCalledTimes(1);

    // The prompt carried the trimmed source data and the question.
    const provider = d.provider as ReturnType<
      typeof createFakeInferenceProvider
    >;
    expect(provider.calls[0]!.model).toBe("fake-model");
    const user = provider.calls[0]!.messages[1]!.content;
    expect(user).toContain("How did I sleep?");
    expect(user).toContain("### Scope: oura.sleep");
    expect(user).toContain('"score":80');
  });

  it("trims each source to the newest N items", async () => {
    const d = deps({ maxSourceItems: 1 });
    await seed(d.storage, "oura.sleep", {
      nights: [
        { date: "2026-08-18", score: 70 },
        { date: "2026-08-19", score: 80 },
      ],
    });
    await seed(d.storage, "chatgpt.conversations", { items: [] });
    await computeQuestion("q-1", d);
    const user = (d.provider as ReturnType<typeof createFakeInferenceProvider>)
      .calls[0]!.messages[1]!.content;
    expect(user).toContain('"score":80');
    expect(user).not.toContain('"score":70');
  });

  it("marks the question failed with a short reason when a source has no local data", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", { nights: [] });
    const outcome = await computeQuestion("q-1", d);
    expect(outcome).toMatchObject({
      status: "failed",
      error: "source scope chatgpt.conversations has no local data",
    });
    expect((await d.store.get("q-1"))!.status).toBe("failed");
    expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();
    expect(
      (d.provider as ReturnType<typeof createFakeInferenceProvider>).calls,
    ).toHaveLength(0);
  });

  it("stores only the provider status on an inference failure, never the prompt", async () => {
    const d = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          throw new Error('{"prompt":"secret user data"}');
        },
      }),
    });
    await seed(d.storage, "oura.sleep", { secret: "user data" });
    await seed(d.storage, "chatgpt.conversations", { items: [] });
    const outcome = await computeQuestion("q-1", d);
    expect(outcome.status).toBe("failed");
    const stored = (await d.store.get("q-1"))!;
    expect(stored.status).toBe("failed");
    expect(stored.error).toBe("compute failed (Error)");
    expect(stored.error).not.toContain("secret");
  });

  it("re-checks a builder's write grant before computing and fails closed", async () => {
    const d = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      writePolicyPorts: policyPorts(
        ["write:coach.weekly", "oura.sleep", "chatgpt.conversations"],
        { revokedAt: "2026-08-26T00:00:00.000Z" },
      ),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    const outcome = await computeQuestion("q-1", d);
    expect(outcome).toMatchObject({ status: "failed" });
    expect((await d.store.get("q-1"))!.error).toMatch(/^GRANT_REVOKED/);
    expect(fakeCalls(d)).toHaveLength(0);
  });

  it.each([
    ["the grant is revoked", "failed"],
    ["the grant version changes", "failed"],
    ["the registration is removed", "skipped"],
    ["the registration is replaced", "skipped"],
    ["a source is deleted", "failed"],
  ])("does not ingest when %s during inference", async (change, status) => {
    const enteredInference = Promise.withResolvers<void>();
    const releaseInference = Promise.withResolvers<void>();
    const provider = createFakeInferenceProvider();
    const chat = provider.chat;
    vi.spyOn(provider, "chat").mockImplementation(async (input) => {
      enteredInference.resolve();
      await releaseInference.promise;
      return chat(input);
    });
    const original = builderRegistration();
    const grant = {
      id: "g-1",
      grantorAddress: OWNER,
      granteeId: "b",
      scopes: ["write:coach.weekly", "oura.sleep", "chatgpt.conversations"],
      revokedAt: null as string | null,
      expiresAt: null,
      grantVersion: "1",
    };
    let sourceDeleted = false;
    const d = deps({
      provider,
      store: createInMemoryQuestionStore({ initial: [original] }),
      writePolicyPorts: policyPorts([], {
        getGrant: async () => ({ ...grant }),
      }),
      scopeDeletions: {
        resolve: async (scope: string) =>
          sourceDeleted && scope === "oura.sleep"
            ? {
                deleted: true,
                deletedAt: "2026-08-27T11:00:00.000Z",
                version: null,
                source: "gateway",
              }
            : { deleted: false },
      } as Pick<ScopeDeletionTracker, "resolve"> as ScopeDeletionTracker,
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});

    const computing = computeQuestion("q-1", d);
    await enteredInference.promise;
    const replacement = {
      ...original,
      createdAt: "2026-08-27T11:30:00.000Z",
    };
    switch (change) {
      case "the grant is revoked":
        grant.revokedAt = "2026-08-27T11:00:00.000Z";
        break;
      case "the grant version changes":
        grant.grantVersion = "2";
        break;
      case "the registration is removed":
        await d.store.delete("q-1");
        break;
      case "the registration is replaced":
        await d.store.delete("q-1");
        await d.store.insert(replacement);
        break;
      case "a source is deleted":
        sourceDeleted = true;
        break;
    }
    releaseInference.resolve();

    expect((await computing).status).toBe(status);
    expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();
    if (change === "the registration is replaced") {
      expect(await d.store.get("q-1")).toEqual({
        ...replacement,
        generation: expect.any(String),
      });
    }
  });

  it("publishes overlapping computes to distinct versions of the same scope", async () => {
    const rechecking = Promise.withResolvers<void>();
    const releaseRecheck = Promise.withResolvers<void>();
    const grant = {
      id: "g-1",
      grantorAddress: OWNER,
      granteeId: "b",
      scopes: ["write:coach.weekly", "oura.sleep", "chatgpt.conversations"],
      revokedAt: null,
      expiresAt: null,
      grantVersion: "1",
    };
    const getGrant = vi
      .fn()
      .mockResolvedValueOnce(grant)
      .mockImplementationOnce(async () => {
        rechecking.resolve();
        await releaseRecheck.promise;
        return grant;
      });
    const d = deps({
      store: createInMemoryQuestionStore({
        initial: [builderRegistration(), registration({ questionId: "q-2" })],
      }),
      writePolicyPorts: policyPorts([], { getGrant }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});

    const first = computeQuestion("q-1", d);
    await rechecking.promise;
    const second = await computeQuestion("q-2", d);
    releaseRecheck.resolve();
    expect((await first).status).toBe("ready");
    expect(second.status).toBe("ready");

    const versions = d.storage.listVersions("coach.weekly", {});
    expect(new Set(versions.map((row) => row.collectedAt)).size).toBe(2);
    for (const questionId of ["q-1", "q-2"]) {
      const registered = await d.store.get(questionId);
      const result = await d.storage.readEnvelope(
        "coach.weekly",
        registered!.derivedCollectedAt!,
      );
      expect(result.data).toMatchObject({ questionId });
    }
  });

  it("discards inference when a source is replaced at the same timestamp", async () => {
    const inferred = Promise.withResolvers<void>();
    const releaseInference = Promise.withResolvers<void>();
    const provider = createFakeInferenceProvider();
    const chat = provider.chat;
    vi.spyOn(provider, "chat").mockImplementation(async (input) => {
      inferred.resolve();
      await releaseInference.promise;
      return chat(input);
    });
    const d = deps({ provider });
    await seed(d.storage, "oura.sleep", { marker: "original" });
    await seed(d.storage, "chatgpt.conversations", {});
    const original = d.storage.findEntry({ scope: "oura.sleep" })!;

    const running = computeQuestion("q-1", d);
    await inferred.promise;
    await d.storage.deleteScope("oura.sleep");
    await seed(
      d.storage,
      "oura.sleep",
      { marker: "replacement" },
      original.collectedAt,
    );
    releaseInference.resolve();

    expect(await running).toMatchObject({
      status: "failed",
      registration: { errorCode: "source_missing" },
    });
    expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();
  });

  it("reallocates the timestamp when the write boundary rejects the first slot", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    const commitEnvelope: NonNullable<
      QuestionComputeDeps["storage"]["commitEnvelope"]
    > = vi
      .fn<NonNullable<QuestionComputeDeps["storage"]["commitEnvelope"]>>()
      .mockRejectedValueOnce(new VersionSlotTakenError())
      .mockImplementation(async (envelope, entry) => {
        const writeResult = await d.storage.writeEnvelope(envelope);
        await d.storage.insertEntry({
          ...entry,
          path: writeResult.relativePath,
          sizeBytes: writeResult.sizeBytes,
        });
        return { ok: true, writeResult };
      });
    const outcome = await computeQuestion("q-1", {
      ...d,
      storage: { ...d.storage, commitEnvelope },
    });

    expect(outcome).toMatchObject({
      status: "ready",
      registration: { derivedCollectedAt: "2026-08-27T12:00:01Z" },
    });
    expect(commitEnvelope).toHaveBeenCalledTimes(2);
    expect(fakeCalls(d)).toHaveLength(1);
  });

  it("fails closed when the grant no longer reads every source (narrowed after registration)", async () => {
    const d = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      // The write entry is intact; the read entry for chatgpt is gone.
      writePolicyPorts: policyPorts(["write:coach.weekly", "oura.sleep"]),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", { secret: "s" });
    const outcome = await computeQuestion("q-1", d);
    expect(outcome).toMatchObject({ status: "failed" });
    const stored = (await d.store.get("q-1"))!;
    expect(stored.error).toMatch(/^DERIVATIVE_SOURCE_NOT_GRANTED/);
    expect(stored.error).not.toContain("secret");
    expect(fakeCalls(d)).toHaveLength(0);
    expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();

    // A write: entry on the source is not a read entry either.
    const writeOnly = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      writePolicyPorts: policyPorts([
        "write:coach.weekly",
        "oura.sleep",
        "write:chatgpt.*",
      ]),
    });
    await seed(writeOnly.storage, "oura.sleep", {});
    await seed(writeOnly.storage, "chatgpt.conversations", {});
    expect(await computeQuestion("q-1", writeOnly)).toMatchObject({
      status: "failed",
    });
    expect(fakeCalls(writeOnly)).toHaveLength(0);
  });

  it("fails closed for a builder question when no grant verifier is wired", async () => {
    const d = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect(await computeQuestion("q-1", d)).toMatchObject({
      status: "failed",
      error: "builder grant verification is not configured",
    });
    expect(fakeCalls(d)).toHaveLength(0);
  });

  it("retries a transient gateway failure during the grant check, but not a policy failure", async () => {
    let calls = 0;
    const grant = {
      id: "g-1",
      grantorAddress: OWNER,
      granteeId: "b",
      scopes: ["write:coach.weekly", "oura.sleep", "chatgpt.conversations"],
      revokedAt: null,
      expiresAt: null,
    };
    const d = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      writePolicyPorts: policyPorts([], {
        getGrant: async () => {
          calls += 1;
          if (calls < 3) throw new Error("ECONNRESET");
          return grant;
        },
      }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    // Two failed attempts, the successful initial check, and the pre-ingest check.
    expect(calls).toBe(4);

    const down = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      writePolicyPorts: policyPorts([], {
        getGrant: async () => {
          throw new Error("gateway down");
        },
      }),
    });
    await seed(down.storage, "oura.sleep", {});
    await seed(down.storage, "chatgpt.conversations", {});
    expect(await computeQuestion("q-1", down)).toMatchObject({
      status: "failed",
      error: "compute failed (Error)",
    });
    expect(fakeCalls(down)).toHaveLength(0);
  });

  it("retries transient inference failures up to three attempts and gives up on permanent ones", async () => {
    let attempts = 0;
    const flaky = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          attempts += 1;
          if (attempts < 3) {
            throw new InferenceRequestError("rate limited", 429);
          }
          return { content: '{"answer":"third time","evidence":"e"}' };
        },
      }),
    });
    await seed(flaky.storage, "oura.sleep", {});
    await seed(flaky.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", flaky)).status).toBe("ready");
    expect(attempts).toBe(3);

    let permanent = 0;
    const bad = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          permanent += 1;
          throw new InferenceRequestError("bad request", 400);
        },
      }),
    });
    await seed(bad.storage, "oura.sleep", {});
    await seed(bad.storage, "chatgpt.conversations", {});
    expect(await computeQuestion("q-1", bad)).toMatchObject({
      status: "failed",
      error: "bad request",
    });
    expect(permanent).toBe(1);

    let transport = 0;
    const dead = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          transport += 1;
          throw new InferenceRequestError("no response", null);
        },
      }),
    });
    await seed(dead.storage, "oura.sleep", {});
    await seed(dead.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", dead)).status).toBe("failed");
    expect(transport).toBe(3);
  });

  it("refuses a tombstoned source exactly like a read would", async () => {
    const tracker = {
      resolve: async (scope: string) =>
        scope === "chatgpt.conversations"
          ? {
              deleted: true,
              deletedAt: "2026-08-26T00:00:00.000Z",
              version: null,
              source: "gateway",
            }
          : { deleted: false },
    } as unknown as ScopeDeletionTracker;
    const d = deps({ scopeDeletions: tracker });
    await seed(d.storage, "oura.sleep", {});
    // A stale local copy is still there; the tombstone wins.
    await seed(d.storage, "chatgpt.conversations", { secret: "s" });
    expect(await computeQuestion("q-1", d)).toMatchObject({
      status: "failed",
      error: "source scope chatgpt.conversations is deleted",
    });
    expect(fakeCalls(d)).toHaveLength(0);
  });

  it("refuses to consume its own output through stored lineage (cross-replica cycle)", async () => {
    const withLineage = async (
      storage: ReturnType<typeof createMemoryDataStorage>,
      scope: string,
      from: string,
    ) => {
      const r = await ingestDataContract({
        storage,
        scopeParam: scope,
        body: { v: 1 },
        collectedAt: "2026-08-21T00:00:00Z",
        status: "stored",
        lineage: {
          sources: [computeDataPointId(OWNER, from)],
          writtenAt: "2026-08-21T00:00:00Z",
        },
      });
      if (!r.ok) throw new Error("seed failed");
    };
    const selfSourcing = () =>
      createInMemoryQuestionStore({
        initial: [
          registration({
            derivedScope: "coach.weekly",
            sourceScopes: ["spine.summary"],
          }),
        ],
      });

    // spine.summary was derived (on another replica) from coach.weekly.
    const d = deps({ store: selfSourcing() });
    await seed(d.storage, "coach.weekly", { answer: "old" });
    await withLineage(d.storage, "spine.summary", "coach.weekly");
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.error).toMatch(/^DERIVATIVE_CYCLE/);
    expect(fakeCalls(d)).toHaveLength(0);
    expect(d.storage.countVersions("coach.weekly")).toBe(1);

    // Transitive: spine.summary <- other.mid <- coach.weekly.
    const t = deps({ store: selfSourcing() });
    await seed(t.storage, "coach.weekly", { answer: "old" });
    await withLineage(t.storage, "other.mid", "coach.weekly");
    await withLineage(t.storage, "spine.summary", "other.mid");
    expect((await computeQuestion("q-1", t)).status).toBe("failed");
    expect((await t.store.get("q-1"))!.error).toMatch(/^DERIVATIVE_CYCLE/);
    expect(fakeCalls(t)).toHaveLength(0);

    // Unrelated lineage is fine.
    const ok = deps({ store: selfSourcing() });
    await withLineage(ok.storage, "spine.summary", "oura.sleep");
    expect((await computeQuestion("q-1", ok)).status).toBe("ready");
  });

  it("skips (status untouched) while the runtime is unavailable", async () => {
    const d = deps({ runtimeAvailability: { isAvailable: () => false } });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect(await computeQuestion("q-1", d)).toEqual({
      status: "skipped",
      reason: "runtime-unavailable",
    });
    expect((await d.store.get("q-1"))!.status).toBe("pending");
    expect(fakeCalls(d)).toHaveLength(0);
  });

  it("fires onDerivedWritten so a chain A -> B -> C refreshes C on demand when A changes", async () => {
    const storage = createMemoryDataStorage();
    const store = createInMemoryQuestionStore({
      initial: [
        registration({
          questionId: "q-b",
          derivedScope: "b.mid",
          sourceScopes: ["a.raw"],
          createdAt: "2026-08-27T00:00:00.000Z",
        }),
        registration({
          questionId: "q-c",
          derivedScope: "c.final",
          sourceScopes: ["b.mid"],
          createdAt: "2026-08-27T00:00:01.000Z",
        }),
      ],
    });
    const provider = createFakeInferenceProvider();
    let tick = 0;
    const now = () => new Date(Date.UTC(2026, 7, 27, 12, 0, tick++));
    const scheduler = createRecomputeScheduler({
      store,
      debounceMs: 0,
      serverOwner: OWNER,
      compute: (questionId) =>
        computeQuestion(questionId, {
          storage,
          store,
          provider,
          serverOwner: OWNER,
          now,
          retryDelaysMs: [0, 0],
          onDerivedWritten: (event) =>
            scheduler.markSourceChanged(event.scope, {
              lineageSources: event.lineageSources,
            }),
        }),
    });
    await seed(storage, "a.raw", { v: 1 }, "2026-08-20T00:00:00Z");
    scheduler.requestRecompute("q-b", { immediate: true });
    await scheduler.whenIdle();
    expect((await store.get("q-b"))!.status).toBe("ready");
    // B landing does not compute C; C waits for a reader of its own scope.
    expect((await store.get("q-c"))!.status).toBe("pending");
    expect(provider.calls).toHaveLength(1);
    scheduler.markDemand("c.final");
    await scheduler.whenIdle();
    expect((await store.get("q-c"))!.status).toBe("ready");
    expect(provider.calls).toHaveLength(2);

    // A changes: both answers go stale, and neither costs anything yet.
    await seed(storage, "a.raw", { v: 2 }, "2026-08-21T00:00:00Z");
    scheduler.markSourceChanged("a.raw");
    await scheduler.whenIdle();
    expect(provider.calls).toHaveLength(2);
    expect((await store.get("q-b"))!.status).toBe("stale");

    // A reader of B pays for B, which marks C stale in turn; a reader of C
    // then pays for C, and it reads the B that was just written.
    scheduler.markDemand("b.mid");
    await scheduler.whenIdle();
    expect(provider.calls).toHaveLength(3);
    expect((await store.get("q-c"))!.status).toBe("stale");
    scheduler.markDemand("c.final");
    await scheduler.whenIdle();
    expect(provider.calls).toHaveLength(4);
    expect(storage.countVersions("b.mid")).toBe(2);
    expect(storage.countVersions("c.final")).toBe(2);
    const c = (await store.get("q-c"))!;
    expect(c).toMatchObject({ status: "ready", derivedVersion: 2 });
    const cEnvelope = await storage.readEnvelope(
      "c.final",
      c.derivedCollectedAt!,
    );
    expect(readStoredLineage(cEnvelope.data)!.sources).toEqual([
      computeDataPointId(OWNER, "b.mid"),
    ]);
    scheduler.stop();
  });

  it("fails without an owner address (lineage ids need it)", async () => {
    const d = deps({ serverOwner: undefined });
    const outcome = await computeQuestion("q-1", d);
    expect(outcome).toMatchObject({
      status: "failed",
      error: "server owner is not configured",
    });
  });

  it("skips an unknown question", async () => {
    const d = deps();
    expect(await computeQuestion("nope", d)).toEqual({
      status: "skipped",
      reason: "unknown-question",
    });
  });
});

describe("computeQuestion with E2EE to a fake Phala gateway", () => {
  it("sends the prompt as ciphertext through the relay and stores the decrypted answer", async () => {
    const gateway = await createFakeE2eeGateway({
      respond: ({ messages }) => {
        // The enclave sees the plaintext prompt with the owner's data in it.
        expect(messages.map((m) => m.content).join("\n")).toContain(
          "REM 91 minutes",
        );
        return JSON.stringify({
          answer: "You slept well: REM was 91 minutes.",
          evidence: "oura.sleep 2026-08-19",
        });
      },
    });
    const provider = createOpenAiCompatibleInferenceProvider({
      baseUrl: "https://relay.test/v1",
      fetch: gateway.fetch,
      encryption: createPhalaE2eeEncryption({
        baseUrl: "https://relay.test/v1",
        fetch: gateway.fetch,
      }),
    });
    const d = deps({ provider });
    await seed(d.storage, "oura.sleep", {
      nights: [{ date: "2026-08-19", note: "REM 91 minutes" }],
    });
    await seed(d.storage, "chatgpt.conversations", {
      items: [{ title: "hello" }],
    });

    const outcome = await computeQuestion("q-1", d);
    expect(outcome.status).toBe("ready");

    // What the relay saw: ciphertext only, never the data or the question.
    expect(gateway.requests).toHaveLength(1);
    const wire = JSON.stringify(gateway.requests[0]!.body);
    expect(wire).not.toContain("REM 91");
    expect(wire).not.toContain("How did I sleep");
    expect(wire).not.toContain("hello");
    for (const message of gateway.requests[0]!.body.messages as Array<{
      content: string;
    }>) {
      expect(message.content).toMatch(/^[0-9a-f]+$/);
    }
    expect(gateway.requests[0]!.headers["x-e2ee-version"]).toBe("2");

    // What was stored: the decrypted answer, with the receipt id.
    const entry = d.storage.findEntry({ scope: "coach.weekly" });
    const envelope = await d.storage.readEnvelope(
      "coach.weekly",
      entry!.collectedAt,
    );
    expect(envelope.data).toMatchObject({
      answer: "You slept well: REM was 91 minutes.",
      evidence: "oura.sleep 2026-08-19",
      inference: { receiptId: "rcpt-1" },
    });
  });

  it("fails the question (no retry storm) when the gateway key cannot be verified", async () => {
    const gateway = await createFakeE2eeGateway({ supportedE2eeVersions: [] });
    const provider = createOpenAiCompatibleInferenceProvider({
      baseUrl: "https://relay.test/v1",
      fetch: gateway.fetch,
      encryption: createPhalaE2eeEncryption({
        baseUrl: "https://relay.test/v1",
        fetch: gateway.fetch,
      }),
    });
    const d = deps({ provider });
    await seed(d.storage, "oura.sleep", { nights: [] });
    await seed(d.storage, "chatgpt.conversations", { items: [] });
    const outcome = await computeQuestion("q-1", d);
    expect(outcome.status).toBe("failed");
    expect(outcome.status === "failed" && outcome.error).toContain(
      "e2ee key fetch failed (e2ee_unsupported)",
    );
    expect(gateway.requests).toHaveLength(0);
    expect(gateway.attestationRequests).toHaveLength(1);
  });
});

describe("failure classification (errorCode)", () => {
  it.each([
    {
      failure: "transport exhaustion",
      errorCode: "inference_unavailable",
      grantReads: 4,
    },
    { failure: "revocation", errorCode: "grant_invalid", grantReads: 2 },
  ])(
    "handles post-inference $failure with $errorCode",
    async ({ failure, errorCode, grantReads }) => {
      let failGrantCheck = false;
      const grant = {
        id: "g-1",
        grantorAddress: OWNER,
        granteeId: "b",
        scopes: ["write:coach.weekly", "oura.sleep", "chatgpt.conversations"],
        revokedAt: null,
        expiresAt: null,
        grantVersion: "1",
      };
      const getGrant = vi.fn(async () => {
        if (!failGrantCheck) return grant;
        if (failure === "transport exhaustion") throw new Error("gateway down");
        return { ...grant, revokedAt: "2026-08-27T11:00:00.000Z" };
      });
      const d = deps({
        store: createInMemoryQuestionStore({
          initial: [builderRegistration()],
        }),
        provider: createFakeInferenceProvider({
          respond: () => {
            failGrantCheck = true;
            return { content: '{"answer":"answer","evidence":"evidence"}' };
          },
        }),
        writePolicyPorts: policyPorts([], { getGrant }),
      });
      await seed(d.storage, "oura.sleep", {});
      await seed(d.storage, "chatgpt.conversations", {});

      const timers = {
        setTimeout: vi.fn((callback: () => void, _delay: number) => callback),
        clearTimeout: vi.fn(),
      };
      const scheduler = createRecomputeScheduler({
        store: d.store,
        compute: (questionId) => computeQuestion(questionId, d),
        timers,
        retryDelaysMs: [1_000],
        now: d.now,
      });
      scheduler.requestRecompute("q-1", { immediate: true });
      await scheduler.whenIdle();
      timers.setTimeout.mock.calls[0]![0]();
      await scheduler.whenIdle();

      expect(fakeCalls(d)).toHaveLength(1);
      expect(getGrant).toHaveBeenCalledTimes(grantReads);
      expect(await d.store.get("q-1")).toMatchObject({
        status: "failed",
        errorCode,
      });
      expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();
      expect(timers.setTimeout.mock.calls.map(([, delay]) => delay)).toEqual(
        failure === "transport exhaustion" ? [0, 1_000] : [0],
      );
    },
  );

  it("classifies a transient inference failure as inference_unavailable", async () => {
    const d = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          throw new InferenceRequestError("upstream down", 503);
        },
      }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("inference_unavailable");
  });

  it("classifies a permanent inference failure as internal, not retryable", async () => {
    const d = deps({
      provider: createFakeInferenceProvider({
        respond: () => {
          throw new InferenceRequestError("bad request", 400);
        },
      }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("internal");
  });

  it("classifies an absent source as source_missing", async () => {
    const d = deps();
    await seed(d.storage, "oura.sleep", {});
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("source_missing");
  });

  it("classifies a tombstoned source as source_missing", async () => {
    const tracker = {
      resolve: async (scope: string) =>
        scope === "chatgpt.conversations"
          ? {
              deleted: true,
              deletedAt: "2026-08-26T00:00:00.000Z",
              version: null,
              source: "gateway",
            }
          : { deleted: false },
    } as unknown as ScopeDeletionTracker;
    const d = deps({ scopeDeletions: tracker });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("source_missing");
  });

  it("classifies a narrowed builder grant as grant_invalid", async () => {
    const d = deps({
      store: createInMemoryQuestionStore({ initial: [builderRegistration()] }),
      writePolicyPorts: policyPorts(["write:coach.weekly", "oura.sleep"]),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("grant_invalid");
  });

  it("clears errorCode when a later compute succeeds", async () => {
    const d = deps({
      store: createInMemoryQuestionStore({
        initial: [
          registration({
            status: "stale",
            error: "upstream down",
            errorCode: "inference_unavailable",
          }),
        ],
      }),
    });
    await seed(d.storage, "oura.sleep", {});
    await seed(d.storage, "chatgpt.conversations", {});
    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    const stored = (await d.store.get("q-1"))!;
    expect(stored.error).toBeNull();
    expect(stored.errorCode).toBeNull();
  });
});

describe("computeQuestion with a declared answer shape", () => {
  const answerShape = parseAnswerShapeInput({
    fields: [
      { name: "score", type: "integer", min: 1, max: 5 },
      { name: "reason", type: "string", maxLength: 200, required: false },
    ],
  })!;

  function shapedDeps(
    respond: FakeInferenceProviderOptions["respond"],
  ): ReturnType<typeof deps> {
    return deps({
      store: createInMemoryQuestionStore({
        initial: [registration({ answerShape })],
      }),
      provider: createFakeInferenceProvider({ respond }),
    });
  }

  async function seedSources(d: ReturnType<typeof deps>) {
    await seed(d.storage, "oura.sleep", { nights: [{ score: 70 }] });
    await seed(d.storage, "chatgpt.conversations", { items: [{ title: "x" }] });
  }

  async function derivedRecord(d: ReturnType<typeof deps>) {
    const entry = d.storage.findEntry({ scope: "coach.weekly" })!;
    const envelope = await d.storage.readEnvelope(
      "coach.weekly",
      entry.collectedAt,
    );
    return envelope.data as Record<string, unknown>;
  }

  it("writes the validated object next to a rendered answer string", async () => {
    const d = shapedDeps(async () => ({
      content: JSON.stringify({
        answer: { score: 4, reason: "two good nights" },
        evidence: "oura.sleep",
      }),
    }));
    await seedSources(d);

    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    const record = await derivedRecord(d);
    expect(record.answerData).toEqual({ score: 4, reason: "two good nights" });
    // `answer` stays a string: readers depend on it.
    expect(record.answer).toBe("score: 4\nreason: two good nights");
    expect(record.evidence).toBe("oura.sleep");
    expect(fakeCalls(d)).toHaveLength(1);
    // The shape reached the model, not just the validator.
    expect(fakeCalls(d)[0]!.messages[0]!.content).toContain(
      '"score": integer between 1 and 5 (required)',
    );
  });

  it("drops what the model returned beyond the declared fields", async () => {
    const d = shapedDeps(async () => ({
      content: JSON.stringify({
        answer: {
          score: 4,
          rawConversations: ["every message the prompt saw"],
        },
        evidence: "e",
      }),
    }));
    await seedSources(d);

    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    const record = await derivedRecord(d);
    expect(record.answerData).toEqual({ score: 4 });
    expect(JSON.stringify(record)).not.toContain("rawConversations");
  });

  it("retries once with a corrective turn when the first reply misses", async () => {
    const d = shapedDeps(async (_input, index) => ({
      content:
        index === 0
          ? JSON.stringify({ answer: { score: "great" }, evidence: "e" })
          : JSON.stringify({ answer: { score: 5 }, evidence: "e" }),
    }));
    await seedSources(d);

    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    expect((await derivedRecord(d)).answerData).toEqual({ score: 5 });
    const calls = fakeCalls(d);
    expect(calls).toHaveLength(2);
    // The retry carries the original turns, the bad reply and the reason.
    expect(calls[1]!.messages).toHaveLength(4);
    expect(calls[1]!.messages[2]).toMatchObject({ role: "assistant" });
    expect(calls[1]!.messages[3]!.content).toContain(
      "did not match the required answer shape",
    );
    expect(calls[1]!.messages[3]!.content).toContain("expected number");
  });

  it("fails the compute when the retry misses too", async () => {
    const d = shapedDeps(async () => ({
      content: JSON.stringify({
        answer: { score: 9, reason: "out of range" },
        evidence: "e",
      }),
    }));
    await seedSources(d);

    const outcome = await computeQuestion("q-1", d);
    expect(outcome.status).toBe("failed");
    expect(fakeCalls(d)).toHaveLength(2);
    const stored = (await d.store.get("q-1"))!;
    expect(stored.status).toBe("failed");
    expect(stored.error).toBe(
      "answer did not match the declared shape (fields: score, reason)",
    );
    // The reader-facing vocabulary is closed, so a shape miss is `internal`.
    expect(stored.errorCode).toBe("internal");
    // Nothing is written: a derivative the builder cannot trust is worse
    // than none.
    expect(d.storage.findEntry({ scope: "coach.weekly" })).toBeUndefined();
  });

  it("fails when the reply holds no JSON object at all", async () => {
    const d = shapedDeps(async () => ({ content: "I would say a four." }));
    await seedSources(d);

    expect((await computeQuestion("q-1", d)).status).toBe("failed");
    expect((await d.store.get("q-1"))!.errorCode).toBe("internal");
  });

  it("leaves a question with no declared shape exactly as it was", async () => {
    const d = deps({
      provider: createFakeInferenceProvider({
        respond: async () => ({
          content: JSON.stringify({
            answer: "You slept well.",
            evidence: "oura.sleep",
          }),
        }),
      }),
    });
    await seedSources(d);

    expect((await computeQuestion("q-1", d)).status).toBe("ready");
    const record = await derivedRecord(d);
    expect(record.answer).toBe("You slept well.");
    expect(record.evidence).toBe("oura.sleep");
    expect("answerData" in record).toBe(false);
    expect(fakeCalls(d)).toHaveLength(1);
    expect(fakeCalls(d)[0]!.messages[0]!.content).toContain('"answer": string');
  });
});
