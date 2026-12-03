/**
 * The compute job: answer one registered question from local data and
 * write the answer as a derivative record (owner path, `$lineage` = the
 * source data points).
 */

import {
  DerivativeCycleError,
  DerivativeSourceNotGrantedError,
  ProtocolError,
} from "../errors/catalog.js";
import { resolveReadDeletion, type ReadDeletionEntry } from "../api/index.js";
import {
  LOCAL_SCOPE_SCAN_PAGE,
  readStoredLineage,
} from "../lineage/lineage.js";
import { uncoveredSourceScopes } from "./registration.js";
import {
  LegacyWriteRefusedError,
  legacyWriteRefusedErrorFor,
} from "../api/legacy-write-gate.js";
import {
  ingestDataContract,
  VersionSlotTakenError,
} from "../contracts/data.js";
import { isBinaryEnvelope } from "../contracts/binary.js";
import { assertDerivedScopeNaming } from "../lineage/lineage.js";
import type { StoredLineage } from "../lineage/lineage.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import {
  isEntryCoveredByTombstone,
  type ScopeDeletionTracker,
} from "../sync/scope-deletions.js";
import type {
  DataStoragePort,
  RuntimeAvailabilityPort,
} from "../ports/index.js";
import type { IndexEntry } from "../storage/index/types.js";
import {
  verifyDataWritePolicy,
  type DataWritePolicyPorts,
} from "../policy/data-write.js";
import {
  InferenceRequestError,
  type InferenceChatResult,
  type InferenceMessage,
  type InferenceProvider,
} from "./inference.js";
import {
  compileAnswerShape,
  renderShapedAnswer,
  validateAnswerShape,
} from "./answer-shape.js";
import {
  buildQuestionMessages,
  buildShapeRetryMessages,
  parseAnswer,
  parseShapedAnswer,
  trimSourceData,
  type PromptSource,
} from "./prompt.js";
import type {
  QuestionErrorCode,
  QuestionRegistration,
  QuestionStore,
} from "./types.js";

export interface ComputeLogger {
  info?(payload: Record<string, unknown>, message: string): void;
  warn?(payload: Record<string, unknown>, message: string): void;
}

export interface ComputeSyncNotifier {
  notifyNewData?(): void;
  trigger?(): Promise<void>;
}

export interface QuestionComputeDeps {
  storage: DataStoragePort;
  store: QuestionStore;
  provider: InferenceProvider;
  /** Required: lineage ids are keccak256(owner, scope). */
  serverOwner: `0x${string}` | undefined;
  /** Newest-first items kept per source scope (default 50). */
  maxSourceItems?: number;
  maxSourceChars?: number;
  maxTokens?: number;
  /** Uploads the derivative after it is written locally. */
  syncManager?: ComputeSyncNotifier | null;
  /** Re-add marker, same as an HTTP ingest (see api/index.ts). */
  scopeDeletions?: ScopeDeletionTracker;
  /**
   * When present, a builder-registered question re-checks its write grant
   * before inference and again before ingest. Owner registrations skip it.
   */
  writePolicyPorts?: DataWritePolicyPorts;
  /**
   * Called after the derivative is written and the question marked ready,
   * so a question that reads THIS derived scope goes stale in turn and
   * recomputes when its own answer is read (A -> B -> C chains). The
   * compute path never goes through the HTTP ingest hook.
   */
  onDerivedWritten?: (event: {
    scope: string;
    collectedAt: string;
    lineageSources: string[];
  }) => void;
  /** When unavailable the compute is skipped and the status left as is. */
  runtimeAvailability?: RuntimeAvailabilityPort;
  /**
   * Backoff between retries of a transient inference or gateway failure
   * (default 1s, 4s: three attempts). Tests pass zeros.
   */
  retryDelaysMs?: readonly number[];
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  logger?: ComputeLogger;
}

export type ComputeOutcome =
  | { status: "ready"; registration: QuestionRegistration }
  | { status: "failed"; registration: QuestionRegistration; error: string }
  | { status: "skipped"; reason: "unknown-question" | "runtime-unavailable" };

const DEFAULT_RETRY_DELAYS_MS: readonly number[] = [1_000, 4_000];

/**
 * Transient: no response, rate limited or a provider-side failure. An
 * explicit `retryable` hint (E2EE key verification or decryption failures
 * are permanent) wins over the status rule.
 */
function isRetryableInferenceError(err: unknown): boolean {
  if (!(err instanceof InferenceRequestError)) return false;
  if (err.retryable !== undefined) return err.retryable;
  return err.status === null || err.status === 429 || err.status >= 500;
}

/**
 * Run `attempt` up to `delays.length + 1` times while `retryable(err)`;
 * anything else (a ProtocolError, a permanent status) surfaces at once.
 */
async function withRetries<T>(
  deps: Pick<QuestionComputeDeps, "retryDelaysMs" | "sleep">,
  attempt: () => Promise<T>,
  retryable: (err: unknown) => boolean,
): Promise<T> {
  const delays = deps.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
  const sleep =
    deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  for (let index = 0; ; index += 1) {
    try {
      return await attempt();
    } catch (err) {
      if (index >= delays.length || !retryable(err)) throw err;
      await sleep(delays[index]!);
    }
  }
}

/** The record written into the derived scope. */
export interface DerivativeAnswerRecord {
  questionId: string;
  question: string;
  answer: string;
  /**
   * The validated structured answer, present only when the question
   * declared an answer shape. `answer` stays a string either way (readers
   * depend on it), holding a rendering of this value.
   */
  answerData?: Record<string, unknown>;
  evidence: string | null;
  model: string;
  computedAt: string;
  sources: Array<{ scope: string; version: number; collectedAt: string }>;
  /** Caller-side lineage field, mirrored by the server into `$lineage`. */
  lineage: `0x${string}`[];
  inference?: { receiptId?: string; aciIdentity?: string };
  [key: string]: unknown;
}

/** A failure message safe to persist: never the prompt, never the data. */
class ComputeFailure extends Error {
  readonly code: QuestionErrorCode | undefined;
  constructor(message: string, code?: QuestionErrorCode) {
    super(message);
    this.name = "ComputeFailure";
    this.code = code;
  }
}

/**
 * The machine-readable failure class stored next to the short reason. It is
 * what the status route serves to readers of the derived scope, so it is a
 * CLOSED vocabulary: never a scope name, never provider detail. It also
 * drives the scheduler's automatic retry — `inference_unavailable` is the
 * one transient class.
 */
function classifyComputeError(err: unknown): QuestionErrorCode {
  if (err instanceof ComputeFailure) return err.code ?? "internal";
  // The derivative is a legacy write. While the account's mode is unknown the
  // refusal clears on its own, which is the one class the scheduler retries.
  // Once the account has switched it never clears.
  if (err instanceof LegacyWriteRefusedError) {
    return err.verdict === "unknown" ? "inference_unavailable" : "internal";
  }
  if (err instanceof InferenceRequestError) {
    return isRetryableInferenceError(err)
      ? "inference_unavailable"
      : "internal";
  }
  if (err instanceof ProtocolError) {
    const grantShaped =
      err.errorCode === "DERIVATIVE_SOURCE_NOT_GRANTED" ||
      err.errorCode === "SCOPE_MISMATCH" ||
      err.errorCode === "UNREGISTERED_BUILDER" ||
      err.errorCode.startsWith("GRANT_");
    return grantShaped ? "grant_invalid" : "internal";
  }
  return "internal";
}

function shortError(err: unknown): string {
  if (err instanceof ComputeFailure) return err.message;
  if (err instanceof LegacyWriteRefusedError) {
    return err.verdict === "unknown"
      ? "the account storage mode is not known yet"
      : "the account has moved to stream sync; derivatives are not written to legacy storage";
  }
  if (err instanceof InferenceRequestError) return err.message;
  if (err instanceof ProtocolError) return `${err.errorCode}: ${err.message}`;
  // Unknown errors may quote data (a JSON parse error echoes its input);
  // keep the class name only.
  return `compute failed (${err instanceof Error ? err.name : "Error"})`;
}

/** One compute's answer, whatever path produced it. */
interface ProducedAnswer {
  reply: InferenceChatResult;
  answer: string;
  evidence: string | null;
  /** Null for a free-text question. */
  answerData: Record<string, unknown> | null;
}

/**
 * Ask the model, and for a question that declared an answer shape hold the
 * reply to it. A reply that does not match gets ONE corrective turn (the
 * model's own reply plus what was wrong with it); a second miss fails the
 * compute rather than writing a derivative the builder cannot trust. The
 * failure class is `internal`: the reader-facing vocabulary is closed and
 * an unknown value would break clients parsing it as an enum.
 */
async function produceAnswer(
  deps: QuestionComputeDeps,
  registration: QuestionRegistration,
  model: string,
  messages: InferenceMessage[],
): Promise<ProducedAnswer> {
  const ask = (turns: InferenceMessage[]) =>
    withRetries(
      deps,
      () =>
        deps.provider.chat({
          model,
          messages: turns,
          maxTokens: deps.maxTokens,
        }),
      isRetryableInferenceError,
    );

  const shape = registration.answerShape;
  if (!shape) {
    const reply = await ask(messages);
    const parsed = parseAnswer(reply.content);
    return {
      reply,
      answer: parsed.answer,
      evidence: parsed.evidence,
      answerData: null,
    };
  }

  const compiled = compileAnswerShape(shape);
  let turns = messages;
  for (let attempt = 0; ; attempt += 1) {
    const reply = await ask(turns);
    const candidates = parseShapedAnswer(reply.content);
    let issues = ["the reply was not a JSON object"];
    for (const [index, candidate] of candidates.entries()) {
      const checked = validateAnswerShape(shape, compiled, candidate.answer);
      if (checked.ok) {
        return {
          reply,
          answer: renderShapedAnswer(shape, checked.value),
          evidence: candidate.evidence,
          answerData: checked.value,
        };
      }
      // The first candidate is the best framing of the reply, so its
      // issues are the ones worth handing back.
      if (index === 0) issues = checked.issues;
    }
    if (attempt >= 1) break;
    turns = buildShapeRetryMessages({
      messages,
      reply: reply.content,
      issues,
      answerShape: shape,
    });
  }
  throw new ComputeFailure(
    `answer did not match the declared shape (fields: ${shape.fields
      .map((field) => field.name)
      .join(", ")})`,
    "internal",
  );
}

/**
 * Version stamp for the derived record, second precision like an HTTP
 * ingest. A recompute inside the same second as the previous one would
 * collide on the (scope, collectedAt) path, so the stamp advances past any
 * version the scope already holds (bounded: at most one minute ahead).
 */
export function collectedAtStamp(
  now: () => Date,
  isTaken: (collectedAt: string) => boolean,
): string {
  const baseMs = Math.floor(now().getTime() / 1000) * 1000;
  for (let bump = 0; bump < 60; bump += 1) {
    const candidate = new Date(baseMs + bump * 1000)
      .toISOString()
      .replace(/\.\d{3}Z$/, "Z");
    if (!isTaken(candidate)) return candidate;
  }
  throw new ComputeFailure("could not allocate a version stamp");
}

async function tombstoneMarker(
  scopeDeletions: ScopeDeletionTracker | undefined,
  scope: string,
): Promise<number | null> {
  if (!scopeDeletions) return null;
  const verdict = await scopeDeletions.resolve(scope);
  if (!verdict.deleted || verdict.version === null) return null;
  const version = Number(verdict.version);
  return Number.isSafeInteger(version) ? version : null;
}

/**
 * `dataPointId -> scope` for every scope in the local index, used to walk
 * stored lineage locally. Paged like the lineage resolver.
 */
function localScopesById(
  storage: Pick<DataStoragePort, "listScopes">,
  serverOwner: `0x${string}`,
): Map<string, string> {
  const byId = new Map<string, string>();
  for (let offset = 0; ; offset += LOCAL_SCOPE_SCAN_PAGE) {
    const { scopes, total } = storage.listScopes({
      limit: LOCAL_SCOPE_SCAN_PAGE,
      offset,
    });
    for (const summary of scopes) {
      byId.set(computeDataPointId(serverOwner, summary.scope), summary.scope);
    }
    if (scopes.length === 0 || offset + scopes.length >= total) break;
  }
  return byId;
}

/**
 * Cycle guard on ACTUAL lineage, for cycles the per-store registration
 * check cannot see (two replicas each holding one half: B <- A here, A <- B
 * there, ping-ponging through sync). Walks `$lineage` from every source's
 * latest local version through the local index; reaching the derived data
 * point id means this question would consume its own output. Bounded by
 * the visited set.
 */
async function assertNoLineageCycle(
  deps: QuestionComputeDeps,
  registration: QuestionRegistration,
  serverOwner: `0x${string}`,
  sourceLineage: ReadonlyMap<string, readonly string[]>,
): Promise<void> {
  const derivedId = computeDataPointId(serverOwner, registration.derivedScope);
  let byId: Map<string, string> | null = null;
  const visited = new Set<string>();
  const stack: Array<{ id: string; path: string[] }> = [];
  for (const [scope, sources] of sourceLineage) {
    for (const id of sources) stack.push({ id, path: [scope] });
  }
  while (stack.length > 0) {
    const { id, path } = stack.pop()!;
    if (id === derivedId) {
      throw new DerivativeCycleError({
        derivedScope: registration.derivedScope,
        path: [registration.derivedScope, ...path, registration.derivedScope],
      });
    }
    if (visited.has(id)) continue;
    visited.add(id);
    byId ??= localScopesById(deps.storage, serverOwner);
    const scope = byId.get(id);
    if (!scope) continue;
    const entry = deps.storage.findEntry({ scope });
    if (!entry) continue;
    let sources: readonly string[] = [];
    try {
      const envelope = await deps.storage.readEnvelope(
        scope,
        entry.collectedAt,
      );
      sources = readStoredLineage(envelope.data)?.sources ?? [];
    } catch {
      // Unreadable or malformed lineage: nothing further to walk here.
    }
    for (const next of sources)
      stack.push({ id: next, path: [...path, scope] });
  }
}

async function assertSourceNotDeleted(
  deps: QuestionComputeDeps,
  scope: string,
  entry: ReadDeletionEntry | undefined,
): Promise<void> {
  const deletion = await resolveReadDeletion(deps, scope, entry);
  // A re-add makes the scope live again, but does not restore the old data
  // this run may have read before the tombstone.
  const tombstone = deps.scopeDeletions?.deletionHistory?.get(scope);
  if (
    deletion ||
    (entry && tombstone && isEntryCoveredByTombstone(entry, tombstone))
  ) {
    throw new ComputeFailure(
      `source scope ${scope} is deleted`,
      "source_missing",
    );
  }
}

interface LoadedSource {
  source: PromptSource;
  entryId: number;
  lineageSources: string[];
}

function originalSourceEntry(deps: QuestionComputeDeps, loaded: LoadedSource) {
  const { scope, collectedAt } = loaded.source;
  const entry = deps.storage.findEntry({ scope, at: collectedAt });
  if (entry?.id !== loaded.entryId || entry.collectedAt !== collectedAt) {
    throw new ComputeFailure(
      `source scope ${scope} no longer has the data used for inference`,
      "source_missing",
    );
  }
  return entry;
}

async function loadSource(
  deps: QuestionComputeDeps,
  scope: string,
): Promise<LoadedSource> {
  const entry = deps.storage.findEntry({ scope });
  await assertSourceNotDeleted(deps, scope, entry);
  if (!entry) {
    throw new ComputeFailure(
      `source scope ${scope} has no local data`,
      "source_missing",
    );
  }
  const entryId = entry.id;
  let envelope;
  try {
    envelope = await deps.storage.readEnvelope(scope, entry.collectedAt);
  } catch {
    throw new ComputeFailure(`source scope ${scope} could not be read`);
  }
  let lineageSources: string[] = [];
  try {
    lineageSources = readStoredLineage(envelope.data)?.sources ?? [];
  } catch {
    // Malformed stored lineage: treated as a root for the cycle walk.
  }
  const raw = isBinaryEnvelope(envelope)
    ? {
        binary: true,
        note: "binary record; its content is not included in the prompt",
      }
    : envelope.data;
  const trimmed = trimSourceData(raw, {
    maxItems: deps.maxSourceItems,
    maxChars: deps.maxSourceChars,
  });
  return {
    entryId,
    source: {
      scope,
      collectedAt: entry.collectedAt,
      version: entry.version,
      data: trimmed.data,
      kept: trimmed.kept,
      total: trimmed.total,
      truncated: trimmed.truncated,
    },
    lineageSources,
  };
}

/**
 * A builder question re-checks its grant before every compute: the write
 * permission on the derived scope (revocation, expiry, coverage) AND read
 * coverage of every source scope, since the answer exposes the sources to
 * the builder. Gateway transport failures are retried; policy failures
 * (ProtocolErrors) fail closed at once.
 */
async function assertGrantStillValid(
  deps: QuestionComputeDeps,
  registration: QuestionRegistration,
  phase: "before-inference" | "before-ingest",
): Promise<string | undefined> {
  if (registration.registeredBy.kind !== "builder") return undefined;
  if (!deps.writePolicyPorts) {
    throw new ComputeFailure("builder grant verification is not configured");
  }
  if (!deps.serverOwner) {
    throw new ComputeFailure("server owner is not configured");
  }
  const { builder, grantId } = registration.registeredBy;
  const ports = deps.writePolicyPorts;
  const serverOwner = deps.serverOwner;
  const grant = await withRetries(
    deps,
    () =>
      verifyDataWritePolicy(
        {
          signer: builder,
          grantId,
          requestedScope: registration.derivedScope,
          serverOwner,
        },
        ports,
      ),
    (err) => !(err instanceof ProtocolError),
  ).catch((err: unknown) => {
    if (phase === "before-ingest" && !(err instanceof ProtocolError)) {
      throw new ComputeFailure(
        "builder grant verification is temporarily unavailable",
        "inference_unavailable",
      );
    }
    throw err;
  });
  const uncovered = uncoveredSourceScopes(
    registration.sourceScopes,
    grant.scopes ?? [],
  );
  if (uncovered.length > 0) {
    throw new DerivativeSourceNotGrantedError({ scopes: uncovered });
  }
  return grant.grantVersion;
}

/**
 * Compute one question end to end. Never throws for a compute failure: the
 * registration is marked `failed` with a short reason and the outcome says
 * so. Throws only when the store itself fails.
 */
export async function computeQuestion(
  questionId: string,
  deps: QuestionComputeDeps,
): Promise<ComputeOutcome> {
  const now = deps.now ?? (() => new Date());
  if ((await deps.runtimeAvailability?.isAvailable()) === false) {
    return { status: "skipped", reason: "runtime-unavailable" };
  }
  const registration = await deps.store.get(questionId);
  if (!registration) return { status: "skipped", reason: "unknown-question" };

  let writtenEntry: IndexEntry | undefined;
  async function discardAnswer(): Promise<ComputeOutcome> {
    if (writtenEntry) {
      const { scope, collectedAt, id, path } = writtenEntry;
      await deps.storage.deleteVersion(scope, collectedAt, { id, path });
    }
    return { status: "skipped", reason: "unknown-question" };
  }

  try {
    if (!deps.serverOwner) {
      throw new ComputeFailure("server owner is not configured");
    }
    const serverOwner = deps.serverOwner;
    const grantVersion = await assertGrantStillValid(
      deps,
      registration,
      "before-inference",
    );
    // Defense in depth: the rule was checked at registration; a registration
    // row edited by hand must still not produce a leaking derivative.
    assertDerivedScopeNaming(
      registration.derivedScope,
      registration.sourceScopes,
    );

    // The derivative is a legacy write. Do not spend an inference call on an
    // answer the seal will refuse to store. The write is still sealed at its
    // durable step; this only avoids the wasted call.
    const sealVerdict = deps.storage.legacyWriteSeal?.verdict();
    if (sealVerdict && sealVerdict !== "allow") {
      throw legacyWriteRefusedErrorFor(sealVerdict);
    }

    const loadedSources: LoadedSource[] = [];
    const sourceLineage = new Map<string, readonly string[]>();
    for (const scope of registration.sourceScopes) {
      const loaded = await loadSource(deps, scope);
      loadedSources.push(loaded);
      sourceLineage.set(scope, loaded.lineageSources);
    }
    const sources = loadedSources.map(({ source }) => source);
    await assertNoLineageCycle(deps, registration, serverOwner, sourceLineage);
    const messages = buildQuestionMessages({
      question: registration.question,
      sources,
      answerShape: registration.answerShape,
    });
    const model = registration.model ?? deps.provider.defaultModel;
    const produced = await produceAnswer(deps, registration, model, messages);
    const reply = produced.reply;

    const computedAt = now().toISOString();
    const lineageIds = registration.sourceScopes.map((scope) =>
      computeDataPointId(serverOwner, scope),
    );
    const record: DerivativeAnswerRecord = {
      questionId: registration.questionId,
      question: registration.question,
      answer: produced.answer,
      ...(produced.answerData ? { answerData: produced.answerData } : {}),
      evidence: produced.evidence,
      model,
      computedAt,
      sources: sources.map((source) => ({
        scope: source.scope,
        version: source.version,
        collectedAt: source.collectedAt,
      })),
      lineage: lineageIds,
      ...(reply.receiptId || reply.aciIdentity
        ? {
            inference: {
              ...(reply.receiptId ? { receiptId: reply.receiptId } : {}),
              ...(reply.aciIdentity ? { aciIdentity: reply.aciIdentity } : {}),
            },
          }
        : {}),
    };
    const lineage: StoredLineage = {
      sources: lineageIds,
      writtenAt: computedAt,
    };
    let publishAt: Date | undefined;
    const occupied = new Set<string>();
    let collectedAt: string;
    for (;;) {
      const afterTombstoneVersion = await tombstoneMarker(
        deps.scopeDeletions,
        registration.derivedScope,
      );
      const currentGrantVersion = await assertGrantStillValid(
        deps,
        registration,
        "before-ingest",
      );
      if (currentGrantVersion !== grantVersion) {
        throw new ComputeFailure(
          "builder grant changed during compute",
          "grant_invalid",
        );
      }
      for (const loaded of loadedSources) {
        await assertSourceNotDeleted(
          deps,
          loaded.source.scope,
          originalSourceEntry(deps, loaded),
        );
      }
      const current = await deps.store.get(questionId);
      if (current?.generation !== registration.generation) {
        return { status: "skipped", reason: "unknown-question" };
      }
      const timestampAnchor = (publishAt ??= now());
      for (const loaded of loadedSources) originalSourceEntry(deps, loaded);
      collectedAt = collectedAtStamp(
        () => timestampAnchor,
        (candidate) =>
          occupied.has(candidate) ||
          deps.storage.findEntry({
            scope: registration.derivedScope,
            at: candidate,
          })?.collectedAt === candidate,
      );
      try {
        const written = await ingestDataContract({
          storage: deps.storage,
          scopeParam: registration.derivedScope,
          body: record,
          collectedAt,
          status: deps.syncManager ? "syncing" : "stored",
          lineage,
          afterTombstoneVersion,
          precondition: { kind: "slot-empty" },
        });
        if (!written.ok) {
          throw new ComputeFailure(
            `derived record rejected: ${written.body.error}`,
          );
        }
        writtenEntry =
          "indexedEntry" in written ? written.indexedEntry : undefined;
        break;
      } catch (err) {
        if (!(err instanceof VersionSlotTakenError)) throw err;
        occupied.add(collectedAt);
      }
    }
    const entry =
      writtenEntry ??
      deps.storage.findEntry({
        scope: registration.derivedScope,
        at: collectedAt,
      });
    const updated = await deps.store.update(
      questionId,
      {
        status: "ready",
        error: null,
        errorCode: null,
        updatedAt: computedAt,
        lastComputedAt: computedAt,
        derivedVersion: entry?.version ?? null,
        derivedCollectedAt: collectedAt,
      },
      registration.generation,
    );
    if (!updated) return discardAnswer();
    if (deps.syncManager?.notifyNewData) {
      deps.syncManager.notifyNewData();
    } else if (deps.syncManager?.trigger) {
      void deps.syncManager.trigger().catch(() => undefined);
    }
    try {
      deps.onDerivedWritten?.({
        scope: registration.derivedScope,
        collectedAt,
        lineageSources: lineageIds,
      });
    } catch (err) {
      deps.logger?.warn?.(
        {
          questionId,
          derivedScope: registration.derivedScope,
          error: err instanceof Error ? err.name : String(err),
        },
        "onDerivedWritten hook failed; derivative already written",
      );
    }
    deps.logger?.info?.(
      {
        questionId,
        derivedScope: registration.derivedScope,
        sourceScopes: registration.sourceScopes,
        model,
        version: entry?.version ?? null,
        receiptId: reply.receiptId ?? null,
      },
      "Derivative question computed",
    );
    return {
      status: "ready",
      registration: updated,
    };
  } catch (err) {
    if (
      writtenEntry &&
      (await deps.store.get(questionId))?.generation !== registration.generation
    ) {
      return discardAnswer();
    }
    const error = shortError(err);
    const errorCode = classifyComputeError(err);
    const at = now().toISOString();
    const updated = await deps.store.update(
      questionId,
      { status: "failed", error, errorCode, updatedAt: at },
      registration.generation,
    );
    if (!updated) return discardAnswer();
    deps.logger?.warn?.(
      { questionId, derivedScope: registration.derivedScope, error },
      "Derivative question compute failed",
    );
    return {
      status: "failed",
      registration: updated,
      error,
    };
  }
}
