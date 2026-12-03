/**
 * Derivative compute layer: a builder registers a QUESTION over the owner's
 * source scopes; the Personal Server answers it locally with an inference
 * provider and writes the answer as an ordinary derivative record (lineage
 * = the source data points) into the derived scope. See
 * docs/derivative-data-api.md, "Compute (question to derivative)".
 */

import { cloneAnswerShape, type AnswerShape } from "./answer-shape.js";

export type QuestionStatus = "pending" | "ready" | "failed" | "stale";

/**
 * When the answer recomputes: "on-change" (the default) goes stale on every
 * source change and recomputes on the next authorized demand for the answer;
 * "snapshot" computes at registration and afterwards only on an explicit
 * POST /questions/:id/recompute. Two values, and only these two: the SDK
 * validates the field against them, so the meaning of "on-change" moves
 * rather than the vocabulary.
 */
export type QuestionRecompute = "snapshot" | "on-change";

/**
 * Closed vocabulary for the machine-readable failure class. Deliberately
 * coarse: it is served to readers of the derived scope through the status
 * route, so it must never carry a scope name, the question or provider
 * detail. `inference_unavailable` is the one transient class (the scheduler
 * retries it); everything else stays failed until a source change or an
 * explicit recompute.
 */
export type QuestionErrorCode =
  "inference_unavailable" | "source_missing" | "grant_invalid" | "internal";

/** Who registered the question; a builder is bound to the write grant. */
export type QuestionRegisteredBy =
  | { kind: "owner" }
  | { kind: "builder"; builder: `0x${string}`; grantId: string };

export interface QuestionRegistration {
  questionId: string;
  derivedScope: string;
  sourceScopes: string[];
  /** The prompt template text (the builder's question). */
  question: string;
  /** Model override; null = the provider's default. */
  model: string | null;
  /**
   * The declared shape of the answer, enforced at compute time; null = the
   * free-text answer (the original behavior).
   */
  answerShape: AnswerShape | null;
  recompute: QuestionRecompute;
  registeredBy: QuestionRegisteredBy;
  status: QuestionStatus;
  /** Short failure reason (never the prompt or the data). Null unless failed. */
  error: string | null;
  /** Machine-readable failure class; null unless failed. */
  errorCode: QuestionErrorCode | null;
  createdAt: string;
  updatedAt: string;
  lastComputedAt: string | null;
  /** Local index version of the derived record the last compute wrote. */
  derivedVersion: number | null;
  derivedCollectedAt: string | null;
}

/** The store assigns a new identity each time a question is inserted. */
export interface StoredQuestionRegistration extends QuestionRegistration {
  generation: string;
}

export type QuestionRegistrationPatch = Partial<
  Pick<
    QuestionRegistration,
    | "status"
    | "error"
    | "errorCode"
    | "updatedAt"
    | "lastComputedAt"
    | "derivedVersion"
    | "derivedCollectedAt"
  >
>;

export interface QuestionStoreListFilter {
  derivedScope?: string;
  sourceScope?: string;
  builder?: `0x${string}`;
}

/**
 * Persistence for question registrations. Small and local: registrations
 * never sync (the replica that holds them computes them). Implementations:
 * sqlite (server), a state-store backed map (PS-Lite), in-memory (tests).
 */
export interface QuestionStore {
  list(filter?: QuestionStoreListFilter): Promise<StoredQuestionRegistration[]>;
  get(questionId: string): Promise<StoredQuestionRegistration | null>;
  insert(registration: QuestionRegistration): Promise<void>;
  /** Returns null when the question is gone or its generation no longer matches. */
  update(
    questionId: string,
    patch: QuestionRegistrationPatch,
    expectedGeneration?: string,
  ): Promise<StoredQuestionRegistration | null>;
  delete(questionId: string): Promise<boolean>;
}

/** Public JSON shape of a registration (GET / list / POST responses). */
export interface QuestionRegistrationView {
  questionId: string;
  derivedScope: string;
  sourceScopes: string[];
  question: string;
  model: string | null;
  answerShape: AnswerShape | null;
  recompute: QuestionRecompute;
  registeredBy: QuestionRegisteredBy;
  status: QuestionStatus;
  error: string | null;
  errorCode: QuestionErrorCode | null;
  createdAt: string;
  updatedAt: string;
  lastComputedAt: string | null;
  derivedVersion: number | null;
  derivedCollectedAt: string | null;
}

export function questionRegistrationView(
  registration: QuestionRegistration,
): QuestionRegistrationView {
  return {
    questionId: registration.questionId,
    derivedScope: registration.derivedScope,
    sourceScopes: [...registration.sourceScopes],
    question: registration.question,
    model: registration.model,
    answerShape: cloneAnswerShape(registration.answerShape),
    recompute: registration.recompute,
    registeredBy: registration.registeredBy,
    status: registration.status,
    error: registration.error,
    errorCode: registration.errorCode,
    createdAt: registration.createdAt,
    updatedAt: registration.updatedAt,
    lastComputedAt: registration.lastComputedAt,
    derivedVersion: registration.derivedVersion,
    derivedCollectedAt: registration.derivedCollectedAt,
  };
}
