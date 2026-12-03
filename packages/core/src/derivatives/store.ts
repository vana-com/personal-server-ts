import { cloneAnswerShape } from "./answer-shape.js";
import type {
  QuestionRegistration,
  QuestionRegistrationPatch,
  QuestionStore,
  QuestionStoreListFilter,
  StoredQuestionRegistration,
} from "./types.js";

function clone(
  registration: StoredQuestionRegistration,
): StoredQuestionRegistration {
  return {
    ...registration,
    // Registrations persisted before the field existed load as null.
    errorCode: registration.errorCode ?? null,
    answerShape: cloneAnswerShape(registration.answerShape ?? null),
    sourceScopes: [...registration.sourceScopes],
    registeredBy: { ...registration.registeredBy },
  };
}

export function matchesQuestionFilter(
  registration: QuestionRegistration,
  filter: QuestionStoreListFilter | undefined,
): boolean {
  if (!filter) return true;
  if (filter.derivedScope && registration.derivedScope !== filter.derivedScope)
    return false;
  if (
    filter.sourceScope &&
    !registration.sourceScopes.includes(filter.sourceScope)
  )
    return false;
  if (filter.builder) {
    const by = registration.registeredBy;
    if (
      by.kind !== "builder" ||
      by.builder.toLowerCase() !== filter.builder.toLowerCase()
    )
      return false;
  }
  return true;
}

/** Oldest first, the order every store lists in. */
export function sortQuestions<T extends QuestionRegistration>(
  registrations: T[],
): T[] {
  return [...registrations].sort(
    (a, b) =>
      a.createdAt.localeCompare(b.createdAt) ||
      a.questionId.localeCompare(b.questionId),
  );
}

/**
 * Map-backed store. The PS-Lite store wraps it with persistence; tests use
 * it as is.
 */
export function createInMemoryQuestionStore(
  options: {
    /** Called after every mutation with the full current list. */
    onChange?: (registrations: StoredQuestionRegistration[]) => Promise<void>;
    initial?: Array<
      QuestionRegistration &
        Partial<Pick<StoredQuestionRegistration, "generation">>
    >;
  } = {},
): QuestionStore {
  const byId = new Map<string, StoredQuestionRegistration>();
  for (const registration of options.initial ?? []) {
    byId.set(
      registration.questionId,
      clone({
        ...registration,
        generation: registration.generation ?? crypto.randomUUID(),
      }),
    );
  }
  async function changed(): Promise<void> {
    if (!options.onChange) return;
    await options.onChange(sortQuestions([...byId.values()]).map(clone));
  }
  return {
    async list(filter) {
      return sortQuestions(
        [...byId.values()].filter((registration) =>
          matchesQuestionFilter(registration, filter),
        ),
      ).map(clone);
    },
    async get(questionId) {
      const registration = byId.get(questionId);
      return registration ? clone(registration) : null;
    },
    async insert(registration) {
      if (byId.has(registration.questionId)) {
        throw new Error(
          `Question ${registration.questionId} is already registered`,
        );
      }
      byId.set(
        registration.questionId,
        clone({ ...registration, generation: crypto.randomUUID() }),
      );
      await changed();
    },
    async update(
      questionId,
      patch: QuestionRegistrationPatch,
      expectedGeneration,
    ) {
      const current = byId.get(questionId);
      if (
        !current ||
        (expectedGeneration !== undefined &&
          current.generation !== expectedGeneration)
      )
        return null;
      const next = { ...current, ...patch };
      byId.set(questionId, next);
      await changed();
      if (
        expectedGeneration !== undefined &&
        byId.get(questionId)?.generation !== expectedGeneration
      ) {
        return null;
      }
      return clone(next);
    },
    async delete(questionId) {
      const existed = byId.delete(questionId);
      if (existed) await changed();
      return existed;
    },
  };
}
