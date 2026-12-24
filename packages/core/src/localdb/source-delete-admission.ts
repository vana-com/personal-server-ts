import { ProtocolError } from "../errors/catalog.js";
import type { SqlReader } from "./driver.js";

export interface SourceDeleteIntent {
  readonly id: string;
  readonly connector: string;
  readonly sourceIds: readonly string[];
  readonly scopes: readonly string[];
  readonly candidates: readonly string[];
  readonly instances: readonly string[];
}

export type SourceWriteTarget =
  | { readonly sourceId: string | null; readonly instance: string }
  | { readonly scope: string }
  | { readonly connector: string }
  | { readonly allSources: true };

export class SourceWriteFencedError extends ProtocolError {
  constructor(readonly deleteId: string) {
    super(
      409,
      "SOURCE_DELETE_IN_PROGRESS",
      "This source is being deleted. Retry after deletion finishes.",
    );
  }
}

function covers(
  intent: SourceDeleteIntent,
  target: SourceWriteTarget,
): boolean {
  if ("allSources" in target) return true;
  if ("scope" in target) return intent.scopes.includes(target.scope);
  if ("connector" in target)
    return intent.candidates.includes(target.connector);
  return (
    (target.sourceId !== null && intent.sourceIds.includes(target.sourceId)) ||
    intent.instances.includes(target.instance)
  );
}

/** Call inside the writer's transaction, seal or connection queue. */
export function createSourceDeleteAdmission(
  read: () => readonly SourceDeleteIntent[],
) {
  const running = new Map<Promise<void>, SourceWriteTarget>();
  const check = (target: SourceWriteTarget): void => {
    const intent = read().find((intent) => covers(intent, target));
    if (intent) throw new SourceWriteFencedError(intent.id);
  };
  return {
    check,
    async write<T>(
      target: SourceWriteTarget,
      commit: () => T | Promise<T>,
    ): Promise<T> {
      check(target);
      // Register before invoking the callback, including any synchronous prefix.
      let resolve!: () => void;
      const promise = new Promise<void>((done) => {
        resolve = done;
      });
      running.set(promise, target);
      try {
        return await commit();
      } finally {
        running.delete(promise);
        resolve();
      }
    },
    async drain(intent: SourceDeleteIntent): Promise<void> {
      await Promise.all(
        [...running]
          .filter(([, target]) => covers(intent, target))
          .map(([settled]) => settled),
      );
    },
  };
}

export type SourceDeleteAdmission = ReturnType<
  typeof createSourceDeleteAdmission
>;

export interface SourceDeleteJournal {
  readonly admission: SourceDeleteAdmission;
  pending(): readonly SourceDeleteIntent[];
  prepare(plan: () => SourceDeleteIntent | null): SourceDeleteIntent | null;
  complete(intent: SourceDeleteIntent, reset: () => void): void;
  run<T>(intent: SourceDeleteIntent, work: () => Promise<T>): Promise<T | null>;
}

/** A local delete of the connector is under way: nothing is published. */
export async function hasDeleteIntent(
  deps: { readonly db: SqlReader },
  connector: string,
): Promise<boolean> {
  const rows = await deps.db.query(
    "SELECT 1 FROM delete_intents WHERE connector=?",
    [connector],
  );
  return rows.length > 0;
}
