import { AsyncLocalStorage } from "node:async_hooks";
import { installContractSelectionSink } from "./pdpp-contract-selection-hook.js";
import { installFieldStepSink } from "./pdpp-field-step-hook.js";
import type {
  PdppLookupKind,
  PdppLookupObservation,
} from "./pdpp-lookup-trace.js";

/**
 * The observation for the request being served, visible to the dependency
 * seams without threading it through every route. Present only when the
 * deployment started the lookup recorder (PDPP_LOOKUP_TRACE=1); otherwise no
 * seam is wrapped and nothing here runs.
 */
export interface PdppLookupRequestContext {
  readonly observation: PdppLookupObservation;
  /** The digest of the served contract for a supported version selector. */
  readonly contractDigestFor: (version: string) => string | undefined;
}

const storage = new AsyncLocalStorage<PdppLookupRequestContext>();
// The portable query and storage code reports a field step through this sink; it records for the request being served.
installFieldStepSink((step) => storage.getStore()?.observation.field(step));
const selectionNoted = new WeakSet<PdppLookupObservation>();
// The portable version negotiation reports the contract it selected through this sink.
installContractSelectionSink(recordContractSelection);

export function runWithLookupObservation<T>(
  context: PdppLookupRequestContext,
  run: () => Promise<T>,
): Promise<T> {
  return storage.run(context, run);
}

/** Record one lookup for the current request, if a trace is running. */
export function noteLookup(kind: PdppLookupKind): void {
  storage.getStore()?.observation.lookup(kind);
}

/**
 * Record which contract the server tried for the current request: the exact
 * selected version, or null when the selector named no supported contract.
 */
function recordContractSelection(
  version: string | null,
  requested?: string | null,
): void {
  const context = storage.getStore();
  if (!context) return;
  if (requested) context.observation.recordRequestedVersion(requested);
  // Overlapping route patterns can run the negotiation twice for one request;
  // the first answer is the one the server acted on.
  if (selectionNoted.has(context.observation)) return;
  selectionNoted.add(context.observation);
  const digest =
    version === null ? undefined : context.contractDigestFor(version);
  if (version === null) context.observation.recordNoContractSelected();
  else if (digest !== undefined)
    context.observation.recordContractAttempt(digest);
}

// Capture the request that made the call, not a later settlement context.
function observeLookup(kind: PdppLookupKind, run: () => unknown): unknown {
  const observation = storage.getStore()?.observation;
  if (!observation) return run();
  let result: unknown;
  try {
    result = run();
  } catch (error) {
    observation.lookup(kind);
    throw error;
  }
  if (result instanceof Promise) {
    return result.then(
      (value) => {
        observation.lookup(kind);
        return value;
      },
      (error: unknown) => {
        observation.lookup(kind);
        throw error;
      },
    );
  }
  observation.lookup(kind);
  return result;
}

/**
 * Wrap a dependency so each call to one of its functions is one lookup of
 * `kind` for the current request. A function-valued dependency counts its
 * own call and wraps what it returns. Results that are neither objects nor
 * functions pass through untouched; a promise resolves to the real value.
 */
export function traceLookups<T>(target: T, kind: PdppLookupKind): T {
  if (
    target === null ||
    (typeof target !== "object" && typeof target !== "function")
  )
    return target;
  return new Proxy(target as object, {
    get(real, property) {
      const value = Reflect.get(real, property, real);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) =>
        observeLookup(kind, () => value.apply(real, args));
    },
    apply(real, thisArg, args) {
      const result = observeLookup(kind, () =>
        Reflect.apply(real as (...a: unknown[]) => unknown, thisArg, args),
      );
      return result !== null &&
        typeof result === "object" &&
        !(result instanceof Promise)
        ? traceLookups(result, kind)
        : result;
    },
  }) as T;
}
