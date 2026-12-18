/**
 * The requests the front door waits for now. A signature, a saved position and a
 * read all need one: without a request that may read a path, nothing of it is
 * asked for, and what is under way ends.
 */
import type { HostedSourceId } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { AsyncLocalStorage } from "node:async_hooks";
import type { HostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import type { ScopeLoad } from "@opendatalabs/personal-server-ts-core/sync";

export interface LiveRequest {
  readonly id: string;
  /** Aborts when the front door leaves, or at its deadline. */
  readonly signal: AbortSignal;
  /** Set once the grants of the request were checked here. */
  refused?: boolean;
  positionFailed?: boolean;
  savedSources?: Promise<HostedSourceId[]>;
  readonly positionKeys: Set<string>;
  access?: HostedReadAccess;
  /** The last load of each scope it asked for. */
  readonly loads: Map<string, ScopeLoad>;
  /** The scopes whose data is in its answer. */
  readonly read: Set<string>;
}

export interface LiveRequests {
  /** Rejects when `signal` aborts, also if `work` does not listen to it. */
  run<T>(
    request: Pick<LiveRequest, "id" | "signal">,
    work: (request: LiveRequest) => Promise<T>,
  ): Promise<T>;
  has(id: string): boolean;
  /** The request this code runs for, if it is still live. */
  current(): LiveRequest | undefined;
  close(): void;
}

export function createLiveRequests(): LiveRequests {
  const live = new Map<string, LiveRequest>();
  const running = new AsyncLocalStorage<LiveRequest>();
  const closed = new AbortController();
  return {
    close: () => closed.abort(),
    has: (id) => live.has(id),
    current() {
      const request = running.getStore();
      return request && live.get(request.id) === request ? request : undefined;
    },
    async run({ id, signal }, work) {
      signal = AbortSignal.any([signal, closed.signal]);
      signal.throwIfAborted();
      const done = new AbortController();
      const request: LiveRequest = {
        id,
        signal: AbortSignal.any([signal, done.signal]),
        loads: new Map(),
        positionKeys: new Set(),
        read: new Set(),
      };
      live.set(id, request);
      let leave = () => {};
      const left = new Promise<never>((_, reject) => {
        leave = () => {
          live.delete(id);
          reject(signal.reason as Error);
        };
        signal.addEventListener("abort", leave, { once: true });
      });
      try {
        return await Promise.race([
          running.run(request, () => work(request)),
          left,
        ]);
      } finally {
        signal.removeEventListener("abort", leave);
        live.delete(id);
        done.abort();
      }
    },
  };
}
