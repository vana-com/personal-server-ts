/**
 * The requests the front door waits for now. Signatures and reads
 * require a live request with access to the path.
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
  savedSources?: Promise<readonly HostedSourceId[]>;
  readonly releasePositions: Map<string, () => void>;
  /**
   * The objects of moved sources that the front door signed for this request.
   * Their paths hold only hashes, so `access` cannot judge them.
   */
  readonly signedObjects: Set<string>;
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
        releasePositions: new Map(),
        signedObjects: new Set(),
        loads: new Map(),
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
        // send() has handed the answer to the stream, or the caller left.
        // Neither outcome waits for checkpoint I/O.
        for (const release of request.releasePositions.values()) release();
        request.releasePositions.clear();
      }
    },
  };
}
