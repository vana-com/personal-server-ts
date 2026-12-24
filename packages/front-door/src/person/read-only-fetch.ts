import type { LiveRequests } from "./live-requests.js";

/**
 * The one way out of the program. It reads from the Gateway and from storage,
 * for a live request, and from nowhere else; it never sends a body or follows a
 * redirect.
 */
export function createReadOnlyFetch(options: {
  readonly fetch: typeof fetch;
  readonly gatewayUrl: string;
  readonly storageUrl: string;
  readonly requests: LiveRequests;
}): typeof fetch {
  const { gatewayUrl, storageUrl, requests } = options;
  return async (input, init) => {
    const isRequest = input instanceof Request;
    const url = new URL(isRequest ? input.url : input);
    const method = (
      init?.method ?? (isRequest ? input.method : "GET")
    ).toUpperCase();
    const body = init?.body ?? (isRequest ? input.body : null);
    const isStorage = url.origin === storageUrl;
    if (
      (method !== "GET" && method !== "HEAD") ||
      body != null ||
      (!isStorage && url.origin !== gatewayUrl)
    )
      throw new TypeError("This program only reads");
    const current = requests.current();
    if (
      !current ||
      (isStorage &&
        !current.access?.mayReadPath(url.pathname) &&
        !current.signedObjects.has(url.pathname))
    )
      throw new Error("No active request for this read");
    const wanted = current.signal;
    wanted.throwIfAborted();
    const own = init?.signal ?? (isRequest ? input.signal : undefined);
    return options.fetch(input, {
      ...init,
      redirect: "error",
      signal: own ? AbortSignal.any([own, wanted]) : wanted,
    });
  };
}
