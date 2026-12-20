import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import {
  failedLoad,
  scopeLoadMessage,
} from "@opendatalabs/personal-server-ts-core/sync";

/** One record, such as a grant, a builder or a server. */
const LOOKUP_LIMIT_MS = 5_000;
const LISTING_LIMIT_MS = 15_000;

function limitOf(method: string): number | null {
  if (/^(get|is)[A-Z]/.test(method)) return LOOKUP_LIMIT_MS;
  if (/^list[A-Z]/.test(method)) return LISTING_LIMIT_MS;
  // To give up on a write would hide whether it happened.
  return null;
}

async function within<T>(limitMs: number, work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new ProtocolError(
                503,
                "GATEWAY_UNAVAILABLE",
                scopeLoadMessage(failedLoad("*", "gateway_unavailable")),
                { retryable: true },
              ),
            ),
          limitMs,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The client, with every read of the Gateway given up after a limit. The SDK
 * takes no signal or timeout, and a read of the owner's data waits for its
 * grant check, so one hung request would hold that read for good.
 */
export function withGatewayDeadlines(client: GatewayClient): GatewayClient {
  return new Proxy(client, {
    get(target, name) {
      const value: unknown = Reflect.get(target, name, target);
      if (typeof value !== "function") return value;
      const call = value as (...args: unknown[]) => Promise<unknown>;
      const limitMs = typeof name === "string" ? limitOf(name) : null;
      if (limitMs === null) return value;
      return (...args: unknown[]) => within(limitMs, call.apply(target, args));
    },
  });
}
