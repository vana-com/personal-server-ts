import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  GRANT_LIVENESS_TIMEOUT_MS,
  withTimeout,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";

/** What the Gateway is asked to learn who may read. */
const ACCESS_LOOKUPS: ReadonlySet<string | symbol> = new Set([
  "getBuilder",
  "getGrant",
  "isRegisteredBuilder",
  "listGrantsByUser",
] satisfies Array<keyof GatewayClient>);

/** The caller's access changed, or could not be looked up in time. */
export function accessNotConfirmed(cause?: unknown): ProtocolError {
  const error = new ProtocolError(
    503,
    "ACCESS_NOT_CONFIRMED",
    "This server could not confirm your access to this data. Try again.",
    { retryable: true },
  );
  error.cause = cause;
  return error;
}

/**
 * One look at someone's access, given up after a limit. A refusal is an answer
 * and passes. Anything else failed to look: it says nothing about the access.
 */
export async function lookUpAccess<T>(look: () => Promise<T>): Promise<T> {
  try {
    return await withTimeout(look(), GRANT_LIVENESS_TIMEOUT_MS, "grant check");
  } catch (err) {
    throw err instanceof ProtocolError ? err : accessNotConfirmed(err);
  }
}

/** `gateway`, where no access lookup can stall or look like another failure. */
export function withAccessLookups(gateway: GatewayClient): GatewayClient {
  return new Proxy(gateway, {
    get(target, name) {
      const value: unknown = Reflect.get(target, name, target);
      if (typeof value !== "function" || !ACCESS_LOOKUPS.has(name))
        return value;
      const call = value as (...args: unknown[]) => Promise<unknown>;
      return (...args: unknown[]) =>
        lookUpAccess(() => call.apply(target, args));
    },
  });
}
