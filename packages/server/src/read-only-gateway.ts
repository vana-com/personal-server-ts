import type { GatewayClient } from "@opendatalabs/vana-sdk/node";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";

/** The client with its reads alone, for a server that must change nothing. */
export function readOnlyGateway(client: GatewayClient): GatewayClient {
  return new Proxy(client, {
    get(target, name) {
      const value: unknown = Reflect.get(target, name, target);
      if (typeof value !== "function" || typeof name !== "string") return value;
      if (/^(get|is|list)[A-Z]/.test(name)) return value.bind(target);
      return async () => {
        throw new ProtocolError(
          409,
          "READ_ONLY_SERVER",
          "This server is read-only.",
        );
      };
    },
  });
}

/**
 * The client, with a `getServer` that can be given up: the SDK's takes no
 * signal, so a check that nobody waits for would keep its request open.
 */
export function withCancellableServerLookup(
  client: GatewayClient,
  gatewayUrl: string,
  fetchImpl: typeof fetch = (input, init) => fetch(input, init),
): GatewayClient {
  const base = gatewayUrl.replace(/\/+$/, "");
  type Server = Awaited<ReturnType<GatewayClient["getServer"]>>;
  return {
    ...client,
    async getServer(
      address: string,
      options?: { signal?: AbortSignal },
    ): Promise<Server> {
      const response = await fetchImpl(
        `${base}/v1/servers/${encodeURIComponent(address)}`,
        { signal: options?.signal },
      );
      if (response.status === 404) return null;
      if (!response.ok)
        throw new Error(
          `Gateway error: ${response.status} ${response.statusText}`,
        );
      return ((await response.json()) as { data: Server }).data;
    },
  };
}
