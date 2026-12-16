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
