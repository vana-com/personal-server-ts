import { Hono } from "hono";
import { PDPP_VERSION, SUPPORTED_PDPP_VERSIONS } from "../pdpp-version.js";
import { servedContractDescriptor } from "./pdpp-contract-discovery.js";

/** The name a consent surface shows for this resource server when the deployment does not set its own. */
export const PDPP_RESOURCE_NAME = "Vana Personal Server";

export interface PdppWellKnownRouteDeps {
  /** This resource server's own identifier (RFC 9728 §2 `resource`). */
  resource: string;
  /** Base path §8 record endpoints extend from, e.g. "/v1". */
  coreQueryBase: string;
  /** Omit when the authorization-server set is not enumerable (RFC 9728 §2). */
  authorizationServers?: string[];
  /** RFC 9728 `resource_name`; defaults to {@link PDPP_RESOURCE_NAME} so a consent surface always has a name to show. */
  resourceName?: string;
  selfExportSupported?: boolean;
}

export function pdppProtectedResourceMetadata(deps: PdppWellKnownRouteDeps) {
  return {
    resource: deps.resource,
    ...(deps.authorizationServers && {
      authorization_servers: deps.authorizationServers,
    }),
    resource_name: deps.resourceName || PDPP_RESOURCE_NAME,
    pdpp_core_query_base: deps.coreQueryBase,
    pdpp_token_kinds_supported: ["owner", "client"],
    pdpp_self_export_supported: deps.selfExportSupported ?? true,
    pdpp_provider_connect_version: PDPP_VERSION,
    pdpp_served_contracts: SUPPORTED_PDPP_VERSIONS.map((version) =>
      servedContractDescriptor({
        contract: version,
        version,
        compatibleWithCore01: version === "0.1",
        role: "resource_server",
        selector: "PDPP-Version",
        pdpp_core_query_base: deps.coreQueryBase,
        default_contract: PDPP_VERSION,
        malformed_selector_error: "invalid_request",
        unknown_contract_error: "unsupported_version",
        automatically_selects_alternative: false,
      }),
    ),
  };
}

/**
 * Route deps whose origin-bound members may be resolved per request. A
 * Personal Server learns its public (tunnel) origin after boot, so a value
 * captured at mount time would keep naming the local origin and fail a
 * client's RFC 9728 §3.3 check that `resource` equals the URL it fetched.
 */
export interface PdppWellKnownRouteSources extends Omit<
  PdppWellKnownRouteDeps,
  "resource" | "authorizationServers"
> {
  resource: string | (() => string);
  authorizationServers?: string[] | (() => string[]);
}

export function pdppWellKnownRoutes(deps: PdppWellKnownRouteSources): Hono {
  const app = new Hono();
  app.get("/oauth-protected-resource", (c) => {
    const { resource, authorizationServers, ...rest } = deps;
    return c.json(
      pdppProtectedResourceMetadata({
        ...rest,
        resource: typeof resource === "function" ? resource() : resource,
        authorizationServers:
          typeof authorizationServers === "function"
            ? authorizationServers()
            : authorizationServers,
      }),
    );
  });
  return app;
}
