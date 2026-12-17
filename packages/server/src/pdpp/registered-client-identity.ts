import type { RegisteredClientMetadata } from "@opendatalabs/personal-server-ts-core/pdpp";
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";

type ClientRegistration = Readonly<ServerConfig["pdpp"]["clients"][number]>;

/** Freeze operator-authored display metadata for this boot, separately from redirect admission. */
export function registeredClientIdentities(
  clients: readonly ClientRegistration[],
): ReadonlyMap<string, RegisteredClientMetadata> {
  const seen = new Set<string>();
  const identities = new Map<string, RegisteredClientMetadata>();
  for (const client of clients) {
    // The redirect registry uses find(): only the first exact client ID is registered.
    if (seen.has(client.clientId)) continue;
    seen.add(client.clientId);
    if (
      client.client_name === undefined &&
      client.client_uri === undefined &&
      client.logo_uri === undefined &&
      client.app_approved !== true
    )
      continue;

    // Approval must never make the client's inline name or links appear
    // operator-authored. In the absence of a configured name, use the ID.
    identities.set(client.clientId, {
      client_id: client.clientId,
      display: {
        name: client.client_name ?? client.clientId,
        ...(client.client_uri && { uri: client.client_uri }),
        ...(client.logo_uri && { logo_uri: client.logo_uri }),
      },
      approved: client.app_approved === true,
    });
  }
  return identities;
}
