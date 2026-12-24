import {
  lifetimeObjectUri,
  replicationScopeUri,
  storageLifetimePath,
  versionPageUri,
} from "@opendatalabs/personal-server-ts-core/replication-read-uris";
import { encodeAbiParameters, keccak256 } from "viem";
import {
  parseReplicationRead,
  type ReplicationRead,
} from "../../contracts/replication-read.js";
import type { KeyDeriver } from "../key-deriver.js";
import { configuredOrigin, signRead, type ReadSession } from "./session.js";

export class ReplicationReadRefused extends Error {}

export interface ReplicationReadSignerOptions {
  keys: KeyDeriver;
  /** The audience of each is its origin: https, or http on loopback. */
  gatewayUrl: string;
  storageUrl: string;
  /** Asked before signing and again just before the signature is returned. */
  allowsSource(connector: string): boolean;
}

/** Built from the session: the caller names no owner, chain or address. */
function uriOf(read: ReplicationRead, { owner, chainId }: ReadSession): string {
  switch (read.kind) {
    case "successor":
    case "head":
      return replicationScopeUri(read.kind, owner, read.scope);
    case "versions":
      return versionPageUri({
        ...read,
        owner,
        dataPointId: keccak256(
          encodeAbiParameters(
            [{ type: "address" }, { type: "string" }],
            [owner.toLowerCase() as typeof owner, read.scope],
          ),
        ),
      });
    case "object":
      return lifetimeObjectUri(
        storageLifetimePath({
          chainId,
          ownerAddress: owner,
          lifetime: read.lifetime,
        }),
        read.cipherSha256,
      );
  }
}

/**
 * Signs one GET of a source that moved to record replication, with the server
 * key of the session's owner, when the session may read that source.
 */
export async function signReplicationRead(
  options: ReplicationReadSignerOptions,
  session: ReadSession,
  value: unknown,
): Promise<{ authorization: string }> {
  const parsed = parseReplicationRead(value);
  if (!parsed || !options.allowsSource(parsed.connector))
    throw new ReplicationReadRefused("Read refused");
  const { read, connector } = parsed;
  const aud = configuredOrigin(
    read.kind === "object" ? options.storageUrl : options.gatewayUrl,
  );
  if (aud === null)
    throw new ReplicationReadRefused("Invalid configured origin");
  const authorization = await signRead(
    options.keys,
    session,
    { aud, method: "GET", uri: uriOf(read, session) },
    () => options.allowsSource(connector),
  );
  if (authorization === null)
    throw new ReplicationReadRefused("Permission ended");
  return { authorization };
}
