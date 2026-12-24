/**
 * The path and query of each read of a source that moved to record
 * replication. A signature covers this exact text, so the program that sends a
 * read and the one that signs it both build it here.
 */
import { ciphertextSha256 } from "./log-metadata.js";

type Address = `0x${string}`;

export function storageLifetimePath(input: {
  readonly chainId: number;
  readonly ownerAddress: Address;
  readonly lifetime: string;
}): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(input.ownerAddress))
    throw new Error("Invalid replication owner address");
  if (!Number.isSafeInteger(input.chainId) || input.chainId < 1)
    throw new Error("Invalid replication chain");
  if (!input.lifetime) throw new Error("Missing replication lifetime");
  const lifetimeKey = ciphertextSha256(
    new TextEncoder().encode(input.lifetime),
  ).slice(2);
  return `/v1/chains/${input.chainId}/replication-v1/${input.ownerAddress.toLowerCase()}/${lifetimeKey}`;
}

export const lifetimeObjectUri = (
  lifetimePath: string,
  cipherSha256: string,
): string => `${lifetimePath}/${cipherSha256.slice(2)}`;

/** `route` as the Gateway names it, for one scope of `owner`. */
export const replicationScopeUri = (
  route: "legacy-basis" | "successor" | "head",
  owner: string,
  scope: string,
): string =>
  `/v1/replication/${route}?${new URLSearchParams({ ownerAddress: owner.toLowerCase(), scope })}`;

/** One page of a scope's versions. */
export const versionPageUri = (input: {
  readonly dataPointId: string;
  readonly owner: string;
  readonly scope: string;
  readonly after: string;
  readonly limit: number;
}): string =>
  `/v1/data/${input.dataPointId}/versions?${new URLSearchParams({ user: input.owner.toLowerCase(), scope: input.scope, after: input.after, limit: String(input.limit) })}`;
