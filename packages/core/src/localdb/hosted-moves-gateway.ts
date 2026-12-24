import type { GatewayClient } from "@opendatalabs/vana-sdk/browser";
import type { Address } from "viem";
import { createVersionInventoryClient } from "../additions/version-inventory.js";
import type { ServerConfig } from "../schemas/server-config.js";
import type { RequestSigner } from "../signing/request-signer.js";
import { createStorageLifetimeReader } from "../stream-sync/lifetime-objects.js";
import type { HostedMovesPort } from "./hosted-moves.js";
import { createGatewayStreamLogEvidence } from "./log-gateway-evidence.js";
import { createGatewaySuccessorRead } from "./log-successor-read.js";
import { registeredWriterAuthority } from "./writer-authority.js";

export type { HostedMovesPort } from "./hosted-moves.js";

/**
 * One read of a source that moved, by name. A program without a key hands this
 * to the one that signs, which builds the address itself.
 */
export type HostedReplicationRead =
  | { readonly kind: "successor"; readonly scope: string }
  | {
      readonly kind: "versions";
      readonly scope: string;
      readonly after: string;
      readonly limit: number;
    }
  | {
      readonly kind: "object";
      readonly lifetime: string;
      readonly cipherSha256: string;
    };

export interface HostedReplicationReadRequest {
  readonly read: HostedReplicationRead;
  /** What the signature must cover, for a host that signs itself. */
  readonly aud: string;
  readonly uri: string;
}

/** The read an address names. The signer builds the address again from it. */
function readOf(uri: string, lifetime?: string): HostedReplicationRead {
  const { pathname, searchParams } = new URL(uri, "https://gateway.invalid");
  if (lifetime !== undefined)
    return {
      kind: "object",
      lifetime,
      cipherSha256: `0x${pathname.slice(pathname.lastIndexOf("/") + 1)}`,
    };
  const scope = searchParams.get("scope") ?? "";
  if (pathname === "/v1/replication/successor")
    return { kind: "successor", scope };
  if (/^\/v1\/data\/0x[0-9a-f]{64}\/versions$/.test(pathname))
    return {
      kind: "versions",
      scope,
      after: searchParams.get("after") ?? "",
      limit: Number(searchParams.get("limit")),
    };
  throw new Error("a hosted reader asked for a read that has no name");
}

/**
 * What a hosted reader needs to follow moved sources, from the Gateway and
 * Storage alone. It asks no chain: the Gateway's signed decision is final here.
 */
export function createGatewayHostedMoves(input: {
  readonly gateway: ServerConfig["gateway"];
  readonly gatewayReceiptSigner: Address;
  readonly storage: { readonly url: string; readonly audience?: string };
  readonly owner: Address;
  readonly gatewayClient: Pick<GatewayClient, "getServer">;
  readonly authorize: (read: HostedReplicationReadRequest) => Promise<string>;
  readonly fetch: typeof globalThis.fetch;
}): HostedMovesPort {
  const { gateway, owner, fetch } = input;
  const origin = new URL(gateway.url).origin;
  const signerOf = (lifetime?: string): RequestSigner => ({
    async signRequest({ aud, method, uri, body }) {
      if (method !== "GET" || body)
        throw new Error("a hosted reader writes nothing");
      return input.authorize({ read: readOf(uri, lifetime), aud, uri });
    },
  });
  const requestSigner = signerOf();
  const authority = registeredWriterAuthority(input.gatewayClient, owner);
  const evidence = createGatewayStreamLogEvidence({
    origin,
    chainId: gateway.chainId,
    registry: gateway.contracts.dataRegistry as Address,
    gatewayReceiptSigner: input.gatewayReceiptSigner,
    finality: "gateway-signed",
    inventory: createVersionInventoryClient({
      gatewayUrl: origin,
      ownerAddress: owner,
      ownerSigner: requestSigner,
      fetch,
    }),
    writerAuthority: ({ writer }) => authority(writer),
    custody: (lifetime) => ({
      get: createStorageLifetimeReader({
        endpoint: input.storage.url,
        audience: input.storage.audience,
        chainId: gateway.chainId,
        ownerAddress: owner,
        lifetime,
        requestSigner: signerOf(lifetime),
        fetch,
      }).get,
      create: () => Promise.reject(new Error("a hosted reader writes nothing")),
    }),
  });
  return {
    evidence,
    successor: createGatewaySuccessorRead({
      origin,
      ownerAddress: owner,
      requestSigner,
      verifySuccessor: evidence.verifySuccessor,
      fetch,
    }),
  };
}
