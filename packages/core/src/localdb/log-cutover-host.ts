import {
  getChainConfig,
  type GatewayClient,
} from "@opendatalabs/vana-sdk/browser";
import { createPublicClient, http, type Address } from "viem";
import { createVersionInventoryClient } from "../additions/version-inventory.js";
import type { ServerConfig } from "../schemas/server-config.js";
import type { RequestSigner } from "../signing/request-signer.js";
import { storageLifetimePath } from "../stream-sync/replication-read-uris.js";
import type { StreamSyncSigner } from "../stream-sync/ports.js";
import { createGatewayCutoverReads } from "./log-cutover-reads.js";
import type { LocalReplicationCutover } from "./log-cutover-state.js";
import { createGatewayStreamLogEvidence } from "./log-gateway-evidence.js";
import {
  createGatewayStreamLogWriter,
  type GatewayWriterE2eFaults,
} from "./log-gateway-writer.js";
import { sameHash } from "./log-replication-evidence.js";
import type { StreamSyncReplicationHost } from "./replication-host.js";

/** Both hosts keep the registered signing account inside Personal Server. */
export function createGatewayReplicationCutover(input: {
  readonly gateway: ServerConfig["gateway"];
  readonly gatewayReceiptSigner?: Address;
  readonly host?: StreamSyncReplicationHost;
  readonly owner: Address;
  readonly writer: Address;
  readonly requestSigner: RequestSigner;
  readonly signer: StreamSyncSigner;
  readonly gatewayClient: Pick<GatewayClient, "getServer">;
  readonly fetch?: typeof globalThis.fetch;
  /** End-to-end runs only; a host passes it from its e2e configuration. */
  readonly e2eFaults?: GatewayWriterE2eFaults;
}): LocalReplicationCutover | undefined {
  const { gateway, gatewayReceiptSigner, host, owner, requestSigner } = input;
  if (!host || !gatewayReceiptSigner) return undefined;
  const chain = getChainConfig(gateway.chainId);
  if (!chain) return undefined;
  const origin = new URL(gateway.url).origin;
  const rpc = createPublicClient({ chain, transport: http() });
  const authority = async (writer: string) => {
    if (sameHash(writer, owner)) return "current";
    try {
      const registration = await input.gatewayClient.getServer(writer);
      if (!registration) return "unknown";
      return sameHash(registration.ownerAddress, owner) &&
        sameHash(registration.serverAddress, writer) &&
        !registration.revokedAt
        ? "current"
        : "revoked";
    } catch {
      return "unknown";
    }
  };
  const writer = createGatewayStreamLogWriter({
    origin,
    signer: input.signer,
    requestSigner,
    canSubmit: async (attempt) =>
      sameHash(attempt.owner, owner) &&
      (await authority(input.writer)) === "current",
    protocolProof: (attempt) => host.protocolProof(attempt, input.writer),
    fetch: input.fetch,
    e2eFaults: input.e2eFaults,
  });
  const replication = createGatewayStreamLogEvidence({
    origin,
    chainId: gateway.chainId,
    registry: gateway.contracts.dataRegistry as Address,
    gatewayReceiptSigner,
    finality: rpc,
    inventory: createVersionInventoryClient({
      gatewayUrl: origin,
      ownerAddress: owner,
      ownerSigner: requestSigner,
      fetch: input.fetch,
    }),
    writerAuthority: (receipt) => authority(receipt.writer),
    custody(lifetime) {
      const custody = host.custody(lifetime, requestSigner);
      const expected = storageLifetimePath({
        chainId: gateway.chainId,
        ownerAddress: owner,
        lifetime,
      });
      if (custody.storagePath !== expected)
        throw new Error(
          "Replication custody path differs from the Storage erase target",
        );
      return custody;
    },
    writer,
  });
  return {
    replication,
    reads: createGatewayCutoverReads({
      origin,
      ownerAddress: owner,
      requestSigner,
      verifySuccessor: replication.verifySuccessor,
      fetch: input.fetch,
    }),
    activateConnection: host.activateConnection?.bind(host),
  };
}
