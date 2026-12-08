import type { RequestSigner } from "../signing/request-signer.js";
import type { LifetimeCustodyPort } from "../stream-sync/lifetime-custody.js";
import type { StreamLogAttempt } from "./log-replication-evidence.js";

export type ReplicationProtocolProofRefusal =
  "not-qualified" | "setting-off" | "owner-mismatch" | "writer-unauthorised";

export interface SeedAttachmentLoss {
  readonly stream: string;
  readonly blobId: string;
}

export interface SeedReplicationReport {
  readonly attachmentLossCount: number;
  readonly attachmentLosses: readonly SeedAttachmentLoss[];
}

export type SeedReplicationLifetimeResult =
  | {
      readonly kind: "activated";
      readonly connectionId: string;
      readonly lifetime: string;
      /** The original seeding device retains this report across restart. */
      readonly report: SeedReplicationReport | null;
    }
  | {
      readonly kind: "refused";
      readonly code:
        | ReplicationProtocolProofRefusal
        | "host-unavailable"
        | "gateway-refused"
        | "connection-not-found";
    }
  | {
      readonly kind: "retry";
      readonly code:
        | "legacy-basis-unavailable"
        | "legacy-head-moved"
        | "legacy-head-not-finalized"
        | "gateway-unavailable";
    };

export type SeedReplicationLifetime = (input: {
  readonly connectionId: string;
}) => Promise<SeedReplicationLifetimeResult>;

export interface StreamSyncReplicationHost {
  /** Account issuer refusals reject with an Error carrying a ReplicationProtocolProofRefusal code. */
  protocolProof(
    attempt: StreamLogAttempt,
    writer: `0x${string}`,
    signal?: AbortSignal,
  ): Promise<`0x${string}`>;
  /** Receives the exact Gateway control scope and a signing capability. */
  custody(
    lifetime: string,
    requestSigner: RequestSigner,
  ): LifetimeCustodyPort & { readonly storagePath: string };
  activateConnection?(input: {
    readonly connectionId: string;
    readonly seedReplicationLifetime: SeedReplicationLifetime;
  }): void | Promise<void>;
}

export class ReplicationBootError extends Error {
  constructor(
    readonly missing:
      "gatewayReceiptSigner" | "storageEraseSigner" | "ownerRequestSigner",
  ) {
    super(`Stream Sync replication requires ${missing}`);
    this.name = "ReplicationBootError";
  }
}

export function assertReplicationSignerPins(options?: {
  streamSyncReplicationHost?: StreamSyncReplicationHost;
  gatewayReceiptSigner?: string;
  storageEraseSigner?: string;
}) {
  if (!options?.streamSyncReplicationHost) return;
  for (const key of ["gatewayReceiptSigner", "storageEraseSigner"] as const) {
    const address = options[key];
    if (
      !address ||
      !/^0x[0-9a-f]{40}$/i.test(address) ||
      /^0x0{40}$/i.test(address)
    )
      throw new ReplicationBootError(key);
  }
}
