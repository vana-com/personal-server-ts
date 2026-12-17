import type { FleetAssignment } from "../fleet/contracts.js";
/** Agent-local HTTP request and response shapes. */

import type { Address } from "viem";
import type { UserPsId } from "../identity/paths.js";
import type { ClaimResponse } from "../jobs/types.js";

/** Moved to packages/front-door. Re-exported here until this package is deleted. */
export type {
  IdentityRequestBody,
  SealRequestBody,
  SealResult,
} from "@opendatalabs/personal-server-ts-front-door/keys/delivery/types";

export interface ResultSigningRequestBody {
  jobId: string;
  chainId: number;
  owner?: Address;
  byteLength: number;
  /** Canonical Web3Signed body hash: `sha256:<64 lowercase hex>`. */
  bodyHash: string;
}

export type PrewarmRequestBody = ClaimResponse["identity"] & {
  scope: string;
};

export interface ActiveSandboxJob {
  assignment?: FleetAssignment;
  jobId: string;
  chainId: number;
  owner: Address;
  userPsId: UserPsId;
  epoch: number;
  serverAddress: Address;
}

export type SandboxJobLookup =
  | { kind: "unauthorized" }
  | { kind: "inactive" }
  | { kind: "active"; job: ActiveSandboxJob };

export interface HealthResponse {
  /** The five dstack fields are absent together, and only while `dstack` is
   * set: health answers within its budget whether or not the guest agent did. */
  appId?: string;
  composeHash?: string;
  instanceId?: string;
  nodeId: string | null;
  osImageHash?: string;
  osVersion?: string;
  /** Set to "unreachable" when the dstack guest agent has not answered once. */
  dstack?: string;
  activeSandboxes: number;
  draining: boolean;
  /** Signed-bundle window. Null issuance means this agent runs unsigned;
   * a null expiry on a signed bundle is the deployment-lifetime policy. */
  configIssuedAt: string | null;
  configExpiresAt: string | null;
}
