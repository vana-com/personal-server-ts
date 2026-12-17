import { randomBytes } from "node:crypto";
import type { FleetAssignment } from "../fleet/contracts.js";
import { fleetSandboxKey } from "../fleet/worker-key.js";
import type {
  ECIESEncrypted,
  ECIESProvider,
} from "@opendatalabs/vana-sdk/crypto/ecies/interface";
import { getAddress, toHex, type Address, type Hex } from "viem";
import type { DstackClient } from "../dstack/client.js";
import { decryptEcies } from "../agent/ecies.js";
import { userPsId } from "../identity/paths.js";
import {
  deriveEnclaveAccount,
  deriveEnclaveIdentity,
  deriveEnclaveKey,
} from "../identity/wallet.js";
import { signAccessReceipt, type JobAccessRecord } from "./access-receipt.js";
import { isNonTransientDockerSandboxError } from "../sandbox/docker-runtime.js";
import { SandboxSyncBlockedError } from "../sandbox/probes.js";
import type { SandboxRegistry } from "../sandbox/registry.js";
import type { SandboxSpec } from "../sandbox/runtime.js";
import type {
  SandboxContracts,
  SandboxStreamReads,
} from "../agent/bootstrap.js";
import {
  decodeDrkSecret,
  sealedSecretVersion,
  unsealOwnerSecret,
} from "../sealing/owner-secret.js";
import { NODE_FAULT, type JobLogger, type JobRunResult } from "./claim-loop.js";
import { LeaseLostError, type GatewayClient } from "./gateway-client.js";
import {
  JobEnvelopeError,
  openJobRequest,
  type ClaimResponse,
  type JobExecuteError,
  type JobExecuteResponse,
  type JobRequestEnvelope,
} from "./types.js";

const EXECUTE_PATH = "/enclave/v1/jobs/execute";
const AUTHORIZATION_HEADER = "Authorization";
const CONTENT_TYPE_HEADER = "Content-Type";
const BEARER_PREFIX = "Bearer ";
const JSON_CONTENT_TYPE = "application/json";
const POST = "POST";
const OK = 200;
const EXECUTE_TIMEOUT_MS = 120_000;
const HEARTBEAT_DIVISOR = 3;
const MILLISECONDS_PER_SECOND = 1_000;
const MIN_TIMER_DELAY_MS = 0;
const INVALID_REQUEST_REASON = "REQUEST_INVALID";
const DEADLINE_REASON = "DEADLINE_PASSED";
const CHAIN_MISMATCH_REASON = "CHAIN_MISMATCH";
const SANDBOX_SYNC_BLOCKED_REASON = "SANDBOX_SYNC_BLOCKED";
const SYNC_ENABLED = "true";
const SYNC_DISABLED = "false";
const ENCRYPT_UNAVAILABLE = "ECIES encryption is unavailable";
const NORMALIZE_UNAVAILABLE = "ECIES key normalization is unavailable";
const INVALID_CIPHERTEXT = "Invalid job request ciphertext";
const LEASE_EXPIRED_MESSAGE = "Job lease expired without confirmation";
const NODE_DERIVATION_MISMATCH_MESSAGE =
  "Derived enclave key does not match the claimed identity";
const JOB_STAGE_FAILURE_MESSAGE = "Enclave job stage failed";
const SANDBOX_NODE_FAULT_MESSAGE = "Sandbox node fault; draining agent";
const EXECUTE_PROGRESS_MESSAGE = "Sandbox execution progress";
const EXECUTE_INTERRUPTED_MESSAGE = "Sandbox execution interrupted";
const DECRYPT_STAGE = "decrypt";
const UNSEAL_STAGE = "unseal";
const SANDBOX_ACQUIRE_STAGE = "sandbox-acquire";
const WORK_DELAY_STAGE = "work-delay";
const EXECUTE_STAGE = "execute";
const COMPLETE_STAGE = "complete";
const RECEIPT_STAGE = "access-receipt";
const CHAIN_VALIDATION_STAGE = "chain-validation";
const UNKNOWN_ERROR = "unknown";
const MAX_ERROR_CAUSES = 5;
const RESULT_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const JOB_FAILURE_CODES = new Set<string>([
  "AUTH_INVALID",
  "BUILDER_MISMATCH",
  "OWNER_MISMATCH",
  "GRANT_REVOKED",
  "GRANT_INVALID",
  "SIGNED_ARTIFACT_MISSING",
  "SIGNED_ARTIFACT_INVALID",
  "SERVER_NOT_REGISTERED",
  "SCOPE_NOT_FOUND",
  "VERSION_MISMATCH",
  "DEADLINE_PASSED",
  "RESULT_SIGNING_REFUSED",
  "RESULT_UPLOAD_FAILED",
  "RESULT_TOO_LARGE",
  "INTERNAL",
]);
const TERMINAL_SYNC_BLOCK_REASONS = new Set(["unregistered"]);

type ClaimedJob = ClaimResponse["job"];
type ClaimedIdentity = ClaimResponse["identity"];
type SyncMode = "enabled" | "disabled";
type SandboxSpecDeps = Pick<
  RunJobDeps,
  | "image"
  | "gatewayUrl"
  | "storageApiUrl"
  | "agentUrl"
  | "chainId"
  | "contracts"
  | "gatewayBypassSecret"
  | "sync"
  | "jobResultMaxBytes"
  | "streamReads"
>;

export interface RunJobDeps {
  assignment?: FleetAssignment;
  assignmentSignal?: AbortSignal;
  assertAssignment?: () => void;
  client: DstackClient;
  gateway: GatewayClient;
  registry: SandboxRegistry;
  image: string;
  gatewayUrl: string;
  storageApiUrl?: string;
  agentUrl: string;
  chainId: number;
  contracts: SandboxContracts;
  gatewayBypassSecret?: string;
  leaseSeconds: number;
  sync: SyncMode;
  logger: JobLogger;
  workDelayMs?: number;
  jobResultMaxBytes: number;
  /** Stream reads in the sandbox. Absent: off. */
  streamReads?: SandboxStreamReads;
  fetch?: typeof fetch;
  now?: () => number;
  sleep?: (milliseconds: number) => Promise<void>;
}

export type PrewarmDeps = Pick<
  RunJobDeps,
  | "client"
  | "registry"
  | "image"
  | "gatewayUrl"
  | "storageApiUrl"
  | "agentUrl"
  | "chainId"
  | "contracts"
  | "gatewayBypassSecret"
  | "sync"
  | "logger"
  | "jobResultMaxBytes"
  | "streamReads"
  | "now"
>;

export class SandboxChainMismatchError extends Error {
  constructor(
    public readonly expectedChainId: number,
    public readonly receivedChainId: number,
  ) {
    super(
      `Gateway job chain ${receivedChainId} does not match sandbox chain ${expectedChainId}`,
    );
    this.name = "SandboxChainMismatchError";
  }
}

/**
 * Sign the receipt for the read this node just served.
 *
 * Every field comes from the claim, never from the sandbox: the owner and scope
 * the Gateway admitted, the version it pinned, and the builder the result was
 * sealed to. The signer is the owner's enclave wallet, which registration put on
 * chain as their server — the signer `recordDataAccess` verifies.
 *
 * To be exact about the boundary: a compromised sandbox cannot choose any field
 * here, cannot mint a receipt outside an active job, and never sees the
 * signature. What it can still do is report success for a job it was already
 * authorized to run, and so cause that job's one receipt to be issued. Proving
 * delivery independently would mean matching the completion against the upload
 * the agent itself authorized, which is a separate change.
 *
 * A receipt that cannot be signed does not fail the job. The result is already
 * durable and the builder is entitled to it; the Gateway refuses the completion
 * and the reservation is released when the lease lapses, which costs the builder
 * nothing.
 */
async function mintAccessReceipt(
  job: ClaimResponse["job"],
  identity: ClaimedIdentity,
  chainId: number,
  deps: RunJobDeps,
): Promise<JobAccessRecord | undefined> {
  if (job.pinnedVersion === null) return undefined;

  try {
    const account = await deriveEnclaveAccount(
      deps.client,
      identity.userPsId,
      identity.epoch,
    );
    if (
      getAddress(account.address) !== getAddress(identity.enclaveAddress) ||
      userPsId(chainId, getAddress(job.owner)) !== identity.userPsId
    ) {
      throw new Error(NODE_DERIVATION_MISMATCH_MESSAGE);
    }
    return await signAccessReceipt(
      account,
      {
        owner: getAddress(job.owner),
        scope: job.scope,
        version: BigInt(job.pinnedVersion),
        accessor: getAddress(job.builder),
        chainId,
        dataRegistry: getAddress(deps.contracts.dataRegistry as Address),
      },
      randomBytes,
    );
  } catch (error) {
    logStageFailure(deps.logger, job.jobId, RECEIPT_STAGE, error);
    return undefined;
  }
}

export async function prewarmSandbox(
  identity: ClaimedIdentity,
  scope: string,
  deps: PrewarmDeps,
): Promise<void> {
  const registryKey = `${identity.userPsId}:${identity.epoch}`;
  const now = deps.now ?? Date.now;
  const startedAt = now();
  const acquireEvents = new Set<string>();
  let hydratedScopes: string[] | undefined;
  let signature: Uint8Array | undefined;
  let acquired = false;

  try {
    const derivedIdentity = await deriveEnclaveIdentity(
      deps.client,
      identity.userPsId,
      identity.epoch,
    );
    const sandboxIdentity: ClaimedIdentity = {
      ...identity,
      enclaveAddress: derivedIdentity.address,
      enclavePublicKey: derivedIdentity.publicKey,
    };
    signature = await unsealOwnerSecret(deps.client, identity);
    const sandboxSignature = signature;
    const logKind: AcquisitionLogKind = {
      kind: "prewarm",
      userPsId: identity.userPsId,
      epoch: identity.epoch,
      scope,
    };
    logAcquisitionEvent(deps.logger, logKind, "start", startedAt, now());
    await deps.registry.acquire(registryKey, (accessToken) => {
      const spec = sandboxSpec(
        sandboxIdentity,
        deps,
        accessToken,
        sandboxSignature,
        scope,
        (event) => {
          acquireEvents.add(event);
          logAcquisitionEvent(
            deps.logger,
            logKind,
            event,
            startedAt,
            now(),
            event === "synced" ? hydratedScopes : undefined,
          );
        },
        (status) => {
          hydratedScopes = status.lastSyncStatus?.hydratedScopes;
        },
      );
      sandboxSignature.fill(0);

      return spec;
    });
    acquired = true;
    for (const event of ["healthy", "synced"] as const) {
      if (!acquireEvents.has(event)) {
        logAcquisitionEvent(
          deps.logger,
          logKind,
          event,
          startedAt,
          now(),
          event === "synced" ? hydratedScopes : undefined,
        );
      }
    }
  } catch (error) {
    const [root, ...causes] = errorChain(error);
    deps.logger.warn(
      {
        stage: "prewarm",
        userPsId: identity.userPsId,
        epoch: identity.epoch,
        scope,
        error: root,
        causes,
      },
      "Sandbox prewarm failed",
    );
  } finally {
    signature?.fill(0);
    if (acquired) {
      deps.registry.release(registryKey);
    }
  }
}

export async function runJob(
  job: ClaimedJob,
  identity: ClaimedIdentity,
  deps: RunJobDeps,
): Promise<JobRunResult> {
  deps.assertAssignment?.();
  if (
    deps.assignment &&
    (deps.assignment.chainId !== job.chainId ||
      deps.assignment.userPsId.toLowerCase() !==
        identity.userPsId.toLowerCase() ||
      deps.assignment.identityEpoch !== identity.epoch)
  )
    throw new Error("Fleet job identity mismatch");
  const jobChainId = job.chainId ?? deps.chainId;
  if (jobChainId !== deps.chainId) {
    const error = new SandboxChainMismatchError(deps.chainId, jobChainId);
    logStageFailure(deps.logger, job.jobId, CHAIN_VALIDATION_STAGE, error);
    await failJob(job, CHAIN_MISMATCH_REASON, deps.gateway, deps.assignment);
    return;
  }
  const lease = startLease(job, deps);
  const now = deps.now ?? Date.now;
  const runStartedAt = now();
  const requestFetch = deps.fetch ?? fetch;
  const sleep = deps.sleep ?? delay;
  const registryKey = deps.assignment
    ? fleetSandboxKey(deps.assignment)
    : `${identity.userPsId}:${identity.epoch}`;
  let acquired = false;

  try {
    let decrypted: DecryptResult;
    try {
      decrypted = await decryptRequest(job, identity, deps.client);
    } catch (error) {
      logStageFailure(deps.logger, job.jobId, DECRYPT_STAGE, error);
      return;
    }
    if (decrypted.kind === "node-fault") {
      deps.logger.warn({ jobId: job.jobId }, NODE_DERIVATION_MISMATCH_MESSAGE);
      return;
    }
    if (lease.lost()) {
      logLeaseLost(deps.logger, job.jobId, DECRYPT_STAGE, runStartedAt, now());
      return;
    }
    if (decrypted.kind === "invalid") {
      await failJob(job, INVALID_REQUEST_REASON, deps.gateway, deps.assignment);
      return;
    }
    const { envelope } = decrypted;
    if (!requestMatches(envelope, job, now())) {
      await failJob(
        job,
        failureReason(envelope, now()),
        deps.gateway,
        deps.assignment,
      );
      return;
    }

    let signature: Uint8Array;
    try {
      signature = await unsealOwnerSecret(deps.client, identity);
    } catch (error) {
      logStageFailure(deps.logger, job.jobId, UNSEAL_STAGE, error);
      return;
    }

    let sandbox;
    const acquireStartedAt = now();
    const acquireEvents = new Set<string>();
    let hydratedScopes: string[] | undefined;
    logAcquisitionEvent(
      deps.logger,
      { kind: "job", jobId: job.jobId },
      "start",
      acquireStartedAt,
      now(),
    );
    try {
      sandbox = await deps.registry.acquire(
        registryKey,
        (accessToken) => {
          const spec = sandboxSpec(
            identity,
            deps,
            accessToken,
            signature,
            envelope.request.scope,
            (event) => {
              acquireEvents.add(event);
              logAcquisitionEvent(
                deps.logger,
                { kind: "job", jobId: job.jobId },
                event,
                acquireStartedAt,
                now(),
                event === "synced" ? hydratedScopes : undefined,
              );
            },
            (status) => {
              hydratedScopes = status.lastSyncStatus?.hydratedScopes;
            },
          );
          signature.fill(0);

          return spec;
        },
        lease.signal,
      );
      acquired = true;
      for (const event of ["healthy", "synced"] as const) {
        if (!acquireEvents.has(event)) {
          logAcquisitionEvent(
            deps.logger,
            { kind: "job", jobId: job.jobId },
            event,
            acquireStartedAt,
            now(),
            event === "synced" ? hydratedScopes : undefined,
          );
        }
      }
    } catch (error) {
      if (lease.lost()) {
        logLeaseLost(
          deps.logger,
          job.jobId,
          SANDBOX_ACQUIRE_STAGE,
          acquireStartedAt,
          now(),
        );
        return;
      }
      if (
        error instanceof SandboxSyncBlockedError &&
        TERMINAL_SYNC_BLOCK_REASONS.has(error.reason)
      ) {
        logStageFailure(deps.logger, job.jobId, SANDBOX_ACQUIRE_STAGE, error);
        await failJob(
          job,
          SANDBOX_SYNC_BLOCKED_REASON,
          deps.gateway,
          deps.assignment,
        );
        return;
      }
      if (isNonTransientDockerSandboxError(error)) {
        logNodeFault(deps.logger, job.jobId, error);
        return NODE_FAULT;
      }
      logStageFailure(deps.logger, job.jobId, SANDBOX_ACQUIRE_STAGE, error);
      return;
    } finally {
      signature.fill(0);
    }
    if (lease.lost()) {
      logLeaseLost(
        deps.logger,
        job.jobId,
        SANDBOX_ACQUIRE_STAGE,
        acquireStartedAt,
        now(),
      );
      return;
    }

    if (deps.workDelayMs) {
      const delayStartedAt = now();
      await sleep(deps.workDelayMs);
      if (lease.lost()) {
        logLeaseLost(
          deps.logger,
          job.jobId,
          WORK_DELAY_STAGE,
          delayStartedAt,
          now(),
        );
        return;
      }
    }

    const remainingMs = Date.parse(envelope.request.deadline) - now();
    if (remainingMs <= 0) {
      await failJob(job, DEADLINE_REASON, deps.gateway, deps.assignment);
      return;
    }

    const executeStartedAt = now();
    logExecuteStart(deps.logger, job.jobId);
    const result = await executeSandbox(
      {
        origin: sandbox.handle.origin,
        accessToken: sandbox.accessToken,
        envelope,
        timeoutMs: Math.min(remainingMs, EXECUTE_TIMEOUT_MS),
        requestFetch,
        leaseSignal: lease.signal,
      },
      deps.registry.bindJob(registryKey, {
        jobId: job.jobId,
        chainId: jobChainId,
        owner: job.owner,
        userPsId: identity.userPsId,
        epoch: identity.epoch,
        serverAddress: identity.enclaveAddress,
        ...(deps.assignment ? { assignment: deps.assignment } : {}),
      }),
    );
    if (result.status !== undefined) {
      logExecuteResponse(
        deps.logger,
        job.jobId,
        result.status,
        result.kind,
        executeStartedAt,
        now(),
      );
    }
    let sandboxExited = false;
    if (result.kind === "retry" && result.status === undefined) {
      const inspection = await deps.registry.inspectSandbox(sandbox.handle.id);
      if (inspection && !inspection.running) {
        sandboxExited = true;
        deps.logger.warn(
          {
            jobId: job.jobId,
            stage: EXECUTE_STAGE,
            reason: "sandbox-exited",
            exitCode: inspection.exitCode,
            oomKilled: inspection.oomKilled,
          },
          "Sandbox execution interrupted",
        );
      }
    }
    await lease.settled();
    if (lease.lost()) {
      if (!sandboxExited) {
        logExecuteInterrupted(
          deps.logger,
          job.jobId,
          "lease-lost",
          executeStartedAt,
          now(),
        );
      }
      return;
    }
    if (result.kind === "retry" && result.interruption && !sandboxExited) {
      logExecuteInterrupted(
        deps.logger,
        job.jobId,
        result.interruption,
        executeStartedAt,
        now(),
      );
    }
    if (result.kind === "retry") {
      return;
    }
    if (result.kind === "fail") {
      await failJob(job, result.reason, deps.gateway, deps.assignment);
      return;
    }

    deps.assertAssignment?.();

    // Sign the delivery receipt before completing. It is what lets the Gateway
    // charge this read: it binds the reserved payment to an on-chain
    // recordDataAccess, exactly as the legacy 402 challenge does. A read with no
    // pinned version has no registered data point, so there is nothing to record
    // and nothing that could be charged.
    const accessRecord =
      job.pinnedVersion === null
        ? undefined
        : await mintAccessReceipt(job, identity, jobChainId, deps);

    const completeStartedAt = now();
    try {
      await deps.gateway.complete(job.jobId, {
        fencingToken: job.fencingToken,
        ...(deps.assignment ? { assignment: deps.assignment } : {}),
        ...(accessRecord ? { accessRecord } : {}),
        resultObjectKey: result.response.resultObjectKey,
        resultHash: result.response.resultHash,
        resultSize: result.response.resultSize,
      });
    } catch (error) {
      if (error instanceof LeaseLostError) {
        logLeaseLost(
          deps.logger,
          job.jobId,
          COMPLETE_STAGE,
          completeStartedAt,
          now(),
        );
        return;
      }

      logStageFailure(deps.logger, job.jobId, COMPLETE_STAGE, error);
      return;
    }
  } finally {
    lease.stop();
    await lease.settled();
    if (acquired) {
      deps.registry.release(registryKey);
    }
  }
}

interface LeaseState {
  signal: AbortSignal;
  lost(): boolean;
  settled(): Promise<void>;
  stop(): void;
}

function startLease(job: ClaimedJob, deps: RunJobDeps): LeaseState {
  const controller = new AbortController();
  const now = deps.now ?? Date.now;
  let leaseLost = false;
  let leaseDeadline = parseLeaseDeadline(job.claimExpiresAt, now());
  let pending = Promise.resolve();
  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  const intervalMs =
    (deps.leaseSeconds * MILLISECONDS_PER_SECOND) / HEARTBEAT_DIVISOR;
  const timer = setInterval(() => {
    pending = pending.then(async () => {
      if (leaseLost) {
        return;
      }

      try {
        const response = await deps.gateway.heartbeat(job.jobId, {
          fencingToken: job.fencingToken,
          ...(deps.assignment ? { assignment: deps.assignment } : {}),
          leaseSeconds: deps.leaseSeconds,
        });
        if (response.claimExpiresAt) {
          leaseDeadline = parseLeaseDeadline(response.claimExpiresAt, now());
          armDeadline();
        }
      } catch (error) {
        if (error instanceof LeaseLostError) {
          loseLease();
          return;
        }
        if (now() >= leaseDeadline) {
          expireLease();
        }
      }
    });
  }, intervalMs);
  timer.unref();
  armDeadline();

  function armDeadline(): void {
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
    }

    const delayMs = Math.max(MIN_TIMER_DELAY_MS, leaseDeadline - now());
    deadlineTimer = setTimeout(expireLease, delayMs);
    deadlineTimer.unref();
  }

  function expireLease(): void {
    if (leaseLost) {
      return;
    }
    if (now() < leaseDeadline) {
      armDeadline();
      return;
    }

    loseLease();
    deps.logger.warn({ jobId: job.jobId }, LEASE_EXPIRED_MESSAGE);
  }

  function loseLease(): void {
    if (leaseLost) {
      return;
    }

    leaseLost = true;
    controller.abort();
  }

  return {
    signal: deps.assignmentSignal
      ? AbortSignal.any([controller.signal, deps.assignmentSignal])
      : controller.signal,
    lost: () => leaseLost || Boolean(deps.assignmentSignal?.aborted),
    settled: () => pending,
    stop(): void {
      clearInterval(timer);
      if (deadlineTimer) {
        clearTimeout(deadlineTimer);
      }
    },
  };
}

function parseLeaseDeadline(value: string, fallback: number): number {
  const deadline = Date.parse(value);

  return Number.isFinite(deadline) ? deadline : fallback;
}

async function decryptRequest(
  job: ClaimedJob,
  identity: ClaimedIdentity,
  client: DstackClient,
): Promise<DecryptResult> {
  const derived = await deriveEnclaveKey(
    client,
    identity.userPsId,
    identity.epoch,
  );

  try {
    if (getAddress(derived.address) !== getAddress(identity.enclaveAddress)) {
      return { kind: "node-fault" };
    }

    return {
      kind: "envelope",
      envelope: await openJobRequest(
        job.requestCiphertext,
        derived.key,
        DECRYPT_ONLY_ECIES,
      ),
    };
  } catch (error) {
    if (error instanceof JobEnvelopeError) {
      return { kind: "invalid" };
    }
    throw error;
  } finally {
    derived.key.fill(0);
  }
}

type DecryptResult =
  | { kind: "envelope"; envelope: JobRequestEnvelope }
  | { kind: "invalid" }
  | { kind: "node-fault" };

function logStageFailure(
  logger: JobLogger,
  jobId: string,
  stage: string,
  error: unknown,
): void {
  const [root, ...causes] = errorChain(error);

  logger.warn(
    {
      jobId,
      stage,
      error: root,
      causes,
    },
    JOB_STAGE_FAILURE_MESSAGE,
  );
}

function logNodeFault(logger: JobLogger, jobId: string, error: unknown): void {
  const [root, ...causes] = errorChain(error);

  logger.error(
    {
      jobId,
      stage: SANDBOX_ACQUIRE_STAGE,
      error: root,
      causes,
    },
    SANDBOX_NODE_FAULT_MESSAGE,
  );
}

type AcquisitionLogKind =
  | { kind: "job"; jobId: string }
  | {
      kind: "prewarm";
      userPsId: ClaimedIdentity["userPsId"];
      epoch: number;
      scope: string;
    };

function logAcquisitionEvent(
  logger: JobLogger,
  kind: AcquisitionLogKind,
  milestone: "start" | "healthy" | "synced",
  startedAt: number,
  currentTime: number,
  hydratedScopes?: string[],
): void {
  logger.info(
    {
      ...(kind.kind === "job"
        ? { jobId: kind.jobId, event: milestone }
        : {
            event: "prewarm",
            milestone,
            userPsId: kind.userPsId,
            epoch: kind.epoch,
            scope: kind.scope,
          }),
      stage: SANDBOX_ACQUIRE_STAGE,
      elapsedMs: Math.max(0, currentTime - startedAt),
      ...(hydratedScopes ? { hydratedScopes } : {}),
    },
    "Sandbox acquisition progress",
  );
}

function logLeaseLost(
  logger: JobLogger,
  jobId: string,
  stage: string,
  startedAt: number,
  currentTime: number,
): void {
  logger.warn(
    {
      jobId,
      stage,
      elapsedMs: Math.max(0, currentTime - startedAt),
    },
    "Job lease lost",
  );
}

function logExecuteStart(logger: JobLogger, jobId: string): void {
  logger.info(
    { jobId, stage: EXECUTE_STAGE, event: "start" },
    EXECUTE_PROGRESS_MESSAGE,
  );
}

function logExecuteResponse(
  logger: JobLogger,
  jobId: string,
  status: number,
  kind: ExecuteResult["kind"],
  startedAt: number,
  currentTime: number,
): void {
  logger.info(
    {
      jobId,
      stage: EXECUTE_STAGE,
      event: "response",
      status,
      kind,
      elapsedMs: Math.max(0, currentTime - startedAt),
    },
    EXECUTE_PROGRESS_MESSAGE,
  );
}

function logExecuteInterrupted(
  logger: JobLogger,
  jobId: string,
  reason: ExecuteInterruption,
  startedAt: number,
  currentTime: number,
): void {
  logger.warn(
    {
      jobId,
      stage: EXECUTE_STAGE,
      reason,
      elapsedMs: Math.max(0, currentTime - startedAt),
    },
    EXECUTE_INTERRUPTED_MESSAGE,
  );
}

interface LoggedError {
  name: string;
  message: string;
}

function errorChain(error: unknown): LoggedError[] {
  const chain: LoggedError[] = [];
  const seen = new Set<Error>();
  let current = error;

  while (chain.length <= MAX_ERROR_CAUSES && current instanceof Error) {
    if (seen.has(current)) {
      break;
    }

    seen.add(current);
    chain.push({ name: current.name, message: current.message });
    current = current.cause;
  }

  return chain.length > 0
    ? chain
    : [{ name: UNKNOWN_ERROR, message: UNKNOWN_ERROR }];
}

function requestMatches(
  envelope: JobRequestEnvelope,
  job: ClaimedJob,
  nowMs: number,
): boolean {
  const { request } = envelope;

  return (
    request.jobId === job.jobId &&
    sameAddress(request.owner, job.owner) &&
    request.grantId.toLowerCase() === job.grantId.toLowerCase() &&
    request.scope === job.scope &&
    Date.parse(request.deadline) > nowMs
  );
}

function failureReason(envelope: JobRequestEnvelope, nowMs: number): string {
  if (Date.parse(envelope.request.deadline) <= nowMs) {
    return DEADLINE_REASON;
  }

  return INVALID_REQUEST_REASON;
}

/**
 * The owner-secret part of the sandbox env (DRK Minimum 4.9 boot order):
 * secret version 1 -> VANA_MASTER_KEY_SIGNATURE; version 2 -> VANA_DRK,
 * OWNER_ADDRESS, VANA_STREAM_ROOT, VANA_DRK_ACTIVE=1 (an enclave server writes
 * under the DRK from receipt of a v2 delivery) and VANA_DRK_CAPSULE when the
 * owner was migrated.
 */
export function ownerSecretEnv(
  identity: Pick<ClaimedIdentity, "sealedEnvelope" | "sealedEnvelopeVersion">,
  secret: Uint8Array,
): Record<string, string> {
  if (sealedSecretVersion(identity) === 1) {
    return { VANA_MASTER_KEY_SIGNATURE: toHex(secret) };
  }
  const drk = decodeDrkSecret(secret);

  return {
    VANA_DRK: drk.drk,
    OWNER_ADDRESS: drk.ownerAddress,
    VANA_STREAM_ROOT: drk.streamRoot,
    VANA_DRK_ACTIVE: "1",
    ...(drk.capsule === undefined
      ? {}
      : {
          VANA_DRK_CAPSULE: JSON.stringify({
            nonce: drk.capsule.nonce,
            ct: drk.capsule.ct,
          }),
        }),
  };
}

export function sandboxSpec(
  identity: ClaimedIdentity,
  deps: SandboxSpecDeps,
  accessToken: string,
  signature: Uint8Array,
  requestedScope: string,
  onProgress: NonNullable<SandboxSpec["onProgress"]>,
  onStatus: NonNullable<SandboxSpec["onStatus"]>,
): SandboxSpec {
  return {
    userPsId: identity.userPsId,
    epoch: identity.epoch,
    image: deps.image,
    onProgress,
    onStatus,
    env: {
      ...ownerSecretEnv(identity, signature),
      PS_ACCESS_TOKEN: accessToken,
      PS_SERVER_ADDRESS: identity.enclaveAddress,
      PS_SERVER_PUBLIC_KEY: identity.enclavePublicKey,
      PS_HYDRATE_SCOPES: requestedScope,
      SYNC_ENABLED: deps.sync === "enabled" ? SYNC_ENABLED : SYNC_DISABLED,
      GATEWAY_URL: deps.gatewayUrl,
      ENCLAVE_AGENT_URL: deps.agentUrl,
      JOB_RESULT_MAX_BYTES: String(deps.jobResultMaxBytes),
      CHAIN_ID: String(deps.chainId),
      DATA_REGISTRY_CONTRACT: deps.contracts.dataRegistry,
      DATA_PORTABILITY_SERVER_CONTRACT: deps.contracts.dataPortabilityServer,
      DATA_PORTABILITY_GRANTEES_CONTRACT:
        deps.contracts.dataPortabilityGrantees,
      DATA_PORTABILITY_PERMISSIONS_CONTRACT:
        deps.contracts.dataPortabilityPermissions,
      ...(deps.storageApiUrl ? { STORAGE_API_URL: deps.storageApiUrl } : {}),
      ...(deps.streamReads && {
        HOSTED_STREAM_READS: "true",
        HOSTED_STREAM_MAX_SOURCE_BYTES: String(deps.streamReads.maxSourceBytes),
        HOSTED_STREAM_MAX_TOTAL_BYTES: String(deps.streamReads.maxTotalBytes),
        HOSTED_STREAM_WAIT_MS: String(deps.streamReads.waitMs),
      }),
      ...(deps.gatewayBypassSecret
        ? { VERCEL_PROTECTION_BYPASS: deps.gatewayBypassSecret }
        : {}),
    },
  };
}

type ExecuteResult =
  | { kind: "complete"; response: JobExecuteResponse; status: number }
  | { kind: "fail"; reason: string; status: number }
  | {
      kind: "retry";
      status?: number;
      interruption?: Exclude<ExecuteInterruption, "lease-lost">;
    };

type ExecuteInterruption = "lease-lost" | "timeout" | "aborted";

interface ExecuteOptions {
  origin: string;
  accessToken: string;
  envelope: JobRequestEnvelope;
  timeoutMs: number;
  requestFetch: typeof fetch;
  leaseSignal: AbortSignal;
}

async function executeSandbox(
  options: ExecuteOptions,
  unbindJob: () => void,
): Promise<ExecuteResult> {
  const timeoutSignal = AbortSignal.timeout(options.timeoutMs);
  let responseStatus: number | undefined;
  try {
    const response = await options.requestFetch(
      `${options.origin}${EXECUTE_PATH}`,
      {
        method: POST,
        headers: {
          [AUTHORIZATION_HEADER]: `${BEARER_PREFIX}${options.accessToken}`,
          [CONTENT_TYPE_HEADER]: JSON_CONTENT_TYPE,
        },
        body: JSON.stringify(options.envelope),
        signal: AbortSignal.any([options.leaseSignal, timeoutSignal]),
      },
    );
    responseStatus = response.status;
    const body = (await response.json()) as unknown;
    if (response.status === OK && isExecuteResponse(body)) {
      return { kind: "complete", response: body, status: response.status };
    }
    if (!isExecuteError(body) || body.error.retryable) {
      return { kind: "retry", status: response.status };
    }

    return { kind: "fail", reason: body.error.code, status: response.status };
  } catch (error) {
    const interruption =
      timeoutSignal.aborted || isTimeoutError(error)
        ? "timeout"
        : isAbortError(error)
          ? "aborted"
          : undefined;

    return {
      kind: "retry",
      ...(responseStatus === undefined ? {} : { status: responseStatus }),
      ...(interruption ? { interruption } : {}),
    };
  } finally {
    unbindJob();
  }
}

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

function isTimeoutError(error: unknown): boolean {
  return error instanceof Error && error.name === "TimeoutError";
}

async function failJob(
  job: ClaimedJob,
  reason: string,
  gateway: GatewayClient,
  assignment?: FleetAssignment,
): Promise<void> {
  try {
    await gateway.fail(job.jobId, {
      fencingToken: job.fencingToken,
      reason,
      ...(assignment ? { assignment } : {}),
    });
  } catch (error) {
    if (error instanceof LeaseLostError) {
      return;
    }
  }
}

function isExecuteResponse(value: unknown): value is JobExecuteResponse {
  if (!isRecord(value)) {
    return false;
  }

  return (
    typeof value.resultObjectKey === "string" &&
    value.resultObjectKey.length > 0 &&
    isResultHash(value.resultHash) &&
    typeof value.resultSize === "number" &&
    Number.isInteger(value.resultSize) &&
    value.resultSize >= 0
  );
}

function isExecuteError(value: unknown): value is JobExecuteError {
  if (!isRecord(value) || !isRecord(value.error)) {
    return false;
  }

  return (
    isFailureCode(value.error.code) &&
    typeof value.error.message === "string" &&
    typeof value.error.retryable === "boolean"
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isResultHash(value: unknown): value is Hex {
  return typeof value === "string" && RESULT_HASH_PATTERN.test(value);
}

function isFailureCode(
  value: unknown,
): value is JobExecuteError["error"]["code"] {
  return typeof value === "string" && JOB_FAILURE_CODES.has(value);
}

function sameAddress(left: Address, right: Address): boolean {
  try {
    return getAddress(left) === getAddress(right);
  } catch {
    return false;
  }
}

// Decrypt-only SDK adapter; encryption stays unavailable on the agent path.
const DECRYPT_ONLY_ECIES: ECIESProvider = {
  async decrypt(
    privateKey: Uint8Array,
    encrypted: ECIESEncrypted,
  ): Promise<Uint8Array> {
    try {
      return decryptEcies(
        privateKey,
        Buffer.concat([
          encrypted.iv,
          encrypted.ephemPublicKey,
          encrypted.ciphertext,
          encrypted.mac,
        ]),
      );
    } catch {
      throw new JobEnvelopeError(INVALID_CIPHERTEXT);
    }
  },
  async encrypt(): Promise<ECIESEncrypted> {
    throw new Error(ENCRYPT_UNAVAILABLE);
  },
  normalizeToUncompressed(): Uint8Array {
    throw new Error(NORMALIZE_UNAVAILABLE);
  },
};

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
