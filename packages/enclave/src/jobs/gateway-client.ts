import type {
  ClaimRequest,
  ClaimResponse,
  CompleteRequest,
  FailRequest,
  FencedResponse,
  HeartbeatRequest,
  TeeNodeHeartbeat,
} from "./types.js";
import { normalizeJobId } from "./types.js";
import type { SignedAccessRecord } from "../agent/access-records.js";

const AUTHORIZATION_HEADER = "Authorization";
const CONTENT_TYPE_HEADER = "Content-Type";
const NODE_ID_HEADER = "X-Node-Id";
const BEARER_PREFIX = "Bearer ";
const JSON_CONTENT_TYPE = "application/json";
const CLAIM_TIMEOUT_GRACE_SECONDS = 5;
const REQUEST_TIMEOUT_MS = 10_000;
const MILLISECONDS_PER_SECOND = 1_000;
const NO_CONTENT = 204;
const FORBIDDEN = 403;
const CONFLICT = 409;
const ACCESS_RECORDS_PATH = "/v1/access-records";

export interface GatewayClient {
  claim(wait: number, body: ClaimRequest): Promise<ClaimResponse | null>;
  heartbeat(jobId: string, body: HeartbeatRequest): Promise<FencedResponse>;
  complete(jobId: string, body: CompleteRequest): Promise<FencedResponse>;
  fail(jobId: string, body: FailRequest): Promise<FencedResponse>;
  nodeHeartbeat(
    nodeId: string,
    body: TeeNodeHeartbeat,
  ): Promise<{ state: string }>;
  postAccessRecords(body: { records: SignedAccessRecord[] }): Promise<void>;
}

export interface GatewayClientOptions {
  baseUrl: string;
  nodeId: string;
  nodeSecret: string;
  fetch?: typeof fetch;
}

export class LeaseLostError extends Error {
  constructor() {
    super("Job lease was lost");
    this.name = "LeaseLostError";
  }
}

export class NodeNotAdmittedError extends Error {
  constructor() {
    super("TEE node is not admitted");
    this.name = "NodeNotAdmittedError";
  }
}

export class GatewayHttpError extends Error {
  constructor(public readonly status: number) {
    super(`Gateway request failed with status ${status}`);
    this.name = "GatewayHttpError";
  }
}

export function createGatewayClient(
  options: GatewayClientOptions,
): GatewayClient {
  const requestFetch = options.fetch ?? fetch;
  const baseUrl = options.baseUrl.replace(/\/$/, "");
  const headers = {
    [AUTHORIZATION_HEADER]: `${BEARER_PREFIX}${options.nodeSecret}`,
    [CONTENT_TYPE_HEADER]: JSON_CONTENT_TYPE,
    [NODE_ID_HEADER]: options.nodeId,
  };

  async function request<T>(
    path: string,
    body: unknown,
    timeoutMs: number,
  ): Promise<T> {
    const response = await requestFetch(`${baseUrl}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      throw httpError(response);
    }

    return (await response.json()) as T;
  }

  return {
    async claim(wait, body): Promise<ClaimResponse | null> {
      const response = await requestFetch(
        `${baseUrl}/v1/jobs/claim?wait=${wait}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(
            (wait + CLAIM_TIMEOUT_GRACE_SECONDS) * MILLISECONDS_PER_SECOND,
          ),
        },
      );
      if (response.status === NO_CONTENT) {
        return null;
      }
      if (!response.ok) {
        throw httpError(response);
      }

      let claim: unknown;
      try {
        claim = await response.json();
      } catch {
        throw new GatewayHttpError(response.status);
      }
      if (!isClaimResponse(claim)) {
        throw new GatewayHttpError(response.status);
      }

      claim.job.jobId = normalizeJobId(claim.job.jobId)!;

      return claim;
    },
    heartbeat(jobId, body): Promise<FencedResponse> {
      return request(
        `/v1/jobs/${encodeURIComponent(jobId)}/heartbeat`,
        body,
        REQUEST_TIMEOUT_MS,
      );
    },
    complete(jobId, body): Promise<FencedResponse> {
      return request(
        `/v1/jobs/${encodeURIComponent(jobId)}/complete`,
        body,
        REQUEST_TIMEOUT_MS,
      );
    },
    fail(jobId, body): Promise<FencedResponse> {
      return request(
        `/v1/jobs/${encodeURIComponent(jobId)}/fail`,
        body,
        REQUEST_TIMEOUT_MS,
      );
    },
    nodeHeartbeat(nodeId, body): Promise<{ state: string }> {
      return request(
        `/v1/tee-nodes/${encodeURIComponent(nodeId)}/heartbeat`,
        body,
        REQUEST_TIMEOUT_MS,
      );
    },
    // 202 with no body; nothing to parse, so it does not go through request().
    async postAccessRecords(body): Promise<void> {
      const response = await requestFetch(`${baseUrl}${ACCESS_RECORDS_PATH}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!response.ok) {
        throw httpError(response);
      }
    },
  };
}

function httpError(response: Response): Error {
  if (response.status === FORBIDDEN) {
    return new NodeNotAdmittedError();
  }
  if (response.status === CONFLICT) {
    return new LeaseLostError();
  }

  return new GatewayHttpError(response.status);
}

function isClaimResponse(value: unknown): value is ClaimResponse {
  if (!isRecord(value) || !isRecord(value.job) || !isRecord(value.identity)) {
    return false;
  }

  return (
    normalizeJobId(value.job.jobId) !== undefined &&
    (value.job.chainId === undefined ||
      (typeof value.job.chainId === "number" &&
        Number.isFinite(value.job.chainId))) &&
    typeof value.job.fencingToken === "number" &&
    typeof value.job.requestCiphertext === "string" &&
    typeof value.identity.userPsId === "string" &&
    typeof value.identity.epoch === "number" &&
    typeof value.identity.enclaveAddress === "string" &&
    typeof value.identity.enclavePublicKey === "string" &&
    isRecord(value.identity.sealedEnvelope) &&
    (value.identity.sealedEnvelopeVersion === undefined ||
      value.identity.sealedEnvelopeVersion === 1 ||
      value.identity.sealedEnvelopeVersion === 2)
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
