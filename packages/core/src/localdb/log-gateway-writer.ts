import { HEAD_LIMIT_BYTES } from "@opendatalabs/personal-server-ts-stream-sync";
import { AdditionsBudget, readBoundedJson } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import {
  AmbiguousRegistryReplyError,
  RegistryBatchLockLimitError,
  type StreamSyncSigner,
} from "../stream-sync/ports.js";
import type {
  StreamLogAttempt,
  StreamLogCommitment,
  StreamLogReplicationWriter,
} from "./log-replication-evidence.js";

const slot = ({
  scope,
  position,
  dataHash,
  metadataHash,
}: StreamLogCommitment) => ({
  scope,
  version: String(position),
  dataHash,
  metadataHash,
});

export class GatewayCutoverRefusedError extends Error {
  constructor(
    readonly code: "legacy-head-moved" | "legacy-head-not-finalized",
  ) {
    super(code);
    this.name = "GatewayCutoverRefusedError";
  }
}

type PermanentPublicationRefusal =
  | "scope-retired"
  | "writer-unauthorised"
  /** HTTP 413: the same bytes can never fit, so resending them loops. */
  | "request-too-large";

export class GatewayPublicationRefusedError extends Error {
  constructor(
    readonly status: number,
    readonly code: PermanentPublicationRefusal,
  ) {
    super(`Stream Sync Gateway refused publication (HTTP ${status})`);
    this.name = "GatewayPublicationRefusedError";
  }
}

/**
 * Faults an end-to-end run injects into the writer. Only a host's e2e
 * configuration supplies them: nothing in a production build passes this
 * option, as the phone shell passes `faultHooksEnabled` only from its
 * `VANA_E2E_FAULT_HOOKS` build.
 */
export interface GatewayWriterE2eFaults {
  /**
   * Asked once the Gateway has answered a submission. `true` discards that
   * answer and behaves as a lost reply: the request was applied, the writer
   * never learns it (the exact receipt read resolves it later).
   */
  readonly loseReplyAfterSend: (attempt: StreamLogAttempt) => boolean;
}

/** A fault that loses the reply of the next `count` submissions after `arm`. */
export function createReplyLossFault() {
  let remaining = 0;
  return {
    arm(count = 1) {
      remaining = count;
    },
    faults: {
      loseReplyAfterSend: () => {
        if (remaining === 0) return false;
        remaining--;
        return true;
      },
    } satisfies GatewayWriterE2eFaults,
  };
}

/** The host supplies its writer authority and deployment-issued protocol
 * proof. Request authentication can be renewed without changing the group. */
export function createGatewayStreamLogWriter(input: {
  readonly origin: string;
  readonly signer: StreamSyncSigner;
  readonly requestSigner: RequestSigner;
  readonly canSubmit: StreamLogReplicationWriter["canSubmit"];
  readonly recoverHeldGroup?: StreamLogReplicationWriter["recoverHeldGroup"];
  readonly protocolProof: (attempt: StreamLogAttempt) => Promise<`0x${string}`>;
  readonly cutover?: StreamLogReplicationWriter["cutover"];
  readonly fetch?: typeof globalThis.fetch;
  /** End-to-end runs only; see `GatewayWriterE2eFaults`. */
  readonly e2eFaults?: GatewayWriterE2eFaults;
}): StreamLogReplicationWriter {
  return {
    canSubmit: input.canSubmit,
    cutover: input.cutover,
    recoverHeldGroup: input.recoverHeldGroup,
    async prepareBody(attempt, adopted) {
      const proof = await input.protocolProof(attempt);
      const { cutover } = attempt;
      const rows = adopted
        ? await Promise.all(
            attempt.request.rows.map(async (row) => ({
              ...row,
              signature: await input.signer.signAddData({
                ownerAddress: attempt.owner,
                scope: row.scope,
                dataHash: row.dataHash,
                metadataHash: row.metadataHash,
                expectedVersion: BigInt(row.expectedVersion),
              }),
            })),
          )
        : attempt.request.rows;
      return JSON.stringify({
        ownerAddress: attempt.owner,
        rows,
        requires: attempt.request.requires,
        replication: {
          protocolVersion: 1,
          attemptId: attempt.attemptId,
          control: slot(attempt.control),
          protocolProof: proof,
          ...(cutover && {
            cutover: {
              control: slot(cutover.control),
              head: slot(cutover.head),
            },
          }),
        },
      });
    },
    async submit(attempt, signal) {
      const uri = "/v1/data/batch";
      const body = attempt.wireBody;
      if (!body)
        throw new Error("publish: replication request was not prepared");
      const authorization = await input.requestSigner.signRequest({
        aud: input.origin,
        method: "POST",
        uri,
        body: new TextEncoder().encode(body),
      });
      signal?.throwIfAborted();
      let response: Response;
      try {
        response = await (input.fetch ?? globalThis.fetch)(
          new URL(uri, input.origin),
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: authorization,
            },
            body,
            signal,
          },
        );
      } catch (error) {
        throw new AmbiguousRegistryReplyError(
          `stream sync replication submission: ${String(error)}`,
        );
      }
      // The request is sent. A lost reply is what the caller sees when the
      // answer never arrives, whatever the Gateway made of the request.
      if (input.e2eFaults?.loseReplyAfterSend(attempt)) {
        await response.body?.cancel();
        throw new AmbiguousRegistryReplyError(
          "stream sync replication submission: e2e fault discarded the reply",
        );
      }
      if (response.ok) {
        await response.body?.cancel();
        return;
      }
      if (response.status >= 400 && response.status < 500) {
        const answer = (await readBoundedJson(
          response,
          new AdditionsBudget(HEAD_LIMIT_BYTES, undefined, signal),
        ).catch(() => null)) as {
          code?: unknown;
          lockedScopes?: unknown;
          limit?: unknown;
        } | null;
        if (response.status === 413)
          throw new GatewayPublicationRefusedError(413, "request-too-large");
        if (response.status === 409 && attempt.cutover) {
          if (answer?.code === "replication_cutover_basis_changed")
            throw new GatewayCutoverRefusedError("legacy-head-moved");
          if (answer?.code === "replication_cutover_not_finalized")
            throw new GatewayCutoverRefusedError("legacy-head-not-finalized");
        }
        if (
          response.status !== 408 &&
          response.status !== 429 &&
          (answer?.code === "scope-retired" ||
            answer?.code === "writer-unauthorised")
        )
          throw new GatewayPublicationRefusedError(
            response.status,
            answer.code,
          );
        // The batch can never fit its lock budget: retaining it would retry
        // forever. The caller drops it and replans.
        if (
          response.status === 422 &&
          answer?.code === "batch_lock_limit" &&
          typeof answer.lockedScopes === "number" &&
          typeof answer.limit === "number"
        )
          throw new RegistryBatchLockLimitError(
            answer.lockedScopes,
            answer.limit,
          );
        // An ordinary conflict is only a wake for the independent exact
        // receipt check. Other untyped refusals may be deployment failures.
        if (response.status === 409) return;
      } else await response.body?.cancel();
      throw new AmbiguousRegistryReplyError(
        `stream sync replication submission: HTTP ${response.status}`,
      );
    },
  };
}
