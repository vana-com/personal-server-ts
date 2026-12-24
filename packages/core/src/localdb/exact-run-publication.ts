import { hasDeleteIntent } from "./source-delete-admission.js";
import {
  classifyControl,
  controlHashes,
  deriveKeyCheck,
  logScope,
  maxSegmentRefs,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type {
  ExactRunEvidence,
  ExactRunIdentity,
} from "../stream-sync/intake.js";
import { ciphertextSha256 } from "../stream-sync/log-metadata.js";
import { keccakOf } from "../stream-sync/crypto-port.js";
import { replicationForConnection } from "./log-cutover-state.js";
import type { LocalSyncDeps } from "./deps.js";
import type { SqlReader } from "./driver.js";
import { fetchWireSegment } from "./log-apply.js";
import { sameControl } from "./log-preview.js";
import { logMember, sameHash } from "./log-replication-evidence.js";
import { PENDING_RUN } from "./publication-work.js";

export interface AttemptRunCoverage {
  readonly runId: string;
  readonly endSha256: string;
  readonly streams: readonly { stream: string; watermark: number }[];
}

interface CoveredStream {
  readonly stream: string;
  readonly watermark: number;
  readonly runIds: readonly string[];
  readonly closesStream: boolean;
}

function runEndProof(runId: string, endSha256: string) {
  return ciphertextSha256(
    new TextEncoder().encode(JSON.stringify([runId, endSha256])),
  );
}

/** Mark a run complete only when each accepted stream is in this round
 * or already covered by its finalized predecessor. */
export async function prepareRunCoverage(
  db: SqlReader,
  connectionId: string,
  streams: readonly CoveredStream[],
) {
  const rows = await db.query<{
    run_id: string;
    end_sha256: string;
    stream: string;
    publication_state: string;
  }>(
    `SELECT r.run_id,r.end_sha256,rs.stream,rs.publication_state
       FROM runs r JOIN run_streams rs ON rs.run_id=r.run_id
      WHERE r.connection_id=? AND r.end_sha256 IS NOT NULL
        AND rs.decision IN ('publish','noop','deferred')
        AND EXISTS (SELECT 1 FROM run_streams rs WHERE rs.run_id=r.run_id AND ${PENDING_RUN})
      ORDER BY r.run_id,rs.stream`,
    [connectionId],
  );
  const covered = new Map(
    streams.map((stream) => [
      stream.stream,
      { ...stream, runIds: new Set(stream.runIds) },
    ]),
  );
  const runs = new Map<
    string,
    {
      endSha256: string;
      streams: { stream: string; watermark: number }[];
      complete: boolean;
    }
  >();
  for (const row of rows) {
    let run = runs.get(row.run_id);
    if (!run) {
      run = { endSha256: row.end_sha256, streams: [], complete: true };
      runs.set(row.run_id, run);
    }
    const planned = covered.get(row.stream);
    if (planned?.runIds.has(row.run_id)) {
      run.streams.push({ stream: row.stream, watermark: planned.watermark });
      if (!planned.closesStream) run.complete = false;
    } else if (row.publication_state !== "published") {
      run.complete = false;
    }
  }
  const coverage: AttemptRunCoverage[] = [];
  const proofs = new Set<`0x${string}`>();
  for (const [runId, run] of runs) {
    if (!run.streams.length) continue;
    coverage.push({ runId, endSha256: run.endSha256, streams: run.streams });
    if (run.complete) proofs.add(runEndProof(runId, run.endSha256));
  }
  return { coverage, proofs: [...proofs].sort() };
}

const unknown = { state: "unknown" } as const;

export async function lookupExactRunPublication(
  deps: LocalSyncDeps,
  identity: ExactRunIdentity,
  signal?: AbortSignal,
): Promise<ExactRunEvidence> {
  if (
    typeof identity?.ownerAddress !== "string" ||
    !sameHash(identity.ownerAddress, deps.ownerAddress) ||
    typeof identity.runId !== "string" ||
    !/^[A-Za-z0-9._-]{1,128}$/.test(identity.runId) ||
    typeof identity.connectionId !== "string" ||
    typeof identity.endSha256 !== "string" ||
    !/^0x[0-9a-f]{64}$/.test(identity.endSha256)
  )
    return unknown;
  const parsed = parseScope(identity.connectionId);
  if (parsed?.kind !== "control") return unknown;
  const replication = await replicationForConnection(
    deps,
    identity.connectionId,
  );
  if (!replication) return unknown;

  try {
    signal?.throwIfAborted();
    if (await hasDeleteIntent(deps, parsed.connector)) return unknown;
    const supplied = await replication.exactRunEvidence?.lookupVerified(
      identity,
      signal,
    );
    signal?.throwIfAborted();
    if (supplied && supplied.state !== "unknown") {
      const bound = supplied.identity;
      if (
        sameHash(identity.ownerAddress, bound.ownerAddress) &&
        identity.connectionId === bound.connectionId &&
        identity.runId === bound.runId &&
        identity.endSha256 === bound.endSha256
      )
        return { state: supplied.state, identity };
      return unknown;
    }

    const proof = runEndProof(identity.runId, identity.endSha256);
    const control = await deps.registry.read(identity.connectionId, signal);
    const keyCheck = await deriveKeyCheck(deps.keys.namespaceHmac);
    const hashes = await controlHashes(keccakOf(deps.streamCrypto), keyCheck);
    const lifetime = classifyControl(control, hashes);
    if (lifetime.kind !== "active") return unknown;
    const [durable] = await deps.db.query(
      "SELECT 1 FROM log_exact_run_publications WHERE connection_id=? AND generation=? AND proof=?",
      [identity.connectionId, lifetime.generation, proof],
    );
    if (durable && !(await hasDeleteIntent(deps, parsed.connector)))
      return { state: "published", identity };

    const scope = logScope(parsed.connector, parsed.ns);
    const head = await deps.registry.read(scope, signal);
    if (!head.found || head.deleted) return unknown;
    // The current retained tail is bounded by the segment-ref format. A
    // compacted or unavailable segment cannot establish absence.
    let first = Math.max(1, head.version - maxSegmentRefs());
    let expected: {
      position: number;
      dataHash: string;
      metadataHash: string;
    } | null = {
      position: head.version,
      dataHash: head.dataHash,
      metadataHash: head.metadataHash,
    };
    for (let position = head.version; position >= first; position--) {
      signal?.throwIfAborted();
      const slot = {
        owner: deps.ownerAddress,
        scope,
        generation: lifetime.generation,
        position,
      };
      const result = await replication.readSlot(slot, undefined, signal);
      if (result.kind !== "receipt") return unknown;
      const { receipt } = result;
      const member = logMember(receipt, slot, replication.environment);
      if (
        !member ||
        !expected ||
        expected.position !== position ||
        !sameHash(expected.dataHash, member.dataHash) ||
        !sameHash(expected.metadataHash, member.metadataHash) ||
        !sameControl(receipt, control) ||
        !(await replication.verifyReceipt(receipt))
      )
        return unknown;
      const verified = receipt.disposition
        ? receipt.disposition.kind === "finalized" &&
          (await replication.verifyFinality(receipt))
        : (await replication.writerAuthority(receipt)) === "current";
      if (!verified) return unknown;
      expected = receipt.predecessor;
      const { segment } = await fetchWireSegment(
        { ...deps, replication },
        scope,
        { ...parsed, keyCheck },
        member.dataHash,
        position,
        member.metadataHash,
        signal,
        false,
        result.metadata,
      );
      if (segment.generation !== lifetime.generation) return unknown;
      first = Math.max(first, segment.base + 1);
      if (!segment.runEnds?.includes(proof)) continue;
      signal?.throwIfAborted();
      if (
        sameControl(
          receipt,
          await deps.registry.read(identity.connectionId, signal),
        ) &&
        !(await hasDeleteIntent(deps, parsed.connector))
      )
        return {
          state: receipt.disposition ? "published" : "accepted",
          identity,
        };
      return unknown;
    }
  } catch {
    // Missing evidence and transport failure leave the original END unresolved.
  }
  return unknown;
}
