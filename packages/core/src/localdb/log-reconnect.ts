import {
  controlScope,
  logScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { RunIntakeError } from "../stream-sync/intake.js";
import { ciphertextSha256 } from "../stream-sync/log-metadata.js";
import type { LocalSyncDeps } from "./deps.js";
import {
  assertDeleteEpoch,
  DeleteEpochChanged,
  onDeletePublicationGraceExpired,
  withDeletePublicationFence,
} from "./delete-epoch.js";
import { readAttempt } from "./log-attempt.js";
import { successorId } from "./log-cutover-state.js";
import { prepareSeedAttempt, uploadSeedAttempt } from "./log-publish.js";
import { logMember, type StreamLogSlot } from "./log-replication-evidence.js";
import { insideQueue } from "./slot.js";

function basisUnavailable(): RunIntakeError {
  return new RunIntakeError("control_basis_unavailable");
}

/** Reconnecting a switched source seeds a new scope from an empty local store.
 * The old mapping stays retired and remains the predecessor of the new route.
 */
export async function reconnectErasedLifetime(
  deps: LocalSyncDeps,
  connector: string,
  expectedVersion: number | undefined,
  epoch: number,
): Promise<number | undefined> {
  const root = controlScope(connector, "");
  const assertLive = () => assertDeleteEpoch(deps.db, connector, epoch);
  try {
    return await deps.queue.run(root, "publish", async () => {
      const previous = await successorId(deps.db, root);
      if (previous === root) return undefined;
      const [row] = await deps.db.query<{
        erased_at_version: number | null;
        control_state: string | null;
      }>(
        `SELECT m.erased_at_version, c.control_state FROM log_cutovers m
         LEFT JOIN connections c ON c.connection_id=m.lifetime WHERE m.lifetime=?`,
        [previous],
      );
      const version = row?.erased_at_version;
      if (version == null) {
        if (row?.control_state === "deleted")
          throw new RunIntakeError("delete_pending");
        return undefined;
      }
      if (expectedVersion !== undefined && expectedVersion !== version)
        throw new RunIntakeError("control_basis_mismatch");

      const replication = deps.cutover?.replication;
      const writer = replication?.writer;
      if (!replication?.custody || !writer) throw basisUnavailable();

      // All devices with proof of this erasure target the same new scope.
      // The Gateway arbitrates concurrent position-one writes to it.
      const ns = ciphertextSha256(
        new TextEncoder().encode(
          `vana.stream-sync.reconnect.v1:${previous}:${version}`,
        ),
      ).slice(2, 18);
      const lifetime = controlScope(connector, ns);
      if (lifetime === previous) throw basisUnavailable();
      const freshConnection = {
        sql: `INSERT OR IGNORE INTO connections
          (connection_id,connector,ns,generation,control_state,control_version)
          VALUES (?,?,?,1,'absent',0)`,
        params: [lifetime, connector, ns],
      };
      const slot: StreamLogSlot = {
        owner: deps.ownerAddress,
        scope: logScope(connector, ns),
        position: 1,
        generation: 1,
      };

      return deps.queue.run(lifetime, "publish", async () => {
        const held = insideQueue({ ...deps, replication }, lifetime);
        let attempt = await readAttempt(deps.db, lifetime);
        let evidence = await replication.readSlot(slot, attempt?.attemptId);
        await assertLive();
        if (evidence.kind === "unknown") throw basisUnavailable();

        if (evidence.kind !== "receipt" || evidence.retryable) {
          if (!attempt) {
            // This row is private until the genesis receipt installs the intake
            // mapping. The normal seed planner sees zero rows, runs, or heads.
            await deps.db.batch([freshConnection]);
            attempt = await prepareSeedAttempt(
              held,
              lifetime,
              ns,
              undefined,
              assertLive,
            );
          }
          if (!attempt || !(await writer.canSubmit(attempt)))
            throw basisUnavailable();
          await uploadSeedAttempt(held, lifetime, attempt, assertLive);
          const exact = attempt;
          await withDeletePublicationFence(deps.db, connector, async () => {
            await assertLive();
            const controller = new AbortController();
            const unwatch = onDeletePublicationGraceExpired(
              deps.db,
              connector,
              () => controller.abort(),
            );
            try {
              await writer.submit(exact, controller.signal);
            } catch (error) {
              deps.logger.warn(
                { error: String(error) },
                "Replication reconnect submission pending",
              );
            } finally {
              unwatch();
            }
          });
          evidence = await replication.readSlot(slot, exact.attemptId);
        }

        if (evidence.kind !== "receipt" || evidence.retryable)
          throw basisUnavailable();
        const { receipt } = evidence;
        if (
          !logMember(receipt, slot, replication.environment) ||
          receipt.cutover ||
          receipt.predecessor ||
          receipt.control.position !== 0 ||
          receipt.members.length !== 2 ||
          !receipt.members.some(
            (member) => member.scope === lifetime && member.position === 1,
          ) ||
          (receipt.disposition && receipt.disposition.kind !== "finalized") ||
          !(await replication.verifyReceipt(receipt)) ||
          (await replication.writerAuthority(receipt)) !== "current"
        )
          throw basisUnavailable();

        await withDeletePublicationFence(deps.db, connector, async () => {
          await assertLive();
          await deps.db.batch([
            freshConnection,
            {
              sql: "INSERT INTO log_cutovers (legacy_id,lifetime,acceptance) VALUES (?,?,?)",
              params: [previous, lifetime, JSON.stringify(receipt)],
            },
          ]);
        });
        return version;
      });
    });
  } catch (error) {
    if (error instanceof DeleteEpochChanged)
      throw new RunIntakeError("delete_pending");
    if (error instanceof RunIntakeError) throw error;
    deps.logger.warn(
      { connector, error: String(error) },
      "Replication reconnect is pending",
    );
    throw basisUnavailable();
  }
}
