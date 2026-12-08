import {
  controlScope,
  logScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { RunIntakeError } from "../stream-sync/intake.js";
import { ciphertextSha256 } from "../stream-sync/log-metadata.js";
import { replicationReaderFloor } from "./reader-floor.js";
import type { LocalSyncDeps } from "./deps.js";
import {
  assertDeleteEpoch,
  DeleteEpochChanged,
  onDeletePublicationGraceExpired,
  withDeletePublicationFence,
} from "./delete-epoch.js";
import { submitRetainedAttempt, readAttempt } from "./log-attempt.js";
import { successorId } from "./log-cutover-state.js";
import { prepareSeedAttempt, uploadSeedAttempt } from "./log-publish.js";
import {
  logMember,
  type StreamLogAcceptance,
  type StreamLogSlot,
  type StreamLogSlotEvidence,
} from "./log-replication-evidence.js";
import { insideQueue } from "./slot.js";

function basisUnavailable(): RunIntakeError {
  return new RunIntakeError("control_basis_unavailable");
}

function reconnectScope(connector: string, previous: string, version: number) {
  const ns = ciphertextSha256(
    new TextEncoder().encode(
      `vana.stream-sync.reconnect.v1:${previous}:${version}`,
    ),
  ).slice(2, 18);
  const lifetime = controlScope(connector, ns);
  return { ns, lifetime, log: logScope(connector, ns) };
}

function freshConnection(connector: string, ns: string, lifetime: string) {
  return {
    sql: `INSERT OR IGNORE INTO connections
      (connection_id,connector,ns,generation,control_state,control_version)
      VALUES (?,?,?,1,'absent',0)`,
    params: [lifetime, connector, ns],
  };
}

async function verifiedReconnect(
  replication: NonNullable<LocalSyncDeps["replication"]>,
  slot: StreamLogSlot,
  lifetime: string,
  evidence: StreamLogSlotEvidence,
) {
  if (evidence.kind !== "receipt" || evidence.retryable) return null;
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
    return null;
  return receipt;
}

async function installReconnect(
  deps: LocalSyncDeps,
  connector: string,
  ns: string,
  lifetime: string,
  previous: string,
  receipt: StreamLogAcceptance,
) {
  await deps.db.batch(await replicationReaderFloor(deps.db));
  await deps.db.batch([
    freshConnection(connector, ns, lifetime),
    {
      sql: "INSERT INTO log_cutovers (legacy_id,lifetime,acceptance,published) VALUES (?,?,?,1)",
      params: [previous, lifetime, JSON.stringify(receipt)],
    },
  ]);
}

/** Discover a deterministic reconnect from the latest switched control and a
 * verified genesis. A peer does not need to replay the owner's connect run. */
export async function discoverReconnectedLifetimes(deps: LocalSyncDeps) {
  const replication = deps.cutover?.replication;
  if (!replication) return;
  const tails = await deps.db.query<{ lifetime: string }>(
    `SELECT m.lifetime FROM log_cutovers m WHERE m.lifetime IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM log_cutovers n WHERE n.legacy_id=m.lifetime)`,
  );
  for (const { lifetime: previous } of tails) {
    const parsed = parseScope(previous);
    if (parsed?.kind !== "control") continue;
    const { connector } = parsed;
    try {
      await deps.queue.run(controlScope(connector, ""), "end", async () => {
        if ((await successorId(deps.db, previous)) !== previous) return;
        const old = await deps.registry.read(previous);
        if (!old.found || !old.deleted) return;
        const { ns, lifetime, log } = reconnectScope(
          connector,
          previous,
          old.version,
        );
        if (lifetime === previous) return;
        const slot = {
          owner: deps.ownerAddress,
          scope: log,
          position: 1,
          generation: 1,
        };
        const receipt = await verifiedReconnect(
          replication,
          slot,
          lifetime,
          await replication.readSlot(slot),
        );
        if (!receipt) return;
        await withDeletePublicationFence(deps.db, connector, async () => {
          await installReconnect(
            deps,
            connector,
            ns,
            lifetime,
            previous,
            receipt,
          );
        });
      });
    } catch (error) {
      deps.logger.warn(
        { connectionId: previous, error: String(error) },
        "Replication reconnect lookup deferred",
      );
    }
  }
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

      const { ns, lifetime, log } = reconnectScope(
        connector,
        previous,
        version,
      );
      if (lifetime === previous) throw basisUnavailable();
      const slot: StreamLogSlot = {
        owner: deps.ownerAddress,
        scope: log,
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
            await deps.db.batch([freshConnection(connector, ns, lifetime)]);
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
              await submitRetainedAttempt(deps.db, lifetime, () =>
                writer.submit(exact, controller.signal),
              );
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

        const receipt = await verifiedReconnect(
          replication,
          slot,
          lifetime,
          evidence,
        );
        if (!receipt) throw basisUnavailable();
        await withDeletePublicationFence(deps.db, connector, async () => {
          await assertLive();
          await installReconnect(
            deps,
            connector,
            ns,
            lifetime,
            previous,
            receipt,
          );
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
