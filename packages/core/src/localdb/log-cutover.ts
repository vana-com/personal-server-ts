import {
  controlScope,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { announceRecordsCommitted, type LocalSyncDeps } from "./deps.js";
import {
  onDeletePublicationGraceExpired,
  withDeletePublicationFence,
} from "./delete-epoch.js";
import {
  attemptRefusal,
  clearAttempt,
  discardSuppressedUnsubmittedAttempt,
  submitRetainedAttempt,
  readAttempt,
  readSeedReport,
  receiptMatchesAttempt,
} from "./log-attempt.js";
import { pinLegacyCursorHorizon } from "./log-cutover-cursors.js";
import { rebaseCutoverPending } from "./log-cutover-pending.js";
import { verifyLegacyCutoverBasis } from "./log-cutover-basis.js";
import { isSuccessor, successorId } from "./log-cutover-state.js";
import type { StreamLogSuccessor } from "./log-cutover-reads.js";
import {
  GatewayCutoverRefusedError,
  GatewayPublicationRefusedError,
} from "./log-gateway-writer.js";
import { prepareSeedAttempt, uploadSeedAttempt } from "./log-publish.js";
import { RegistryBatchLockLimitError } from "../stream-sync/ports.js";
import { suppressionCount } from "./log-owner-suppression.js";
import type {
  StreamLogAcceptance,
  StreamLogCutover,
} from "./log-replication-evidence.js";
import { hasDeleteIntent } from "./publish.js";
import { replicationReaderFloor } from "./reader-floor.js";
import type {
  SeedReplicationLifetime,
  SeedReplicationReport,
  SeedReplicationLifetimeResult,
} from "./replication-host.js";
import { discoverReconnectedLifetimes } from "./log-reconnect.js";
import { insideQueue } from "./slot.js";

const unavailable = { kind: "retry", code: "gateway-unavailable" } as const;
const missingBasis = {
  kind: "retry",
  code: "legacy-basis-unavailable",
} as const;

function activated(
  connectionId: string,
  lifetime: string,
  report: SeedReplicationReport | null,
): SeedReplicationLifetimeResult {
  return { kind: "activated", connectionId, lifetime, report };
}

function rememberRetirement(id: string) {
  return {
    sql: "INSERT OR IGNORE INTO log_cutovers (legacy_id) VALUES (?)",
    params: [id],
  };
}

/** Write-fence the legacy connection from the moment its successor is staged.
 * An open older reader stops writing it. The legacy view stays readable until
 * the successor is published (`readState`). */
function fenceLegacyConnection(id: string) {
  return [
    {
      sql: "UPDATE connections SET control_state='foreign' WHERE connection_id=?",
      params: [id],
    },
    {
      sql: "DELETE FROM connection_participation WHERE connection_id=?",
      params: [id],
    },
  ];
}

async function installSuccessor(
  deps: LocalSyncDeps,
  id: string,
  successor: StreamLogSuccessor,
) {
  const { acceptance, lifetime } = successor;
  const scope = parseScope(lifetime);
  if (scope?.kind !== "control" || acceptance.cutover?.control.scope !== id)
    throw new Error("Invalid successor binding");
  const [journal] = await deps.db.query("SELECT 1 FROM log_apply_journal");
  if (journal) throw new Error("Legacy apply recovery is pending");
  await deps.db.batch(await replicationReaderFloor(deps.db));
  const attempt = await readAttempt(deps.db, id);
  const exact = attempt && receiptMatchesAttempt(acceptance, attempt);
  const ownGenesis = exact
    ? attempt.request.rows.find((row) => row.scope === attempt.scope)
    : undefined;
  const report = exact ? await readSeedReport(deps.db, id) : null;
  const [legacy] = await deps.db.query<{ generation: number }>(
    "SELECT generation FROM connections WHERE connection_id=? AND deleted_at IS NULL",
    [id],
  );
  const pending =
    legacy?.generation === acceptance.cutover.control.position &&
    !(await hasDeleteIntent(deps, scope.connector))
      ? rebaseCutoverPending(id, lifetime, ownGenesis?.dataHash, {
          // A genesis that already finalized as history only carries nothing:
          // the whole legacy fold is owed to the successor.
          all: acceptance.disposition?.kind === "history_only",
        })
      : [];
  await deps.db.batch([
    {
      sql: `INSERT OR IGNORE INTO connections
        (connection_id,connector,ns,generation,control_state,control_version)
        VALUES (?,?,?,1,'active',1)`,
      params: [lifetime, scope.connector, scope.ns],
    },
    {
      sql: `INSERT OR IGNORE INTO log_owner_suppression (connection_id,stream,pk_hash)
        SELECT ?,stream,pk_hash FROM log_owner_suppression WHERE connection_id=?`,
      params: [lifetime, id],
    },
    rememberRetirement(id),
    pinLegacyCursorHorizon(acceptance.cutover),
    ...pending,
    ...fenceLegacyConnection(id),
    {
      sql: "UPDATE log_cutovers SET lifetime=?, acceptance=?, seed_report=? WHERE legacy_id=? AND lifetime IS NULL",
      params: [
        lifetime,
        JSON.stringify(acceptance),
        report ? JSON.stringify(report) : null,
        id,
      ],
    },
  ]);
  announceRecordsCommitted(deps);
  return report;
}

/**
 * This device's staged successor lost the final conflict for the legacy
 * control's next slot: another claimant's genesis holds it, and the Gateway
 * names that claimant's lifetime as the one successor. Adopt it. The records
 * this device owes (the ones its own genesis carried and every write staged
 * since) are re-owed to the winner as ordinary appends; the lost lifetime is
 * retired and its retained requests are dropped. One transaction, so a crash
 * leaves either the staged lost lifetime or an unbound legacy control that the
 * next discovery binds to the winner.
 */
async function adoptWinner(
  deps: LocalSyncDeps,
  id: string,
  lost: string,
  winner: StreamLogSuccessor,
) {
  const scope = parseScope(winner.lifetime);
  if (
    scope?.kind !== "control" ||
    winner.acceptance.cutover?.control.scope !== id
  )
    throw new Error("Invalid successor binding");
  const owed = (await hasDeleteIntent(deps, scope.connector))
    ? []
    : [
        // The lost lifetime acknowledged the prefix its own genesis carried;
        // the winner's genesis carries the legacy basis only, so everything
        // above the legacy watermark is owed again.
        {
          sql: `UPDATE stream_state SET publish_watermark=(
              SELECT l.publish_watermark FROM stream_state l
              WHERE l.connection_id=? AND l.stream=stream_state.stream)
            WHERE connection_id=? AND EXISTS (
              SELECT 1 FROM stream_state l WHERE l.connection_id=?
                AND l.stream=stream_state.stream
                AND l.publish_watermark<stream_state.publish_watermark)`,
          params: [id, lost, id],
        },
        ...rebaseCutoverPending(lost, winner.lifetime, undefined),
      ];
  await deps.db.batch([
    {
      sql: `INSERT OR IGNORE INTO connections
        (connection_id,connector,ns,generation,control_state,control_version)
        VALUES (?,?,?,1,'active',1)`,
      params: [winner.lifetime, scope.connector, scope.ns],
    },
    {
      sql: `INSERT OR IGNORE INTO log_owner_suppression (connection_id,stream,pk_hash)
        SELECT ?,stream,pk_hash FROM log_owner_suppression WHERE connection_id=?`,
      params: [winner.lifetime, lost],
    },
    ...owed,
    // Retired: apply, publish and delete skip the lost lifetime from here on,
    // and no read treats its copies as live (`published=1`, see `readState`).
    {
      sql: "INSERT OR IGNORE INTO log_cutovers (legacy_id,published) VALUES (?,1)",
      params: [lost],
    },
    {
      sql: "UPDATE connections SET control_state='foreign' WHERE connection_id=?",
      params: [lost],
    },
    {
      sql: `UPDATE log_cutovers SET lifetime=NULL, acceptance=NULL, seed_report=NULL, published=0
        WHERE legacy_id=? AND lifetime=?`,
      params: [id, lost],
    },
    ...clearAttempt(id),
    ...clearAttempt(lost),
  ]);
}

/**
 * Bind a legacy connection whose staged successor lost the final conflict to
 * the lifetime that won it. Answers the winner's lifetime, or `undefined` when
 * the staged successor still stands: no other lifetime holds the Gateway's
 * successor, or the conflict on its genesis slot is not yet a verified final
 * one. The Gateway fences legacy writes in the transaction that accepts a
 * genesis (data-gateway `lib/replication-registry.ts` `findReplicationWriteFences`,
 * called from `lib/data-point-batch.ts` under the owner lock), and refuses a
 * genesis whose legacy slots moved (`lib/replication-batch.ts`
 * `replication_cutover_basis_changed`). So no legacy append can take the slot
 * and leave no winner: a final conflict always has one, and a conflict with
 * none named is only logged, never undone.
 */
/** Lost lifetimes already reported as having no named successor. */
const warnedNoSuccessor = new Set<string>();

async function adoptWinnerIfLost(
  deps: LocalSyncDeps,
  id: string,
  expected?: string,
) {
  const host = deps.cutover;
  if (!host) return undefined;
  const [staged] = await deps.db.query<{
    lifetime: string | null;
    acceptance: string | null;
  }>("SELECT lifetime, acceptance FROM log_cutovers WHERE legacy_id=?", [id]);
  if (!staged?.lifetime || !staged.acceptance) return undefined;
  const lost = staged.lifetime;
  const genesis = JSON.parse(staged.acceptance) as StreamLogAcceptance;
  if (!genesis.cutover) return undefined;
  const winner = await host.reads.successor(id);
  if (
    winner &&
    (winner.lifetime === lost ||
      (expected !== undefined && winner.lifetime !== expected))
  )
    return undefined;
  const evidence = await host.replication.readSlot({
    owner: deps.ownerAddress,
    scope: genesis.scope,
    position: genesis.position,
    generation: 1,
  });
  if (
    evidence.kind !== "receipt" ||
    evidence.receipt.attemptId !== genesis.attemptId ||
    evidence.receipt.disposition?.kind !== "conflict" ||
    !(await host.replication.verifyReceipt(evidence.receipt)) ||
    !(await host.replication.verifyFinality(evidence.receipt))
  )
    return undefined;
  if (!winner) {
    if (warnedNoSuccessor.has(lost)) return undefined;
    warnedNoSuccessor.add(lost);
    deps.logger.warn(
      { connectionId: id, lost },
      "Stream Sync cutover lost the final conflict but the Gateway names no successor; the Gateway fences legacy writes at accept, so this is unexpected: check the Gateway",
    );
    return undefined;
  }
  deps.logger.warn(
    { connectionId: id, lost, winner: winner.lifetime },
    "Stream Sync cutover lost the final conflict; adopting the winning lifetime",
  );
  await adoptWinner(deps, id, lost, winner);
  await installSuccessor(deps, id, winner);
  return winner.lifetime;
}

/** A qualified device and a peer use the same signed successor decision. */
export function createSeedReplicationLifetime(
  deps: LocalSyncDeps,
  assertLive?: () => Promise<unknown>,
): SeedReplicationLifetime {
  return ({ connectionId: id }) => {
    const host = deps.cutover;
    const writer = host?.replication.writer;
    if (!host || !writer || !host.replication.custody)
      return Promise.resolve({ kind: "refused", code: "host-unavailable" });
    return deps.queue.run(id, "publish", async () => {
      await assertLive?.();
      const locked = insideQueue(deps, id);
      let prior = await successorId(deps.db, id);
      if (prior !== id)
        prior =
          (await adoptWinnerIfLost(deps, id).catch((error: unknown) => {
            deps.logger.warn(
              { connectionId: id, error: String(error) },
              "Stream Sync winner adoption is pending",
            );
            return undefined;
          })) ?? prior;
      if (prior !== id || (await isSuccessor(deps.db, id))) {
        const [stored] = await deps.db.query<{ seed_report: string | null }>(
          "SELECT seed_report FROM log_cutovers WHERE lifetime=?",
          [prior],
        );
        return activated(
          id,
          prior,
          stored?.seed_report
            ? (JSON.parse(stored.seed_report) as SeedReplicationReport)
            : null,
        );
      }
      const parsed = parseScope(id);
      if (parsed?.kind !== "control")
        return { kind: "refused", code: "connection-not-found" };
      let attempt = await readAttempt(deps.db, id);
      try {
        const discovered = await host.reads.successor(id);
        if (discovered) {
          if (attempt && !receiptMatchesAttempt(discovered.acceptance, attempt))
            await deps.db.batch(clearAttempt(id));
          await assertLive?.();
          const report = await installSuccessor(deps, id, discovered);
          return activated(id, discovered.lifetime, report);
        }
        if (await hasDeleteIntent(deps, parsed.connector)) return missingBasis;
        if (
          (
            await deps.db.query(
              "SELECT 1 FROM runs WHERE connection_id=? AND state='collecting'",
              [id],
            )
          ).length
        )
          return missingBasis;
        attempt = await withDeletePublicationFence(
          deps.db,
          parsed.connector,
          () => discardSuppressedUnsubmittedAttempt(deps.db, id),
        );
        const prepared = { ...locked, replication: host.replication };
        const prepareSeed = (
          cutover: StreamLogCutover,
          replacement?: { attemptId: string; suppressionCount: number },
        ) => {
          const entropy = globalThis.crypto.getRandomValues(new Uint8Array(8));
          const ns = Array.from(entropy, (byte) =>
            byte.toString(16).padStart(2, "0"),
          ).join("");
          return prepareSeedAttempt(
            prepared,
            id,
            ns,
            cutover,
            assertLive,
            replacement,
          );
        };
        if (!attempt) {
          const basis = await verifyLegacyCutoverBasis(locked, id, host.reads);
          if (basis.kind !== "verified") return basis;
          attempt = await prepareSeed(basis.cutover);
          if (!attempt) return missingBasis;
        }
        if (!attempt.cutover || !(await writer.canSubmit(attempt)))
          return unavailable;
        let exact = await host.replication.readSlot(attempt, attempt.attemptId);
        if (exact.kind === "absent") {
          const count = await suppressionCount(deps, id);
          if (count !== attempt.suppressionCount) {
            if ((await attemptRefusal(deps.db, id)) !== null)
              return { kind: "refused", code: "gateway-refused" };
            const old = attempt.cutover;
            const basis = await verifyLegacyCutoverBasis(
              locked,
              id,
              host.reads,
            );
            if (basis.kind !== "verified") return basis;
            // Exact absence alone does not fence an older in-flight request.
            // A verified, finalized later predecessor makes admission of the
            // old cutover impossible. Atomically replace it with a fresh plan
            // instead of dropping the restart record before planning succeeds.
            const current = basis.cutover;
            if (
              current.control.scope !== old.control.scope ||
              current.head.scope !== old.head.scope ||
              (current.control.position <= old.control.position &&
                current.head.position <= old.head.position)
            )
              return missingBasis;
            attempt = await prepareSeed(current, {
              attemptId: attempt.attemptId,
              suppressionCount: count,
            });
            if (!attempt || !(await writer.canSubmit(attempt)))
              return unavailable;
            exact = await host.replication.readSlot(attempt, attempt.attemptId);
          }
        }
        const retained = attempt;
        if (exact.kind === "receipt") {
          if (
            !receiptMatchesAttempt(exact.receipt, retained) ||
            !(await host.replication.verifyReceipt(exact.receipt))
          )
            return unavailable;
          if (!exact.retryable) {
            await assertLive?.();
            const report = await installSuccessor(deps, id, {
              lifetime: retained.control.scope,
              acceptance: exact.receipt,
            });
            return activated(id, retained.control.scope, report);
          }
        }
        if (exact.kind === "unknown") return unavailable;
        if ((await attemptRefusal(deps.db, id)) !== null)
          return { kind: "refused", code: "gateway-refused" };

        await uploadSeedAttempt(prepared, id, retained, assertLive);
        return await withDeletePublicationFence(
          deps.db,
          parsed.connector,
          async () => {
            if (
              (await hasDeleteIntent(deps, parsed.connector)) ||
              (await suppressionCount(deps, id)) !== retained.suppressionCount
            )
              return missingBasis;
            await assertLive?.();
            const controller = new AbortController();
            const unwatch = onDeletePublicationGraceExpired(
              deps.db,
              parsed.connector,
              () => controller.abort(),
            );
            try {
              await submitRetainedAttempt(deps.db, id, () =>
                writer.submit(retained, controller.signal),
              );
            } finally {
              unwatch();
            }
            const accepted = await host.reads.successor(id);
            if (
              !accepted ||
              !receiptMatchesAttempt(accepted.acceptance, retained)
            )
              return unavailable;
            await assertLive?.();
            const report = await installSuccessor(deps, id, accepted);
            return activated(id, accepted.lifetime, report);
          },
        );
      } catch (error) {
        // The Gateway says this genesis can never fit its lock budget:
        // keeping the retained attempt would resend it forever.
        if (error instanceof RegistryBatchLockLimitError) {
          deps.logger.warn(
            { connectionId: id, status: error.status },
            "Stream Sync cutover exceeds the batch lock limit",
          );
          await deps.db.batch(clearAttempt(id));
          return { kind: "refused", code: "gateway-refused" };
        }
        if (error instanceof GatewayPublicationRefusedError) {
          deps.logger.warn(
            { connectionId: id, status: error.status },
            "Stream Sync cutover refused",
          );
          // Too large is not a verdict on the data: plan a fresh request.
          if (error.code === "request-too-large")
            await deps.db.batch(clearAttempt(id));
          return { kind: "refused", code: "gateway-refused" };
        }
        if (error instanceof GatewayCutoverRefusedError) {
          await deps.db.batch(clearAttempt(id));
          return { kind: "retry", code: error.code };
        }
        const code = (error as { code?: unknown } | null)?.code;
        if (
          code === "not-qualified" ||
          code === "setting-off" ||
          code === "owner-mismatch" ||
          code === "writer-unauthorised"
        )
          return { kind: "refused", code };
        deps.logger.warn(
          { connectionId: id, error: String(error) },
          "Stream Sync cutover is pending",
        );
        return unavailable;
      }
    });
  };
}

/** Resolve a retirement hint through the receipt pin before following its scope. */
export async function discoverReplicationSuccessor(
  deps: LocalSyncDeps,
  id: string,
  expected?: string,
): Promise<string> {
  const host = deps.cutover;
  if (!host && expected === undefined) return id;
  return deps.queue.run(id, "end", async () => {
    const prior = await successorId(deps.db, id);
    if (prior !== id)
      // Already switched: a Gateway outage must not break the caller, which
      // asked only for the successor this device holds.
      return (
        (await adoptWinnerIfLost(deps, id, expected).catch((error: unknown) => {
          deps.logger.warn(
            { connectionId: id, error: String(error) },
            "Stream Sync winner lookup is pending",
          );
          return undefined;
        })) ?? prior
      );
    if (await isSuccessor(deps.db, id)) return prior;
    if (!host) return id;
    const successor = await host.reads.successor(id);
    if (
      !successor ||
      (expected !== undefined && successor.lifetime !== expected)
    )
      return id;
    const attempt = await readAttempt(deps.db, id);
    if (attempt && !receiptMatchesAttempt(successor.acceptance, attempt))
      await deps.db.batch(clearAttempt(id));
    await installSuccessor(deps, id, successor);
    return successor.lifetime;
  });
}

export function intakeConnection(
  deps: Pick<LocalSyncDeps, "db">,
  connector: string,
) {
  return successorId(deps.db, controlScope(connector, ""));
}

/** Poll existing connections and any legacy controls discovered in the listing. */
export async function discoverReplicationCutovers(
  deps: LocalSyncDeps,
  listed: readonly { scope: string }[] = [],
) {
  if (!deps.cutover) return;
  const local = await deps.db.query<{ connection_id: string }>(
    `SELECT connection_id FROM connections WHERE control_state='active'
     UNION SELECT legacy_id FROM log_cutovers WHERE lifetime IS NULL
     UNION SELECT legacy_id FROM log_cutovers WHERE lifetime IS NOT NULL AND published=0`,
  );
  const ids = new Set(local.map(({ connection_id }) => connection_id));
  for (const { scope } of listed)
    if (parseScope(scope)?.kind === "control") ids.add(scope);
  for (const id of ids)
    await discoverReplicationSuccessor(deps, id).catch((error: unknown) =>
      deps.logger.warn(
        { connectionId: id, error: String(error) },
        "Successor lookup deferred",
      ),
    );
  await discoverReconnectedLifetimes(deps);
}

export async function resumeSeedAttempts(
  deps: LocalSyncDeps,
  assertLive?: () => Promise<unknown>,
) {
  if (!deps.cutover) return;
  const seed = createSeedReplicationLifetime(deps, assertLive);
  const attempts = await deps.db.query<{ connection_id: string }>(
    "SELECT connection_id FROM log_attempts WHERE cutover=1",
  );
  for (const { connection_id: id } of attempts) {
    await seed({ connectionId: id });
  }
}
