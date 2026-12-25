import type { LocalReadDeps } from "./deps.js";
import {
  forwardBatchChecks,
  submitBatch,
  type CheckedBatch,
  type SqlDriver,
  type SqlStatement,
} from "./driver.js";
import { connectionQueue } from "./queue.js";

const publicationFences = new WeakMap<
  SqlDriver,
  ReturnType<typeof connectionQueue>
>();

/**
 * Order durable delete admission and the final log submission for a connector.
 * A holder must not take a connection slot. Delete planning and purge stay
 * outside this fence, as does preparing a publication's signed request.
 */
export function withDeletePublicationFence<T>(
  db: SqlDriver,
  connector: string,
  work: () => Promise<T>,
): Promise<T> {
  const driver = scratchDriver(db);
  let fence = publicationFences.get(driver);
  if (!fence) {
    fence = connectionQueue();
    publicationFences.set(driver, fence);
  }
  return fence.run(connector, "publish", work);
}

// A delete of a first save may be waiting for its connection slot before it
// can take the publication fence. Start the same grace period in either case.
const DELETE_PUBLICATION_GRACE_MS = 5_000;
interface PublicationGrace {
  deleteWait?: "waiting" | "expired";
  cancel?: () => void;
}

const graceByDriver = new WeakMap<SqlDriver, Map<string, PublicationGrace>>();

function publicationGrace(db: SqlDriver, connector: string) {
  const driver = scratchDriver(db);
  let byConnector = graceByDriver.get(driver);
  if (!byConnector) graceByDriver.set(driver, (byConnector = new Map()));
  let grace = byConnector.get(connector);
  if (!grace) {
    grace = {};
    byConnector.set(connector, grace);
  }
  return {
    grace,
    release: () => {
      if (!grace.deleteWait && !grace.cancel) byConnector.delete(connector);
    },
  };
}

/** Called inside the connector's delete queue while admission is waiting. */
export async function whileDeleteAdmissionWaits<T>(
  db: SqlDriver,
  connector: string,
  work: () => Promise<T>,
): Promise<T> {
  const { grace, release } = publicationGrace(db, connector);
  grace.deleteWait = "waiting";
  const timer = setTimeout(() => {
    grace.deleteWait = "expired";
    grace.cancel?.();
  }, DELETE_PUBLICATION_GRACE_MS);
  try {
    return await work();
  } finally {
    clearTimeout(timer);
    delete grace.deleteWait;
    release();
  }
}

/** Called by the sole holder of the connector's publication fence. */
export function onDeletePublicationGraceExpired(
  db: SqlDriver,
  connector: string,
  cancel: () => void,
): () => void {
  const { grace, release } = publicationGrace(db, connector);
  grace.cancel = cancel;
  if (grace.deleteWait === "expired") cancel();
  return () => {
    delete grace.cancel;
    release();
  };
}

/** Intent admission and the next epoch are written in the same transaction. */
export function bumpDeleteEpoch(key: string, deleteId: string): SqlStatement {
  return {
    sql: `INSERT INTO connector_delete_epochs(connector,epoch,delete_id) VALUES (?,1,?)
      ON CONFLICT (connector) DO UPDATE SET epoch=epoch+1,delete_id=excluded.delete_id`,
    params: [key, deleteId],
  };
}

/** A plan takes this snapshot before its remote reads. Missing connectors are at epoch zero. */
export async function captureDeleteEpochs(
  db: SqlDriver,
): Promise<ReadonlyMap<string, number>> {
  return new Map(
    (
      await db.query<{ connector: string; epoch: number }>(
        "SELECT connector,epoch FROM connector_delete_epochs",
      )
    ).map(({ connector, epoch }) => [connector, epoch]),
  );
}

export class DeleteEpochChanged extends Error {
  constructor(readonly connector: string) {
    super(`delete epoch changed for ${connector}`);
    this.name = "DeleteEpochChanged";
  }
}

const CURRENT_DELETE_EPOCH = `COALESCE((SELECT epoch FROM connector_delete_epochs WHERE connector=?),0)`;
const NO_DELETE_INTENT = `NOT EXISTS(SELECT 1 FROM delete_intents WHERE connector=?)`;

export async function assertDeleteEpoch(
  db: SqlDriver,
  connector: string,
  epoch: number,
) {
  const [row] = await db.query<{ valid: number }>(
    `SELECT ?=${CURRENT_DELETE_EPOCH} AND ${NO_DELETE_INTENT} AS valid`,
    [epoch, connector, connector],
  );
  if (row?.valid !== 1) throw new DeleteEpochChanged(connector);
}

const unfencedDrivers = new WeakMap<SqlDriver, SqlDriver>();

/** Scratch cleanup may run after a fence trips; it cannot publish rows. */
export function preserveScratchDriver(
  scoped: SqlDriver,
  original: SqlDriver,
): void {
  unfencedDrivers.set(scoped, scratchDriver(original));
}

export function scratchDriver(db: SqlDriver): SqlDriver {
  return unfencedDrivers.get(db) ?? db;
}

/** The check runs inside each landing batch; a failure rolls the whole batch back. */
export function fenceApply<Deps extends LocalReadDeps>(
  deps: Deps,
  connector: string,
  epoch: number,
): Deps {
  const db = deps.db;
  const batch: CheckedBatch = async (statements, check) => {
    try {
      return await submitBatch(
        db,
        [
          ...statements,
          {
            sql: "CREATE TEMP TABLE apply_epoch_guard(ok INTEGER CONSTRAINT apply_delete_epoch CHECK(ok=1))",
          },
          {
            sql: `INSERT INTO apply_epoch_guard SELECT ?=${CURRENT_DELETE_EPOCH} AND ${NO_DELETE_INTENT}`,
            params: [epoch, connector, connector],
          },
          { sql: "DROP TABLE apply_epoch_guard" },
        ],
        check,
      );
    } catch (error) {
      if (String(error).includes("apply_delete_epoch"))
        throw new DeleteEpochChanged(connector);
      throw error;
    }
  };
  const scoped = new Proxy(db, {
    get(target, property) {
      if (property === "batch") return batch;
      const value = Reflect.get(target, property) as unknown;
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  preserveScratchDriver(scoped, db);
  return {
    ...deps,
    db: forwardBatchChecks(scoped, batch),
  };
}
