import {
  classifyControl,
  parseScope,
  type ControlRead,
  type ControlState,
} from "@opendatalabs/personal-server-ts-stream-sync";
import {
  RegistryUnavailableBeforeWriteError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { cachedConnection, hashes, saveControl } from "./bootstrap.js";
import { captureDeleteEpochs } from "./delete-epoch.js";
import type { ConnectionRow, LocalSyncDeps } from "./deps.js";
import { applyConnection } from "./device-apply.js";
import {
  ConnectionEvidence,
  retryRegistryEvidence,
  type ValidatedOutcome,
} from "./log-observation.js";
import { intakeConnection } from "./log-cutover.js";
import { insideQueue } from "./slot.js";
import { UpdateRequiredError } from "./update-required.js";

async function partiallyApplied(deps: LocalSyncDeps, id: string) {
  const rows = await deps.db.query(
    "SELECT 1 FROM connections WHERE connection_id = ? AND apply_partial = 1",
    [id],
  );
  return rows.length > 0;
}

/**
 * C.0 step 2, inside the connection queue and before any row is staged:
 * read the control row, then apply the connection's log up to the position
 * the registry holds. `unreachable` = the registry did not answer (C.0
 * step 3); a caller with no connection stages `generation_unbound`.
 *
 * `control` is the control row as the registry answered, classified for this
 * owner's key (`null` when the registry did not answer). A row under another
 * key (`foreign`) is saved like any other, which later fences (a legacy
 * import, a seed) read; `foreign: "report"` returns it and writes nothing,
 * for a caller that refuses the connection before any local write (`begin`).
 */
export async function syncBeforeBegin(
  deps: LocalSyncDeps,
  connector: string,
  options: {
    readonly foreign?: "save" | "report";
    /** A successful reconnect write, used instead of reading control again. */
    readonly committedControl?: ControlRead;
  } = {},
): Promise<
  ValidatedOutcome<{
    readonly connection: ConnectionRow | null;
    readonly control: ControlState | null;
    readonly unreachable: boolean;
  }>
> {
  // The pinned intake contract has no account identity (R23).
  const id = await intakeConnection(deps, connector);
  const parsed = parseScope(id);
  if (parsed?.kind !== "control") throw new Error("Invalid intake scope");
  const { ns } = parsed;
  const planned = {
    ...deps,
    deleteEpochs: deps.deleteEpochs ?? (await captureDeleteEpochs(deps.db)),
  };
  return deps.queue.run(id, "end", async () => {
    const locked = insideQueue(planned, id);
    const control = await hashes(locked);
    return retryRegistryEvidence(async (fresh) => {
      const evidence = new ConnectionEvidence(locked, id, id);
      let read: ControlRead;
      try {
        read = await evidence.control(
          fresh ? undefined : options.committedControl,
        );
      } catch (error) {
        // Only an unreachable registry goes on offline. A refusal (403), an
        // unreadable answer or a control row of the wrong shape is not "offline".
        if (!(error instanceof RegistryUnavailableError)) throw error;
        // An earlier apply left this connection half applied. Going on offline
        // would start a run on it, with no way to learn what it lacks.
        if (await partiallyApplied(locked, id)) throw error;
        return evidence.settleWithoutRead("offline-intake", {
          connection: await cachedConnection(locked, id),
          control: null,
          unreachable: true,
        });
      }
      const state = classifyControl(read, control);
      if (state.kind === "foreign" && options.foreign === "report")
        return evidence.settle({
          connection: await cachedConnection(locked, id),
          control: state,
          unreachable: false,
        });
      const connection = await saveControl(
        locked,
        connector,
        ns,
        read,
        control,
        evidence,
      );
      if (connection.controlState === "active") {
        try {
          // Reuse this call's control observation; apply still reads the log.
          // Only an unreachable registry that apply met before its
          // first local write, with no earlier apply left half done, goes on
          // offline: nothing new was learned and nothing changed. Apply has no
          // rollback, so an unavailable error after a write rejects, as do
          // integrity, key and database failures.
          // This connection operation owns the one fresh retry.
          await applyConnection(locked, id, undefined, read, { retry: false });
        } catch (error) {
          // A log this build cannot read stops this connection's apply, not the
          // join: the cycle's pass for the connection applies again and reports
          // `update_required` for it (`syncConnection`).
          if (error instanceof UpdateRequiredError)
            return evidence.settle({
              connection: await cachedConnection(locked, id),
              control: state,
              unreachable: false,
            });
          if (!(error instanceof RegistryUnavailableBeforeWriteError))
            throw error;
          return evidence.settle({
            connection: await cachedConnection(locked, id),
            control: state,
            unreachable: true,
          });
        }
      }
      evidence.continueInLifetime();
      return evidence.settle({
        connection: await cachedConnection(locked, id),
        control: state,
        unreachable: false,
      });
    });
  });
}
