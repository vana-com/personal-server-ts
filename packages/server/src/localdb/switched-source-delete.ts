import { access } from "node:fs/promises";
import type { AccountStorageModeValue } from "@opendatalabs/personal-server-ts-core/api";
import type { ConnectionDeleter } from "@opendatalabs/personal-server-ts-core/localdb";
import { abortable } from "@opendatalabs/personal-server-ts-core/replication/coordinator";

type Deleter = Pick<ConnectionDeleter, "deletesOwed" | "resumeDeletes">;

function describeError(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  const message = error instanceof Error ? error.message : String(error);
  return code ? `${code}: ${message}` : message;
}

/**
 * Owns switched delete admission and observes the durable journal. The
 * stream-sync writer excludes other boots. The in-process reservation
 * covers the gap between admission and the journal write on that writer.
 */
export function createSwitchedSourceDeleteHold(input: {
  mode(): AccountStorageModeValue;
  modeGeneration(): number | undefined;
  databaseFile(): string;
  getDeleter(): Promise<Deleter>;
}) {
  let planning = 0;
  let observation = 0;
  let checked:
    | {
        mode: AccountStorageModeValue;
        generation: number | undefined;
        reason?: string;
      }
    | undefined;
  let resuming: Promise<void> | undefined;
  let resumeError: string | undefined;

  async function switchedSourceDeletesOwed(
    mode: AccountStorageModeValue,
  ): Promise<{ reason?: string; deleter?: Deleter }> {
    if (mode !== "switched") {
      try {
        await access(input.databaseFile());
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
        return {
          reason: `stream-sync database access failed: ${describeError(error)}`,
        };
      }
      return {
        reason: `account storage mode is ${mode} and the stream-sync database exists`,
      };
    }
    const deleter = await input.getDeleter();
    if (!(await deleter.deletesOwed())) return {};
    return {
      reason: resumeError
        ? `switched source deletion is unfinished: ${resumeError}`
        : "switched source deletion is unfinished",
      deleter,
    };
  }

  return {
    async requestDelete<T>(
      assertEraseAvailable: () => void,
      request: () => Promise<T>,
    ): Promise<T> {
      planning++;
      try {
        assertEraseAvailable();
        // An admitted request can now alter the journal. Invalidate any
        // probe already in flight as well as its last published result.
        observation++;
        checked = undefined;
        return await request();
      } finally {
        planning--;
      }
    },
    // Read synchronously inside the receiver's write transaction.
    reason(): string | undefined {
      if (planning > 0) return "switched source deletion is being planned";
      if (
        checked?.mode !== input.mode() ||
        checked.generation !== input.modeGeneration()
      )
        return "switched source deletion status has not been verified for the current account mode";
      return checked.reason;
    },
    async refresh(signal: AbortSignal): Promise<void> {
      if (planning > 0) return;
      const probe = ++observation;
      const mode = input.mode();
      const generation = input.modeGeneration();
      const isCurrent = () =>
        !signal.aborted &&
        probe === observation &&
        mode === input.mode() &&
        generation === input.modeGeneration();
      // Admission invalidates the last check before a new intent can be
      // saved. An ordinary probe leaves that check usable in the meantime.
      try {
        const { reason, deleter } = await abortable(signal, () =>
          switchedSourceDeletesOwed(mode),
        );
        if (!isCurrent()) return;
        checked = { mode, generation, reason };
        if (deleter && !resuming)
          resuming = deleter
            .resumeDeletes()
            .then(
              () => {
                resumeError = undefined;
              },
              (error: unknown) => {
                resumeError = describeError(error);
              },
            )
            .finally(() => {
              resuming = undefined;
            });
      } catch (error) {
        if (isCurrent())
          checked = {
            mode,
            generation,
            reason: `could not check switched source deletions: ${describeError(error)}`,
          };
      }
    },
  };
}

export type SwitchedSourceDeleteHold = ReturnType<
  typeof createSwitchedSourceDeleteHold
>;
