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
 * Observe old switched deletes and drive them to completion. A replica boot
 * refuses new switched deletes at admission, so the observed journal can
 * only lose debt. Admission checks after opening the stream-sync writer:
 * an earlier admission already has a file and holds its exclusive writer.
 * A change of account mode invalidates the observation.
 */
export function createSwitchedSourceDeleteHold(input: {
  mode(): AccountStorageModeValue;
  databaseFile(): string;
  getDeleter(): Promise<Deleter>;
}) {
  let checked: { mode: AccountStorageModeValue; reason?: string } | undefined;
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
    // Read synchronously inside the receiver's write transaction.
    reason(): string | undefined {
      if (checked?.mode !== input.mode())
        return "switched source deletion status has not been verified for the current account mode";
      return checked.reason;
    },
    async refresh(signal: AbortSignal): Promise<void> {
      const mode = input.mode();
      checked = undefined;
      try {
        const { reason, deleter } = await abortable(signal, () =>
          switchedSourceDeletesOwed(mode),
        );
        if (signal.aborted || mode !== input.mode()) return;
        checked = { mode, reason };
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
        if (!signal.aborted)
          checked = {
            mode,
            reason: `could not check switched source deletions: ${describeError(error)}`,
          };
      }
    },
  };
}

export type SwitchedSourceDeleteHold = ReturnType<
  typeof createSwitchedSourceDeleteHold
>;
