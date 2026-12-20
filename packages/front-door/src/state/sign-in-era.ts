import type { RecordCodec } from "./record-codec.js";
import type { StateTable } from "./state-table.js";

const ERA_KEY = { pk: "era", sk: "era" };

/** The sign-in state cannot be used now. Says nothing about a token. */
export class SignInUnavailableError extends Error {
  override readonly name = "SignInUnavailableError";
}

interface EraStore {
  table: StateTable;
  codec: RecordCodec;
}

/**
 * Every token, sign-in code and pending approval belongs to one era. Raising
 * the era ends them all.
 *
 * A front door enforces only this: the table's era is not below `minimumEra`,
 * which is fixed in its image. It does NOT notice a restored table. Restored
 * records are genuine and open, the era record among them, so as long as that
 * era is not below the minimum, a connection revoked since works again.
 *
 * So whoever restores a table must do both before anything serves it: raise
 * its era above any it ever had, which ends every old token; and ship an image
 * with that era as its minimum, which refuses the old era record if it comes
 * back once more.
 */
export async function readSignInEra(
  { table, codec }: EraStore,
  minimumEra: number,
): Promise<number> {
  const item = await table.get(ERA_KEY);
  const era = item && (codec.open(item) as number);
  if (era === null || !(era >= minimumEra))
    throw new SignInUnavailableError(
      "The table's sign-in era is missing or below this image's minimum",
    );
  return era;
}

function validateEra(era: number) {
  if (!Number.isSafeInteger(era) || era < 1)
    throw new Error("A sign-in era is a whole number from 1");
}

/** A fresh deployment only. Even a lower, corrupt or concurrently written era wins. */
export async function initializeSignInEra(
  { table, codec }: EraStore,
  era: number,
): Promise<void> {
  validateEra(era);
  await table.write([
    {
      op: "put",
      item: codec.seal({ ...ERA_KEY, rev: 1, value: era }),
      if: "absent",
    },
  ]);
}

/**
 * Sets the era of an empty table, or raises it. An operator's step: a front
 * door that shares its table must never do this at start, because a missing
 * era can mean that someone removed it.
 */
export async function raiseSignInEra(
  { table, codec }: EraStore,
  era: number,
): Promise<void> {
  validateEra(era);
  const item = await table.get(ERA_KEY);
  if (item && !(era > (codec.open(item) as number)))
    throw new Error("A sign-in era can only be raised");
  const rev = (item?.rev ?? 0) + 1;
  await table.write([
    {
      op: "put",
      item: codec.seal({ ...ERA_KEY, rev, value: era }),
      if: item ? { rev: item.rev } : "absent",
    },
  ]);
}
