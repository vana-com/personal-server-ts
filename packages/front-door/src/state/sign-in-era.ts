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
 * the era ends them all, and is the only protection after the table was
 * restored: a restored record is genuine and opens, so a connection that was
 * revoked since would work again. Raise the era of a restored table above any
 * it ever had, before anything serves it.
 *
 * `minimumEra` is part of the image. It stops a front door from serving a
 * table whose era record itself was put back to an older one.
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

/**
 * Sets the era of an empty table, or raises it. An operator's step: a front
 * door that shares its table must never do this at start, because a missing
 * era can mean that someone removed it.
 */
export async function raiseSignInEra(
  { table, codec }: EraStore,
  era: number,
): Promise<void> {
  if (!Number.isSafeInteger(era) || era < 1)
    throw new Error("A sign-in era is a whole number from 1");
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
