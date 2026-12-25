/**
 * Which account of a source a run read. A host may say it at begin, at end or
 * at both (`source_account`). Only a keyed hash of it is kept: the plain id is
 * taken off the request here, before the request is compared, stored or
 * answered, and is in no error text.
 *
 * A false "same account" deletes records and a false "other account" only
 * leaves stale ones, so everything unclear is unknown (null): an absent or
 * malformed value, and a begin and an end that disagree.
 */
import {
  deriveSourceAccountMark,
  isPlainObject,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";

/** The request with its `source_account` replaced by the hash, and the hash. */
export async function takeSourceAccount<T>(
  deps: Pick<LocalSyncDeps, "keys">,
  connector: string,
  request: T,
): Promise<{ request: T; account: string | null }> {
  const plain: unknown = request;
  if (!isPlainObject(plain) || !Object.hasOwn(plain, "source_account"))
    return { request, account: null };
  const { source_account: given, ...rest } = plain as Record<string, unknown>;
  const named: Record<string, unknown> = isPlainObject(given)
    ? (given as Record<string, unknown>)
    : {};
  const { kind, id } = named;
  const hashed = (account: string | null): T => {
    const body: unknown =
      account === null ? rest : { ...rest, source_account: account };
    return body as T;
  };
  if (
    typeof kind !== "string" ||
    typeof id !== "string" ||
    kind === "" ||
    id === ""
  )
    return { request: hashed(null), account: null };
  const account = await deriveSourceAccountMark(
    (message) => deps.keys.namespaceHmac(message),
    connector,
    { kind, id },
  );
  return { request: hashed(account), account };
}

/** The account a run read, from what its begin and its end said. */
export function accountOfRun(
  begin: string | null,
  end: string | null,
): { account: string | null; conflict: boolean } {
  const conflict = begin !== null && end !== null && begin !== end;
  return { account: conflict ? null : (begin ?? end), conflict };
}
