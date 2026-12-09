// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Resources-family fixture member the kit owns the facts for:
//
//  - `ownerExportRecords`: the record keys the product acknowledged when the kit wrote them through owner ingest, for
//    the owner bearer to list.
//
// `internalSubjectId` is deliberately NOT supplied. The only address the kit holds comes from the server's own boot
// line, so using it as the expected private identity would let the product supply the very value its privacy verdict
// tests. Deriving the address from the launcher's key needs a keccak/secp256k1 library outside the server; none is
// resolvable under conformance/ without installing, so the two subject cases stay Not run.

import type { ResourceCast } from "@pdpp/conformance-suite";

export interface SeededRecord {
  readonly stream: string;
  readonly instance_id: string;
  readonly id: string;
}

/** The identity of one record in one instance of one stream. */
export const seededKey = ({ stream, instance_id, id }: SeededRecord): string => JSON.stringify([stream, instance_id, id]);

/**
 * Bare ids of the primary stream's two named records (blobbed, secondOnly) that the seed places in exactly one stored
 * instance and whose ingest the product acknowledged (accepted or already held, none rejected). The suite matches
 * listed rows by bare id, so an id placed in two or more stored instances would let one missing placement look
 * complete. The member is supplied only when every wanted id passes both checks; a subset would let the case credit a
 * partial export as complete. Evidence that is incomplete is unavailable, not empty: when any wanted id fails, the
 * result is `undefined` and the caller omits the member, so the case stays Not run.
 */
export function vanaOwnerExportRecords(
  cast: ResourceCast,
  stored: readonly string[],
  seeded: readonly SeededRecord[],
  acknowledged: ReadonlySet<string>
): Readonly<Record<string, readonly string[]>> | undefined {
  const wanted = [...new Set([cast.records.blobbed, cast.records.secondOnly])];
  const placements = seeded.filter((record) => record.stream === cast.streams.primary && stored.includes(record.instance_id));
  const ids = wanted.filter((id) => {
    const own = placements.filter((record) => record.id === id);
    return own.length === 1 && acknowledged.has(seededKey(own[0]!));
  });
  return ids.length === wanted.length ? { [cast.streams.primary]: ids } : undefined;
}
