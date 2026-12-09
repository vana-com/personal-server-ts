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
 * Keys of the primary stream's two named records (blobbed, secondOnly) in every stored instance the seed cast places
 * them. `acknowledged` holds only records whose ingest the product answered as accepted or already held, with none
 * rejected; the member is supplied only when every wanted record is in it, otherwise nothing (the case stays Not run).
 */
export function vanaOwnerExportRecords(
  cast: ResourceCast,
  stored: readonly string[],
  seeded: readonly SeededRecord[],
  acknowledged: ReadonlySet<string>
): Readonly<Record<string, readonly string[]>> {
  const wanted = new Set([cast.records.blobbed, cast.records.secondOnly]);
  const expected = seeded.filter(
    (record) => record.stream === cast.streams.primary && stored.includes(record.instance_id) && wanted.has(record.id)
  );
  const present = new Set(expected.map(({ id }) => id));
  const complete = present.size === wanted.size && expected.every((record) => acknowledged.has(seededKey(record)));
  return complete ? { [cast.streams.primary]: [...present] } : {};
}
