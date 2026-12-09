// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// Two resources-family fixture members the kit already owns the facts for:
//
//  - `internalSubjectId`: the identifier this server keeps for its owner and must never show a client. On a personal
//    server the internal subject is the owner's wallet address, lowercased (packages/server/src/pdpp/bootstrap.ts,
//    `subjectId = options.serverOwner.toLowerCase()`), and the introspection `subject_id` carries it to the resource
//    server only (packages/core/src/pdpp/issuance.ts, `withPairwiseSubject`). The launcher (scripts/vana-target.sh)
//    generates the owner wallet key before the server boots and exports the owner address in target.env as
//    PDPP_VANA_OWNER_ADDRESS. The kit reads that launcher input; it does not ask the server. No address, or no
//    launcher-generated key beside it, supplies nothing and the cases stay Not run.
//  - `ownerExportRecords`: the record keys the kit itself wrote through owner ingest, for the owner bearer to list.

import type { ResourceCast } from "@pdpp/conformance-suite";

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/**
 * The owner wallet address the launcher configured for this boot, in the form the server stores it (lowercase).
 * Undefined unless the launcher gave both the address and the key it generated (the launcher writes the address
 * only when it holds the key).
 */
export function vanaInternalSubjectId(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const address = env.PDPP_VANA_OWNER_ADDRESS;
  return address && env.PDPP_VANA_OWNER_KEY && ADDRESS.test(address) ? address.toLowerCase() : undefined;
}

interface SeededRecord {
  readonly stream: string;
  readonly instance_id: string;
  readonly id: string;
}

/**
 * Keys of the primary stream's records the kit ingested (the cast's two named records with ordinary timestamps, each
 * written to an instance the owner's bearer covers), taken from the seed cast and never from a list reply.
 */
export function vanaOwnerExportRecords(
  cast: ResourceCast,
  stored: readonly string[],
  seeded: readonly SeededRecord[]
): Readonly<Record<string, readonly string[]>> {
  const wanted = new Set([cast.records.blobbed, cast.records.secondOnly]);
  const keys = new Set(
    seeded
      .filter(({ stream, instance_id, id }) => stream === cast.streams.primary && stored.includes(instance_id) && wanted.has(id))
      .map(({ id }) => id)
  );
  return keys.size > 0 ? { [cast.streams.primary]: [...keys] } : {};
}
