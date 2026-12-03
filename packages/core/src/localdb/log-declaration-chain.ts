import type {
  SegmentRef,
  WireSegment,
  WireSnapshotPart,
} from "@opendatalabs/personal-server-ts-stream-sync";
import type { LocalSyncDeps } from "./deps.js";
import type { SqlStatement } from "./driver.js";

interface Boundary {
  first_position: number | null;
  checked_position: number;
  checked_hash: string;
  checked_metadata_hash: string;
}
export async function readDeclarationBoundary(
  deps: Pick<LocalSyncDeps, "db">,
  connectionId: string,
  generation: number,
): Promise<Boundary | undefined> {
  return (
    await deps.db.query<Boundary & Record<string, string | number | null>>(
      "SELECT first_position,checked_position,checked_hash,checked_metadata_hash FROM log_declaration_boundaries WHERE connection_id=? AND generation=?",
      [connectionId, generation],
    )
  )[0];
}
export function declarationBoundaryStatement(
  connectionId: string,
  generation: number,
  first: number | null,
  position: number,
  dataHash: string,
  metadataHash: string,
): SqlStatement {
  return {
    sql: "INSERT OR REPLACE INTO log_declaration_boundaries(connection_id,generation,first_position,checked_position,checked_hash,checked_metadata_hash) VALUES (?,?,CASE WHEN ? IS NULL THEN (SELECT first_position FROM log_declaration_boundaries WHERE connection_id=? AND generation=?) ELSE MIN(?,COALESCE((SELECT first_position FROM log_declaration_boundaries WHERE connection_id=? AND generation=?),?)) END,?,?,?)",
    params: [
      connectionId,
      generation,
      first,
      connectionId,
      generation,
      first,
      connectionId,
      generation,
      first,
      position,
      dataHash.toLowerCase(),
      metadataHash.toLowerCase(),
    ],
  };
}

/** Latch an observed declaration before any later network read can fail. */
export async function observeDeclaration(
  deps: LocalSyncDeps,
  connectionId: string,
  generation: number,
  first: number,
): Promise<void> {
  await deps.db.batch([
    {
      sql: "INSERT OR REPLACE INTO log_declaration_boundaries(connection_id,generation,first_position,checked_position,checked_hash,checked_metadata_hash) SELECT ?,?,MIN(?,COALESCE(h.first_position,?)),COALESCE(h.checked_position,0),COALESCE(h.checked_hash,''),COALESCE(h.checked_metadata_hash,'') FROM (SELECT 1) LEFT JOIN log_declaration_boundaries h ON h.connection_id=? AND h.generation=?",
      params: [
        connectionId,
        generation,
        first,
        first,
        connectionId,
        generation,
      ],
    },
  ]);
}

/** Verify the retained prefix before applying successors, then remember the boundary. */
export async function validateDeclarationChain(
  deps: LocalSyncDeps,
  connectionId: string,
  head: WireSegment,
  dataHash: string,
  metadataHash: string,
  fetchSegment: (ref: SegmentRef) => Promise<WireSegment>,
  fetchPart: (
    ref: NonNullable<WireSegment["snapshot"]>["parts"][number],
  ) => Promise<WireSnapshotPart>,
): Promise<readonly SegmentRef[]> {
  const held = await readDeclarationBoundary(
    deps,
    connectionId,
    head.generation,
  );
  if (
    held?.first_position !== null &&
    held?.first_position !== undefined &&
    head.position < held.first_position &&
    head.metadata === undefined
  )
    throw new Error("apply: log rewound before its declared boundary");
  if (
    held?.checked_position === head.position &&
    held.checked_hash === dataHash.toLowerCase() &&
    held.checked_metadata_hash === metadataHash.toLowerCase()
  )
    return head.refs.map((ref) =>
      held.first_position !== null && ref.position >= held.first_position
        ? { ...ref, declared: true as const }
        : ref,
    );
  let first = held?.first_position ?? null;
  let persistedFirst = first;
  const observe = async (position: number) => {
    first = Math.min(first ?? position, position);
    if (persistedFirst === null || first < persistedFirst) {
      await observeDeclaration(deps, connectionId, head.generation, first);
      persistedFirst = first;
    }
  };
  // A checked predecessor authenticates the already inspected legacy prefix.
  const trustedThrough =
    held &&
    head.refs.some(
      (ref) =>
        ref.position === held.checked_position &&
        ref.dataHash.toLowerCase() === held.checked_hash,
    )
      ? held.checked_position
      : 0;
  const known = head.refs
    .filter((ref) => ref.declared === true)
    .map((ref) => ref.position);
  if (head.metadata) known.push(head.position);
  for (const position of known) first = Math.min(first ?? position, position);
  if (!head.metadata && first !== null) {
    await observe(first);
    throw new Error("apply: undeclared successor of a declared segment");
  }
  const needsInspection = head.refs.some(
    (ref) => ref.declared !== true && ref.position > trustedThrough,
  );
  // Modern marked chains need no prefix network reads. Their final cache write
  // latches the boundary before bodies arrive; legacy inspection must latch first.
  if (first !== null && needsInspection) await observe(first);
  if (!head.metadata) {
    for (const ref of head.snapshot?.parts ?? []) {
      if (
        ref.maxRunStamp !== undefined ||
        (await fetchPart(ref)).metadata !== undefined
      ) {
        await observe(Math.min(head.position, head.snapshot!.position + 1));
        throw new Error("apply: undeclared successor of a declared snapshot");
      }
    }
  }
  const refs: SegmentRef[] = [];
  for (const ref of head.refs) {
    let declared = ref.declared === true;
    if (
      !declared &&
      (first === null || ref.position >= first || ref.position > trustedThrough)
    ) {
      declared = (await fetchSegment(ref)).metadata !== undefined;
      if (declared) await observe(ref.position);
    }
    if (declared) first = Math.min(first ?? ref.position, ref.position);
    else if (first !== null && ref.position >= first)
      throw new Error("apply: undeclared successor of a declared segment");
    refs.push(declared ? { ...ref, declared: true } : ref);
  }
  if (head.metadata) first = Math.min(first ?? head.position, head.position);
  else if (first !== null)
    throw new Error("apply: undeclared successor of a declared segment");
  await deps.db.batch([
    declarationBoundaryStatement(
      connectionId,
      head.generation,
      first,
      head.position,
      dataHash,
      metadataHash,
    ),
  ]);
  return refs;
}
