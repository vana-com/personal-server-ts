import {
  canonicalJson,
  type WireOperation,
  type WireEntry,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { keccakOf, type StreamCryptoPort } from "./crypto-port.js";

/** Encrypted stream-log declaration; size is measured after encryption. */
export interface StreamLogDeclaration {
  readonly v: 2;
  readonly scope: string;
  readonly collectedAt: string;
  readonly runStamps: readonly number[];
}
export type StreamLogMetadata = StreamLogDeclaration & {
  readonly sizeBytes: number;
};

export function streamLogRunStamps(
  operations: readonly (WireOperation | WireEntry)[],
): number[] {
  const stamps = new Set<number>();
  for (const op of operations) {
    stamps.add(op.kind === "complete" ? op.cutoff.o : op.stamp.o);
    // A first-seen checkpoint is a historical run time copied by an upsert.
    if (
      (op.kind === "upsert" || op.kind === "upsert-ref") &&
      op.firstSeen !== null
    )
      stamps.add(op.firstSeen);
  }
  return [...stamps].sort((a, b) => a - b);
}

export async function streamLogMetadataHash(
  metadata: StreamLogMetadata,
  port?: StreamCryptoPort,
): Promise<`0x${string}`> {
  const bytes = await keccakOf(port)(
    new TextEncoder().encode(canonicalJson(metadata)),
  );
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export function assertStreamLogDeclaration(
  declaration: unknown,
  scope: string,
  operations: readonly (WireOperation | WireEntry)[],
  copiedStamps: readonly number[] = [],
): asserts declaration is StreamLogDeclaration {
  const m = declaration as Partial<StreamLogDeclaration> | null;
  if (
    !m ||
    typeof m !== "object" ||
    Array.isArray(m) ||
    Object.keys(m).sort().join(",") !== "collectedAt,runStamps,scope,v" ||
    m.v !== 2 ||
    m.scope !== scope ||
    typeof m.collectedAt !== "string" ||
    !Number.isFinite(Date.parse(m.collectedAt)) ||
    !Array.isArray(m.runStamps) ||
    m.runStamps.some(
      (stamp, i, all) =>
        !Number.isSafeInteger(stamp) ||
        stamp < 0 ||
        (i > 0 && stamp <= all[i - 1]!),
    )
  )
    throw new Error("invalid stream-log declaration");
  const expected = [
    ...new Set([...streamLogRunStamps(operations), ...copiedStamps]),
  ].sort((a, b) => a - b);
  if (canonicalJson(expected) !== canonicalJson(m.runStamps))
    throw new Error("stream-log declaration differs from payload stamps");
}
