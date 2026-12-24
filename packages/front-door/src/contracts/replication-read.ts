/** The reads of a moved source that a sandbox may ask its front door to sign. */
import {
  isLogStream,
  parseScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { z } from "zod";

const connectorOf = (scope: string, kind: "control" | "log"): string | null => {
  const parsed = parseScope(scope);
  if (parsed?.kind === "control")
    return kind === "control" ? parsed.connector : null;
  return parsed && kind === "log" && isLogStream(parsed.stream)
    ? parsed.connector
    : null;
};
const control = z
  .string()
  .refine((scope) => connectorOf(scope, "control") !== null);
const log = z.string().refine((scope) => connectorOf(scope, "log") !== null);

const replicationRead = z.discriminatedUnion("kind", [
  /** Where a source's old connection moved to. */
  z.strictObject({ kind: z.literal("successor"), scope: control }),
  /** The Gateway's signed statement of a log's newest version. */
  z.strictObject({ kind: z.literal("head"), scope: log }),
  /** One page of a log's versions. */
  z.strictObject({
    kind: z.literal("versions"),
    scope: log,
    after: z.string().regex(/^(0|[1-9][0-9]{0,77})$/),
    limit: z.number().int().min(1).max(100),
  }),
  /** One stored object. Its path holds only a hash of the lifetime. */
  z.strictObject({
    kind: z.literal("object"),
    lifetime: control,
    cipherSha256: z.string().regex(/^0x[0-9a-f]{64}$/),
  }),
]);
export type ReplicationRead = z.infer<typeof replicationRead>;

/** The read and the connector its grant must name, or null. */
export function parseReplicationRead(
  value: unknown,
): { read: ReplicationRead; connector: string } | null {
  const { data: read } = replicationRead.safeParse(value);
  if (!read) return null;
  const connector =
    read.kind === "object"
      ? connectorOf(read.lifetime, "control")
      : connectorOf(read.scope, read.kind === "successor" ? "control" : "log");
  return connector === null ? null : { read, connector };
}
