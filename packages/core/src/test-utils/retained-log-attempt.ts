import { decodeSegment } from "@opendatalabs/personal-server-ts-stream-sync";
import { createStreamSyncKeyPorts } from "../stream-sync/crypto.js";
import type { StreamSyncBlobs } from "../stream-sync/ports.js";
import type {
  StreamLogAttempt,
  StreamLogReplicationEvidence,
} from "../localdb/log-replication-evidence.js";

/** Hold a signed attempt through one boot and observe its replay at the writer. */
export function retainedLogAttemptWriter() {
  let submitting = false;
  const prepared: StreamLogAttempt[] = [];
  const submitted: StreamLogAttempt[] = [];
  const replication: StreamLogReplicationEvidence = {
    environment: "test",
    async readSlot() {
      return { kind: "absent" };
    },
    async readHead() {
      return { kind: "unknown" };
    },
    async verifyReceipt() {
      return false;
    },
    async verifyFinality() {
      return false;
    },
    async writerAuthority() {
      return "unknown";
    },
    writer: {
      async prepareBody(attempt) {
        prepared.push(attempt);
        return JSON.stringify(attempt.request);
      },
      async canSubmit() {
        return submitting && submitted.length === 0;
      },
      async submit(attempt) {
        submitted.push(attempt);
      },
    },
  };
  return {
    replication,
    prepared,
    submitted,
    allowSubmission() {
      submitting = true;
    },
  };
}

/** Read the actual encrypted head uploaded when the retained attempt resumed. */
export async function replayedLogHead(
  attempt: StreamLogAttempt,
  blobs: Pick<StreamSyncBlobs, "get">,
  keyring: Parameters<typeof createStreamSyncKeyPorts>[0],
) {
  const row = attempt.request.rows.find(({ scope }) => scope === attempt.scope);
  if (row?.metadata?.v !== 3) throw new Error("missing ciphertext metadata");
  const bytes = await blobs.get(
    `${row.scope}/${row.metadata.cipherSha256.slice(2)}`,
  );
  if (!bytes) throw new Error("missing replayed ciphertext");
  return decodeSegment(
    await createStreamSyncKeyPorts(keyring).decrypt(row.scope, bytes),
  );
}
