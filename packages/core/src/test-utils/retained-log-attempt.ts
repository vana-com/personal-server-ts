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
