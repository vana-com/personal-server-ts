import { parseTime } from "../pdpp/time.js";
import type { RecordDataValidator } from "../storage/pdpp-records/ingest-plan.js";
import type {
  IngestResult,
  PdppRecordEnvelopeInput,
} from "../storage/pdpp-records/types.js";
import type { DeclarationBinding } from "../replication/envelope.js";

export interface ReplaceStreamResult extends IngestResult {
  applied: boolean;
  /** Live keys tombstoned because the snapshot lacked them. */
  deleted: number;
}

/** Compatibility export; the portable temporal policy owns RFC3339 validity. */
export function isRfc3339DateTime(value: unknown): value is string {
  return parseTime(value, "date-time") !== null;
}

export class PdppBindingError extends Error {
  constructor(public readonly reason: string) {
    super(reason);
  }
}
export interface ReplaceStreamInput {
  instance: string;
  stream: string;
  method: string;
  generation: number;
  emittedAt: string;
  envelopes: PdppRecordEnvelopeInput[];
  primaryKey: string[];
  validateData?: RecordDataValidator;
  /** The declaration `validateData` validates against (see ingestBatch). */
  declaration?: DeclarationBinding;
  sourceCollectedAt?: string;
  completionPolicy?: "preserve_if_unchanged";
}
