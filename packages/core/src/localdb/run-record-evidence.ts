/** Keep accepted run events unchanged when journal recovery restores staging. */
export const runRowsEvidenceTrigger = (guard = ""): string =>
  `CREATE TRIGGER run_rows_evidence AFTER INSERT ON run_rows WHEN NEW.pk_values IS NOT NULL${guard}
      BEGIN
        INSERT OR REPLACE INTO run_record_evidence(run_id,stream,pk_hash,pk_values,ever_deleted,upsert_events,delete_events)
        VALUES(NEW.run_id,NEW.stream,NEW.pk_hash,NEW.pk_values,
          MAX(NEW.op='delete',COALESCE((SELECT ever_deleted FROM run_record_evidence WHERE run_id=NEW.run_id AND stream=NEW.stream AND pk_hash=NEW.pk_hash),0)),
          (NEW.op='upsert')+COALESCE((SELECT upsert_events FROM run_record_evidence WHERE run_id=NEW.run_id AND stream=NEW.stream AND pk_hash=NEW.pk_hash),0),
          (NEW.op='delete')+COALESCE((SELECT delete_events FROM run_record_evidence WHERE run_id=NEW.run_id AND stream=NEW.stream AND pk_hash=NEW.pk_hash),0));
      END`;
