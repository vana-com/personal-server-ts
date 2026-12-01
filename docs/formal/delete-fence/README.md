# Connector delete fence

`DeleteFence.tla` models a single connector, two writers, and one delete. A
writer binds the current epoch at begin. The delete increments that epoch
before purge; a write checks its bound epoch atomically with the write.
Disappearance of a writer does not prevent the delete from finishing.

On 2026-11-30, TLC 2.19 with four workers checked `DeleteFence.cfg`: 221 states
generated, 104 distinct, depth 9; no errors. `Broken.cfg` deliberately removes
the epoch check: `NoOldAfterFinish` fails after a stale write between purge and
finish. Run at low priority with the repository's `tla2tools.jar`:

```sh
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config DeleteFence.cfg DeleteFence.tla
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config Broken.cfg DeleteFence.tla
```

The model abstracts each write as one atomic action. It does not model SQL
schema, cursor updates, multiple deletes or connectors, restart, or the separate
storage and publication systems. It does not prove that the code implements
the model. Intake binds the epoch in `runs` and checks it in batch, end, and
cursor-fold transactions. Sync snapshots connector epochs before its registry
listing and checks each local apply transaction. Bootstrap and keyed loads keep
their captured epoch with their progress across restart. Legacy imports bind an
immutable source revision to an epoch and check it in each merge transaction.
The change stream binds queued deltas to the epoch snapshot taken before the
subscription opens. A mismatch falls back to a full sync; an unfinished delete
blocks that connector's local apply until its intent clears. Other record
writers also need work:

- Delete recovery is not yet bound to this epoch. Its work spans transactions
  and may restart. The local fence is not yet complete.
- PDPP storage and Oura use a separate store; replication and publication
  cross remote boundaries; legacy file imports use filesystem and index
  operations. Those require the later cross-store work.
- Tombstone recovery writes deletion metadata rather than records. Migration
  rewrites records and fixtures seed test data; neither is an intake writer.
