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
cursor-fold transactions. Bootstrap saves the epoch in `bootstrap_load` and
checks each of its transactions, including after restart. The surrounding sync
plan is not yet bound before its network reads, so this is not a complete
fence against a plan that predates the delete. Other record writers also need
work:

- Segment and keyed log application, seed and legacy
  import, and delete recovery are not yet bound to this epoch. Their work can
  span transactions and, in some cases, restart. Do not treat intake fencing
  as complete protection against local resurrection.
- PDPP storage and Oura use a separate store; replication and publication
  cross remote boundaries; legacy file imports use filesystem and index
  operations. Those require the later cross-store work.
- Tombstone recovery writes deletion metadata rather than records. Migration
  rewrites records and fixtures seed test data; neither is an intake writer.
