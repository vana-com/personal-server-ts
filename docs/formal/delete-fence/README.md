# Connector delete fence

`DeleteFence.tla` models one connector, two writers and one admitted delete. A
writer reads the connector epoch before folding a cursor or binding its run.
Each fold and record write compares that epoch in the same transaction as the
write. The delete advances the epoch, purges data and the cursor, and finishes
without waiting for a vanished writer. An admitted lifetime-specific delete also
advances this connector-wide epoch, so it can refuse a run of another lifetime;
a later run can begin under the new epoch. The model's records and cursor are
those in the delete's purge scope; it does not model records left in other
lifetimes.

On 2026-11-30, TLC 2.19 with four workers at nice 19 checked the model: 801
states generated, 324 distinct, depth 11, no errors. `Broken.cfg` disables the
record-write guard and violates `NoOldAfterFinish`. `BrokenCursor.cfg` disables
the pre-admission cursor guard and violates `NoOldCursorAfterPurge`.

```sh
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config DeleteFence.cfg DeleteFence.tla
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config Broken.cfg DeleteFence.tla
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config BrokenCursor.cfg DeleteFence.tla
```

The model abstracts SQL batches as atomic actions and does not model multiple
consecutive deletes, restart, remote publication, or lifetime plan validation.
The tests cover restart, retry, and the actual transaction guards. The delete's
recovery writes purge data or deletion metadata; registry plan validation owns
their lifetime authority. The model does not prove those separate checks.

The local SQL fence covers intake, cursor folds, sync segment and keyed apply,
bootstrap hydration and seed/import batches. PDPP and Oura use a separate
store; replication and publication cross remote boundaries; legacy file and
index landings use filesystem operations. Those paths require later cross-store
work. Schema migrations rewrite existing rows, and test fixtures seed data;
neither is an ordinary source intake writer.
