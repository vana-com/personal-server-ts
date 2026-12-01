# Connector delete fence

`DeleteFence.tla` models one connector, two writers in different lifetime
scopes, and one delete. Every writer binds the connector-wide epoch and its
scope's epoch. A delete advances either the connector-wide epoch or one scope's
own epoch; a write atomically checks both. The `UnrelatedStillCurrent` invariant
checks that a scope-specific delete leaves a writer in the other scope current.
A writer may disappear without blocking the delete.

On 2026-11-30 TLC 2.19, at nice 19 with four workers, checked
`DeleteFence.cfg`: 789 states generated, 336 distinct, depth 10, no errors.
`Broken.cfg` disables the write check and violates `NoOldAfterFinish`.
`BrokenScope.cfg` also advances the connector-wide epoch for a scoped delete
and violates `UnrelatedStillCurrent`.

```sh
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config DeleteFence.cfg DeleteFence.tla
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config Broken.cfg DeleteFence.tla
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 4 -config BrokenScope.cfg DeleteFence.tla
```

The model is the proposed scoped design, not a proof of the current code. It
abstracts each write as one atomic action and does not model SQL, cursor updates,
multiple deletes, restart, or separate storage and publication systems. Current
code still uses a connector-wide epoch for named deletes; it can fence a run in
an unrelated lifetime. Delete recovery also still needs an epoch-bound owner.

PDPP storage and Oura use a separate store; replication and publication cross
remote boundaries; legacy file imports use filesystem and index operations.
Those require later cross-store work. Tombstone recovery writes deletion
metadata rather than records. Migration rewrites records and fixtures seed test
data; neither is an intake writer.
