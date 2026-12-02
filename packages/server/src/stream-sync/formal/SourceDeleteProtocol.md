# Source deletion protocol

A person can remove a taken-over source while collection and sync are running.
Deletion pins the source's legacy scopes and connection bindings, removes
their data, then makes the connections available for a new collection. If an
older connection has no source ID and the server cannot prove its source from
every stream it holds, the request identifies the connection that needs repair
before it changes anything.

## Intent and admission

The source journal is a sibling of the connector-delete journal and resumes
through `resumeDeletes`. The full server also starts source recovery when it
opens, since it can owe source work while stream sync is off. It retries
transient failures with bounded backoff. Source intents live in the index
database with the canonical bindings. That database commits the binding
backfills and intent together, then commits the canonical resets and intent
removal together. The connector journal lives in the stream-sync database,
which this host opens only after the Account switches.

Preparing a delete checks the verified scope claimers, classifies persisted
null bindings by their current and historical stream names, and pins the
selected source identities, scopes and instances. Each null binding must
have a retained manifest that names one selected source for every held stream.
The intent lands in a SQLite write transaction. It is the
admission fence. The gate reads it from SQLite, so restart needs no separate
fence restore step.

A canonical SQLite write checks while it holds its transaction. Asynchronous
writers register their in-flight commits inside the legacy seal or local
connection queue. After persisting the intent, the delete drains only the
admitted writers it covers. It holds no manager, scope or local connection
lock while draining. Scope cleanup enters the manager before the legacy seal
and scope lock. Recovery replays the stored plan and can use the removal seal
if the Account switched. The server only opens its stream-sync database after
that switch. While a source intent is pending, local intake and apply for its
connectors defer so the switch cannot import or apply that source midway
through deletion.

The scope erase phase visits the gateway registrations and versions, indexed
and unindexed legacy files, blocks, first-seen ledgers and their temporary
files, chunk upload sessions and receipts, and derived additions. The
canonical erase phase visits record history, current records, receipts,
archives, and blob claims and their unshared bytes. Attachments count as held
data even when a connection has no records.

Replica history is still a separate protocol obligation. The existing replica
journal and own-write log reject deletes. The replica host contract retains
published operations and received custody for rebaseline, completion
dependencies, and peer merge. Source deletion refuses at admission, before
any mutation, when it finds that store. Once an intent is durable the run
no longer asks, so a delete accepted before replication was enabled can
finish. The Node replica store uses one synchronous predicate for payload
admission in its write transactions. It reads the canonical journal and
the switched delete hold. Operations with a known source check that source
against the canonical journal. Whole-store capture and transport bytes
whose source is unknown wait for all canonical intents. A switched hold
closes both paths.

The switched hold starts closed and opens after a current journal read
confirms there is no intent or the stream-sync database is absent. A routine
probe keeps that result usable while the mode and Account generation match.
A failed probe closes the write gate. A switched delete reserves the hold before
the replica-schema admission check and any async planning. An admitted
request invalidates the last check and any pending probe. After the request,
a new read must confirm the intent is gone before payload writes resume.
Cleanup can still erase canonical data and release staged bytes during a hold.

The owner delete route and embedded callers create switched intents through
the same LocalSync facade in `server/src/bootstrap.ts`. It holds the
exclusive stream-sync writer and takes the reservation before the final
replica-schema check. On a shared root, an older
writer that passed that check already opened the stream-sync database.
A switched probe must acquire that writer's lock before reading the journal.
An unswitched probe holds if it finds the database. A delete that opens the
database after a replica host's absence check will find the replica schema
already installed and be refused.

Recovery in `core/src/localdb/delete.ts` can record fences on an existing
intent and clear it when landing finishes or is superseded. It loads the
intent under the same per-connector delete queue as admission, and waits
for all pending journal updates before clearing it. Client sync, retry,
startup recovery and run intake all use that landing path.

## Writer boundaries

Paths below are relative to `packages/`. Intake routes and transports use these
same commit boundaries.

| Writer                                                                                           | Critical section                                                                                                                 | Admission                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Canonical ingest, replace, batch replace, record tombstones, completion receipts and blob claims | `server/src/storage/pdpp-records-sqlite-store.ts`, `connectionMutation`                                                          | The mutation defaults to a gated write. Pure removals opt in to their own path. Writes check the registered source before running; the batch holds one enclosing transaction.                        |
| Registration and bootstrap repair, including Oura and the connection route                       | `server/src/storage/pdpp-records-sqlite-store.ts`, `registerConnection`                                                          | Checks the incoming source ID and any existing binding in the same transaction as registration.                                                                                                      |
| Replica import, preview, direct and copy staging, and reconciliation                             | `server/src/storage/pdpp-replication-receiver.ts`, `importParsed` and `preview.show`; `pdpp-replica-reconciler.ts`, `drain`      | Import, preview and both staging routes check each operation's source within the replica transaction. Reconciliation holds fenced instances in its queue.                                            |
| Replica baseline capture and rebaseline                                                          | `server/src/storage/pdpp-replication-sqlite.ts`, `captureCurrentState`                                                           | Waits for both journals under the capture transaction.                                                                                                                                               |
| Temporary replica bytes and transport custody                                                    | `server/src/storage/pdpp-replica-staging.ts`, `persist` and `attach`. `core/src/replication/engine.ts`, `assertPayloadWriteOpen` | Uses the same predicate in chunk, stage and coordinator outcome transactions. Stage abort, reclaim and expiry run independently.                                                                     |
| Legacy owner ingest, download, staged-file recovery and index rebuild                            | `server/src/storage/node-data-storage.ts` and `import-operations.ts`                                                             | `commitLegacyScope` obtains a scope-specific hold inside the seal. The index and synchronous file writer check scope admission and the asynchronous file publisher requires the scope-specific hold. |
| Block manifests and first-seen ledgers                                                           | `server/src/storage/node-data-storage.ts`, `writeBlockManifest` and `writeFirstSeenLedger`                                       | Block writes take the seal then the scope lock. Ledger writes enroll under the caller's scope lock. Both verify retained index evidence before publishing.                                           |
| Chunked import sessions and gateway legacy upload/registration                                   | `server/src/routes/chunked-scope-import.ts` and `core/src/publication/publish.ts`                                                | Chunk session mutations and finalize enroll before touching staging; final publication takes the legacy seal. Gateway publication uses a scope-specific hold.                                        |
| Local registry apply                                                                             | `core/src/localdb/apply.ts`, `runJob`                                                                                            | Inside the connection queue, checks the connector against pending intents and reports `pending-delete` during a fence.                                                                               |
| Local collector intake, run end, legacy-store import and log publish                             | `core/src/localdb/run-intake.ts`, `commitSourceBatch`; `server/src/bootstrap.ts`, connection queue admission                     | Intake checks before submitting its SQLite batch. Run end, import and publish check when their connection queue admits the work.                                                                     |
| Local seed staging and run attachments                                                           | `core/src/localdb/seed.ts`, stage batch; `core/src/localdb/blobs.ts`, attachment batch and cache fill                            | Seed and run attachment batches enroll against the connector. Cache fill has only a content hash, so it enrolls against every active source intent.                                                  |
| Additions recovery and upload checkpoints                                                        | `core/src/additions/durable.ts`, `summarize` and `recordUpload`                                                                  | Summaries enroll before reading inventory and hold admission through publication. Upload checkpoints enroll against the scope.                                                                       |

## Model checks

`SourceDeleteProtocol.tla` enumerates writer effects and durable stores
independently. Each initial state picks one writer class to interleave with
the delete. Refusal covers ambiguous ownership and replica history. An
Account switch after admission enables local writers while the fence is
active. The unswitched source flow leaves switched local state to the
connector deleter. The model checks that local staging cannot become durable while the fence is active.
If a restart enables replication, the first baseline can copy the current
record rows into replica history only after the saved delete finishes.
The switched path splits admission from intent save and gives a replica
writer a commit at that cut when the reservation arrives late.
`CleanSuccess` checks every modeled store, including replica history.

Run from this directory with `TLA2TOOLS` set to the path to `tla2tools.jar`.
Substitute the configuration name to check each mutation.

```sh
out=$(mktemp -d "$HOME/.tmp/source-delete-tlc.XXXXXX")
nice -n 19 java -cp "$TLA2TOOLS" tlc2.TLC -workers 1 -metadir "$out" \
  -config SourceDeleteFenced.cfg SourceDeleteProtocol.tla
```

TLC 2.19 results, with mutation counts taken when TLC found the violation.

| Configuration                      | Distinct states | Result                                                                                                |
| ---------------------------------- | --------------: | ----------------------------------------------------------------------------------------------------- |
| `SourceDeleteFenced.cfg`           |           2,823 | Pass                                                                                                  |
| `SourceDeleteLateReservation.cfg`  |           2,081 | `CleanSuccess` fails. A replica write commits after switched delete admission and before intent save. |
| `SourceDeleteBaselineUnfenced.cfg` |           2,448 | `CleanSuccess` fails. After a restart, the baseline copies a selected row before canonical reset.     |
| `SourceDeleteUnfenced.cfg`         |           2,025 | `CleanSuccess` fails. An admitted writer commits between reset and success.                           |
| `SourceDeleteUnenrolled.cfg`       |           2,240 | `CleanSuccess` fails. A seed writer joins after the Account switches and leaves staging behind.       |
| `SourceDeleteRetained.cfg`         |           1,399 | `CleanSuccess` fails. The delete skips erasing first-seen sidecar data.                               |

`FixedOrder.cfg` passed against `ConnectorDeleteQueueOrder.tla` with 21
distinct states. It checks the zero-pin landing that releases local queues
before taking the manager queue. `CurrentOrder.cfg` reached
`NoAllProcessesBlocked` after 8 distinct states.

The source model covers one full server and bounded interleavings.
It represents each journal with the same intent bit on its own path.
It abstracts recovery I/O and process exclusion. PS-Lite and erasure of
existing replica history are outside its scope.

`SwitchedDeleteRefresh.tla` models the async journal check used by
`server/src/localdb/switched-source-delete.ts`. It bounds the check counter
to three steps with overlapping probes and one delete admission. It covers
two changes to the Account authority, including a reset that preserves the
mode. The model checks that a pending intent or failed probe holds writes
and that a routine probe preserves a current clean check until it settles.

```sh
nice -n 19 npx -y everystate@0.4.2 -workers 1 \
  -config "$PWD/SwitchedDeleteRefresh.cfg" "$PWD/SwitchedDeleteRefresh.tla"
```

| Configuration                          | Distinct states | Result                                                                             |
| -------------------------------------- | --------------: | ---------------------------------------------------------------------------------- |
| `SwitchedDeleteRefresh.cfg`            |             926 | Pass                                                                               |
| `SwitchedDeleteRefreshClearsCheck.cfg` |              31 | `HealthyRefreshKeepsWritesOpen` fails when a routine probe clears a clean reading. |
| `SwitchedDeleteRefreshStaleProbe.cfg`  |              84 | `WritesRequireClearJournal` fails when an older clean probe reopens a held gate.   |
