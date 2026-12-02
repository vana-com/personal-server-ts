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
finish. That is safe only if replica history for the source cannot begin
while the delete is pending. Replica history begins at the first baseline,
which copies every canonical row, and peers write only after it. The host
therefore holds the first baseline while a delete is owed: an intent in
`source_delete_intents`, or a switched delete's intent in the stream-sync
database (`deleter.deletesOwed`; with the mode unknown, held if that
database exists). The successful path is available only to the unswitched
full server. If the Account switches while an intent is pending, the same
gate also covers local sync apply, seed staging and blob writes.

## Writer boundaries

Paths below are relative to `packages/`. Intake routes and transports use these
same commit boundaries.

| Writer                                                                                           | Critical section                                                                                                            | Admission                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Canonical ingest, replace, batch replace, record tombstones, completion receipts and blob claims | `server/src/storage/pdpp-records-sqlite-store.ts`, `connectionMutation`                                                     | The mutation defaults to a gated write. Pure removals opt in to their own path. Writes check the registered source before running; the batch holds one enclosing transaction.                        |
| Registration and bootstrap repair, including Oura and the connection route                       | `server/src/storage/pdpp-records-sqlite-store.ts`, `registerConnection`                                                     | Checks the incoming source ID and any existing binding in the same transaction as registration.                                                                                                      |
| Replica import, preview, direct and copy staging, and reconciliation                             | `server/src/storage/pdpp-replication-receiver.ts`, `importParsed` and `preview.show`; `pdpp-replica-reconciler.ts`, `drain` | Import, preview and both staging routes check each operation's source within the replica transaction. Reconciliation holds fenced instances in its queue.                                            |
| First replica baseline                                                                           | `server/src/storage/pdpp-replication-host.ts`, `stepper.step`                                                               | Before the writer identity and the baseline, asks whether a delete is owed (journal intent or stream-sync `deletesOwed`) and waits. Not covered by the TLA+ model.                                   |
| Legacy owner ingest, download, staged-file recovery and index rebuild                            | `server/src/storage/node-data-storage.ts` and `import-operations.ts`                                                        | `commitLegacyScope` obtains a scope-specific hold inside the seal. The index and synchronous file writer check scope admission and the asynchronous file publisher requires the scope-specific hold. |
| Block manifests and first-seen ledgers                                                           | `server/src/storage/node-data-storage.ts`, `writeBlockManifest` and `writeFirstSeenLedger`                                  | Block writes take the seal then the scope lock. Ledger writes enroll under the caller's scope lock. Both verify retained index evidence before publishing.                                           |
| Chunked import sessions and gateway legacy upload/registration                                   | `server/src/routes/chunked-scope-import.ts` and `core/src/publication/publish.ts`                                           | Chunk session mutations and finalize enroll before touching staging; final publication takes the legacy seal. Gateway publication uses a scope-specific hold.                                        |
| Local registry apply                                                                             | `core/src/localdb/apply.ts`, `runJob`                                                                                       | Inside the connection queue, checks the connector against pending intents and reports `pending-delete` during a fence.                                                                               |
| Local collector intake, run end, legacy-store import and log publish                             | `core/src/localdb/run-intake.ts`, `commitSourceBatch`; `server/src/bootstrap.ts`, connection queue admission                | Intake checks before submitting its SQLite batch. Run end, import and publish check when their connection queue admits the work.                                                                     |
| Local seed staging and run attachments                                                           | `core/src/localdb/seed.ts`, stage batch; `core/src/localdb/blobs.ts`, attachment batch and cache fill                       | Seed and run attachment batches enroll against the connector. Cache fill has only a content hash, so it enrolls against every active source intent.                                                  |
| Additions recovery and upload checkpoints                                                        | `core/src/additions/durable.ts`, `summarize` and `recordUpload`                                                             | Summaries enroll before reading inventory and hold admission through publication. Upload checkpoints enroll against the scope.                                                                       |

## Model checks

`SourceDeleteProtocol.tla` enumerates writer effects and durable stores
independently. Each initial state picks one writer class to interleave with
the delete. Refusal covers ambiguous ownership and replica history. An
Account switch after admission enables local writers while the fence is
active. The source flow does not erase switched local state. The model
checks that local staging cannot become durable while this fence is active
and that selected-source data is absent at successful completion.

Run `npx -y everystate@0.4.2 -config "$PWD/SourceDeleteFenced.cfg" "$PWD/SourceDeleteProtocol.tla"`
from this directory. The passing configuration checked 1,071 distinct
states. Three independent mutations fail `CleanSuccess`:

- `SourceDeleteUnfenced.cfg` explores 958 distinct states before finding an
  already-admitted canonical writer that commits between reset and success.
- `SourceDeleteUnenrolled.cfg` explores 959 distinct states before finding a
  seed writer that joins after the Account switches and leaves staging behind.
- `SourceDeleteRetained.cfg` explores 690 distinct states before finding a
  delete that skips first-seen sidecar erasure and still reports success.

`FixedOrder.cfg` passed against `ConnectorDeleteQueueOrder.tla` with 21
distinct states. It checks the zero-pin landing that releases local queues
before taking the manager queue. The source model covers a single host and
bounded interleavings. Erasure of replica history and copies needs a
separate replica protocol change.
