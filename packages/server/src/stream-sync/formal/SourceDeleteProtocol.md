# Source deletion protocol

A person can remove a taken-over source while collection and sync are running.
Deletion pins the source's legacy scopes and connection bindings, removes
their data, then makes the connections available for a new collection. If an
older connection has no source ID and the server cannot prove its source from
every stream it holds, the request identifies the connection that needs repair
before it changes anything.

## Intent and admission

The source journal is a sibling of the connector-delete journal. It uses the
same epoch advance and resumes through `resumeDeletes`. The full server also
starts source recovery when it opens, since it can owe source work while stream
sync is off. Source intents live in the index database with the canonical
bindings. Keeping them there lets SQLite commit the binding backfills and
intent together, then commit the canonical resets and intent removal together.
The connector journal lives in the stream-sync database, which this host opens
only after the Account switches.

Preparing a delete checks the verified scope claimers, classifies persisted
null bindings by their current and historical stream names, and pins the
selected source identities, scopes and instances. Each null binding must
have a retained manifest that names one selected source for every held stream.
The epoch and intent land in one SQLite write transaction. The intent is the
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

## Writer boundaries

Paths below are relative to `packages/`. Intake routes and transports use these
same commit boundaries.

| Writer                                                                                           | Critical section                                                                                                            | Admission                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Canonical ingest, replace, batch replace, record tombstones, completion receipts and blob claims | `server/src/storage/pdpp-records-sqlite-store.ts`, `connectionMutation`                                                     | The mutation defaults to a gated write. Pure removals opt in to their own path. Writes check the registered source before running; the batch holds one enclosing transaction.                        |
| Registration and bootstrap repair, including Oura and the connection route                       | `server/src/storage/pdpp-records-sqlite-store.ts`, `registerConnection`                                                     | Checks the incoming source ID and any existing binding in the same transaction as registration.                                                                                                      |
| Replication import, staged preview and queued reconciliation                                     | `server/src/storage/pdpp-replication-receiver.ts`, `importParsed` and `preview.show`; `pdpp-replica-reconciler.ts`, `drain` | Import and preview check each operation's source within the replica transaction. Reconciliation holds fenced instances in its queue.                                                                 |
| Legacy owner ingest, download, staged-file recovery and index rebuild                            | `server/src/storage/node-data-storage.ts` and `import-operations.ts`                                                        | `commitLegacyScope` obtains a scope-specific hold inside the seal. The index and synchronous file writer check scope admission and the asynchronous file publisher requires the scope-specific hold. |
| Block manifests and first-seen ledgers                                                           | `server/src/storage/node-data-storage.ts`, `writeBlockManifest` and `writeFirstSeenLedger`                                  | Block writes take the seal then the scope lock. Ledger writes enroll under the caller's scope lock. Both verify retained index evidence before publishing.                                           |
| Chunked scope finalize and gateway legacy upload/registration                                    | `server/src/routes/chunked-scope-import.ts` and `core/src/publication/publish.ts`                                           | A scope-specific hold covers each durable publication through settlement.                                                                                                                            |
| Local registry apply                                                                             | `core/src/localdb/apply.ts`, `runJob`                                                                                       | Inside the connection queue, checks the connector against pending intents and reports `pending-delete` during a fence.                                                                               |
| Local collector intake, run end, seed, legacy-store import and log publish                       | `core/src/localdb/run-intake.ts`, `commitSourceBatch`; `server/src/bootstrap.ts`, connection queue admission                | Intake checks before submitting its SQLite batch. Run end, seed, import and publish check when their connection queue admits the work.                                                               |

## Model checks

From this directory, use absolute paths with npm workspaces.

```sh
npx -y everystate@0.4.2 -config "$PWD/SourceDeleteUnfenced.cfg" "$PWD/SourceDeleteProtocol.tla"
npx -y everystate@0.4.2 -config "$PWD/SourceDeleteFenced.cfg" "$PWD/SourceDeleteProtocol.tla"
npx -y everystate@0.4.2 -config "$PWD/FixedOrder.cfg" "$PWD/ConnectorDeleteQueueOrder.tla"
```

Both source configs split each writer's admission and commit and set the
durable fence. Without draining, `CleanSuccess` fails. A canonical writer
passes admission, the delete persists the fence, skips the drain, performs
both passes and resets the connection, then the admitted writer commits. The
delete releases its fence and reports success with selected-source rows still
present.

The checker returned exit 12 for the unfenced config after finding 468
distinct states. The counterexample is `CheckWriter("canonical")`,
`PersistIntentAndFence`, `DrainCriticalSections`, `DeletePass1`,
`DeletePass2`, `FinalReset`, `CommitWriter("canonical")`,
`CompleteAndRelease`.

The fenced config excludes that interleaving by reserving SQLite before
persisting the intent and draining previously admitted asynchronous writers.
It checks both sources, both null-binding classifications, and restart from
each durable phase. The model bounds each of four writer classes to one
admission, and stops admitting writes after completion. New collections after
completion, cross-device registry behavior and filesystem implementation
details are outside the model. The connector lock-order model checks the
zero-pin landing that releases local connection queues before taking the
manager queue. The fenced source config passed with 476 distinct states.
The fixed connector order passed with 21 distinct states.
