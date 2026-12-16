# Refusing legacy writes after the stream-sync switch

Once an account has moved to stream sync, stream data is its only store. No new
legacy file, index row, registry fact or remote object may appear for it. This
note says who decides, where the decision is enforced, which writes are refused
and which are never refused.

## Who decides

The account-mode module decides (`packages/core/src/sync/account-mode`). A host
feeds it the Account's answers. Nothing else keeps a copy of the answer.

- **One lock.** The module has one read-write lock. A legacy write takes the
  shared side (`ModeAuthority.commitLegacy`) and runs inside it. The On latch
  takes the exclusive side. So an On waits for every legacy write already in
  flight, and no legacy write starts after the On.
- **One seal.** `LegacyWriteSeal` (`core/src/storage/legacy-write-seal.ts`)
  binds that module to one owner. `commit(write)` runs a legacy write.
  `remove(work)` runs a pure removal. `verdict()` and `admit()` are early
  refusals that save work. They never permit anything.
- **The seal sits where bytes become durable.** A storage method that installs
  a legacy file or row takes a `LegacyWriteHold`. A hold exists only inside
  `commit`. Code that writes without one does not compile. Routes, workers and
  boot recovery all reach storage, so all of them meet the same seal.
- **The gate only words the refusal.** `core/src/api/legacy-write-gate.ts`
  turns a refusal into the response an old client reads. It decides nothing.
- **Order of locks.** The seal comes first, then a path lock, then a scope lock,
  then a queue. Code that holds a scope lock must not ask for the seal. The
  lock is not re-entrant: a write inside `commit` must not call `commit` or
  `remove` again. A caller that is already inside `commit` passes its `hold`,
  and the removal then runs inside that lock.
- **The authority is built first.** `createServer` loads the account-mode
  records before it opens any index. The seal is made before boot recovery runs.

## An always-on server

An always-on (enclave-profile) server has no signed-in host to post evidence. It
asks the Gateway for its owner's switch receipt itself
(`GET /v1/data/stream-cutover/status`) and puts the answer in the same record.

| The Gateway answers                                                    | Mode         | Asked again                   |
| ---------------------------------------------------------------------- | ------------ | ----------------------------- |
| A receipt whose signature, owner, chain, registry and policy check out | switched     | Never: a receipt is permanent |
| "No receipt", and the owner has no stream rows                         | not switched | Before every read and sync    |
| "No receipt", but stream rows exist                                    | unknown      | Before every read and sync    |
| An error, a timeout, or anything that does not check out               | unknown      | Before every read and sync    |

- **A check is never older than the request it serves.** A tool call or a data
  read makes one check, after the caller is authenticated, and one more before
  an answer from old files leaves (see below). A request that
  arrives during a check waits for the next one, and all waiting requests share
  it. Nobody waits longer than 5 seconds. `initialize`, `tools/list` and
  `GET /v1/sync/status` make no check.
- **A saved Off is not enough.** It counts only after a check by this process,
  and only until the next check. An Off that a host posts only causes a check.
- **Stream rows never mean "switched".** They only contradict "no receipt":
  Account turned some internal accounts on before receipts existed.
- **An answer is checked again before it leaves.** The mode is read before old
  files are opened. Before an answer made from them is released, the Gateway is
  asked again, with the same 3-second limit as the grant check beside it. If
  the account switched in between, or the Gateway does not answer in time, the
  answer is dropped and the caller gets a retryable 503. This costs one more
  signed Gateway request for each answer from old files. Answers from streams
  make no such request.
- **The server stays read-only.** It downloads and never uploads, so it refuses
  a client write or delete with `409 READ_ONLY_SERVER`, also when sync is off or
  the host wired no signer. Reads are then retryable errors. A read publishes
  nothing either: its Gateway client has no write calls, and an additions read
  answers without saving a summary.
- **It loads only what is asked for.** While the account is not switched, each
  read looks its own scopes up and downloads what changed. The server never
  copies the whole account. All patterns (`chatgpt.*`) of one call share one
  registry listing, and a search downloads at most `maxScopes` of what they
  cover. It names the others as skipped.
- **It serves only the version the registry names.** A read sees the files that
  were looked up for that request (`core/src/sync/loaded-storage.ts`). A cached
  copy of another version, or of a scope that is gone, is in no read and no
  listing. A registry that answers with an older version than before is a failed
  load. A read for a time (`at`) before the current version was collected finds
  nothing: older versions are not downloaded.
- **One slow download does not hold up the rest.** Reads of different scopes do
  not wait for each other. Waiting, lookup and download together have 20
  seconds, and then the scope is `failed`. The work ends with the call that
  asked for it, stores nothing after that, and is over before a stop is.
- **The grant is checked first.** A tool call checks the live grant before it
  names a scope, even when every load failed. If the check cannot be made, the
  caller gets a retryable error without details, never an empty result. Tool
  calls, resources and `/v1/data` reads check it once more just before the
  answer leaves, and drop an answer whose grant changed meanwhile. The
  public MCP endpoint answers 503 then, and 403 only for a confirmed rejection.
- **Every look at a grant has 3 seconds.** One that fails or runs out is the same
  retryable `503 ACCESS_NOT_CONFIRMED` wherever it happens, for reads and for
  listings (`server/src/access-lookups.ts`). A search lists a scope in
  `searchedScopes` only after a page of it was read, and names the rest. If it
  could read nothing, it is a retryable error.
- **A start loads nothing for a tool call.** The request that woke the server
  loads its own scopes, within its own limits. Only a job names its scope at the
  start.
- **A load that failed is named, never "no data".** Each scope comes to
  `loaded`, `absent`, `deleted` or `failed` (`core/src/sync/scope-load.ts`). A
  tool call names the failed scope and still serves the others. `GET /v1/data`
  and `GET /v1/data/:scope` answer 503. A job stays retryable.
- **A refusal counts as ready.** `GET /v1/sync/status` reports an unknown mode
  as `blocked`, so the host hands the sandbox over and the read gives the reason.
- **The host signs.** `CreateServerOptions.cutoverReadAuthorizer` returns the
  proof for this one GET. The sandbox holds no key: the node agent
  (`enclave/src/agent/cutover-read.ts`) builds and signs the request for the
  owner it placed. Without the option the mode stays unknown, as before.

## Answers

| Account                  | Legacy write                                              | Client `DELETE` route      | Pure removal |
| ------------------------ | --------------------------------------------------------- | -------------------------- | ------------ |
| Not switched (Off heard) | Runs                                                      | Runs                       | Runs         |
| Switched (On)            | `426 update_required`, header `Upgrade: vana-stream-sync` | `409 USE_CONNECTOR_DELETE` | Runs         |
| Mode unknown             | `503 ACCOUNT_MODE_UNKNOWN`, `Retry-After: 5`              | `503 ACCOUNT_MODE_UNKNOWN` | Runs         |

Why 426: it says "this client is too old" and nothing else. 409 is used for
import conflicts, and 5xx invites a retry.

The `Vana-Stream-Sync-Client` header changes nothing. A switched account refuses
the write whether or not the header is present.

### Removal and delete

- A **pure removal** adds nothing new. It runs under the shared lock in every
  mode, because a person must always be able to remove data, and the host erases
  legacy files after the switch through the same storage. It runs
  (`seal.remove`) inside a caller's `commit` when the caller passes its `hold`.
- A **client `DELETE /v1/data/:scope`** is different. On a switched account it
  would report "deleted" while the stream rows stay readable. So it is refused
  with `409 USE_CONNECTOR_DELETE`: the connector delete erases. On an unknown
  mode it is a retryable `503`. On an unswitched account it deletes. The mode
  check and the delete are one `commit`.
- The **gateway tombstone** in a scope delete is a removal too: the exact
  tombstone over a live head adds no readable data. It runs under `seal.remove`
  (or inside a caller's `commit`), so a switched account can send it. Whether
  the gateway admits it is the gateway's call: cutover policy v3 admits it from
  the owner or a registered server, and policy v1 answers 409
  `owner_stream_sync_required`, which the delete reports as terminal. Every
  other legacy write stays closed (`seal.commit`). A switched account's
  connection delete sends it for each legacy scope bound to the connector
  (`localdb/legacy-delete.ts`).

### Sync workers

A worker step is classified by whether it writes anything new.

| Step                                 | Writes something new?              | Result on a switched or unknown account                                                                                           |
| ------------------------------------ | ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Download: store a fetched version    | Yes (file and row)                 | Refused at the storage seal. The pass stops at the first refusal and advances no cursor.                                          |
| Upload: blob upload and registration | Yes (remote object, registry fact) | Each remote write is its own `commit` (`publication/publish.ts`). A blob already in flight finishes, the registration is refused. |
| Delete: gateway tombstone            | No (a removal)                     | Runs (`seal.remove`). A re-submission after a failed tombstone is a removal too, and runs.                                        |
| Delete: local copy and blob cleanup  | No                                 | Runs in every mode.                                                                                                               |
| Derivative compute: store the answer | Yes                                | Refused at the storage seal. The model is not asked when the account is already refused.                                          |
| PDPP importer: canonical publish     | Yes                                | Refused inside `commit`.                                                                                                          |

## Sinks

Each row names the seal site and the test that proves it.

### Server storage

| Sink                                  | Seal site                                   | Test                                           |
| ------------------------------------- | ------------------------------------------- | ---------------------------------------------- |
| `writeEnvelope`                       | `server/src/storage/node-data-storage.ts`   | `server/src/storage/legacy-write-seal.test.ts` |
| `writeEnvelopeAndIndex`               | same                                        | same                                           |
| `commitEnvelope`                      | same                                        | same                                           |
| `insertEntry`                         | same                                        | same                                           |
| `recoverStagedDataFiles`              | same                                        | same                                           |
| `reindexLegacyDataFiles`              | same                                        | same                                           |
| `commitVersion` with an import intent | `server/src/storage/import-operations.ts`   | same                                           |
| `commitVersion` without an intent     | same                                        | same                                           |
| `recoverImportOperations`             | same                                        | same                                           |
| delete finishing an owed import       | same                                        | same                                           |
| chunked finalize, new publication     | `server/src/routes/chunked-scope-import.ts` | same                                           |
| chunked finalize, resumed stage       | same                                        | same                                           |
| removals                              | `seal.remove` in the two storage files      | same                                           |

### Lite storage

| Sink                                                                               | Seal site                     | Test                                 |
| ---------------------------------------------------------------------------------- | ----------------------------- | ------------------------------------ |
| `writeEnvelope`, `writeEnvelopeAndIndex`, `insertEntry`                            | `lite/src/storage.ts`         | `lite/src/legacy-write-seal.test.ts` |
| `openVersionWriter.commit`                                                         | same                          | same                                 |
| a refused streamed commit                                                          | same                          | same                                 |
| `deleteScope`, `deleteVersion`, `deleteVersionIfEnvelopeMissing`, `deleteByFileId` | same                          | same                                 |
| one authority for runtime and storage                                              | `lite/src/browser-runtime.ts` | same                                 |

### Core callers

| Sink                            | Seal site                                             | Test                                             |
| ------------------------------- | ----------------------------------------------------- | ------------------------------------------------ |
| Client `DELETE /v1/data/:scope` | `core/src/api/index.ts`                               | `core/src/api/legacy-delete-route.test.ts`       |
| Gateway tombstone (removal)     | `core/src/sync/workers/delete.ts`                     | `delete-seal.test.ts`, `delete-switched.test.ts` |
| Tombstone re-submission         | same                                                  | `delete-finality.test.ts`                        |
| Upload: blob and registration   | `core/src/publication/publish.ts`                     | `upload-seal.test.ts`                            |
| Download                        | storage seal; early check in `workers/download.ts`    | `download-seal.test.ts`                          |
| PDPP importer                   | `core/src/sync/pdpp-import.ts`                        | `pdpp-import.test.ts`                            |
| Derivative answer               | storage seal; early check in `derivatives/compute.ts` | `compute-seal.test.ts`                           |
| Ingest, index step              | `core/src/contracts/data.ts`                          | `data-seal.test.ts`                              |
| The seal itself                 | `core/src/storage/legacy-write-seal.ts`               | `legacy-write-seal.test.ts`                      |
| `commitRemoval`                 | `core/src/sync/account-mode/authority.ts`             | `authority.test.ts`                              |

### Boot

| Step                          | Seal site                 | Test                             |
| ----------------------------- | ------------------------- | -------------------------------- |
| Boot recovery, reindex marker | `server/src/bootstrap.ts` | `bootstrap-account-mode.test.ts` |

At boot the mode is usually unknown. Recovery then leaves staged files and the
reindex marker in place. When the first answer that makes the mode known
arrives, the recovery pass runs once more. An Off publishes what the last run
acknowledged. An On drops it.

## Writes that are not legacy sinks

| Path                                                                                   | Why it is not refused                                                                             |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `/v1/stream-sync/*`                                                                    | New routes. They are stream writes, not legacy sinks.                                             |
| `/v1/records/*`, `/v1/blobs/ingest`                                                    | PDPP record store, not legacy files.                                                              |
| Durable additions (`core/src/additions/durable.ts`, `lite/src/additions-transport.ts`) | System documents. They are not scope data. **Not sealed.** See "Open points".                     |
| `POST /v1/sync/trigger`, `/v1/sync/file/:id`                                           | Not a client write. The sync engine decides what to upload, and its steps are in the table above. |

## What this repository cannot refuse

An old app version carries an old server inside it (Desktop sidecar, phone
runtime). That server uploads legacy files straight to the storage service with
the owner's own signature. No server of ours is in the loop, so no code here can
refuse it. The narrowest enforcement point is the storage service's write
authorization. This change does not touch the storage service or the gateway.

## Open points

- **Durable additions publish system documents** with `publishVersion` without
  the seal. They are not scope data, but they are remote legacy-format writes.
  A decision is owed on whether the switch must stop them.
- **A host that injects its own Lite storage** is not sealed by the factory. The
  storage must be built with a seal, or it refuses nothing.
