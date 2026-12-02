# Source deletion protocol proposal

## Promise

The app reports a source delete as successful only after that source's legacy
scopes, canonical records, and local copies are absent. A refusal happens before
the first durable change. A crash leaves a resumable intent; retrying completion
is safe.

## One mechanism

Reuse the connector-delete intent pattern, extended to source identity. Persist a
source-delete intent and admission-fence epoch before tombstones or data removal.
Hold that fence through every selected-scope pass and the final canonical/local
reset. On success, atomically record completion and release the fence. Startup
resumes pending intents idempotently. This is preferable to a second lock: the
existing connector intent and epoch already make apply defer and reconnect wait
(`core/src/localdb/delete.ts:800-811`, `core/src/localdb/apply.ts:203-232`). The
source version needs an equivalent source-keyed check at every admission point;
the connector-keyed check alone cannot protect sibling connectors.

## Writers that must check the source fence

- Canonical record replace and batch writes: `server/src/routes/pdpp-records.ts`
  delegates to `pdpp-records-sqlite-store.ts:1088` (`replaceStream`) and
  `:2355` (`replaceStreams`). Replication/import paths that call these store
  methods must carry the selected source ID and reject/defer while fenced.
- New connection admission: `server/src/routes/pdpp-connections.ts:197` and
  `server/src/routes/oura.ts:337` call `registerConnection`; bootstrap repairs
  legacy/account-one bindings in `server/src/pdpp/records-bootstrap.ts:215-243,
304-337`. All need the source fence, including retries and repair.
- Legacy scope files: `server/src/storage/node-data-storage.ts`,
  `server/src/routes/chunked-scope-import.ts`, and
  `server/src/localdb/legacy-store-import.ts`. They use the legacy write seal
  (`commit`/`remove`) or scope locks, but those do not identify a source-wide
  fence. Phone and Web intake must enter through these same fenced storage
  boundaries; transport handlers are not a substitute for admission checks.
- Local sync/apply: `core/src/localdb/apply.ts` checks connector `delete_intents`
  before applying. It must also check source intents for every stream/source it
  may write, before any row becomes visible.

Current code does not show a shared source-fence check at all of these boundaries.
The model's proposed pass therefore assumes the implementation adds one shared
gate and does not claim that the current system satisfies it.

## Legacy bindings without `source_id`

Migration v6 adds nullable `source_id` without backfill
(`server/src/storage/pdpp-records-sqlite-store.ts:201-209,234-239`). Before any
durable delete, classify each null-source connection from its held stream names
and verified signed declarations. Backfill only when every held stream maps to
the selected source. If evidence is absent or includes another source, refuse
with a typed error naming the connection and the repair needed. Never infer
ownership from method name alone, skip the connection, or reset it wholesale.

## Model scope

`SourceDeleteProtocol.tla` models delete, canonical write, new registration,
legacy write, and crash/restart. The unfenced config reproduces underdelete;
the fenced config checks source isolation, clean success, and refusal-before-write.
The model assumes all listed writer boundaries consult the source gate, intent
and fence persistence are atomic, and retry operations are idempotent. Those are
design obligations for implementation review, not facts proven by this model.
