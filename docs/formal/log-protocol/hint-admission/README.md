# Log hints across a restore and reconnect

A listing is an observation of the registry. Its log position can be reused
after a restore. The position, hashes and deletion state identify the observed
head. Purge and generation changes invalidate observations from before the
lifetime boundary.

An apply holds the connection turn from selection through submission of each
atomic row-and-cursor batch. The writer checks for conflicting log and control
receipts after decrypting and preparing its SQL, including after any wait for a
screen notification baseline. The check and submission to the SQLite driver run
synchronously in the same JavaScript turn. SQLite separately checks its durable
delete epoch inside the transaction. The admission model's Land is the
submission boundary. The durable apply model below checks the worker's later
commit and Core's confirmation.

A backup restore can lose registry rows that an existing device already
verified and applied. The device can recommit its landed suffix in the current
lifetime after validating the prefix against a current registry observation.
Each restore write compares the expected log head and active control on the
registry. Interrupted-save recovery can confirm an earlier publication from
registry history and settle its receipt. That recovery does not apply records or
advance a log cursor.

## Observation ordering

A carried head is usable when its facts are still current and its ordering is
known. The adapter can recover the observation of a copied row when it can
attest to the exact same facts. An overlapping point read and delta with
matching head facts need no extra read. A point read does not carry the delta's
opaque snapshot cursor. If their facts conflict and their request intervals
overlap, the client needs a new observation under the connection turn. A delta
hands that case to the full cycle, which takes one owner listing.

## Bound and checks

One owner and connection, two readers, four absolute log positions, one restore,
a replacement append and one reconnect. The model represents visible replicated
rows as the fold of a prefix. Other models and tests cover unpublished writes,
merge stamps, compaction internals, storage failures and crash recovery. The
model checks the lifetime the phone has observed. A remote change becomes
actionable when the phone receives evidence of it.

| Property                           | Meaning                                                                                                                                  |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `VisibleIsServedPrefix`            | Visible replicated rows belong to a prefix served in the phone's observed lifetime. This includes verified rows retained during restore. |
| `NoOvertakenLand`                  | A newer conflicting receipt invalidates the selected log before its rows and cursor can land.                                            |
| `RecommitsVerifiedCurrentLifetime` | Restore recommits only a verified, landed suffix of the lifetime checked by the registry CAS.                                            |
| `ConvergesWhenQuiet`               | Once external edits stop, fair delivery and retry reach the registry head without skipping rows.                                         |
| `PendingLoadPinsCursor`            | The first-load marker pins the cursor when a read observes an ended log with unfinished rows.                                            |

`Read` and `Receive` separate the listing snapshot from receipt. `Select`
takes the connection turn and binds the chosen head to the control lifetime
observed for that turn. A fresh point read may complete in a separate
`PointReceive` step. `Land` rechecks the basis and records whether the landed
suffix may later be restored. `Purge` invalidates earlier evidence. `Recommit`
compares the verified prefix against the registry before writing. `RetryQuiet`
queues another pass when the phone still needs to catch up.

From this directory:

```sh
for config in current-restore current-reconnect current-land-rollback \
  current-land-replacement current-land-tombstone current-repair-ahead \
  keyed-ended-broken; do
  npx -y everystate@0.4.2 -workers 4 -json -config "$config.cfg" HintAdmission.tla
done

for config in fixed fixed-repair fixed-land-rollback fixed-land-replacement \
  fixed-land-tombstone fixed-repair-ahead keyed-ended; do
  npx -y everystate@0.4.2 -workers 4 -json -config "$config.cfg" HintAdmission.tla
done

npx -y everystate@0.4.2 conform -trace verified-restore.jsonl -config fixed.cfg HintAdmission.tla
```

| Counterexample                                                                                | Fails before the fix                                              | Passes with the fix                                  |
| --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ---------------------------------------------------- |
| A receives position 3, B observes the restore to 2, and A tries to land 3 before B can apply. | `current-restore`: unverified suffix recommitted                  | `fixed`: 1,126,853 distinct states                   |
| A carries an old position-3 observation across purge and reconnect.                           | `current-reconnect`: cursor skips new-lifetime rows               | `fixed-repair`: 2,162 states from the damaged cursor |
| A selects position 3 and receives a conflicting restore while decrypting.                     | `current-land-rollback`: overtaken rows land                      | `fixed-land-rollback`: 16 states                     |
| A selects position 3 and receives a replacement hash at the same position.                    | `current-land-replacement`: overtaken rows land                   | `fixed-land-replacement`: 23 states                  |
| A selects a live head and receives a control tombstone before landing.                        | `current-land-tombstone`: overtaken rows land                     | `fixed-land-tombstone`: 81 states                    |
| The phone has an empty cursor at 3 and the new lifetime now ends at 4.                        | `current-repair-ahead`: applying only position 4 skips position 3 | `fixed-repair-ahead`: 2,162 states                   |
| A first load still has rows owed when the log reads as ended.                                 | `keyed-ended-broken`: cursor advances past unfinished rows        | `keyed-ended`: 731 states                            |

`verified-restore.jsonl` conforms across 10 observations. A applies position 3
while it is verified as current. A restore loses position 3, and B recommits the
landed same-lifetime suffix. The runtime counterpart is the rollback recommit
test in [log-protocol.test.ts](../../../../packages/server/src/localdb/log-protocol.test.ts).

The first two historical failures reproduce on released Core 1.50.17
(`9f916b6f`) and on PR #935 at `4187128`. The three landing races and the
position-4 repair failure reproduce on 1.50.17 and the selection-only PR head
`4ad33ae`. The runtime landing tests also reopen the on-disk database with a
fresh connection queue.

## SQLite submission, commit, and crash recovery

`HintAdmission` covers which observations are eligible through SQL submission.
`DurableApply` refines the storage step into separate submit, commit, and
confirmation actions. It models one receiver, one shared prefix through
position 2, a candidate position 3, and either a restore to position 2 or
a replacement history through position 4. The registry reply or the process
crash can interleave with both the declaration marker and the rows batch.
A sent batch can still commit after the process exits.

The runtime declaration latch still rejects an older legacy head. A lower
declared head is authenticated against its registry hashes and lifetime before
it can lower the declaration boundary. This lets a restore recover when a
marker landed before any rows, including after opening the database again.

A materialized apply batch writes provisional rows, refs, and their prior state
in one SQLite transaction. The writer checks the received registry facts again
once SQLite replies. It then confirms the batch or restores the prior state
before letting a later writer use it. Reopening restores an unconfirmed
batch before exposing the writer. Undo includes local records and tombstones:
discarding just a provisional ref could still leave an obsolete delete in
the rows a rebase reads. The journal uses SQLite 3.22 tables and triggers.
A healthy batch adds one SQLite confirmation call and no registry requests.

| Scenario                                                               | Expected failure on `durable-current-*`             | Distinct states on `durable-fixed-*` |
| ---------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------ |
| Restore observed while the first declaration marker is in flight       | `ReachRestoredHead`                                 | 7                                    |
| Crash at the declaration marker, then restore                          | `ReachRestoredHead`                                 | 28                                   |
| Rollback while the position-3 batch is in flight                       | `NoObsoleteRecovery`: recommits the obsolete suffix | 25                                   |
| Replacement at 3 and append at 4 while an explicit delete is in flight | `NoObsoleteRecovery`: seeds the obsolete delete     | 24                                   |

The fixed configurations also check `NoLeakedEffect` so a skipped seed cannot
hide an obsolete row or tombstone that survived undo. The positive trace
confirms position 3 before the restore receipt and keeps it eligible for
recommit. Run these in addition to the admission configurations above:

```sh
for config in durable-current-*.cfg durable-fixed-*.cfg; do
  npx -y everystate@0.4.2 -workers 4 -json -config "$config" DurableApply.tla
done
npx -y everystate@0.4.2 conform -trace durable-verified-restore.jsonl -config durable-fixed-recommit.cfg DurableApply.tla
```

## Two-device apply and recovery

`WideApply2.tla` extends the storage model to two devices and three passes.
It covers receipts that arrive during an in-flight write, restore followed by a replacement
head and append, crash and recovery, and reconciliation of an interrupted
publication. It checks that devices cannot seed or reshare provisional records
and that a readable device has settled its journal.

Run the widened check as one job with four workers:

```sh
npx -y everystate@0.4.2 -workers 4 -json -config wide-apply.cfg WideApply2.tla
```

The fixed model checked **10,915,975 distinct states**. The admission
model's `fixed.cfg` checked **1,126,853 distinct states**.

## Terminal observation checks

The observation configurations check two decisions before an apply can report
success or land rows. A point response can report absence after another
receipt has seen the first head. A copied active control can lack a receipt
stamp even though a tombstone was already received. The current configurations
reproduce false readiness and a write under retired control after five states
each. The corrected configurations take the bounded retry and pass across
six distinct states each.

```sh
for config in observation-current-*.cfg observation-fixed-*.cfg; do
  npx -y everystate@0.4.2 -workers 4 -json -config "$config" HintAdmission.tla
done
```
