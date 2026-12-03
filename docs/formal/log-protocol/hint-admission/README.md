# Log hints across a restore and reconnect

A listing is an observation of the registry. Its version is a log position
that can be reused after a restore. The read's version, hashes and deletion
state identify what it observed. When different observations overlap, or a
new observation contradicts a cached one, the client reads the log head again
while holding the connection turn. Purge and generation changes invalidate
hints from before that boundary.

A backup restore can lose registry rows that an existing device already
verified and applied. The device can recommit that suffix in the current
lifetime after validating the registry basis. The write compares the expected
registry head and active control. It cannot turn an overtaken listing into a
verified local suffix.

## Bound and checks

One owner and connection, two readers, three absolute log positions, one
restore, a replacement append and one reconnect. The model represents visible
replicated rows as the fold of a prefix. Unpublished local changes, merge
stamps, compaction internals, multi-segment write failures and crash recovery
are covered by other models and tests. The lifetime in the visibility check is
the one the phone has observed. A device cannot observe a remote change before
it receives evidence of it.

| Property                           | Meaning                                                                                                                                                  |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `VisibleIsServedPrefix`            | The model's visible replicated rows belong to a prefix served in the phone's current lifetime, including verified rows held while a restore is repaired. |
| `RecommitsVerifiedCurrentLifetime` | Restore only recommits a verified applied suffix in the lifetime checked by the live registry CAS.                                                       |
| `ConvergesWhenQuiet`               | Once external edits stop, fair delivery and retry through the same select and apply path reach the registry head without skipping it.                    |

`Read` and `Receive` separate the registry snapshot from receipt. `Select`
models log hint revalidation under the connection turn. `Land` models the
result of applying that head, including replay at an empty equal-position
cursor. `Purge` invalidates prior hints, and `Recommit` compares the verified
basis against the registry before writing. `RetryQuiet` queues another pass
when the device has not yet caught up.

From this directory:

```sh
npx -y everystate@0.4.2 -json -config current-restore.cfg HintAdmission.tla
npx -y everystate@0.4.2 -json -config current-reconnect.cfg HintAdmission.tla
npx -y everystate@0.4.2 -json -config fixed-repair.cfg HintAdmission.tla
npx -y everystate@0.4.2 -json -config fixed.cfg HintAdmission.tla
npx -y everystate@0.4.2 -json -config keyed-ended.cfg HintAdmission.tla
npx -y everystate@0.4.2 -json -config keyed-ended-broken.cfg HintAdmission.tla
npx -y everystate@0.4.2 conform -trace verified-restore.jsonl -config fixed.cfg HintAdmission.tla
```

- `current-restore.cfg` fails the recommit invariant. A receives 3, the
  registry restores 2, B receives 2, A applies its delayed hint, and B
  republishes the suffix A took from that hint.
- `current-reconnect.cfg` fails convergence. A receives old position 3.
  Purge and reconnect precede its apply. A installs an empty position-3
  cursor, and subsequent passes keep skipping the current head.
- `fixed.cfg` passes across 646,150 distinct states. `fixed-repair.cfg` starts
  with the empty position-3 cursor and passes across 2,097 distinct states.
- `keyed-ended.cfg` passes across 697 distinct states. Removing the guard
  in `keyed-ended-broken.cfg` fails `PendingLoadPinsCursor`: a read of the ended
  log lands its position over unfinished rows. The runtime test publishes a
  real log tombstone, then checks that apply rejects it and keeps the marker.
- `verified-restore.jsonl` conforms with 10 observations. A verifies and
  applies position 3 while it is the observed head. After the restore, B
  recommits that verified same-lifetime suffix. This is a model trace. The
  runtime counterpart is the rollback recommit test in `log-protocol.test.ts`.

Both counterexamples were reproduced on released Core 1.50.17
(`9f916b6f`) and on PR #935 at `4187128`. The production regressions are in
`packages/server/src/localdb/save-work-order.test.ts`. A separate test creates
the already-damaged empty cursor and checks that the live log is replayed.
