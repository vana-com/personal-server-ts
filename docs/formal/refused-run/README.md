# A run refused after its end

A device's run is accepted at `end` and refused at publish, because a newer
connector version has saved the stream: another device's, or a later run of
this one. `RefusedRun.tla` checks what the refusal leaves on the device.
`batch-visibility` stops at the unwrite itself and leaves out the read of the
log that follows; this model is about that read.

## The fault it describes

The run's row stands where a row of the log was, or is newer than one that
arrives, so the apply skips the log's and moves the position on. Deleting the
run's rows afterwards leaves the key absent, and no later apply reads the
skipped segment again. `Before.cfg` is that design.

## The design

1. A refusal marks the run's rows withdrawn: readable, at a stamp every other
   row wins over, and without a body hash, so a run that sees the same body
   writes the row as its own (`withdrawRunRows`, merge.ts).
2. A row that a later run saw again before the refusal takes that run's stamp
   as a local change instead. The refused run's deletes that were not sent stop
   keeping the log's rows away (`forgetRun`, merge.ts).
3. If the run can stand where the log has a row (it replaced or deleted one, or
   an apply came after it), the same batch writes a debt: what this device applied of the log must be
   read again (`oweLogRead`, refused-run.ts). Without one its rows just go. The
   stored answer of `end` is corrected either way (`unwrite.ts`).
4. The publisher reads it before it plans (`rereadAppliedLog`, log-reread.ts).
   Applies and imports do not wait for it, and it moves no position.
5. When that read completes, rows still withdrawn go (`settleWithdrawnRows`).
6. A run an older build refused is recognised by its stored answer, and the
   same debt is written once (`oweReadForOldRefusals`).
7. No connector version refuses a record delete of the person. It is sent with
   the key and version the log has (`publish-plan.ts`).
8. An older build refused such deletes, and kept no trace of the key. The read
   of the log adds no key to such a stream, and brings the rows that are there
   up to date (`streamsWithHiddenDeletes`). `HoldsTheLog` is not claimed there.

## Properties

- `HoldsTheLog`: with the refusal settled, the device holds exactly the fold of
  the log through its position, and what the later run saw after it.
- `NeverEmpty`: a key the device has applied from the log is never absent. Two
  times are excluded: between an update and the end of the first read, for a
  device an older build had already left without the row, and for a key the
  import itself deleted, until that import is refused and settled.
- `NotReportedSaved`: a refused run's stored answer does not say it is saved.
- `PersonsDeleteHolds`: a key the person deleted shows again only when a later
  observation lists it. Two cases are excluded: the refused import itself listed
  it after the delete, and, for a delete an older build refused, a segment that
  lists the key arrived since.
- `PersonsDeleteLeaves`: the delete waits or is sent; it is never forgotten.

## Results

TLC 2 on the author's machine, 2026-12-24, two keys, three segments, one
refused run, one later run and one delete of the person. The searches of the passing configs are
complete.

| Config                      | Result                    | Distinct states | Depth |
| --------------------------- | ------------------------- | --------------: | ----: |
| Good.cfg                    | PASS                      |       2,521,284 |    19 |
| Upgraded.cfg                | PASS                      |       7,036,252 |    20 |
| Before.cfg                  | FAIL `HoldsTheLog`        |                 |       |
| MutNoReread.cfg             | FAIL `HoldsTheLog`        |                 |       |
| MutDropFirst.cfg            | FAIL `NeverEmpty`         |                 |       |
| MutDebtInMemory.cfg         | FAIL `HoldsTheLog`        |                 |       |
| MutSettleEarly.cfg          | FAIL `HoldsTheLog`        |                 |       |
| MutDeletesStay.cfg          | FAIL `HoldsTheLog`        |                 |       |
| MutSightingLost.cfg         | FAIL `HoldsTheLog`        |                 |       |
| MutWithdrawnSeenOnly.cfg    | FAIL `HoldsTheLog`        |                 |       |
| MutSkippedForgotten.cfg     | FAIL `HoldsTheLog`        |                 |       |
| MutVersionRefusesPerson.cfg | FAIL `PersonsDeleteHolds` |                 |       |
| MutHiddenReturns.cfg        | FAIL `PersonsDeleteHolds` |                 |       |
| MutOldNotRecognised.cfg     | FAIL `HoldsTheLog`        |                 |       |
| MutAnswerKept.cfg           | FAIL `NotReportedSaved`   |                 |       |

`Upgraded` and `MutOldNotRecognised` start on the older build and update at any
moment. Run one with
`java -cp <tla2tools.jar> tlc2.TLC -config Good.cfg RefusedRun`.

## Left out

Safety only: that the read completes is not checked. The bounded way out when
an object of the log stays unreadable, an older build that runs over a debt,
deletes that other devices or the later run make, snapshots, several streams,
publication of the device's own rows and the look at the log before `end` are
not modelled. `refused-import.test.ts` runs those on the real code. This is a
finite design check, not a proof that the code refines it.
