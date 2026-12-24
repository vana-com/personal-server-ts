# A run refused after its end

A device's run is accepted at `end` and refused at publish, because another
device has saved the stream with a newer connector version. `RefusedRun.tla`
checks what the refusal leaves on the device. `batch-visibility` stops at the
unwrite itself and leaves out the read of the log that follows; this model is
about that read.

## The fault it describes

The run's row can be newer than the log's row for the same key. The apply then
keeps the run's row, skips the log's, and moves the position on. Deleting the
run's rows afterwards leaves the key absent, and no later apply reads the
skipped segment again. `Before.cfg` is that design.

## The design

1. A refusal by a newer version marks the run's rows withdrawn: readable, at a
   stamp every other row wins over (`withdrawRunRows`, merge.ts).
2. The same batch writes a debt: the whole log must be read again
   (`oweLogRead`, refused-run.ts), and corrects the stored answer of `end`.
3. The apply reads the log from its base (`missingHead`, log-apply.ts). The
   publisher applies before it publishes while the debt stands
   (`owesLogRead`, log-publish.ts).
4. When that apply completes, rows still withdrawn go (`settleWithdrawnRows`).
5. A run an older build refused is recognised by its stored answer, and the
   same debt is written once (`oweReadForOldRefusals`).

## Properties

- `HoldsTheLog`: with the refusal settled, the device holds exactly the fold of
  the log through its position.
- `NeverEmpty`: a key the device has applied from the log is never absent. The
  time between an update and the end of the first read is excluded, for a
  device an older build had already left without the row.
- `NotReportedSaved`: a refused run's stored answer does not say it is saved.

## Results

TLC 2 on the author's machine, 2026-12-24, two keys, three segments, one run.
All searches of a passing config are complete.

| Config                  | Result                  | Distinct states | Depth |
| ----------------------- | ----------------------- | --------------: | ----: |
| Good.cfg                | PASS                    |          29,532 |    16 |
| Upgraded.cfg            | PASS                    |          49,644 |    17 |
| Before.cfg              | FAIL `HoldsTheLog`      |           4,665 |     7 |
| MutNoReread.cfg         | FAIL `HoldsTheLog`      |           4,675 |     7 |
| MutDropFirst.cfg        | FAIL `NeverEmpty`       |           4,137 |     6 |
| MutDebtInMemory.cfg     | FAIL `HoldsTheLog`      |           7,896 |     8 |
| MutSettleEarly.cfg      | FAIL `HoldsTheLog`      |           7,814 |     7 |
| MutOldNotRecognised.cfg | FAIL `HoldsTheLog`      |          12,272 |     7 |
| MutAnswerKept.cfg       | FAIL `NotReportedSaved` |           4,238 |     7 |

`Upgraded` and `MutOldNotRecognised` start on the older build and update at any
moment. Run one with
`java -cp <tla2tools.jar> tlc2.TLC -config Good.cfg RefusedRun`.

## Left out

Safety only: that the read completes is not checked. Deletes and omissions,
snapshots, several streams, a later run over withdrawn rows, publication of
the device's own rows, a registry on another history and the look at the log
before `end` are not modelled. `refused-import.test.ts` covers the first four
and the last on the real code. This is a finite design check, not a proof that
the code refines it.
