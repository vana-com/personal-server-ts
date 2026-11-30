# Connection-log models and recorded evidence

## Current evidence summary and open obligations

**Documentation/source snapshot:**
`2f3228e6f461d5a1c2e1672d1570c1980bafdd2e` is the tree reviewed for this
summary. It is **not** a claimed source SHA for every TLC run below. The only
explicit original source pin, `1ca1a110d9304adc4dab709c78cf770584a895fa`,
belongs to the initial design exploration in [History](#history-initial-design-exploration).
Later sections record model revisions and run dates, but do not provide one
verified implementation/model pin covering the whole set.

**Status:** TLC has been run. Results are model-specific: completed checks,
intentional failing mutants and interrupted runs are distinguished below.
This is bounded model evidence, not a proof of the integrated product or a
refinement proof from the models to its implementation.

| Evidence                                        | Bounds and last recorded result                                                                                                                                                                            | Source in this document                                                                                                                                      |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Latest dated run: `PartialView.tla`, 2026-11-17 | Three segments; operations over two keys; position stamps. `PartialView.cfg` records no error, 20,480 generated / 16,384 distinct states. Both lying-removal and no-hold mutants violate `Exact`.          | [Progressive first load](#progressive-first-load-shows-only-rows-the-finished-log-keeps-partialviewtla-host-run-2026-11-17)                                  |
| Incremental SQL rank, 2026-11-16                | One key at one stamp; ordinal/body ordering. `SqlRank.cfg` completes: 1,029,883 distinct states, depth 6. Two mutants fail `RowIsFold`.                                                                    | [Incremental apply](#incremental-apply-sqlranktla-host-run-2026-11-16)                                                                                       |
| Equal-stamp abstract order, rerun 2026-11-16    | Five-batch corpus; `EqualStamp.cfg` completes at 3,447,086 distinct states. Lifetime variant stopped at 40 minutes; liveness not checked.                                                                  | [Equal-stamp order](#equal-stamp-order-host-run-2026-11-15)                                                                                                  |
| Head cursor/replay, 2026-11-16                  | One stream, three devices, two heads/two rounds. Durable-obligation checks and rollback variant pass their listed properties; memory-only variants fail. Pending local writes and compaction are excluded. | [HeadCursor](#headcursor-a-per-stream-head-that-predates-the-log), [stored replay obligation](#the-stored-replay-obligation)                                 |
| General and keyed log models, 2026-11-15/16     | Corpus/config-specific bounds; `MaxSteps=6` bounds commits/reset, not network steps. Good, LostPush temporal checking and keyed runs include unfinished checks, not established PASS results.              | [State and abstraction](#state-and-abstraction), [TLC results](#tlc-results-host-run), [key-ordered first load](#key-ordered-first-load-host-run-2026-11-16) |

Fresh pending-row/gateway clock checks and the recommended build contract are recorded in
[Pending local rows and gateway visibility](#pending-local-rows-and-gateway-visibility-2026-11-30).
The latest anchored-clock recommendation is in
[Anchored HLC with registry bound](#anchored-hlc-with-registry-bound-2026-11-30).

Fresh workspace transaction checks are recorded in [Durable bounded workspace](#durable-bounded-workspace-2026-11-19). A proposed upper cap on record stamps is checked in [Finality cap](#finality-cap-proposed-checked-before-it-is-built-2026-11-20); it is a design check, not a model of shipped code. An alternative that fixes fast clocks at the source (offset plus refusal) is checked in [Source clock](#source-clock-an-alternative-to-the-cap-checked-before-it-is-built-2026-11-21). The historical run summary above remains specific to its original checks.

**Open obligations before relying on this evidence:**

- Record matching implementation/model/config pins and rerun relevant checks
  for a release. The dated receipts below are not fresh runs on this snapshot.
- Complete or explicitly bound the unfinished safety/liveness obligations;
  no invariant error before a timeout is not a completed PASS. See the Good,
  LostPush, keyed and EqualStampLifetime rows.
- Preserve each model's assumptions. General convergence assumes eventual
  successful reads and writer quiescence; keyed recovery explicitly conditions
  liveness on crashes ending. See [properties](#properties-and-expected-host-results)
  and [rebaseline](#rebaseline-of-an-unfinishable-key-ordered-load-host-run-2026-11-16).
- Establish implementation-level evidence for omitted concerns, including real
  gateway CAS/authentication, crypto, crash/storage behavior and local pending
  writes where excluded. [Host invocation and exclusions](#host-invocation-and-exclusions)
  and the individual model sections state what is not proved.
- `PartialView` assumes truthful removal facts. Its section explicitly describes
  the runtime limitation when a writer supplies a false fact; do not interpret
  the model's `Exact` result as unconditional runtime safety.

The runtime uses a connection log, segment application, batch publication and
control-row deletion fences; see the [package overview](../../../packages/stream-sync/README.md#current-protocol-and-ownership).
Descriptions below are retained at the revision they discuss. In particular,
[per-stream heads beside the log](#per-stream-heads-beside-the-log-applyts)
records an older fallback/flag design, not the current publication contract.
That historical summary did not execute new TLC or product tests. Fresh workspace
checks are recorded below.

## Durable bounded workspace (2026-11-19)

Implementation source pin: `584e2be2fdd7ee19ec5bea2784e5d9482b523c14`.
This is a **proposed local transaction contract**, checked before workspace
finalize/recovery implementation. It does not claim that this source implements
these new steps. The model SHA-256 hashes and complete TLC command lines below
pin the checked models without relying on external handoff files.
No formal-source-sync registry or checker exists in this source tree.

`Workspace.tla` adds local phases without replacing the remote protocol in
`LogProtocol` or the continuity/replay obligations in `HeadCursor`.
It instantiates `SqlRank`'s comparator and new pure fold-cell operators. The
existing SQL rank state machine is unchanged. Each cell keeps the greatest
upsert and greatest deletion independently. An independent set-maximum oracle
checks every incremental prefix; fixed vectors check same-body ordinal changes,
body-hash ties, an omission at the upsert stamp, explicit deletion, resurrection,
the retained preceding tombstone, and the winner's own `first_o`. Zero encodes
NULL; positive integers encode first-seen values. This deliberately does not use
`LogProtocol`'s historical minimum-first field as the current `first_o` oracle.
The fold mapping is `packages/stream-sync/src/log.ts:551-650`.

Seven one-operation input units, two keys, one output object, one publication
candidate, two concurrent CAS request slots and one workspace are modeled. Two
chunks stand for a body. Only a validated unit commits its receipt, fold data and visible complete bodies.
The snapshot cursor/completion commits with the last unit. A crash can follow
**every** transition, including successful commits before reply delivery. Restart
aborts speculative unreceipted bytes and starts that unit again; durable receipts
and their fold survive. Replay skips only an exact unit/digest/generation/key-check
identity. Missing or corrupt input is abstracted as unavailable; no ingest or
cursor advancement occurs until repair. Digest verification itself is assumed. Retry digest, generation
and key-check vary independently. The generation/key-check mutants ignore only their named
field; the oracle always requires all identity fields to match.

Seed preparation precedes a single seed-promotion/cursor-rollback transaction.
`SeedAtomic` checks both directions: promotion requires reset, reset requires
promotion, and the old cursor is zero exactly when reset is true. `seedFirst`
promotes first and delays cursor rollback until after restart; it must fail.
The seed obligation contains folded entries (including both deletion and later
resurrection) plus one unpublished local observation. This abstracts a frozen
connection/revision at finalize, not concurrent mutable local-row handling.
The remaining phases separate partial output from sealed output, upload success
from durable upload receipt, CAS send from remote outcome, and authoritative
outcome read from local watermark finish. An uncertain response can represent
old authority, the exact candidate, or a competitor. `Send` adds an independent
pending request; reading old authority, restart and local cleanup cannot erase it.
`Land` may process either pending request in any local phase. At processing time,
it checks the expected remote head, deletion state, generation and key-check.
A lifetime change updates remote authority and the local known fence together in
this bounded model; it does not cancel the network request. A rejected request
is removed from the pending set after processing. Two slots also permit a retry before the original
request lands. Only the exact accepted candidate advances the watermark. Deletion, generation change and key-check
change each fence subsequent ingest, rebase, CAS admission and finish;
abandonment permits cleanup. Cleanup of an active workspace cannot remove its inputs or outputs.
Remote objects are never garbage-collected here.

`PartialWorkspace.tla` extends `PartialView` directly: its exhaustive three-part,
two-key corpus and truthful future-removal holdback stay owned there. It adds
speculative chunk reads, durable body/position/marker commit, restart and final
snapshot cursor. Partial markers are true exactly for a nonempty unfinished
prefix; completion and snapshot cursor require the final part. It is a separate
small product of facts and durability, **not** a composed refinement proof of
all workspace and progressive actions.

Fresh TLC 2.19 (tools 1.7.4), Java 17, one worker, 1 GiB heap, low CPU/I/O
priority. All searches in the table completed. The earlier run of unchanged
`SqlRank.cfg` passed: 1,340,914 generated / 1,029,883 distinct states, depth 7.
Counts for failures are at the first invariant violation, not full graph sizes. No parser/runtime failures count as mutant kills.

| Config                      | Result                              | Generated | Distinct | Depth |
| --------------------------- | ----------------------------------- | --------: | -------: | ----: |
| WorkspaceGood               | PASS safety and temporal properties | 8,320,331 |  143,960 |    49 |
| WorkspaceLateLandWitness    | REACHED `NoLateReadLand`            |   822,198 |   20,192 |    38 |
| WorkspaceFencedLandWitness  | REACHED `NoFencedLand`              |   825,851 |   20,481 |    38 |
| WorkspaceIgnoreGeneration   | FAIL `ReplayGeneration`             |       114 |       58 |     6 |
| WorkspaceIgnoreKeyCheck     | FAIL `ReplayKeyCheck`               |       116 |       60 |     6 |
| WorkspaceSeedFirst          | FAIL `SeedAtomic`                   |   404,195 |   12,755 |    31 |
| WorkspaceEarlyCursor        | FAIL `NoGap`                        |         8 |        7 |     2 |
| WorkspaceOmittedUpload      | FAIL `UploadBeforeCAS`              |   632,039 |   17,163 |    35 |
| WorkspaceDroppedTombstone   | FAIL `ReceiptedFold`                |    34,285 |    2,555 |    17 |
| WorkspaceEarlyCleanup       | FAIL `LiveInputs`                   |       124 |       68 |     6 |
| WorkspaceSplitSeed          | FAIL `SeedAtomic`                   |   404,195 |   12,755 |    31 |
| WorkspaceReceiptWithoutFold | FAIL `ReceiptedFold`                |        63 |       35 |     5 |
| PartialWorkspaceGood        | PASS safety and temporal properties |    81,920 |   40,960 |    10 |
| WorkspaceEarlyCompletion    | FAIL `TruthfulMarkers`              |    20,481 |   12,289 |     4 |

Liveness is conditional on crashes stopping, input eventually becoming available,
fair local work and repair, and strong fairness of CAS landing when repeatedly
attempted. A competing authority or lifetime fence settles by abandonment rather
than publication. Fairness does not turn permanently corrupt input into success.
The model does not bound actual RSS, caches, bytes, disk or query complexity.
`OneLease` checks only the abstract unit ownership shape.

The two witness configurations deliberately check the negation of desired
reachability: an invariant violation (exit 12) means the requested interleaving
was reached, not a safety failure. `NoLateReadLand` witnesses successful acceptance
after an old-authority read returned the local phase to ready. `NoFencedLand`
witnesses a pending request processed after a lifetime fence (and rejected by its
remote preconditions). These witnesses are separate from all safety properties.

Red-first checks against the phase-coupled landing rule could not reach either
witness: each exhausted 130,049 generated / 9,140 distinct states, depth 44,
without a violation. Offering independent identities with the old replay check
violated `ReplayGeneration` (114 / 58, depth 6) and `ReplayKeyCheck` (116 / 60,
depth 6). The old one-way seed assertion missed the seed-first mutant entirely:
3,722,825 / 68,264, depth 49, no violation. The strengthened checks discriminate
all three added mutants. No design contradiction appeared in the good model.

Model SHA-256 hashes (the exact bytes checked for this table):

```text
ed1bebf8189eefe19e899c6acb0f6ca3f846a68f3e0e78de3f33e74e3fa21e08  Workspace.tla
234516578a2fcaf52a50bc1e09cfed82d828d3c958c94df014f00f8b491a8bf2  SqlRank.tla
e0ec444cfb46f2051116212d448a69d11af7b8983a2ec98205e050a7467eda40  PartialWorkspace.tla
a9a5a2793eb636cbbf19fa864c4db353dbca1df359e1133629665d0181967053  PartialView.tla
```

Reproduce the full table from the repository root. Supply a trusted tools jar
and a fresh disk-backed output directory. Each job runs serially with one worker;
expected invariant failures exit 12, while good configurations exit zero.

```sh
cd docs/formal/log-protocol
: "${TLA2TOOLS:?set the tools jar path}"
: "${TLC_OUTPUT:?set a fresh disk-backed output directory}"
mkdir -p "$TLC_OUTPUT"
for cfg in \
  WorkspaceGood WorkspaceLateLandWitness WorkspaceFencedLandWitness \
  WorkspaceIgnoreGeneration WorkspaceIgnoreKeyCheck WorkspaceSeedFirst \
  WorkspaceEarlyCursor WorkspaceOmittedUpload WorkspaceDroppedTombstone \
  WorkspaceEarlyCleanup WorkspaceSplitSeed WorkspaceReceiptWithoutFold \
  PartialWorkspaceGood WorkspaceEarlyCompletion
do
  model=Workspace
  expected=12
  case "$cfg" in
    PartialWorkspaceGood|WorkspaceEarlyCompletion) model=PartialWorkspace ;;
  esac
  case "$cfg" in
    WorkspaceGood|PartialWorkspaceGood) expected=0 ;;
  esac
  if nice -n 19 ionice -c3 java -XX:+UseParallelGC -Xmx1g -cp "$TLA2TOOLS" \
    tlc2.TLC -workers 1 -metadir "$TLC_OUTPUT/$cfg" \
    -config "$cfg.cfg" "$model" > "$TLC_OUTPUT/$cfg.log" 2>&1
  then status=0
  else status=$?
  fi
  cat "$TLC_OUTPUT/$cfg.log"
  if [ "$status" -ne "$expected" ]; then exit 1; fi
done
```

Remaining obligations: implementation-to-atomic-step mapping and replay tests on
real durable SQLite/files; matching source/model/config pins after implementation;
multiple output objects/publication prefixes; concurrent pending local writes
and revision validation; schema migrations; stream metadata; host append offset
and digest checks; cryptographic verification; bounded-memory ownership and
adapter measurements. Existing uncompleted log-model obligations above remain
open. No design claim was contradicted by the completed bounded checks.

## Pending local rows and gateway visibility (2026-11-30)

A fast device can make its changes win over later changes from other devices. Correcting its
clock at upload time does not fix that if its own unpublished rows force the corrected time
back into the future. This section checks that case before implementation.

**Recommendation: build D, with accepted-only clock state, atomic pending-row correction,
and ordered first publication of queued local runs.** Keep accepted stamps and the existing
raw-stamp comparator. Do not build the earlier D sketch literally: it omitted pending rows
and assumed a gateway could read a stamp from a hash. It also needs the queue rule below.
Neither design has been implemented by this change. The checks establish bounded model
properties, not a refinement proof of the SQL or gateway.

Source reviewed: `8904713a11773335d7ce0a402ef3238e8912a432` (PR #850).
`PendingClock.tla` extends both historical designs in one common state machine;
`SourceClock.tla` and `FinalityCap.tla` remain unchanged so their historical receipts remain
reproducible. `PendingQueue.tla` checks the additional queued-run seam separately. These two
checks are **not** a proof of their composition with the workspace, recovery or omission models.

### Settled contract

1. **Accepted and pending are different facts.** Keep a durable maximum accepted `(o, runId)`
   for each connection lifetime. Advance it only in the same transaction that applies an
   accepted registry segment or records the author's authoritative acceptance. Include
   accepted upserts, sightings, deletes, omission cutoffs, floors and compacted watermarks.
   Never compute this maximum from the current mixed `records` table: a pending winner may
   already have overwritten an accepted row. A local `run-end` decision called `committed`
   is not registry acceptance. A no-op may use an existing acceptance receipt; it cannot
   invent a new accepted stamp.
2. **D proposes, then seals.** Use `deviceNow + offset` for a new run. Clamp against the
   accepted maximum, never its own pending records, sightings, tombstones, floors or watermark.
   Before the first send, seal against the accepted maximum again. An ended, unpublished local
   predecessor must be sealed/published first in durable **begin order**, not sorted by stamps
   that a retry can change. Later local runs may still collect offline; their stamps remain
   provisional until sealing. For multiple never-accepted runs in one segment, seal them in
   that order and clamp each over earlier declarations in that candidate. Once a run has any
   accepted segment, its stamp is pinned across every stream and all later segments.
3. **Refuse against registry time.** The first append sends an explicit authenticated run
   declaration, bound to the candidate hash and connection lifetime. The gateway refuses
   `stampMs > serverTimeMs` with a definitive, all-or-nothing response. Measure a new offset
   from that response against the device clock at receipt. Re-clamp and rewrite **all** of
   that run's never-accepted state in one local transaction, then rebuild/encrypt/hash/sign the
   candidate. A `Date.now()` replacement alone, or an update to `runs.o` alone, is insufficient.
   A lost response is not a refusal: reconcile the exact old hash before changing any stamp.
4. **Rebuild pending projections.** Preserve the accepted base and pending operation inputs,
   including losing bodies, until a stamp is pinned. Correction must recompute the affected
   keys/floors over that base and the remaining pending operations; blindly updating only the
   current winner can leave the wrong winner after its rank falls. Pending-only `stamp_o`,
   `seen_o`, `first_o`, explicit-delete stamps, omission cutoffs, stream floors, tombstone
   watermark contributions and publication-change stamps must agree with the new run stamp.
   Keep accepted copies unchanged. A pending retry invalidates its cached plan/basis, snapshot,
   ciphertext, hash, metadata and signature. Publication completion uses the rebuilt candidate's
   exact change interval and identities.
5. **Readers keep raw accepted order.** Existing `(o, runId, kind, ordinal, body)` order remains.
   “A stored stamp is never rewritten” now means **an accepted stamp is never rewritten**.
   A speculative local winner can change when a pending stamp is corrected. No promise of
   monotone speculative appearance is made. `WinnerOnlyRises` below concerns accepted log
   winners. Neither D nor the cap proves the chosen observation is the freshest upstream fact.

The queue rule is necessary even with exact clocks. Run 2 ends locally with stamp 1 but has
not uploaded. Run 1 begins at the same registry tick. An accepted-only begin clamp sees no
accepted predecessor and also chooses 1. If both upload without a further clamp, run 1 loses
the run-id tie to the run it followed. The queue model tries the requested minimal D first;
its counterexample requires **no** fast clock. Stable publication order alone is insufficient:
the first-send clamp is necessary too. The cap has the same counterexample if its begin clamp
also ignores pending rows. The checks do not justify weakening begin-after-wins to hide it.
The selected extra queue rule preserves it for two queued local runs in the checked model.

### What the new models expose

`PendingClock` has these separate transitions:

| Transition              | Code obligation                                                                                                                                             |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Begin`                 | Propose a run stamp and capture the accepted prefix already held.                                                                                           |
| `Store`                 | Intake/run end stores a pending key and stamp **before** any upload. One pending segment stands for its rows and pending derived floors/tombstones.         |
| `Send`                  | Freeze candidate bytes/hash and public metadata. The tuple used for the abstract hash is inspectable by TLC but is opaque to the gateway decision.          |
| `Publish`               | Gateway reads only `wire.stamp`; CAS accepts, and the author installs the same accepted rank readers use. Cap requests carry only the hash and get `F = t`. |
| `Refuse`                | Only before any accepted segment: measure, re-clamp, rewrite pending rows, discard the old request, retry.                                                  |
| `Apply`, `Tick`, `Jump` | Another device applies a log prefix; registry time advances; a device clock can jump ahead after measuring its offset.                                      |

Both designs use the same pending store/send path. The cap retains the raw immutable bytes
and derives `min(o,F)` for accepted order, including on the author. Its good configurations
require **strictly increasing finality per later append**, represented by one acceptance per
tick. This is a cap requirement, not just a D search bound. A production authority must wait
for the next real clock unit or use an explicitly defined logical time/tie rule; inventing
`F = previousF + 1` ahead of real time would no longer prove the stated wall-time drag bound.

The original accepted-order properties remain: `Converged`, `BeginAfterWins`, `SameRunOrder`,
`DeleteWinsTie`, `SeedLoses`, `CausalNoFlip`; D additionally checks `ConcurrentNoFlip`,
`ReaderAgrees`, `RawCausalMonotone`, `DragAccepted`, `DragEff`, `RetryBound`, `RetryAccepts`.
The cap checks `DragRaw`, `DragSlow`, `DragEff` and intentionally fails the raw-reader/no-flip
controls. `WinnerOnlyRises` and `AcceptedImmutable` are checked as temporal step properties,
not eventual-publication liveness. `PendingStampMatchesRun`, `WireMatches` and
`AcceptedRunPinned` close the new pending/wire seams. The witness `NoPendingRetry` must fail
so the retry checks cannot pass merely by excluding the pending-refusal path.

`PendingQueue` permits two ended-but-unaccepted local runs, with either run-id order. It checks
`BeginAfterPendingWins`, accepted drag and accepted immutability. Good D and good cap seal
in begin order and clamp at send. `minimal` omits both rules; `noSealClamp` keeps the order
but omits the clamp. `NoTwoAccepted` must fail to establish that the good rules admit both
runs. `rewriteAccepted` must fail the immutability property.

**Bounds and exclusions.** The main completed D run has two devices, two keys, one run per
device, at most two accepted segments per run, registry ticks 1..2, skew 2/0, no extra clock
jump, and **no append spacing**. Its jump companion has one segment per run and one additional
jump per device. The main cap run has the same pending rows and two-segment bound, ticks
1..3, skew 2/0 and distinct finality. Three-run/two-segment jobs are separately identified
below; a timeout is not evidence that their properties hold. Queue runs use one device,
two ordered local runs, ticks 1..3 and either exact or initially stale offset; cap finality is
strictly increasing. These are deliberately separate small models.

The main model admits one active run per device and closes it at acceptance; it does not
stand for all possible overlapping/queued collectors. The queue model covers two ended local
runs but not progressive segments or several run declarations in one segment. Neither model
checks real SQL transactions, hash collisions/crypto, authority failover, network ambiguity,
crashes, compaction, clone identities, malicious owners, arbitrary clock regressions or the
full SEEN/omission semantics. An accepted-prefix maximum represents those stamp carriers only
if the implementation preserves their accepted provenance. Reader validation must reject
payloads inconsistent with run declarations. Gateway refusal alone cannot inspect encrypted
bytes or prevent a dishonest owner from declaring a false stamp.

### Fresh TLC results

TLC 2.19 (tools 1.7.4), OpenJDK 17.0.21.1, two TLC workers, 1 GiB heap,
`nice -n 19 ionice -c3`, one job at a time. All jobs have a timeout; main good/jump/switch
and three-run jobs use 180 seconds, other checks use 60 seconds. `PendingCapRawCausal`
also used 180 seconds. Failures below are finished counterexamples, not exhaustive passes.
Raw state counts depend on concurrent worker discovery order for failures. Full receipts and
SHA-256 pins for every config are in [`PendingClock.results.json`](PendingClock.results.json).

| Config                        | Result / property                      |    Generated / distinct | Depth | Seconds |
| ----------------------------- | -------------------------------------- | ----------------------: | ----: | ------: |
| `PendingDGood`                | PASS                                   |         588484 / 264060 |    22 |   55.77 |
| `PendingDJump`                | PASS                                   |         310170 / 119988 |    16 |   17.39 |
| `PendingDCausal`              | TIMEOUT                                | unfinished; see receipt |     — |  180.44 |
| `PendingCapGood`              | PASS                                   |         487934 / 210138 |    19 |   55.61 |
| `PendingCapCausal`            | TIMEOUT                                | unfinished; see receipt |     — |  180.42 |
| `PendingDClamp`               | KILLED `RetryBound`                    |               753 / 522 |     5 |    0.77 |
| `PendingDRewrite`             | KILLED `PendingStampMatchesRun`        |               612 / 436 |     5 |     0.8 |
| `PendingDHashesOnly`          | KILLED `DragAccepted`                  |               706 / 486 |     5 |     0.8 |
| `PendingDUnbound`             | KILLED `WireMatches`                   |               153 / 141 |     4 |    0.72 |
| `PendingDRefuse`              | KILLED `DragAccepted`                  |               702 / 485 |     5 |    0.76 |
| `PendingDRemeasure`           | KILLED `RetryAccepts`                  |             2238 / 1313 |     6 |     0.8 |
| `PendingDOffset`              | KILLED `RetryAccepts`                  |             2108 / 1224 |     6 |    0.79 |
| `PendingDDeviceTime`          | KILLED `DragAccepted`                  |               627 / 447 |     5 |    0.73 |
| `PendingDSlack`               | KILLED `DragAccepted`                  |             1984 / 1186 |     6 |    0.79 |
| `PendingDNoClamp`             | KILLED `BeginAfterWins`                |           84973 / 39529 |    10 |    1.51 |
| `PendingDRetryClamp`          | KILLED `BeginAfterWins`                |          220878 / 95353 |    12 |    2.02 |
| `PendingDRetryWitness`        | REACHED `NoPendingRetry`               |               534 / 364 |     5 |    0.71 |
| `PendingDOnRetry`             | COUNTEREXAMPLE `RetryAccepts`          |         526727 / 210099 |    12 |     2.5 |
| `PendingDOnSafe`              | PASS                                   |           58840 / 27680 |    15 |     3.9 |
| `PendingDOffSafe`             | PASS                                   |           77912 / 37048 |    15 |    4.91 |
| `PendingCapNoCap`             | KILLED `DragEff`                       |               630 / 448 |     5 |    0.73 |
| `PendingCapRawClamp`          | KILLED `DragSlow`                      |             5078 / 2832 |     7 |    0.81 |
| `PendingCapOwnRaw`            | KILLED `Converged`                     |          145049 / 61262 |    12 |    3.79 |
| `PendingCapLocalFinality`     | KILLED `Converged`                     |          156120 / 68799 |    12 |    3.43 |
| `PendingCapTieFinality`       | KILLED `BeginAfterWins`                |           73379 / 32176 |    10 |    1.36 |
| `PendingCapNoClamp`           | KILLED `BeginAfterWins`                |          116017 / 50363 |    11 |    1.74 |
| `PendingCapMidDelete`         | KILLED `DeleteWinsTie`                 |           30533 / 15762 |     9 |    1.35 |
| `PendingCapConcurrentFlip`    | COUNTEREXAMPLE `ConcurrentNoFlip`      |           93297 / 41934 |    11 |    1.47 |
| `PendingCapRawCausal`         | COUNTEREXAMPLE `RawCausalMonotone`     |           97146 / 43205 |    11 |    1.39 |
| `PendingCapReader`            | COUNTEREXAMPLE `ReaderAgrees`          |           93149 / 41884 |    11 |    1.59 |
| `PendingQueueCapGood`         | PASS                                   |               903 / 559 |    11 |    0.73 |
| `PendingQueueCapMinimal`      | COUNTEREXAMPLE `BeginAfterPendingWins` |              1304 / 689 |    10 |     0.7 |
| `PendingQueueCapNoSealClamp`  | COUNTEREXAMPLE `BeginAfterPendingWins` |               863 / 541 |    11 |    0.71 |
| `PendingQueueCapWitness`      | REACHED `NoTwoAccepted`                |               809 / 498 |    10 |    0.76 |
| `PendingQueueGood`            | PASS                                   |               992 / 540 |    12 |    0.73 |
| `PendingQueueMinimal`         | COUNTEREXAMPLE `BeginAfterPendingWins` |              1218 / 610 |    10 |    0.73 |
| `PendingQueueNoSealClamp`     | COUNTEREXAMPLE `BeginAfterPendingWins` |               800 / 457 |    10 |    0.74 |
| `PendingQueueRewriteAccepted` | KILLED `AcceptedImmutable`             |               229 / 168 |     7 |     0.7 |
| `PendingQueueWitness`         | REACHED `NoTwoAccepted`                |               800 / 449 |    10 |    0.72 |

**Finished:** 37 jobs (7 exhaustive passes, 3 reachability witnesses, 27 intentional mutant
or design/control counterexamples). **Timed out:** 2 jobs, `PendingDCausal` and
`PendingCapCausal`; neither is PASS. Their last emitted progress was respectively
2,093,540 generated / 961,011 distinct / 340,684 queued and 1,485,286 generated /
668,188 distinct / 237,086 queued, both at depth 14. These are last progress snapshots,
not final search totals. The historical `SourceClockGood` row 2 also remains incomplete.

Reproduce from `docs/formal/log-protocol` with a trusted tools 1.7.4 jar. Its SHA-256 is
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.
Use a fresh **disk-backed** output directory; the checker scratch is disposable.

```sh
: "${TLA2TOOLS:?set the tools jar path}"
: "${TLC_OUTPUT:?set a fresh disk-backed output directory}"
mkdir -p "$TLC_OUTPUT"
for file in PendingD*.cfg PendingCap*.cfg PendingQueue*.cfg; do
  cfg=${file%.cfg}
  model=PendingClock
  case "$cfg" in PendingQueue*) model=PendingQueue ;; esac
  limit=60
  case "$cfg" in
    PendingDGood|PendingDJump|PendingDCausal|PendingDOnSafe|PendingDOffSafe|PendingCapGood|PendingCapCausal|PendingCapRawCausal) limit=180 ;;
  esac
  if nice -n 19 ionice -c3 timeout "$limit" java -XX:+UseParallelGC -Xmx1g \
      -cp "$TLA2TOOLS" tlc2.TLC -workers 2 -fp 0 -seed 1 \
      -metadir "$TLC_OUTPUT/$cfg" -config "$file" "$model" \
      > "$TLC_OUTPUT/$cfg.log" 2>&1
  then status=0; else status=$?; fi
  printf '%s exit=%s\n' "$cfg" "$status"
done
```

Expected exits: exhaustive good/switch configs 0; invariant mutants and witnesses 12;
`PendingQueueRewriteAccepted` action-property mutant 13; timeouts 124. Any other exit is
an invalid check. Larger jobs may complete with a different time budget; no promised PASS
is assigned to them here.

A failed mutant is a successful sensitivity check only when TLC reports its intended property
violation. Parser errors, runtime errors and timeouts are not mutant kills. A completed PASS
means TLC exhausted that configuration's reachable graph. The finite-clock `RetryAccepts`
check is enabledness after a retry, not a fairness proof that a real network eventually accepts.

The pending-clamp counterexample is the reported bug in small numbers: at registry tick 1 a
fast run stores `o = 3`; refusal measures offset -2, but reading its own pending pair clamps
the new stamp to 4. `RetryBound` fails immediately. In real units that is the
`3601000 -> 1000 -> 3601001` loop. The no-rewrite mutant changes `runs.o` while leaving pending
rows at 3 and fails `PendingStampMatchesRun`. The hashes-only mutant accepts the future body
because there is no public stamp to compare and fails `DragAccepted`. The unbound-metadata
mutant demonstrates that merely adding a separate number without binding it to the body is
not the intended contract.

### Code surface: counted sites, not a changed-file estimate

At the source pin above, the inventory is **43 Core sites and 1 Lite site**. Count one
statement, call, object construction or comparison that directly takes/reads a run-level
stamp, including SQL reads and the segment metadata derived from runs. Repeated parameters
in one statement count once; a multi-line comparison counts once. Type declarations,
comments, tests and the older independent replica Lamport clock are excluded. This does not
count every SQL comparison of a _propagated record_ stamp as a new run call site. Those
additional cap-sensitive paths are listed after the table.

All line references are to the reviewed source pin, not to generated output.

| File                                            | Count | Exact call/read lines                                                                                                                                               | D versus cap impact                                                                                                                                                                                       |
| ----------------------------------------------- | ----: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/core/src/localdb/run-intake.ts`       |     6 | 170 (read), 228 (caller stamp validation), 477 (clock proposal), 511 (insert), 585 (clamp call), 741 (`admitUpserts`)                                               | D corrects the proposal and uses accepted-only clamp; both need pending provenance.                                                                                                                       |
| `packages/core/src/localdb/admit.ts`            |     5 | 212 (older pending run), 297 (tombstone retention), 345 (held maximum), 390 (clamp update), 456 (`planStreamStep`)                                                  | D replaces the mixed maximum with accepted frontier; pending retention stays separate. Cap must distinguish raw and effective accepted stamps.                                                            |
| `packages/core/src/localdb/run-end.ts`          |     9 | 174 (read), 397 (plan), 453 (incoming upserts), 463 (delete), 470 (tombstone), 483 (floor compare), 490 (floor write), 533 (replace own rows), 762 (recovery order) | Both must stop a local-end floor from masquerading as registry acceptance. D rewrites only pending contributions and retains inputs through acceptance.                                                   |
| `packages/core/src/localdb/publish.ts`          |    12 | 189, 225, 269 (three run reads); 242, 280 (drop rows); 366 (plan); 388, 398, 443 (three metadata returns); 403, 432 (replacement cutoffs); 429 (cutoff comparison)  | D needs stable local begin sequence for the pending queue and a fresh plan after sealing. Raw accepted comparisons stay. Cap must carry effective cutoffs consistently.                                   |
| `packages/core/src/localdb/unwrite.ts`          |     2 | 39 (read), 71 (drop rows)                                                                                                                                           | Correction must not turn old-stamp cleanup into a no-op or remove accepted rows.                                                                                                                          |
| `packages/core/src/localdb/publication-work.ts` |     2 | 8 (eligibility), 46 (pending run order query, ordered at 49)                                                                                                        | Rebuild pending change stamps/receipts; replace mutable stamp sorting for queued first publication.                                                                                                       |
| `packages/core/src/stream-sync/publish-plan.ts` |     1 | 73 (`stampBefore`)                                                                                                                                                  | Keep accepted commit order; separate pending queue order from a mutable provisional stamp.                                                                                                                |
| `packages/core/src/localdb/log-publish.ts`      |     4 | 1263 (max run stamp), 1336 (candidate metadata), 2082 (metadata hash time), 2255 (stream-version time)                                                              | D rebuilds candidate metadata on retry. **The max is not a declaration of every run**; the gateway needs each first run declaration. Cap adds per-segment receipts and own acknowledgement normalization. |
| `packages/core/src/localdb/system-streams.ts`   |     2 | 261 (new begin stamp), 367 (outbox replay stamp passed at 369)                                                                                                      | Route both through the same clock authority; do not add a second offset.                                                                                                                                  |
| `packages/lite/src/sync.ts`                     |     1 | 707 (begin forwarding)                                                                                                                                              | Forwards Core's intake; zero independent Lite run-stamp algorithms. Its shared Core deps inject `Date.now` at 631.                                                                                        |

The literal direct `run.o` search has 18 matching source lines, which collapse to 16 sites
because the two comparisons span two lines. It is an incomplete effort estimate on its own:
it misses SQL reads, proposals, forwarded arguments and metadata. Reproduce the narrow
search with `rg -n '\brun\.o\b' packages/core/src packages/lite/src -g '*.ts' -g '!*.test.ts'`;
then inspect the exact sites in the table, including `runs.o`, `r.o`, `newest?.o`,
`newestRunObservedAt`, `observedAt` and `SELECT * FROM runs`.

Both designs also reach `schema.ts` (rows at 76, changes at 83, floors at 90, runs at 106,
local tombstones/watermark at 371/382), `merge.ts` (sightings and winner promotion at 178/226),
and the accepted apply/acknowledgement transactions. For D, the accepted comparator and
wire payload operation stamps stay raw. For the cap, **all** decoded upsert stamps, deletion
stamps and omission cutoffs need one agreed effective value: `log-batch.ts:196,207,220`;
publication re-serializes them at `log-publish.ts:1804,1833,1857`. Keyed first load and
bootstrap also pass through `log-keyed.ts:591`, `log-bootstrap.ts:145,241,440`,
`log-batch.ts:479`, and the compaction path in `log-compact.ts`. A cap cannot just change
`clampRunStart` or just incoming remote rows. Raw provenance and finality must survive
snapshots, replay, compaction and local author acknowledgement. A materialized effective
stamp must never be re-capped with the finality of a later snapshot.

### Wire and authority decision

Today `SignedRegistryPost` (`stream-sync/ports.ts:26`) contains scope, two hashes, expected
version and signature. `registry.ts:398` serializes those fields; the batch path does the same
at 507. `log-publish.ts:2080` hashes an ISO timestamp into metadata and signs the hashes at 2086. That hash does **not** reveal a run stamp to the gateway. `RegistryRow.changedAt` is
currently used for change-feed ordering, not a canonical retained receipt for every segment.

For **D**, add a versioned run-clock declaration to log publication requests on both single
and batch routes. One concrete contract is:

```json
{
  "clockProtocol": 1,
  "runClocks": [{ "runId": "opaque-run-id", "stampMs": 1000 }]
}
```

Bind the canonical sorted declarations, owner, log scope, connection generation, key-check,
expected position and data hash into the authenticated metadata commitment. Send its preimage
alongside `metadataHash`; the gateway recomputes the hash before checking time. Keep other
existing metadata inputs (scope, ISO collected time and size) in that versioned preimage too.
Do not silently reinterpret the old hash formula. Every operation and omission cutoff must
reference a first declaration in this candidate or a previously accepted declaration. A
segment can contain several runs, so its aggregate `observedAt` is insufficient. Snapshot
and compaction copies reference accepted declarations and must not create a new run stamp.

The gateway stores a durable binding keyed by owner, connection lifetime and run id. For each
new declaration, validate a nonnegative safe integer in milliseconds and refuse if it is above
the authority's current time. A later append must match the pinned value. Commit declarations
and the log CAS atomically. Repeat of an already accepted identical candidate returns its
original result; duplicate requests cannot acquire different bindings. Checks against time
apply to _new_ declarations, not a replay of an accepted history. Reject missing declarations
on the gated log protocol, with a distinct upgrade-required response; do not treat absence as
zero. The authority clock must not move behind already accepted time; an authority rollback
must fail closed until it recovers. Replica readers verify decrypted operation stamps against
the authenticated declarations before advancing local rows or cursors.

A skew refusal is a distinct 422 response, for example:

```json
{
  "error": "run_clock_ahead",
  "serverTimeMs": 1000,
  "runId": "opaque-run-id",
  "stampMs": 3601000
}
```

It guarantees that **nothing in that append/batch was written**. Include `serverTimeMs` on
successes and authoritative reads too, and expose the capability in the registry policy.
Do not overload 409 CAS conflicts, 429 backoff or ambiguous 5xx/network errors. In the client,
use a typed `clock_ahead` result, retain the measured offset per gateway authority and device,
and wait until `max(registryTime, acceptedFloorNeeded)` before retrying a clamp that is one
millisecond ahead. Retry correction is specific to proven never-accepted runs. An uncertain
candidate must resolve by exact hash before correction; accepted stamps remain pinned.

Keep the existing encrypted operation encoding and raw stamp fields readable. Carry the new
authenticated declarations beside the hash, with retrievable receipts, rather than making
legacy raw readers parse a new comparator or invent finality. Write capability gating can
therefore exclude old writers while leaving their raw read path intact. This compatibility
claim still needs the planned old-reader contract test; the models check order, not parsers.

For the **cap**, no run stamp is needed for refusal. The gateway instead returns and retains
an immutable canonical finality receipt bound to each accepted segment hash, scope, lifetime
and log position. All readers, including old-history replay, must recover the same receipt.
Finality must be strictly increasing for successive positions; retries reuse the original
receipt. A generic current-row `changedAt` or local receipt time is not this contract. Every
client must retain raw provenance and derive effective stamps through the same path, and
compacted snapshots must preserve each surviving operation's original cap/receipt. This is
a wire/storage/read-model migration even though it avoids rejection and offset handling.

### Comparison and switch-on cost

| Concern                               | Fixed D plus queue sealing                                                                                                                                                                                                                | Cap plus the same pending separation                                                                                                                                                                                                |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Accepted safety                       | Raw accepted order, causal and equal-stamp rules; no accepted rewrite. Completed bounded checks below.                                                                                                                                    | Same common accepted rules at the completed bounds, with strictly increasing canonical finality.                                                                                                                                    |
| Pending state                         | Can re-rank on first-send clamp/refusal. Preserve accepted base, rewrite never-accepted inputs/projections and rebuild the candidate.                                                                                                     | Can re-rank on acknowledgement when `o > F`. Author must discard its raw speculative layer; subsequent segments may have different effective stamps within one run.                                                                 |
| Ordering change                       | Preserves raw-reader agreement and existing accepted concurrent order. A **pending** correction can change its speculative order.                                                                                                         | Can reverse already-established raw concurrent order. Raw-reader agreement and raw causal monotonicity fail in controls.                                                                                                            |
| Availability                          | Refusal/retry; from clean accepted history, the modeled retry needs at most one registry tick for clock admission. CAS contention is separate.                                                                                            | No clock refusal, but strict finality allocation can wait for authority time to advance.                                                                                                                                            |
| Shipped clients                       | Old readers can still read raw accepted stamps. Old writers cannot supply declarations/retry correctly: gate writes or require upgrade. Allowing a hashes-only legacy writer through reintroduces drag.                                   | Old readers and writers disagree with new effective order. Require an epoch/version boundary and upgrades for every reader; rollback to raw order is unsafe.                                                                        |
| Existing accepted fast stamps         | Preserve them. Wait until registry time reaches the highest accepted `(o,r)` floor (possibly one extra ms for the tie), or explicitly start a new fenced connection generation and recollect. An offset cannot make this delay disappear. | Rebuild every materialized winner/tombstone/floor/watermark and snapshot from authenticated historical finalities. Missing historical receipts cannot be recovered from the current head's time. Old concurrent winners can change. |
| Existing **pending-only** fast stamps | Correct immediately after definitive nonacceptance, including ordinary run-end floors; no need to wait for the bogus local time.                                                                                                          | Cap at acceptance, and rebuild the author's affected view/floors then.                                                                                                                                                              |
| Rollback                              | Raw accepted data remains readable. Turning refusal off permits future drag again; it does not undo corrected accepted stamps.                                                                                                            | Cannot safely turn off after writing cap-aware history.                                                                                                                                                                             |

**Migration choice for D:** initialize accepted frontier from authoritative accepted log/snapshot
replay, preserving never-accepted inputs separately; do not seed it from a mixed local maximum.
Inventory the highest accepted future stamp per lifetime before enabling refusal. Wait/retry
only until that known horizon, with a durable blocked reason and an exact deadline. If the
horizon is operationally unacceptable, use an explicit fenced reset/recollection with a new
lifetime; that is a product-visible migration, not a “clock repair.” Do not silently rewrite
accepted timestamps or delete user data to make refusal pass. Already-shipped hashes-only
writers must be excluded by the protocol gate before claiming drag protection.

**Migration choice for the cap:** where complete historical receipts and original operation
provenance exist, replay and re-materialize under a new order epoch before switching readers.
Where compaction has dropped them, choose a documented frozen baseline/new generation; do not
pretend to reconstruct original finalities or begin-after-wins from missing evidence. A cap
switched on only for new segments leaves old fast winners in place and does not fix the
reported existing-history problem. A single cutover-time cap on all old segments also loses
the strict-finality condition and can reorder causal pairs. Historical migration is outside
the two bounded models; its implementation needs its own red tests and owner decision.

### Prior art weighed

[Actual Budget's timestamp implementation](https://github.com/actualbudget/actual/blob/master/packages/crdt/src/crdt/timestamp.ts)
sets `maxDrift` to five minutes and throws `ClockDriftError` from clock generation/receive
when the physical/logical gap is too large. This supports rejecting drift before it propagates.
It does **not** by itself implement Vana's registry offset and pending-row retry protocol, and
its five-minute allowance is not evidence for a suitable Vana bound. D deliberately refuses
any future accepted stamp rather than copying that allowance.

[CockroachDB's clock-offset enforcement](https://docs.cockroachlabs.com/docs/stable/architecture/transaction-layer#max-clock-offset-enforcement)
protects its HLC assumptions by monitoring offset and taking an unhealthy node out of service.
Its documented default maximum is 500 ms; excessive detected drift can terminate a node.
This is evidence for defending the ordering boundary and paying an availability cost when
its clock assumption fails. It is not an SDK-style automatic correction of already-persisted
application records. Conflating these mechanisms would overstate the precedent for D.

[AWS SDK for .NET clock-skew correction](https://aws.amazon.com/blogs/developer/clock-skew-correction/)
is the closest operational precedent for D's refusal/offset/retry loop: a clock-related
signature failure yields an offset, stored as `AWSConfigs.ClockOffset`, followed by a retry
using corrected time. Signing a request again is much simpler than re-ranking locally visible
rows; Vana must implement that missing pending-state part explicitly. Neither Actual nor
CockroachDB establishes that AWS's retry loop alone is sufficient for a local record database.

[Spanner commit timestamps](https://docs.cloud.google.com/spanner/docs/true-time-external-consistency)
assign transaction time at the authority with external-consistency guarantees. [Figma's
server-mediated multiplayer design](https://www.figma.com/blog/how-figmas-multiplayer-technology-works/)
reapplies offline edits over the current server state on reconnect. These are closer to the
cap's authority-assigned ordering family than to trusting the client's physical clock.
The exact `min(raw,F)` cap is still a different policy: it retains a client-time component
and can change a run's effective time across segments. None of these sources proves that
capping chooses the freshest scraped observation.

### Build plan and red-first gates

**Expect it to work because:** the completed pending model includes the exact self-clamp loop,
freezes hash/metadata before gateway admission, and checks begin-after-wins and retry admission
with those rows present. Its mutants break the respective properties. The queue model then
checks the real ended-but-unpublished seam omitted by the first model. D keeps one accepted
ordering representation, avoiding the cap's permanent raw/effective split. The remaining
implementation risk is preserving accepted provenance while rebuilding speculative state;
tests must attack that transaction boundary, not merely the offset arithmetic.

Build in the following order. Every row begins with the failing integration/property test,
then the smallest implementation that passes it. These are **planned**, not tests executed
by this design change.

| Gate/property                            | Red-first test                                                                                                                                                                                                                                                                                                                                                                                                                                                | Files and resulting change                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Wire visibility and binding              | Through the real gateway routes: hashes-only gated append refuses; future declaration returns 422 and changes neither log nor declarations; changing the metadata preimage/hash/run stamp refuses; mixed valid/invalid batch writes nothing.                                                                                                                                                                                                                  | `stream-sync/ports.ts`, `registry.ts`, `memory-registry.ts`, `registry.test.ts`; protocol metadata encoding/signing in `packages/stream-sync`; gateway's external single/batch write handlers and transactional declaration table. Extend `stream-sync/ports.ts:503` signer inputs or carry a versioned metadata preimage under its existing authenticated hash; never leave metadata unsigned. |
| Accepted-only clamp / `BeginAfterWins`   | Seed accepted upsert, seen-only newer observation, delete, omission, floor and compacted watermark separately. Store own pending rows at 3601000 with registry at 1000; refuse and correct. Assert the retried stamp is at most 1001, greater than **accepted** evidence, and no pending carrier re-inflates the clamp. Also overwrite an accepted winner locally before correction and assert its frontier survives.                                         | `localdb/schema.ts`, `admit.ts`, `run-intake.ts`, `log-batch.ts`, `log-apply.ts`, `log-bootstrap.ts`, `log-publish.ts`; new narrow accepted-clock owner used by both apply and acknowledgement transactions.                                                                                                                                                                                    |
| Pending rewrite / projection correctness | Exercise both `publishWhileCollecting` and ordinary `intake.end`. Make a pending future body win locally, receive a newer accepted body, then correct pending time so the winner changes. Assert raw pending inputs, resulting winner, SEEN/first metadata, explicit deletes, omission cutoffs, floors, watermark and publication changes agree. Crash the correction transaction before/after commit: no half-rewritten state; retry is idempotent.          | `localdb/run-end.ts`, `admit.ts`, `merge.ts`, `publish.ts`, `unwrite.ts`, `publication-work.ts`, `log-publish.ts`, schema. Retain a separate accepted fold plus pending operation inputs through first acceptance; do not discard ended-run inputs too early (`run-end.ts:183`).                                                                                                                |
| Queued and progressive runs              | Queue two ended runs offline with reverse-sorting ids and equal proposed times. Publish in stable begin order; clamp/seal the second after the first is accepted; later run must win. Add a third run and several declarations in one candidate. For a collecting run, accept its first segment, jump clock, publish another upsert and final delete: stamp never changes, ordinals/delete order remain correct.                                              | `schema.ts` durable begin sequence and first-acceptance status; `publish.ts`, `publication-work.ts`, `log-publish.ts`, `stream-sync/publish-plan.ts`; distinguish pending queue order from accepted rank. Already-accepted progressive runs remain pinned.                                                                                                                                      |
| Ambiguity, replay, bootstrap and rollout | Lose the reply **after** acceptance: exact-hash reconcile pins the old stamp and never re-stamps. Definitive skew refusal permits new bytes/hash once. Race a batch/end during correction; stale plan cannot acknowledge new rows. Restart, snapshot, compaction and second device replay converge. Switch on over accepted future 3601000: report blocked until that horizon; pending-only 3601000 corrects now. Old raw reader agrees; old writer is gated. | `log-publish.ts`, `log-state.ts`, `log-rebase.ts`, `log-recommit.ts`, workspace/candidate persistence and queue fencing; `system-streams.ts` replay; `packages/lite/src/sync-stream-intake.test.ts` and Core database integration suites. Run the same scenarios through Lite's real SQL driver and the real gateway contract.                                                                  |

Use a per-connection queue/transaction to fence batch, end, apply, seal and candidate replacement.
First implement single-run declarations and reject an unrepresentable mixed candidate; enable
multi-run packing only when its ordered sealing and atomic declaration test passes. Preserve
the existing lifetime/key-check/delete fences. Re-run workspace late-landing/replay models
when changing candidate identity or ambiguous-outcome settlement; the new clock models do not
supersede those obligations. After focused red/green tests, run the repo's typecheck, ESLint,
format and relevant Core/Lite suites, then one contract run against the real gateway. No live
user-data walk is needed to discover these bugs.

## Device-anchored stamps (2026-11-30)

A device can still publish a change with a future timestamp even when its clock estimate is
exact. Two local runs begun in one clock tick are enough: the later run must increase its
timestamp when its run ID sorts before its predecessor's. Other devices can then lose to a
future timestamp that no fast wall clock produced.

**Recommendation: build D.** The anchor candidate fails `DragAccepted`, which refined D
passes. The requested stop rule applies; this change records the counterexample without
adding a wait, refusal, rewrite, declaration or new ordering field to anchor. No production
code is changed.

### Candidate and first failing check

Source: `70d996416d9ee379705e966f25abb8eba930edab`. `PendingQueue` now accepts
`Design = "anchor"`. Its estimate is `anchorRegistry + monotonic - anchorMonotonic`.
Each registry tick advances monotonic time by either zero (sleep/lag) or one (exact elapsed),
never faster. `Refresh` represents any gateway response; `Accept` also refreshes atomically.
Both take the maximum of the current valid estimate and response time. The begin clamp sees
accepted and local pending predecessors. Anchor sends stored stamps without a seal clamp,
accepts without a clock refusal, and never rewrites pending rows.

Restart uses option **b**: lose the monotonic epoch and block new stamps until a fresh
response. Durable stamps survive. Unstamped collection and its replay are outside this queue
abstraction. The initial state has a fresh anchor at registry time 1; it does not establish
first-ever collection behavior. Option a (wall plus persisted offset) is not selected because
wall jumps would again permit future proposals. Its mutant was not run after the stop rule.

Expect it to work because: an exact-or-slow monotonic estimate initialized from registry time
cannot exceed registry time, and the pending-inclusive clamp preserves local begin order.
The check separates that estimate from the **final run stamp**; the clamp invalidates the
argument that the final stamp also cannot exceed registry time.

TLC's finished counterexample is retained in
[`traces/PendingQueueAnchor.txt`](traces/PendingQueueAnchor.txt):

1. Registry time and the anchor estimate are both 1.
2. Run 2 begins with stamp 1 and ends locally, leaving pending rows.
3. Run 1 begins at the same tick. `clampRunStart` sees pending `(1,2)` and chooses `(2,1)`
   so the later run wins the run-ID tie.
4. Run 1 ends, sends, and is accepted at registry time 1 with stamp 2. `DragAccepted` fails.

No tick, sleep, restart, dishonest client or fast wall clock occurs in this trace. The anchor
estimate remains 1 throughout. Sending the predecessor first does not remove the synthesized
future stamp; publication order is not the cause. The production SQL has exactly this branch:
`localdb/admit.ts:392`, `ELSE h.o + 1`. The held maximum includes unpublished records and
floors. The candidate solves the earlier equal-stamp queue tie by creating a future stamp;
it does not remove the conflict between the two promises.

### TLC results and limits

Tools 1.7.4 / TLC 2.19, OpenJDK 17.0.21.1, verified jar SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.
Jobs ran sequentially with `nice -n 19 ionice -c3`, two workers, `-Xmx1g`, `-fp 0`,
`-seed 1`, a 60-second timeout, and disk-backed scratch under
`~/.tmp/clock-anchor-tlc/`. The final runs also put Java temporary files there.
Receipts and model/config/trace hashes are in the `deviceAnchoredStamps` object of
[`PendingClock.results.json`](PendingClock.results.json). Its older top-level receipts retain
their historical pins; they refer to the files before this queue extension.

| Config | Result | Generated / distinct | Depth | Seconds |
| --- | --- | ---: | ---: | ---: |
| `PendingQueueAnchor` | FAIL `DragAccepted`, exit 12 | 3382 / 1267 | 7 | 0.87 |
| `PendingQueueGood` (refined D control) | PASS, exhausted, exit 0 | 1074 / 540 | 12 | 0.79 |

The queue bounds are one device, two ended local runs, either run-ID order, registry ticks
1..3, one sent run at a time, and raw `(stamp, runId)` ordering. The D control exhausts the
same 540 distinct states as its historical check. Anchor's search stops on the failure;
its queued states are not an exhaustive pass for any other property.

| Property group | Anchor status |
| --- | --- |
| `DragAccepted` | Finished counterexample above; D control passes. |
| `BeginAfterPendingWins`, `AcceptedImmutable`, `AnchorBound`, `AnchorNeverBackwards` | Enabled in the failing job; no completed verdict. D control passes the first two. |
| `Converged`, `BeginAfterWins`, `SameRunOrder`, `DeleteWinsTie`, `SeedLoses`, `CausalNoFlip`, `ConcurrentNoFlip`, `ReaderAgrees`, `DragEff` | Not checked for anchor: the stop rule prevented extending/running `PendingClock`. |
| `RetryBound`, `RetryAccepts` | Vacuous for anchor: no refusal or retry transition. |

The requested backwards-anchor, wall-instead-of-monotonic and ignore-pending-clamp mutants
were **not run**, because the unmutated candidate already fails a property D passes. None
is claimed killed. Sleep and restart transitions exist in the model, but their complete
reachable graph was not checked. The full property and mutant matrix remains unperformed
under the stop rule; these two jobs are sufficient to reject the candidate as specified.

An exact-or-slow estimate can lag registry time without a bound during sleep. A fresh response
catches up the estimate, but cannot change a run stamp already stored. A later collection
that has not applied another device's edit may therefore rank below it; no real-time freshness
promise follows. `BeginAfterWins` promises order after **applying** an edit, not after an
unobserved edit happened elsewhere. This job does not settle that separate freshness question.
Dishonest or buggy clients can ignore anchor entirely, and an unchanged gateway accepts their
future stamps. Even for honest clients, the trace above disproves the accepted drag guarantee.

### Code surface against refined D

Use the preceding section's unit: a statement, call, construction or comparison that directly
takes or reads a run stamp, excluding types, comments, tests and propagated-record comparisons.
The earlier **43 Core / 1 Lite** inventory covers the broad run-stamp path, not 44 mandatory
edits. Anchor keeps most of those readers and comparators. Its focused audit is **8 Core
stamp sites**, detailed below, plus Lite's existing forwarding site (`sync.ts:707`). This is
a source audit of a rejected design, not a complete implementation estimate.

| Core file | Count | Sites and role |
| --- | ---: | --- |
| `localdb/run-intake.ts` | 1 | 477: `observedAt` / `deps.now()` proposal, currently permitting caller time up to `deps.now() + 300_000`. Anchor must own this choice. |
| `localdb/admit.ts` | 2 | 345: mixed held maximum; 390: begin clamp. Both stay pending-inclusive in the candidate; their `+1` branch causes the failure. |
| `localdb/system-streams.ts` | 5 | 213: outbox time creation; 261: deletion begin; 331: replacement outbox time; 350: floor raise; 367: forwarding the outbox stamp to begin. The floor and replacement raises can also exceed registry time. |

Three outbox producer sites (213, 331, 350) are additional to the earlier 43-site list.
Including those under the same rule makes the shared audit inventory **46 Core / 1 Lite**;
they also matter to D. Anchor's six proposal/forwarding sites and two clamp sites form the
8-site subset, not an 8-file estimate.

Supporting work sits outside that run-stamp count: one Core response hook at
`stream-sync/registry.ts:217` (`await baseFetch`), a new clock port/state owner, and clock
injection in Server `bootstrap.ts:971` and Lite `sync.ts:631`, both currently `now: Date.now`.
`deps.now()` also supplies lifecycle timestamps, so replacing the entire clock dependency
would couple those to a stamp clock. The stamp clock needs its own port. Today the registry
adapter reads no server-time field or `Date` header. Anchor requires trusted registry time
on every response; availability and precision of that response time were not verified here.
If the gateway does not supply it, anchor needs a response field/header change even though
it adds no run declaration or refusal. Ordinary row `changedAt` is not response time.

D retains its larger accepted-provenance, pending-rebuild and queue-sealing work, authenticated
run declarations on single/batch publication, reader validation, and gateway clock refusal.
Anchor removes that proposed declaration/refusal work, but it fails the property those changes
protect. That result covers anchor without a wait. The follow-up
[Anchor with next-tick wait](#anchor-with-next-tick-wait-2026-11-30) section checks the wait
variant separately.

## Finality cap (proposed, checked before it is built; 2026-11-20)

`FinalityCap.tla` checks a proposed **upper cap on record stamps** before anyone builds it. It is a new,
small module. It does not change `LogProtocol.tla`, `SqlRank.tla` or any existing config.

**Proposal.** The registry stamps each segment with `finality[seg]`: the time of ONE registry clock when the
segment became final. A device that applies a segment orders it by `eff = min(stamp_o, finality)`. The value
is the same on every device. The lower clamp (`clampRunStart` in
`packages/core/src/localdb/admit.ts`, built) then reads `eff`, not raw stamps.

**Model SHA-256** (`FinalityCap.tla`): `f31aef9690848c65e4121f992b695b98599658f840b448d1824b00cdc54c3a23`.
Base tree: `origin/main` at `91022e59`. TLC 2.19 (tools 1.7.4), Java 17, `-workers 2`, `nice -n 19 ionice -c3`.
Command, from this directory, for every config `X`:

```
nice -n 19 ionice -c3 java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers 2 -config X.cfg FinalityCap
```

### What the model contains

- Two devices. Device 1 has a clock that reads registry time plus `SkewA` (fast); device 2 reads
  registry time plus `SkewB`. Clocks do not step back. Registry time `t` is bounded by `MaxT`.
- A registry log (a sequence). A device holds a prefix of it. A writer appends only when its device holds the
  whole log (the registry compare-and-swap). Each append gets `finality = t`; one append per tick
  (the mutant `tieFinality` removes that).
- Runs with distinct ids, at most `MaxSegs` segments each, published while collecting. A delete is a run's
  last segment, as in the code (intake admits upserts only; the delete is a run-end entry).
- The lower clamp as built: the maximum over the held `(stamp, run id)` pairs; the clock if
  `(clock, run id)` is above it; else the held `o` if the run id sorts after the held run id; else one above.
- The order: `(eff, run id, kind, ordinal, position)`, kind delete above upsert, position standing for the
  body hash. The seed is one upsert per key at `(0, run id 0)`.
- Two keys; bodies unique per segment.

**Not modelled** (so nothing below says anything about them): the compaction watermark and stream floors
(each is a maximum over stamps the device already held, so the model's held-stamp maximum stands for them
**only if every stored copy of a stamp is `eff`**; see open risks); the SEEN stamp; omissions; two writers
with one run id (clones); clock steps backwards; crashes; a rollout in which some devices have the cap and
some do not; more than two devices or keys; runs that overlap on one device.

### Invariants

| Name                                             | Meaning                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Converged` (a)                                  | Two devices that hold the same log prefix hold the same winner for every key.                                                                                                                                                                                                                                  |
| `BeginAfterWins` (b)                             | A run that began after its device applied position `j` ranks above `j` at every device that holds both. So its write ends as the winner or a successor wins. This is the fast-clock bug of #846.                                                                                                               |
| `SameRunOrder`, `DeleteWinsTie`, `SeedLoses` (c) | Later segments of one run outrank earlier ones of the same key. A delete outranks an upsert of its own run. Every run's segment outranks the seed. `DeleteWinsTie` and `SeedLoses` follow from the rank layout; they are guard rails, not discoveries. `DeleteWinsTie` is exercised by the `midDelete` mutant. |
| `DragRaw`, `DragSlow` (d)                        | A run's raw start is at most `max(its own clock at begin, registry time at begin + 1)`. `DragSlow` is the same bound for a run on the slowest-clock device: the fast device's skew does not enter it.                                                                                                          |
| `DragEff` (d2)                                   | No stamp a device orders by is above the registry time now.                                                                                                                                                                                                                                                    |
| `CausalNoFlip`                                   | For a pair whose later run began after the earlier was applied, the cap never puts the later below the earlier when the raw order has it above.                                                                                                                                                                |
| `ConcurrentNoFlip`                               | For two runs where neither began after applying the other, raw order and eff order agree. Expected to fail.                                                                                                                                                                                                    |
| `RawCausalMonotone`                              | For a causal pair the RAW order also has the later above. Expected to fail with the cap.                                                                                                                                                                                                                       |

### Results

All counts are TLC "states generated / distinct". Bounds for every row except 3, 4 and 4b: `MaxT = 4`,
`SkewA = 2`, `SkewB = 0`, device 1 has up to 2 runs, device 2 has 1 run, `MaxSegs = 2`
(3 runs, up to 6 segments, 2 keys). Rows 3, 4 and 4b widen one bound each. A failing run stops at the first violation: its state counts and depth depend on
the order in which two workers reach it and are not a measure of the space. Depth is the breadth-first level reached when it stopped
(about the trace length plus one).

| #   | Config                       | Mode                                            | Invariants                                                | Result                                                                                                             | States                  | Depth             |
| --- | ---------------------------- | ----------------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------------- | ----------------- |
| 1   | `CapGood.cfg`                | proposal                                        | a, b, c, `CausalNoFlip`, `DragRaw`, `DragSlow`, `DragEff` | **PASS**                                                                                                           | 4,026,052 / 2,627,188   | 17                |
| 2   | `CapGoodSkew31.cfg`          | proposal, `SkewA = 3`, `SkewB = 1`              | as row 1                                                  | **PASS**                                                                                                           | 4,026,052 / 2,627,188   | 17                |
| 3   | `CapGoodT5.cfg`              | proposal, `MaxT = 5`, 2 + 1 runs, `MaxSegs = 2` | as row 1                                                  | **PASS** (36 min 41 s)                                                                                             | 27,098,627 / 17,673,761 | 19                |
| 4   | `CapGoodFour.cfg`            | proposal, `MaxT = 4`, 2 + 2 runs, `MaxSegs = 1` | as row 1                                                  | **PASS** (39 min 37 s)                                                                                             | 19,703,116 / 16,189,724 | 16                |
| 4b  | `CapGoodLong.cfg`            | proposal, `MaxT = 6`, 2 + 2 runs, `MaxSegs = 1` | as row 1                                                  | **NOT COMPLETE**: stopped at the 40-minute limit, no violation seen, 15.4 million states still queued. Not a PASS. | 33,452,489 / 26,285,660 | 14 (when stopped) |
| 5   | `CapBuilt.cfg`               | `noCap`: the lower clamp as built, no cap       | a, b, c, `CausalNoFlip`, `RawCausalMonotone`              | **PASS** (control: the built clamp keeps (a) to (c))                                                               | 4,026,052 / 2,627,188   | 17                |
| 6   | `CapRawClampSafe.cfg`        | `rawClamp`: cap orders, clamp reads raw stamps  | as row 5                                                  | **PASS**                                                                                                           | 4,026,052 / 2,627,188   | 17                |
| 7   | `CapRawClampDragEff.cfg`     | `rawClamp`                                      | `DragEff`                                                 | **PASS**                                                                                                           | 4,026,052 / 2,627,188   | 17                |
| 8   | `CapNoCapDragSlow.cfg`       | `noCap`                                         | `DragSlow`                                                | **FAIL** (mutant 1)                                                                                                | 1,039 / 847             | 6                 |
| 9   | `CapNoCapDragEff.cfg`        | `noCap`                                         | `DragEff`                                                 | **FAIL** (mutant 1)                                                                                                | 30 / 30                 | 4                 |
| 10  | `CapRawClampDragSlow.cfg`    | `rawClamp`                                      | `DragSlow`                                                | **FAIL** (mutant 2)                                                                                                | 990 / 806               | 6                 |
| 11  | `CapLocalFinality.cfg`       | `localFinality`                                 | `Converged`                                               | **FAIL** (mutant 3)                                                                                                | 34,642 / 28,328         | 9                 |
| 12  | `CapOwnRaw.cfg`              | `ownRaw`                                        | `Converged`                                               | **FAIL** (extra)                                                                                                   | 30,319 / 23,112         | 9                 |
| 13  | `CapTieFinality.cfg`         | `tieFinality`                                   | `BeginAfterWins`                                          | **FAIL** (extra)                                                                                                   | 2,846 / 1,889           | 6                 |
| 14  | `CapNoClamp.cfg`             | `noClamp`: cap, no lower clamp                  | `BeginAfterWins`                                          | **FAIL** (extra)                                                                                                   | 18,789 / 14,524         | 8                 |
| 15  | `CapMidDelete.cfg`           | `midDelete`                                     | `DeleteWinsTie`                                           | **FAIL** (extra)                                                                                                   | 1,040 / 844             | 6                 |
| 16  | `CapFlipConcurrent.cfg`      | proposal                                        | `ConcurrentNoFlip`                                        | **FAIL** (a finding, not a mutant)                                                                                 | 9,813 / 7,718           | 8                 |
| 17  | `CapFlipConcurrentBuilt.cfg` | `rawClamp`                                      | `ConcurrentNoFlip`                                        | **FAIL** (a finding)                                                                                               | 10,165 / 8,033          | 8                 |
| 18  | `CapRawNotMonotone.cfg`      | proposal                                        | `RawCausalMonotone`                                       | **FAIL** (a finding)                                                                                               | 6,039 / 4,824           | 7                 |

The full runs in rows 1, 2, 5, 6 and 7 generate the same count. The enabled actions do not read the stored
stamp values; only the invariants do. So the reachable-state graph has the same shape in every mode. That
equal count does not mean the modes are equal: rows 8 to 10 show the modes differ in the invariants.

**Counterexamples, in plain words** (registry time `t`; `o` is a run's raw start; `F` is finality):

- _Mutant 1, no cap (rows 8, 9)._ Fast device 1 begins a run at `t = 1`, its clock reads 3, so `o = 3`, and
  publishes at `t = 1`. Slow device 2 applies it, then begins a run at `t = 1` and its clock reads 1, but the
  clamp raises `o` to 3: two above the registry time. The fast clock reached a device that is not fast.
  (`DragEff`: the held stamp 3 is above registry time 1.)
- _Mutant 2, clamp reads raw stamps (row 10)._ The same trace. The cap makes the segment's `eff` 1, but the
  clamp reads its raw stamp 3, so device 2's run still starts at `o = 3`. Its **ordering** stamp is still
  bounded (row 7 passes: `eff` never exceeds the registry time), but its raw stamp is dragged.
- _Mutant 3, local finality (row 11)._ Two concurrent runs. Device 1 (fast) applies its own segment with
  finality from its own clock (3); device 2 applies the same segment with its own clock (1). After both
  segments are applied the two devices pick different winners for the key.
- _`ownRaw` (row 12)._ The same shape: the author keeps its own raw stamp 3 while the other device caps it
  to 1. The two devices pick different winners. So the author must restamp its own rows to `eff` when the
  registry acknowledges the segment.
- _`tieFinality` (row 13)._ Device 1 publishes a delete at `t = 2` with `F = 2`. Its next run begins at
  `t = 2`, holds `eff = 2`, and publishes at the same tick with `F = 2`: `eff` ties, the new run id is
  smaller, and the new write loses to the delete it followed. The registry must give a strictly larger
  finality to each later segment.
- _`noClamp` (row 14)._ Device 1 publishes at `t = 1` (`eff = 1`). Device 2 applies it, begins at `t = 1`
  with clock 1 and a smaller run id, and publishes at `t = 2`: `eff = 1` again, tie, it loses. The cap alone
  does not replace the lower clamp.
- _`midDelete` (row 15)._ A run publishes a delete at `t = 1` (`eff = 1`) and an upsert of the same key at
  `t = 2` (`eff = 2`). By raw stamp the delete wins the tie; by `eff` the later upsert wins. The cap needs
  "a delete is a run's last segment". The code has that rule today; it must stay.
- _Concurrent flip (rows 16, 17)._ Device 1 and device 2 begin runs at `t = 2` without seeing each other:
  `o = 4` (fast) and `o = 2`. The fast run is final at `t = 2` (`eff = 2`), the slow one at `t = 3`
  (`eff = 2`). By raw stamp the fast run wins; under the cap they tie and the larger run id (the slow run)
  wins. Row 17 shows the same on a history written by the built clamp.
- _Raw order not causal under the cap (row 18)._ Device 1 deletes key 1 in run 2 (`o = 3`, `F = 1`).
  Run 1 begins after applying that delete and writes the key (`o = 3`, `F = 2`). The clamp reads `eff = 1`,
  so run 1 keeps its clock, 3, which ties the delete's raw stamp; run id 1 is below 2, so by **raw** stamp the
  delete is above the later write. By `eff` the later write wins, as it should.

### Answers in plain words

**What bound does the model prove for (d)?** For every run, in the checked bounds:
`o <= max(own clock reading at begin, registry time at begin + 1)`. Another device's skew does not enter
it. The `+ 1` is the lower clamp's tie rule (a run whose id sorts before the held run id starts one above).
Also, no stamp a device orders by is above the registry time at that moment (`DragEff`). Checked at skews
2/0 and 3/1 with registry time up to 4, and at skew 2/0 with registry time up to 5 (rows 1 to 3) and with 4 runs
(row 4).
Without the cap (row 8) the slow device's run starts at 3 when the registry time is 1.

**Does capping ever reorder two writes that were already ordered on every device?**

- _Causal pairs, no._ If the later run began after its device applied the earlier write, the cap never puts
  it below, in the proposal (row 1) and on a history written by the built clamp and read under the cap
  (row 6). That holds because each later finality is strictly larger and the clamp keeps `o` above
  the held `eff`.
- _Concurrent pairs, yes._ Neither run saw the other, and the fast run's raw stamp is above its finality.
  The order every device computed by raw stamp can flip (rows 16, 17). The trace shows a flip decided
  by the run-id tie-break; TLC stops at the shortest trace and does not show whether a larger gap also flips.
  Every device that applies the cap flips together, so devices still agree with each other. A value a user
  saw win can change.
- _One more direction (row 18)._ Under the cap, the raw stamps of causal pairs are not always in causal order
  any more. The cap makes `eff` right and raw wrong. Anything that still orders by raw stamps (a device
  without the cap, a rollback of the cap, a reader of the stored stamp) can mis-order such a pair.
  The cap cannot be switched off again after it has been on.

**What happens to a run that is still collecting when its segment's finality is earlier than its raw stamp?**
Each segment is capped by its own finality. Finality is strictly larger for each later segment, so a run's
`eff` values never go down in publish order: ordinals and "a delete is last" keep working
(`SameRunOrder`, `DeleteWinsTie`, rows 1 to 4; row 4 has one segment per run, so it adds nothing for this point). The run's early segments rank by their publish time, not its
start stamp. A concurrent write can therefore win over an early segment and still lose to a later one of the
same run. Its own rows, before the registry acknowledges them, still carry the raw stamp: the author must
replace them with `eff` at the acknowledgement, or devices diverge (row 12).

**Does the lower clamp have to read `eff`, not raw stamps?** For (a), (b), (c) and `DragEff`: no. A clamp
that reads raw stamps keeps all of them (rows 6, 7). For (d) as stated, the raw start of a run on a
slower device: yes. With a raw-reading clamp the slow device's raw starts still inherit the fast device's
skew (row 10); the cap hides it from the order but not from the stored stamp. A clamp that does not
exist (row 14) is not enough: the cap alone loses ties.

### What this does not establish

- The bounds above: 3 runs and 6 segments at `MaxT = 4`, and rows 3 and 4. Registry time 6 with 4 runs (row 4b) did not finish. An intermediate run
  (`MaxT = 5`, 4 runs) ended without a result at about 21 million states, probably on host memory; it is not
  recorded as evidence and its config is not kept. Clones,
  more than two devices, more than two keys, runs overlapping on one device and longer times are not checked.
- That the code does what the model assumes. The model assumes (1) one registry clock with a strictly larger
  value for each later segment; (2) every device computes `eff` from the registry's value, including the author
  for its own rows; (3) every place that stores a stamp the clamp reads (rows, tombstones, the compaction
  watermark, stream floors, the SEEN stamp) stores `eff`, not the raw stamp. Rows 11, 12 and 13 show what
  breaks without (1) and (2). Nothing here checks (3); a watermark or floor written from a raw stamp is a
  place where a fast clock can still lift every later stamp.
- A mixed rollout. Devices with and without the cap disagree on the order (row 18, row 11 by analogy),
  so the cap needs the same lockstep as the other order changes. Not modelled.
- Equal-stamp order between clones of one run (they now differ by finality, not by ordinal and body when the
  finality is below the stamp). Not modelled.
- Existing models are not re-run; this change touches none of them.

## Source clock (an alternative to the cap; checked before it is built; 2026-11-21)

`SourceClock.tla` checks design D, an alternative to the cap above. It is a new module that reuses the shape of
`FinalityCap.tla`. It changes no existing module or config. The cap fixes fast clocks where records are
_ordered_. D fixes them where records are _stamped_.

**Design D.**

1. A device keeps `off = registry time - device clock`, measured at its last contact with the registry
   (an append, a refused append, or reading a log position). A run takes its start stamp from the device clock
   plus that offset. Then the built lower clamp (`clampRunStart`) raises it above the newest held stamp.
   The device clock can still jump ahead after the last contact, so the corrected stamp can be ahead.
2. The registry **refuses** an append whose run stamp is greater than the registry time at acceptance. There is
   no fixed margin. A refused append changes nothing in the log.
3. On refusal the device measures the offset again. The run takes a new stamp (offset, then the clamp over
   everything the device holds now), and its causal snapshot becomes the whole log the device holds now. Only
   a run's first append can be refused: a later append comes at a later registry time than the accepted stamp.
4. A stored stamp is never rewritten. Every device orders by the raw stored stamp, as it does today.
   There is no `eff` and no finality.

**Model SHA-256** (`SourceClock.tla`): `8fd782067d414e8b135545777e4c66eedd95bfa1a6897a0124f91e8f0cbebd6e`.
Base tree: `origin/feat/finality-cap-model` at `1aa0fe92`. TLC 2.19 (tools 1.7.4), Java 17, `-workers 2`,
`nice -n 19 ionice -c3`, run on a host at load 20 to 50. Command, from this directory, for every config `X`:

```
nice -n 19 ionice -c3 timeout 2400 java -XX:+UseParallelGC -Xmx4g -cp tla2tools.jar tlc2.TLC -workers 2 -config X.cfg SourceClock
```

### What the model contains

- Two devices, two keys, one log, one run open per device, as in the cap model. Device clock = registry time +
  fixed skew (`SkewA`, `SkewB`) + `jmp`. A clock may jump ahead in steps of one, at most `MaxJump` (= 1) in
  total per device, at any time. A device starts with offset 0 (never measured) or the exact offset.
- Contact measures the offset exactly and at once: a successful append, a refused append, and applying a log
  position. A run's stamp is taken once, at its begin or at a retry. A later clock jump does not change it.
- `Publish` is the registry accepting the first or a later append (the device holds the whole log, the stamp is
  not above the registry time). `Refuse` is the registry refusing the first append, plus the retry.
- `OnePerTick = TRUE` allows at most one append per registry tick. **This is not part of D.** It is the bound
  the cap model uses (one registry clock value per segment). It is a size bound: without it the space is too
  large for TLC at the cap's bounds (see "Results"). `OnePerTick = FALSE` allows several appends at one
  registry time.
- `Flip = "off"` starts with D on and switches it off once. `Flip = "on"` starts with D off and switches it
  on once. While D is off, a device stamps with its raw clock (no offset) and the registry does not refuse.

**Not modelled:** a clock that steps backwards or runs slow; the delay between the registry's reading and the
device's use of it; more than two devices or keys; clones; crashes; the compaction watermark and stream floors
(the held-stamp maximum stands for them, as in the cap model, **only if every stored stamp is the stored raw
stamp**, which D guarantees by never rewriting it); the SEEN stamp; omissions; the author's own pending rows
before the registry accepts them; a mixed rollout of devices with and without D.

### Invariants

Names that also appear in the cap model keep their meaning. `Rk` is the rank each device uses; in D it is the
rank of the raw stored stamp. `RawRk` is the rank of the stamp the author took.

| Name                                   | Meaning                                                                                                                                                         |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Converged`, `BeginAfterWins`          | As in the cap model. `snap` is reset at a retry, so a retried run must also rank above everything the device held at the retry.                                  |
| `SameRunOrder`, `DeleteWinsTie`, `SeedLoses` | As in the cap model.                                                                                                                                      |
| `DragAccepted`                         | No stamp accepted while D is on is above the registry time at its acceptance.                                                                                    |
| `DragEff`                              | No stamp a device orders by is above the registry time now. Same name and meaning as in the cap model.                                                           |
| `RetryBound`                           | A retried run's new stamp is at most one above the registry time of the retry, whatever the skew.                                                                |
| `RetryAccepts`                         | One tick after a retry, the run's first append is not refused (if its device holds the whole log). The enabledness half of "eventually accepted".               |
| `CausalNoFlip`, `RawCausalMonotone`    | As in the cap model: for a causal pair, the order the devices use never puts the later write below, and the raw stamps have it above.                           |
| `ConcurrentNoFlip` (new for D)         | For two writes where neither run began after applying the other, the order by the author's stamp equals the order every device uses.                            |
| `ReaderAgrees` (new)                   | For every pair of one key, a reader that orders by the raw stored stamp agrees with the protocol's order. This is switch-off safety.                             |
| `WinnerOnlyRises` (new, a step property) | A winner a device has applied only ever changes to a higher-ranked segment.                                                                                    |

### Results

Counts are TLC "states generated / distinct". A failing run stops at the first violation; its counts and depth
depend on worker order and are not a measure of the space. All configs have skew 2/0 unless the row says
otherwise, and `MaxJump = 1`. "Full" means the cap model's shape: `MaxT = 4`, device 1 up to 2 runs, device 2
1 run, `MaxSegs = 2`.

| #   | Config                    | Mode / shape                                                          | Invariants                                                | Result                                                                                                         | States                    | Depth |
| --- | ------------------------- | --------------------------------------------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------- | ----- |
| 1   | `SourceClockGoodOneSeg`   | D, `OnePerTick`, 2 + 1 runs, `MaxSegs = 1`, `MaxT = 4`                 | all of the table above + `WinnerOnlyRises`                | **PASS** (15 min)                                                                                              | 8,296,248 / 4,185,796     | 15    |
| 2   | `SourceClockGood`         | D, `OnePerTick`, **full**                                             | as row 1                                                  | **NOT COMPLETE**: stopped at the 40-minute limit, no violation seen, 4.06 million states still queued. Not a PASS. | 22,039,437 / 10,910,024 (when stopped) | 14 (when stopped) |
| 3   | `SourceClockGoodSkew31`   | as row 1, skew 3/1                                                    | as row 1                                                  | **PASS** (14 min)                                                                                                       | 9,733,264 / 4,669,316                 | 15 |
| 4   | `SourceClockOffSafe`      | D switched off once; `OnePerTick`, 2 + 1 runs, `MaxSegs = 1`, `MaxT = 3` | `TypeOK`, a, b, c, both no-flips, `ReaderAgrees`, `RawCausalMonotone`, `DragAccepted` | **PASS** (17 min)                                          | 10,734,495 / 5,684,070    | 15    |
| 5   | `SourceClockOnSafe`       | D switched on once from a log written without it; same shape as row 4 | as row 4                                                  | **PASS** (12 min). The order-level checks hold across the switch-on; row 6 shows the progress cost.                                                                                                       | 7,245,013 / 3,435,330                 | 15 |
| 6   | `SourceClockOnRetry`      | D switched on once; full shape, no `OnePerTick`                       | `RetryAccepts`                                            | **FAIL** (a finding, not a mutant)                                                                             | 183,621 / 88,754          | 7     |
| 7   | `SourceClockOffDragEff`   | D switched off once                                                   | `DragEff`                                                 | **FAIL** (expected: after switch-off a device may stamp ahead again)                                           | 744 / 459                 | 4     |
| 8   | `SourceClockNoRefuse`     | `noRefuse`                                                            | `DragAccepted`                                            | **FAIL** (mutant)                                                                                              | 134 / 104                 | 3     |
| 9   | `SourceClockNoRefuseEff`  | `noRefuse`                                                            | `DragEff`                                                 | **FAIL** (mutant)                                                                                              | 95 / 81                   | 3     |
| 10  | `SourceClockNoRemeasure`  | `noRemeasure`                                                         | `RetryAccepts`                                            | **FAIL** (mutant)                                                                                              | 1,426 / 827               | 5     |
| 11  | `SourceClockNoOffset`     | `noOffset`                                                            | `RetryAccepts`                                            | **FAIL** (mutant)                                                                                              | 765 / 459                 | 4     |
| 12  | `SourceClockDevTime`      | `devTime`                                                             | `DragAccepted`                                            | **FAIL** (mutant)                                                                                              | 115 / 92                  | 3     |
| 13  | `SourceClockSlack`        | `slack`                                                               | `DragAccepted`                                            | **FAIL** (extra)                                                                                               | 419 / 277                 | 4     |
| 14  | `SourceClockNoClamp`      | `noClamp`                                                             | `BeginAfterWins`                                          | **FAIL** (extra)                                                                                               | 6,507 / 3,365             | 5     |
| 15  | `SourceClockRetakeNoClamp`| `retakeNoClamp`                                                       | `BeginAfterWins`                                          | **FAIL** (extra)                                                                                               | 30,651 / 15,178           | 6     |
| 16  | `SourceClockCapOrderFlip` | `capOrder`: the cap in this module                                    | `ConcurrentNoFlip`                                        | **FAIL** (control: the cap's finding, reproduced here)                                                         | 50,710 / 31,650           | 7     |
| 17  | `SourceClockCapOrderReader` | `capOrder`                                                          | `ReaderAgrees`                                            | **FAIL** (control)                                                                                             | 18,198 / 11,343           | 6     |

Not run: `MaxT = 5` (row 2 does not complete at `MaxT = 4`). Also run and stopped, so **not evidence**: the
same shapes without `OnePerTick`. 2 + 1 runs, `MaxSegs = 1`: stopped at 5.6 million distinct states, depth 13,
no violation. 1 + 1 runs, `MaxSegs = 2`: stopped at 4.4 million distinct states, depth 13, no violation. The
space without `OnePerTick` is larger because several appends can share one registry time.

**Property by design** (cap: rows of the cap results table above; D: rows of this table). "n/a" means the
property has no meaning in that design.

| Property                                              | Cap                                                    | D                                                                                    |
| ----------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| Convergence (a)                                       | PASS (row 1)                                           | PASS (rows 1, 4, 5)                                                                  |
| Begin-after-wins (b)                                  | PASS (row 1)                                           | PASS (rows 1, 4, 5); fails without the clamp or without it on retry (rows 14, 15)    |
| Equal-stamp order (c)                                 | PASS (row 1)                                           | PASS (rows 1, 4, 5)                                                                  |
| Causal no-flip                                        | PASS (row 1)                                           | PASS (rows 1, 4, 5)                                                                  |
| Drag: a stored stamp is at most the registry time at its acceptance | n/a: the stored stamp is not bounded; only `eff` is | PASS (`DragAccepted`, rows 1, 4, 5); fails without refusal (row 8), with a fixed margin (row 13), or comparing with device time (row 12) |
| Drag: a stamp a device orders by is at most the registry time now | PASS (`DragEff`, row 1)                | PASS (`DragEff`, rows 1, 3); fails without refusal (row 9)                           |
| Slow device not dragged by the fast one (`DragSlow`)  | PASS (row 1)                                           | Implied by `DragAccepted`: every accepted stamp is at most the registry time        |
| **Concurrent no-flip**                                | **FAIL** (row 16)                                      | PASS (rows 1, 4, 5); the cap in this module fails it too (row 16 of this table)        |
| **Switch-off safety** (raw order agrees)              | **FAIL** (`RawCausalMonotone`, row 18)                 | PASS (`ReaderAgrees` and `RawCausalMonotone`, row 4)                                 |
| Winner only changes to a higher rank                  | Not run (the cap's order is also fixed per segment)    | PASS (`WinnerOnlyRises`, rows 1, 4, 5)                                               |
| Progress under refusal                                | n/a: the cap never refuses an append                   | PASS (`RetryBound`, `RetryAccepts`, rows 1, 3); fails without re-measure or offset (rows 10, 11) |
| Switch D **on** over a log written without it         | Not checked                                            | Order checks PASS (row 5). Progress **FAIL** (row 6): writers wait until the registry time passes the highest held stamp                                                                              |

How to read the D column. `Converged`, `ReaderAgrees` and `ConcurrentNoFlip` are close to true by construction:
D orders by one stored number that nothing rewrites. They pass, and the `capOrder` control fails them, so the
checks can fail. The checks with content are `BeginAfterWins` (the clamp and the retry), the two drag bounds,
and the retry invariants. Each mutant in rows 8 to 15 fails the property it targets.

**Counterexamples, in plain words** (`t` is registry time; `o` is a run's stamp):

- _`noRefuse` (rows 8, 9) and `devTime` (row 12)._ Device 1 (skew 2) has never measured its offset. It begins a
  run at `t = 1`: `o = 3`. The registry accepts it at `t = 1`. A stamp 2 above the registry time is stored. With
  `devTime` the registry compares 3 with the device's own clock (3), so it accepts. The drag bound is the
  refusal against the **registry's** time.
- _`slack` (row 13)._ Device 1 starts with the exact offset, then its clock jumps ahead by 1. It begins at
  `t = 1` with `o = 2`. A margin of 1 accepts it. The stored stamp is 1 above the registry time. Any fixed
  margin lets that much drag in. The bound needs `stamp <= registry time`.
- _`noRemeasure` (row 10)._ The same first run is refused at `t = 1`. The retry uses the old offset 0, so
  `o = 3` again. One tick later (`t = 2`) it is still above the registry time. Each retry at time `t` takes
  `t + 2`, so the run is never accepted while the skew lasts.
- _`noOffset` (row 11)._ The device measures the offset but never applies it. Same result: a run with a fast
  clock is refused at every `t`. Refusal without the offset is a lock-out, not a fix.
- _`noClamp` (row 14)._ Run 2 publishes at `t = 1` with `o = 1`. Run 1 begins after applying it, with `o = 1`,
  and the smaller run id loses the tie. The offset does not replace the lower clamp.
- _`retakeNoClamp` (row 15)._ Run 2 publishes at `t = 1` with `o = 1`. Run 1 begins after applying it; the tie
  rule of the clamp gives `o = 2`, one above the registry time, so the registry refuses. The retry takes the
  clock reading, `o = 1`, with no clamp. It is accepted and ranks below run 2, which it followed. The retry
  must clamp again.
- _Switch D on over old history (rows 5, 6)._ D is off. A fast device publishes a run with `o = 3` at `t = 1`.
  D is switched on. The next run on that device clamps above the held stamp 3, is refused (`3 > 1`), and the
  retry again clamps to 3. At `t = 2` it is still refused. The run waits until the registry time reaches 3.
  That is the lower clamp and the refusal pulling against each other. `RetryAccepts` fails (row 6).
- _`capOrder` control (rows 16, 17)._ The cap's concurrent flip: device 1 (`o = 3`, finality 1) and device 2
  (`o = 1`, finality 2) have equal `eff`. The larger run id wins; by stamp the other run wins. Under D, rank is
  the stored stamp and nothing changes it, so there is no pair to flip.

### Answers in plain words

**Does D fail anything the cap passes?** Not an invariant that the cap model also states: in the checked
bounds D passes everything the cap passes, and the two the cap fails (concurrent no-flip, switch-off). D
costs something the cap does not:

- **Availability.** The registry can refuse an append. The refused run retries, and it is accepted one registry
  tick later at the latest (`RetryBound`, `RetryAccepts`). A refusal needs no skew: the lower clamp's tie rule
  can produce a stamp one above the registry time (row 15 shows it with exact clocks). The cap never refuses.
- **Switch-on over history that already has stamps above the registry time** (rows 5 and 6). Row 6 fails: a
  run waits until the registry time catches up with the highest held stamp. The cap on a log with raw stamps
  was not checked. D must be switched on from a log in which no stamp is above the registry time, or those
  writers wait.
- **A refusal path for old clients.** Not modelled (mixed rollout): an old device does not retry with a new
  offset.

**Progress, and the fairness it needs.** A run whose device holds the whole log gets its first append accepted
one registry tick after its last retry (`RetryBound`: the retried stamp is at most `registry time + 1`;
`RetryAccepts`: one tick later the registry would accept it). The retried stamp does not depend on the skew,
because the device just measured it: stamp = clock + (registry time - clock) = registry time, then at most
+1 from the clamp's tie rule. So the claim needs no bound on skew. It needs: (1) registry time advances;
(2) the device attempts the append when it holds the whole log. This is the compare-and-swap condition and is
independent of clocks: if other writers keep appending between the device's read and its append, the append
can fail for that reason forever, with or without D; (3) the offset measured at a refusal is exact, or low (a
device that takes the registry's reading against its clock at the moment of _receipt_ errs low, so its stamp
is not ahead; this is reasoning, not checked). I could not check liveness in TLC: with a clock bounded by `MaxT`, TLC's fairness check passed
for the mutants too (every stuck behaviour ends at the time bound and is dropped as unfair). So progress is
stated and checked as the two bounded invariants above, which the two mutants break.

**Does the offset replace the clamp?** No (rows 14, 15). Does refusal replace the offset? No (row 11): refusal
alone locks out a device that is ahead. Does the offset replace refusal? No (rows 8, 12, 13): a clock that
jumps ahead after the last contact still produces a stamp above the registry time. Each of the three rules does
one job.

**Can D be switched off?** Yes, from a state in which D wrote the log (rows 1, 4). The stored stamps are the
raw ones, and the built clamp keeps causal order over them (`RawCausalMonotone`, `ReaderAgrees`). After
switch-off a fast device can drag again (row 7). That is the old behaviour, not new damage.

### What D does not cover

- **A clock that jumps while the device is offline.** The jump itself is modelled (a jump of 1, after the last
  contact, before the run begins). The registry's refusal catches the stamp when the device comes back. Not
  modelled: what the device shows locally in the meantime. If the author's own read model applies a run's rows
  with the unaccepted stamp, a refusal and a new stamp re-rank them. The author may see a write win and then
  lose. The model assumes no one, including the author, applies the rows of a refused append. Also not checked:
  jumps larger than 1, and two runs queued on one device while offline.
- **A clock that steps back or runs slow.** The stamp is then below the registry time. That is safe for
  ordering (the clamp still holds the causal order) but the device's concurrent writes lose to others more often.
- **A mixed rollout.** Devices with and without D, and a registry that refuses only some of them. An old
  fast device is refused with no retry, or accepted and drags. Needs the same lockstep as the cap.
- **More than two devices or keys.** Nothing in D couples devices except the clamp over held stamps, but this
  was not checked.
- **Clones** (two writers with one run id) and **runs that overlap on one device**.
- **Delay in measuring the offset.** The model measures at one instant. In practice the error is half a round
  trip at most; the refusal is exact, so the error costs a retry, not safety. Take the registry's reading
  against the device clock at receipt, so the error is low.
- **The bounds.** Row 2 (the cap model's full shape) did not complete. The passes use fewer runs or one segment
  per run, and 3 runs at most. `MaxT = 5` and `MaxJump >= 2` were not run. The code is not checked against the
  model: the model assumes (1) the registry's time is one clock, never behind an accepted stamp; (2) every
  stored stamp the clamp reads (rows, tombstones, watermark, floors, SEEN) is the stored raw stamp; (3) the
  offset is applied at begin and at every retry.

## History: initial design exploration

The following opening and source mapping describe the initial authored model,
before the recorded host runs and later protocol changes. “Not run” and
“future protocol” here are historical status, not the current evidence summary.

Source pin: `1ca1a110d9304adc4dab709c78cf770584a895fa`.
Status: authored and statically reviewed; **TLC has not been run**. Expected
outcomes below are predictions, not verification evidence. No production code
changes. This models the requested future protocol, not a claim that this pin
already implements immutable operation segments.

### Source mapping and explicit boundaries

- `packages/core/src/localdb/merge.ts`: `mergeIncoming` compares effective
  SEEN observation pairs, preserves later local sightings, and can promote a
  sighting when a remote different body loses. `replaceDelete` removes only
  pairs strictly below the cutoff. `deleteRunRecords` gives explicit deletes
  their run stamp and records tombstones even for missing keys. The model treats
  promoted effective observations as already emitted operations. It does not
  confuse immutable content stamps with local SEEN stamps.
- Two bodies of one key at one stamp are admitted: a collection run that
  publishes while it collects can emit a key again in a later intake batch.
  The model no longer assumes they agree (the old `Admissible` assumption is
  removed). The order that settles them is in "Equal-stamp order" below.
- `localdb/replace.ts#decideReplace` requires declared full inventory,
  mutable state, successful covered/proven full streams; `replaceMayApply`
  requires the recorded basis. Model omission operations assume those admission
  checks succeeded. They name a specific absent key, not a whole-stream wipe.
- `localdb/apply.ts#control` refuses stale active generations after a known
  deletion; generation changes purge/reset stream state. The head-generation
  guards and final control recheck reject old-lifetime content.
  `publish.ts#commitBatchTurn` uses connection control and per-stream CAS
  conditions in one batch request, but supports unbatched fallback and
  per-row conflict outcomes. The proposed single immutable segment and global
  connection position are **new design**, not inferred current CAS semantics.
- `replication/envelope.ts` declares upsert/delete, connection register/reset/
  delete and stream-complete/invalidate. Its completion carries proof,
  dependencies and digest, **not the proposed omission list**.
  `completion.ts` checks unique digest-bound dependencies and selects
  completion by revisions. `visibility-engine.ts#completionAvailability`
  additionally requires matching live count/digest and eligible evidence.
  Those facts are assumed established before emitting a proposed omission.
- `replication/stream.ts` validates per-writer sequence/previous and fragment
  bindings; that is not the model's connection-wide log position.
  `revision.ts#compareRevisions` orders counter, original writer/operation,
  then own writer/operation; `nextLamportCounter` increments the observed
  maximum. The P6 witness has distinct counters, so omitted tie fields and
  rebaseline-origin fields cannot change that witness.
- P5 promises only a **known-lifetime fence**, consistent with apply/publish
  generation guards and profile visibility withdrawal on superseded generation.
  It does not promise instantaneous disappearance on an offline device, prevent
  legitimate recollection in a new lifetime, or model profile connection-delete
  (which is absorbing rather than reset). Local purge implementation and
  lifetime-boundary internals are outside this source selection.

### State and abstraction

Devices 1 and 2 are writers and replicas; device 3 only reads. Two keys stand
for two distinct streams. A batch is an ordered sequence applied atomically;
the first two batches each touch both streams. A fixed five-batch corpus keeps
the state space small while allowing every delivery/compaction/reset interleaving.
There is no local uncommitted overlay; writers' committed views synchronize by
the same reader actions. This is not exhaustive arbitrary-operation checking.

Encoded stamp `s=2*o+r`, with `r in {0,1}`, preserves lexicographic pair order.
An ordinary operation has rank `2*s`; omission cutoff has rank `2*s-1`.
Thus a live observation at or above cutoff survives and older ones lose.
Rank/body zero is absence; nonzero rank with body zero retains a tombstone.
Real explicit-delete/upsert equal-stamp conflicts are refused at admission.

`log` is immutable committed history and the reference oracle.
`retained` is the fetchable segment index set. Readers may fetch only indices
in it, except that `Install` obtains the compacted snapshot. The oracle retains
history only for assertions and snapshot construction, not reader fallback.
Compaction bound is derived as head minus one retained tail segment.
Snapshots replace a committed-prefix view; there is no uncommitted local overlay
to merge. The latest winner, including a tombstone, is preserved per key.

`MaxSteps=6` bounds commits plus reset, **not network transitions**. This is
intentional: cutting off all actions at depth six would invalidate liveness
claims about delivery after writers stop. The graph is finite without bounding
duplicate hints. One reset is possible; position resets to zero only when
adopting a newer epoch, so monotonicity means the pair (epoch, position).

### Actions

- Commit: writer of the next catalog batch appends one immutable segment and
  atomically advances the connection position; emits a hint.
- Stop: writers stop permanently; weak fairness guarantees eventual quiescence.
- Deliver / Drop: choose any hint. Deliver can repeat indefinitely and reorder
  old/new hints; max-known position never retreats. Stale epochs cannot roll
  back a device. Drop removes a hint without applying any content.
- FullCheck: authoritative head/lifetime read independent of hints; adopts a
  new lifetime by clearing old data/position.
- Apply: fetch one retained next segment and atomically apply its whole batch.
  No position n+1 before n in good mode.
- Compact: snapshot at the derived bound, remove only covered fetchable segments.
- Install: a reader behind the bound installs snapshot then applies the tail.
- Reset: new authoritative lifetime, empty log/snapshot; offline views are not
  magically rewritten. All old hints remain eligible for transport, not authority.
- SkipGap: mutant-only advancement of a checkpoint from a later hint.
- ApplyRun (`Mode` grouped, groupedSkip): the segments `position+1..q` apply in
  ONE transaction that writes position q with the last of them. It models the
  host's group commit of a first load, and equals q-position separate `Apply`
  steps with no committed state between them (each segment folds over the rows
  of the ones before it). The `groupedSkip` mutant leaves out the middle
  segments and must fail P5.
- KeyedLoad / KeyedBucket / KeyedPublish / StageLost (`Mode` keyed, keyedSkip,
  keyedEarly, keyedLeak, keyedBypass): a device with position 0 and no rows, over a log that
  has never compacted, folds the log key by key into a staging area
  (`KeyedLoad(d,k,q)`: key k's operations from segments 1..q), in any key order,
  any number of times. `KeyedBucket(d,k)` makes one key's staged fold durable
  in the live rows (`dur`) with no position: a bucket's commit. Durable rows
  carry the target they were written for (`durAt`, in the epoch `durEp`; it is
  the `log_keyed_pending` row in the code). `PendingAdmits(d,q)` is the rule:
  a load may fold, make durable or publish a target q only if no durable rows
  exist, or they are of this epoch and q is not shorter than their target.
  `KeyedPublish(d,q)` writes the rows (durable rows merged with the staging
  area) and the position q in ONE transaction, only when every key is folded to
  q, and clears the durable rows and the target. `StageLost` drops the staging
  area (a crash, or the next start) and leaves the durable rows. Reset,
  Rollback and FullCheck clear the staging area; a rollback of the epoch makes
  the durable rows foreign, so `PendingAdmits` refuses them. The `keyedSkip`
  mutant leaves a key's fold without the segment before its last (a stage that
  lost rows) and must fail P1. The `keyedEarly` mutant publishes while a key is
  not yet folded and must fail P5. The `keyedLeak` mutant is the earlier rule,
  with no `PendingAdmits`: a retry that can fold only a shorter prefix publishes
  over durable rows of a longer one, and must fail P5.
  Durable rows are also a state of the device, so every other way the device
  moves its position is gated on `NoPending(d)` (no durable rows): Install,
  Apply, SkipGap, ApplyRun and a lifetime change (FullCheck). A device that
  holds durable rows may only finish them by `KeyedPublish` (`LiveRows(d)` is
  what the rows of such a device are: the durable rows merged over its data).
  `KeyedPage(d,k,j)` makes a key's fold durable in slices of its operations,
  `j` at a time, in any order and any number of times (a key whose history is
  over the budget). The `keyedBypass` mutant drops the `NoPending` gate, so the
  position may move past durable rows by another action, and must fail P5.
- Rebaseline (`Mode` keyedRebase, keyedStuck): a device that holds durable rows
  (`durAt[d] # 0`) of a log that is now of another lifetime (`durEp[d] # epoch`) or
  compacted (`cut > 0`) can never finish them: `PendingAdmits` and `KeyedGate` refuse
  every load and `NoPending` refuses every other move. `Unfinishable(d)` names that
  case and `Rebaseline(d)` ends it in one step: durable rows, pending target and
  stage go together, the position stays 0, and the device starts again from the log
  as it is. A log that is only shorter and agrees (`Len(log) < durAt[d]`) is not
  `Unfinishable`: it stays refused, rows kept. The `keyedStuck` mutant has no
  `Rebaseline` and must violate `LiveWhenCrashesEnd`. Both modes use one device and
  `AllowReset`. What the device wrote itself and has not published is not in this
  model: the code keeps it, and its tests state that (`log-keyed-first-load.test.ts`,
  "keeps the writes the device has not published").

### Properties and expected host results

| Configuration             | Expected result                     | Target                                                                                                        |
| ------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Good.cfg                  | PASS within this finite abstraction | TypeOK, P1–P5; eventual convergence                                                                           |
| LostPush.cfg              | PASS, even with no Deliver action   | P2 full-check recovery and eventual convergence                                                               |
| DropGap.cfg               | FAIL P2                             | skipped missing predecessors                                                                                  |
| OutOfOrder.cfg            | FAIL P2                             | later segment applied first                                                                                   |
| DroppedDeleteEffect.cfg   | FAIL P1 after snapshot+tail         | snapshot built without delete operations                                                                      |
| ForgetTombstone.cfg       | FAIL P1 via replay                  | correct delete, then snapshot forgets its tombstone; a later replayed upsert resurrects the key               |
| OmissionWithoutCutoff.cfg | FAIL P3                             | newer observed row erased by old omission                                                                     |
| OmissionInclusive.cfg     | FAIL P3                             | omission at equal stamp erases an observation AT the cutoff (`<=` boundary)                                   |
| LamportDifference.cfg     | FAIL StampEqualsLamport             | P6 orders choose different winners                                                                            |
| Grouped.cfg               | PASS within this finite abstraction | group commit (`ApplyRun`): TypeOK, P1–P5, OrderOK                                                             |
| GroupedSkip.cfg           | FAIL P5                             | a group commit that leaves out the segments between its first and last                                        |
| Keyed.cfg                 | BOUNDED, no violation               | key-ordered first load (`KeyedLoad`, `KeyedBucket`, `KeyedPublish`, `StageLost`): TypeOK, P1–P5, OrderOK      |
| KeyedSkip.cfg             | FAIL P1                             | a key's fold that leaves out a segment                                                                        |
| KeyedEarly.cfg            | FAIL P5                             | the position written while a key is not yet folded                                                            |
| KeyedLeak.cfg             | FAIL P5                             | no `PendingAdmits`: a shorter retry publishes durable rows of a longer, stopped load                          |
| KeyedShort.cfg            | BOUNDED, no violation               | Keyed with `Len(log) <= 3`: TypeOK, P1–P5, OrderOK                                                            |
| KeyedBypass.cfg           | FAIL P5                             | no `NoPending` gate: another action moves the position past durable rows of an unfinished load                |
| KeyedLife.cfg             | BOUNDED, no violation               | Keyed with `AllowReset` and `Len(log) <= 3`: a lifetime change while durable rows exist                       |
| KeyedRebase.cfg           | PASS (complete)                     | `Rebaseline`: LiveWhenCrashesEnd (the connection eventually serves once crashes end), TypeOK, P1–P5, OrderOK  |
| KeyedStuck.cfg            | FAIL LiveWhenCrashesEnd             | no `Rebaseline`: durable rows of a reset or compacted log leave the device stopped with position 0            |
| Recommit.cfg              | PASS (complete)                     | `Recommit` after the registry loses one or two rows: EventuallyConverged, TypeOK, P1–P5, P7, OrderOK          |
| RecommitOther.cfg         | PASS (complete)                     | as Recommit, and another segment may replace a lost row: TypeOK, P1–P5, P7, OrderOK (no liveness claim)       |
| RecommitForeign.cfg       | FAIL P5                             | `Recommit` without the check that the registry's rows are the ones the device applied                         |
| NoRecommit.cfg            | FAIL EventuallyConverged            | no `Recommit`: a device ahead of a rolled-back registry never converges                                       |
| Rebase.cfg                | PASS (complete)                     | `Rebase` when another segment replaced a row the device applied: NoLoss, Faithful, TypeOK, P1–P5, P7, OrderOK |
| RebaseLive.cfg            | PASS (complete)                     | `Rebase` with one device (`rebaseLive`): EventuallyConverged                                                  |
| RebaseRows.cfg            | FAIL NoLoss                         | a rebase that queues only the keys the device holds a record of, not its deletes and omissions                |
| RebaseExplicit.cfg        | FAIL Faithful                       | a rebase that queues an omission as an explicit delete                                                        |

Corpus (batch 6): an equal-cutoff omission (key 1, stamp 5) meets the live
stamp-5 row, and an older omission (key 2, stamp 1) sits below the live delete.
Good requires the correct boundary: omission rejects `<`, so an observation AT
the cutoff wins. Traces of each failing mutant are in `traces/`.

P1 compares every caught-up replica with greatest-stamp reference state, not
just replicas with each other. P2 records actual step-order and lexicographic
position checks. P3 records an omission's before/after safety obligation.
P4 compares every compacted snapshot with its exact reference prefix.
P5 compares each current-lifetime device prefix with that lifetime's oracle;
this is stronger than merely checking an epoch tag on stale content.
`EventuallyConverged` uses weak fairness for Stop and each device's FullCheck
and Recover. Storage reads succeed eventually; Byzantine storage, perpetual
outage and infinitely continuing writers are not silently proved live.

### Predicted counterexample recipes (not TLC output)

- Gap: Commit twice; FullCheck(3); SkipGap(3) advances 0 to 2 without records.
- Out-of-order: Commit twice; FullCheck(3); Apply(3,2) violates prefixOK.
- Tombstone: Commit three times; Compact to 2; reader at 0 FullCheck, Install,
  Apply tail 3. Dropped explicit delete lets key 2's older body 21 reappear.
- Cutoff: Commit through batch 4; reader applies 1,2,3,4 in order. Before
  completion, key 1 has stamp 5/body 13; cutoff 4 must not remove it. Mutant does.
- P6: Commit batch 1 then 2. Key 1 observation stamp 3/body 11 beats stamp 2/
  body 12; Lamport counter 2 instead beats counter 1. Greatest-stamp replicas
  still converge when all segments arrive. This is an order mismatch, not a
  demonstrated production bug or equivalence of the two protocols.

Each mutant changes a transition/reducer, not the invariant. The tombstone
mutant folds the compacted prefix with explicit delete operations removed,
retaining earlier live values; its config tests a reader-visible error rather
than failing immediately on the snapshot oracle.

### Host invocation and exclusions

From this directory, use the host's installed TLC, for example:
`java -cp /path/to/tla2tools.jar tlc2.TLC -workers 1 -config Good.cfg LogProtocol`.
Repeat for all seven configs; save actual traces/states/timing. Expected FAIL
configs are successful mutation detection only if the named invariant fails.
Parse failures, deadlocks, timeouts and unrelated failures do not count.
No tool download, TLC, syntax check or repository script was run by the worker.

Excluded: arbitrary stamp conflicts, profile equivocation/quarantine, hash/
signature verification, auth/declarations, crash durability, storage failures,
writer CAS retries, per-writer fragment reassembly, bulk schema/attachment
semantics, local SEEN promotion internals, operation-id tie cases, and physical
snapshot garbage collection. No refinement mapping to the current implementation
is claimed. Host validation remains necessary before relying on this model.

## TLC results (host run)

Run on 2026-11-15 with TLC 2.19 (`tla2tools.jar` 1.7.4, Java 17), `-workers 4`,
under `nice -n 19 ionice -c3`, one job at a time, foreground. Each config had its
own metadir, deleted after its run.

Spec change for this run: one lexical edit, line 108 of `LogProtocol.tla`,
`log'=<<>>` → `log' = <<>>`. In TLA+ ASCII, `=<` is the `≤` token, so `'=<<>>`
did not lex. A grep for `=<<` found no other hit. No other spec or config
change.

| Configuration             | Expected                | Actual                                                                                                                | Distinct states               | Depth | Wall time                             |
| ------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------- | ----- | ------------------------------------- |
| Good.cfg                  | PASS                    | BOUNDED: stopped at 20.3M distinct, no invariant error in explored states; EventuallyConverged not checked            | at least 20,309,206 (partial) | n/a   | 47 min 51 s, stopped                  |
| LostPush.cfg              | PASS                    | BFS COMPLETE, no invariant error (23,019,334 distinct, 0 left on queue); temporal check cut at bound                  | 23,019,334                    | n/a   | 46 min 7 s, stopped in temporal check |
| DropGap.cfg               | FAIL P2                 | FAIL P2 as expected (`Invariant P2 is violated`)                                                                      | 130 at failure                | 6     | <1 s                                  |
| OutOfOrder.cfg            | FAIL P2                 | FAIL P2 as expected (`Invariant P2 is violated`)                                                                      | 131 at failure                | 6     | <1 s                                  |
| DroppedDeleteEffect.cfg   | FAIL P1                 | FAIL P1 as expected (`Invariant P1 is violated`)                                                                      | 2,509 at failure              | 8     | <1 s                                  |
| ForgetTombstone.cfg       | FAIL P1                 | FAIL P1 as expected; trace: Install, then replayed batch 5 resurrects key 2                                           | 16,135 at failure             | 10    | 2 s                                   |
| OmissionWithoutCutoff.cfg | FAIL P3                 | FAIL P3 as expected (`Invariant P3 is violated`)                                                                      | 7,842 at failure              | 9     | <1 s                                  |
| OmissionInclusive.cfg     | FAIL P3                 | FAIL P3 as expected; trace: stamp-5 omission erases the stamp-5 row                                                   | 45,443 at failure             | 11    | <1 s                                  |
| LamportDifference.cfg     | FAIL StampEqualsLamport | FAIL StampEqualsLamport as expected                                                                                   | 4 at failure                  | 3     | <1 s                                  |
| Grouped.cfg               | PASS                    | BFS COMPLETE, no invariant error (372,262,911 generated, 0 left on queue); no temporal property                       | 20,306,222                    | 24    | 22 min 29 s (2 workers)               |
| GroupedSkip.cfg           | FAIL P5                 | FAIL P5 as expected; trace: three commits, FullCheck, then a group that omits the segments between its first and last | 184 at failure                | 6     | <1 s                                  |

Good and LostPush hit the bound before TLC finished (20M distinct states or 45
min), so their PASS is not established. Good stopped with no invariant violation
in its explored states; LostPush finished the state space with no invariant
violation, and its liveness check did not finish. Earlier, under the 5-batch
corpus, both completed (6,160,198 distinct states, depth 31); the batch-6
corpus grew the space by roughly 3.7x (23.0M vs 6.16M).

For FAIL rows, the distinct-state count is what TLC had reached when it stopped
on the violation. It is not a full state-space size. Counterexample traces for
every failing mutant are in `traces/`. The `DroppedDeleteEffect` trace is the
old `DropTombstone` mutant, renamed.

These are the first TLC results for this model. They are a check of the finite
abstraction only, within the scope limits above. They do not show a refinement
to the implementation.

## Key-ordered first load (host run, 2026-11-16)

TLC 1.7.4 (`tla2tools.jar`, 2.19 engine), `-workers 4 -Xmx10g`, `nice -n 19`, one job at
a time, metadirs deleted after each run. Expected results were stated before the
run: `Keyed.cfg`, `KeyedShort.cfg` and `KeyedLife.cfg` hold; `KeyedSkip.cfg`
fails P1; `KeyedEarly.cfg`, `KeyedLeak.cfg` and `KeyedBypass.cfg` fail P5.

The first model of the keyed load had one crash outcome: the staging area is
lost. A bucket's commit also makes rows durable, with no stream version and no
position, so the model has `dur`, `durAt`, `durEp`, the `KeyedBucket` and
`KeyedPage` actions, the `PendingAdmits` rule and the `NoPending` gate on every
other way to move the position. Results below are for that model.

| Configuration   | Expected | Actual                                                                                                                                       | Distinct states     | Depth | Wall time       |
| --------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- | ----- | --------------- |
| KeyedLeak.cfg   | FAIL P5  | FAIL P5 as expected: 3 commits, FullCheck, a bucket made durable for q=3, the staging area lost, a retry that folds only q=2 publishes       | see `traces/`       | 11    | 24 s            |
| KeyedBypass.cfg | FAIL P5  | FAIL P5 as expected: 2 commits, FullCheck, a bucket made durable, then another action moves the position past the durable rows               | 4,119 at failure    | 8     | 1 s             |
| KeyedSkip.cfg   | FAIL P1  | FAIL P1 as expected: a key's fold omits a segment, then the keyed publish installs rows that differ from the reference                       | 6,578 at failure    | 8     | 1 s             |
| KeyedEarly.cfg  | FAIL P5  | FAIL P5 as expected: the position is written while a key is not folded, so a device claims a prefix it does not hold                         | 598 at failure      | 7     | <1 s            |
| KeyedShort.cfg  | PASS     | BOUNDED: stopped at the 9 min limit; no invariant error in the explored states (132,349,328 generated, 5,418,158 left on queue)              | at least 11,740,986 | 17    | 9 min, stopped  |
| KeyedLife.cfg   | PASS     | BOUNDED: stopped at the 9 min limit; no invariant error in the explored states (152,565,182 generated, 7,529,445 left on queue)              | at least 14,425,007 | 16    | 9 min, stopped  |
| Keyed.cfg       | PASS     | BOUNDED, earlier model (before `KeyedPage` and the `NoPending` gate): stopped at the 10 min limit; no invariant error in the explored states | at least 25,583,041 | 14    | 10 min, stopped |

No passing run finished, so their PASS is not established: they are bounded
evidence, the same status as `Good.cfg`. `KeyedShort.cfg` restricts the log to
three segments (`ShortLog`), which holds the `KeyedLeak` scenario (a target of 3
and a retry of 2). `KeyedLife.cfg` adds `AllowReset`, so a lifetime change meets
durable rows. The `Keyed.cfg` row is from before the model had `KeyedPage` and
the `NoPending` gate and was not rerun to the same limit, so it is not evidence
for the current model. The failing runs stop at the first violation, so their
state counts are what TLC had reached, not a space size. Traces:
`traces/KeyedLeak.txt`, `traces/KeyedBypass.txt`, `traces/KeyedSkip.txt`,
`traces/KeyedEarly.txt`.

## Rebaseline of an unfinishable key-ordered load (host run, 2026-11-16)

Question. A key-ordered load that stopped leaves durable rows and a marker. If the
log then compacts or is rewritten, no key-ordered load can finish them, and (before
this change) the connection was refused for good. Does a rebaseline step restore the
liveness property "the connection eventually serves"?

Property. `EventuallyConverged` (`<>[](stopped /\ CaughtUp /\ P1)`) fails in any model in
which a crash drops the stage again before every step (`StageLost` forever: the first
run of `KeyedRebase.cfg` found that loop, a device that crashes in every attempt). So
the property checked is `LiveWhenCrashesEnd == <>[][no StageLost] => EventuallyConverged`:
the claim holds for runs in which crashes end.

TLC 1.7.4, `-workers 4 -Xmx4g`, `nice -n 19`, one job at a time (the long `Keyed.cfg`
run was paused with SIGSTOP while these ran and resumed after).

| Configuration   | Expected                | Actual                                                                                                                                                                                                         | Distinct states     | Depth | Wall time      |
| --------------- | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- | ----- | -------------- |
| KeyedStuck.cfg  | FAIL LiveWhenCrashesEnd | FAIL as expected: three commits, FullCheck, a key staged, a bucket made durable, then `Reset` (a new lifetime) and `Stop`; the device stutters with durable rows and no step enabled (`traces/KeyedStuck.txt`) | 24,485 at failure   | 9     | 3 s            |
| KeyedRebase.cfg | PASS                    | PASS, complete: "Model checking completed. No error has been found." 8,860,053 states generated, 0 left on queue                                                                                               | 1,093,310           | 24    | 6 min 24 s     |
| KeyedShort.cfg  | PASS (bounded)          | BOUNDED on the new model: stopped at the 9 min limit; no error in the explored states (about 166M states generated, 6.2M left on queue)                                                                        | at least 13,809,461 | 16    | 9 min, stopped |
| KeyedLife.cfg   | PASS (bounded)          | BOUNDED on the new model: stopped at the 9 min limit; no error in the explored states (about 186M states generated, 8.6M left on queue)                                                                        | at least 16,957,565 | 16    | 9 min, stopped |

`KeyedRebase.cfg` and `KeyedStuck.cfg` differ in one thing: `Mode`. Both use one
device, `AllowReset = TRUE`, `AllowRollback = FALSE`, `MaxSteps = 6` and the `NoPushSpec`
(no per-stream hints). `Rollback` is off because the code does not rebaseline a
registry that is behind the marker: it stays refused (`KeyedLeak` covers that
safety property). The complete run is complete for this finite abstraction only: one
device, two keys, at most six commits, resets and compactions, and it does not model
the rows a device wrote locally and has not published.

## A registry that lost log rows a device applied (host run, 2026-11-16)

Question. A registry restored from a backup is behind the devices: the log rows of
its newest positions are gone, and the segments they named are still in storage
(content-addressed, never deleted). Before this change the device that applied them
failed with `LogDivergedError` on every cycle. `log-recommit.ts` makes that device
commit the lost segments again, in order, each against the registry's head. Does
that restore convergence without breaking the fail-closed rule for a registry on
another history?

Model. `Rollback` in the four `RecommitModes` drops one or two rows and keeps at
least one; in `recommitOther` and `recommitForeign` another corpus batch may take the
first lost position (a writer that continued from the rolled-back registry). Epoch 2
here marks only that the registry's history moved under the devices. `applied[d]` is
the device's `log_state.refs` (a snapshot install keeps the registry's refs up to its
position). `FullCheck` keeps a device's rows when the log holds, at each position the
device applied, the segment it applied (`Explains`); otherwise the device takes no
step here (in the rebase modes it rebases: see the next section). `Recommit(d)` appends `applied[d][Len(log)+1]` when `applied[d]`
agrees with every row the log holds, and adopts the registry's history at its own
position. Mutants: `recommitForeign` drops the agreement check (the code's check of
the segment the registry names at its position); `noRecommit` has no `Recommit`.

TLC 1.7.4 (2.19 engine, Java 17), `-workers 4 -Xmx4g`, `nice -n 19`, one job at a
time. All four configurations: `Spec`, two devices, `MaxSteps = 6`,
`AllowReset = FALSE`, `AllowRollback = TRUE`.

| Configuration       | Expected                 | Actual                                                                                                                                                                        | Distinct states    | Depth | Wall time  |
| ------------------- | ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ | ----- | ---------- |
| RecommitForeign.cfg | FAIL P5                  | FAIL P5 as expected: device 1 at position 3, `Rollback` replaces position 2 with another batch, `Recommit` puts its batch 3 over it and adopts (`traces/RecommitForeign.txt`) | 103,807 at failure | 10    | 2 s        |
| NoRecommit.cfg      | FAIL EventuallyConverged | FAIL as expected: both devices at 3, `Rollback`, `Stop`; both stutter on epoch 1 with no step enabled (`traces/NoRecommit.txt`)                                               | 665,456 at failure | 15    | 65 s       |
| RecommitOther.cfg   | PASS                     | PASS, complete: "Model checking completed. No error has been found." 108,505,589 states generated, 0 left on queue                                                            | 9,038,614          | 29    | 5 min      |
| Recommit.cfg        | PASS                     | PASS, complete, EventuallyConverged included: 30,932,669 states generated, 0 left on queue                                                                                    | 2,345,350          | 29    | 7 min 22 s |

Regression check of the extended model: DropGap, OutOfOrder (FAIL P2), ReplayFromBase,
GroupedSkip, ForgetTombstone, KeyedBypass (FAIL P5) and KeyedStuck (FAIL
LiveWhenCrashesEnd) fail as before, and KeyedRebase passes complete with the same
1,093,310 distinct states as before `applied` was added.

Limits. Two devices, two keys, at most six commits. Devices do not write in this model,
so a device that recommits is never also publishing new rows; the code's recommit runs
in the apply step, before the device's own publish. A registry that lost every row
(`Len(log) = 0`) is not modelled, and the code does not recommit it (`recommitApplied`
needs the row at the registry's position). A device whose refs do not cover each
position from the registry's to its own is refused in the code; in the model `applied`
always covers them.

## A registry on another history: the rebase (host run, 2026-11-16)

Question. A registry restored from a backup and then written by another device names
another segment at a position a device applied, or a registry rolled back below a
device's snapshot names none of its segments. `Recommit` cannot help: the log no longer
continues the device's history. Before this change the device failed with
`LogDivergedError` on every cycle. `log-rebase.ts` puts back what only the device's
history held as the device's own changes: it folds the segments it applied above the
fork (the last position both logs name the same segment), queues every key they touched
at what the device holds of it (a record, or the delete or omission that removed it,
also kept in `log_tombstones`), moves its position back to the fork, reads the
registry's log over its rows and publishes the queue. Does that converge every device
without losing the device's history or writing anything no writer wrote?

Model. `Rebase(d)` in the three `RebaseModes` is enabled for a device the log does not
explain (`~Explains(d)`) and that cannot recommit (`~CanRecommit(d)`). It is one atomic
step: it appends one batch `Seed(d)`, the winner in `applied[d]` of every key the
segments above `Fork(d)` touched, and the device adopts `FoldLog` of the new log. The
corpus (`RebaseBatches`) has a delete and an omission at stamp 3 that another writer's
batch at stamp 3 and an older upsert at stamp 2 can follow. The ghost variable
`rebasedOps` collects every operation a device applied before it rebased. Invariants:
`NoLoss` (each such operation is at or below its key's winner in the log's fold) and
`Faithful` (the log holds only corpus operations). Mutants: `rebaseRows` seeds only
the keys the device holds a record of; `rebaseExplicit` seeds an omission as an
explicit delete.

TLC 1.7.4 (2.19 engine, Java 17), `-workers 4 -Xmx4g`, `nice -n 19`, one job at a time.
All configurations: `Spec`, two devices, `MaxSteps = 6`, `AllowReset = FALSE`,
`AllowRollback = TRUE`, `KeepTail = 1`.

| Configuration      | Expected      | Actual                                                                                                                                                                                                                                               | Distinct states   | Depth | Wall time    |
| ------------------ | ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- | ----- | ------------ |
| RebaseRows.cfg     | FAIL NoLoss   | FAIL NoLoss as expected: device 1 applies a delete of key 1 at stamp 3, `Rollback` replaces that position with another batch, `Rebase` queues no deletion, and key 1 is back at stamp 1 (`traces/RebaseRows.txt`)                                    | 25,171 at failure | 9     | 1 s          |
| RebaseExplicit.cfg | FAIL Faithful | FAIL Faithful as expected: `Rebase` queues the omission of key 2 as an explicit delete, an operation no writer made (`traces/RebaseExplicit.txt`)                                                                                                    | 53,348 at failure | 10    | 1 s          |
| Rebase.cfg         | PASS          | PASS, complete: "Model checking completed. No error has been found." 171,269,269 states generated, 0 left on queue                                                                                                                                   | 14,084,246        | 29    | 14 min 49 s  |
| RebaseLive.cfg     | PASS          | NOT COMPLETE: stopped at the 1 h limit with 233,437 distinct states and 50,911 on the queue; the 12 partial temporal checks (the last over 174,637 states) found no violation. TLC ran at under 1,000 states a minute under the host's IO contention |                   |       | 1 h, stopped |

The first `Rebase.cfg` run failed TypeOK at depth 16: two devices each rebased once and
the log reached seven positions, past `MaxSteps`. A seed is a commit the writers'
budget does not count, and each device rebases at most once (one rollback epoch), so
TypeOK now bounds positions by `LogBound`, `MaxSteps` plus one per device in the rebase
modes. `RebaseLive.cfg` checks EventuallyConverged with one device (`rebaseLive`), as the
other liveness runs do: a device's recovery does not depend on another device's. A two-device
liveness run would cover the 14 million states above with its behaviour graph on
disk; the host did not finish one.

Limits. The rebase is one step here; the code takes three (seed and reset in one
commit, then the apply, then the publish), and a crash between them leaves queued
changes that the next publish sends, which the model does not interleave. Devices do
not write new rows in this model. A fork of 0 rereads the device's whole snapshot, so
its cost grows with the data set. A key the rebase brings back after the registry's
history deleted it is not preceded by that delete in the queue; the merge by stamp
decides it, as for any write.

## #705 r3 extension (host run, 2026-11-15)

Scope: the model now represents the r3 rules of the log-segments PR (head
`664c5d10`, `packages/stream-sync/src/log.ts` and `packages/core/src/localdb/log-apply.ts`):

- Tombstone kinds rank omission < upsert < explicit delete at equal stamp.
  Mutant `dropKind` gives delete the upsert rank.
- Each row carries `first` (firstSeen): the smallest batch position at which an
  observation with the winning rank was applied. Equal-rank observations merge
  by minimum.
- Install merges the snapshot into the reader's existing rows (`MergeRow`),
  not a replacement. Lagging, fresh and uninterrupted readers are checked by
  P5 at every position, on body, stamp, rank and `first`.
- A registry rollback (`Rollback`, at most one, needs epoch 1 and leaves
  epoch 2) moves the head back one batch, or drops it, or replaces it with
  another corpus batch, and rebases the snapshot to Empty. Under Good, devices
  on the old lifetime fail closed through `FullCheck`. Mutant `replayFromBase`
  keeps the rows and position of such a device.
- Corpus batch 7: an upsert and an explicit delete at stamp 4 in one batch.
  `OrderOK` checks each batch folds the same forwards and backwards. Batch 7
  is reached only by Rollback's replacement path, since commits are capped by
  MaxSteps.
- P5 now fails on a device whose position is past the head, instead of
  comparing a prefix that does not exist.

Not represented: hintApplied (job 1 item c, not done), the transport and
generation fences of the real gateway, and firstSeen as a wall-clock value.

Expected results were written down before any run, in
a local `EXPECTED.md` (not committed), and are restated here.

| Configuration           | Invariant                                  | Expected                                                                     | Actual                                                                                                                    | Distinct states                                      | Depth | Wall time                       |
| ----------------------- | ------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- | ----- | ------------------------------- |
| Good.cfg (r3 model)     | TypeOK P1–P5, OrderOK; EventuallyConverged | no violation; bounded, not PASS                                              | BOUNDED: stopped at 45 min (exit 124); no invariant error in explored states; liveness not finished                       | at least 31,812,556 distinct (343,151,617 generated) | n/a   | 45 min                          |
| DropKind.cfg            | OrderOK                                    | violated, depth 1                                                            | FAIL as expected (`The invariant of OrderOK is equal to FALSE`, reported before any step; the check is state-independent) | 1                                                    | 0     | 241 s, mostly queued for a slot |
| ReplayFromBase.cfg      | P5                                         | violated after Rollback + FullCheck, depth ~6–9                              | FAIL as expected at depth 8: device 1 at position 2 over a one-batch log is labelled current                              | 135,191 at failure                                   | 8     | 1 s                             |
| ForgetTombstone.cfg     | P1, P5                                     | P5 violated: a fresh device installs a snapshot missing the delete, depth ~6 | FAIL P5 at depth 7 (3 commits, Compact, FullCheck, Install); P1 not reached first                                         | 867 at failure                                       | 7     | <1 s                            |
| DroppedDeleteEffect.cfg | P1                                         | not predicted                                                                | FAIL P1 at depth 8                                                                                                        | 2,700 at failure                                     | 8     | <1 s                            |
| OmissionInclusive.cfg   | P3                                         | not predicted                                                                | FAIL P3 at depth 11                                                                                                       | 55,581 at failure                                    | 11    | <1 s                            |

Expected-versus-actual: every prediction matched. The DropKind failure is
reported as a constant-level invariant error, not as a counterexample trace.
Its trace file holds only that line. Good was not run to completion, so
`EventuallyConverged` is not established.

Traces for the failing r3 runs are in `traces/r3-*.txt`. The earlier traces
(`traces/DroppedDeleteEffect.txt`, `ForgetTombstone.txt`, `OmissionInclusive.txt`)
are from the pre-r3 model. The earlier table above is also from the pre-r3 model:
the delete rank changed, rows carry `first`, and Install merges, so its state
counts and depths do not apply to this file.

## Equal-stamp order (host run, 2026-11-15)

Defect: with publish-while-collecting on, one run can emit two different
bodies for one key at the same stamp `(o, r)`. The writer kept the later body
(`INSERT OR REPLACE` in run intake, `replaceOwnRunRows` in admission). A
reader kept the first (the strict newer-stamp rule in `merge.ts`, the first
equal-stamp upsert in the `log.ts` fold). The old `Admissible` assumption said
equal key and stamp imply equal body, so the model never explored the case.

Model change: operations carry `ord`, the intake batch ordinal (`OpN`; `Op` is
`OpN` with ord 0). Mode `equalStamp` adds a corpus where one run emits a key
again at one stamp, with a delete, an omission and a clone (same run id, other
writer) at neighbouring stamps. `Rank` is the one total order:

    (stamp, kind rank, ordinal, body hash)    omission < upsert < delete

Equal rank implies equal body. A writer incarnation field, when the log
provenance design adds one, goes between kind rank and ordinal; it is equal
for all non-clone data, so no outcome changes. `P7` compares every reader with
an oracle that does not depend on apply order (greatest rank, then its body).
Mode `equalStampToday` is the mutant that ignores ordinal and body hash.

| Configuration          | Expected                                     | Actual                                                                                                                                          | Distinct states               | Depth | Wall time |
| ---------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- | ----- | --------- |
| EqualStampToday.cfg    | FAIL P7                                      | FAIL P7 (`traces/EqualStampToday.txt`): a reader applies batch 2 (bodies 12, 22) after batch 1 (11, 21) at one stamp and keeps the first bodies | 704 at failure                | 6     | <1 s      |
| EqualStamp.cfg         | PASS (P1–P5, P7, EventuallyConverged)        | PASS, state space complete, no error found                                                                                                      | 3,447,086                     | 31    | 17 min    |
| EqualStampLifetime.cfg | no violation (same, with Reset and Rollback) | BOUNDED: stopped at 40 min (exit 124), no invariant error in explored states; 9.5M states left on queue; liveness not checked                   | at least 81,930,672 (partial) | n/a   | 40 min    |

Each run used `-workers 4`, `nice -n 19`, one job at a time, and its own
metadir, deleted after the run. An earlier 6-batch corpus did not finish in 30
minutes with no violation; the corpus was cut to five batches, which is the
one the table covers. Reset and Rollback are checked only in the Lifetime
config, because together with the equal-stamp corpus they grew the space
without bound.

The other configs still fail where expected (DropGap P2, OmissionInclusive P3,
DropKind OrderOK). Rerun 11-16 with radices derived from the corpus: EqualStampToday fails P7 (704 distinct states at failure), DropKind fails OrderOK, EqualStamp completes with the same 3,447,086 states and no error. Good.cfg and LostPush.cfg were not rerun: the base corpus
has ord 0 throughout and `Rank` reduces to the old order there, so their
results are unchanged by construction, not by a new run.

These results cover the abstract max operator only. The incremental SQL step is
checked separately, in "Incremental apply" below.

Clone and legacy rules the model fixes: two writers with one run id and one
ordinal go to the greater body hash, never to first seen; a legacy entry with
no ordinal counts as 0; an explicit delete beats every ordinal; an omission
loses to every upsert at its stamp.

## Incremental apply (`SqlRank.tla`, host run, 2026-11-16)

`LogProtocol.tla` folds a log with the max of one order. The local database
does not fold. It applies one observation at a time to a stored row in SQL:
`mergeIncoming` for a pulled operation and `replaceOwnRunRows` for the run's
own batch. The `LogProtocol.tla` result therefore covers the abstract max
operator only. The first version of the fix had two SQL shortcuts the model did
not explore:

- An identical body took the stored row only at a strictly greater stamp, so a
  higher ordinal of a body the database held was dropped. Trace: A at ordinal
  0, A at 2, then B at 1. The fold keeps A at 2 and rejects B; the incremental
  database kept A at 0 and then took B.
- `replaceOwnRunRows` replaced a different body at the run's stamp whatever the
  row held. A run that had pulled a clone's higher-ranked body lost it to its
  own lower batch.

`SqlRank.tla` models the incremental step on one key at one stamp (order:
ordinal, then body hash, as a tuple compare with no numeric packing). A
database either pulls an operation from the log or admits its own next batch
(strictly increasing ordinal). Its own batch is in the log only when it changed
the row. `RowIsFold`: the stored row equals the fold of the log, in any order.

| Configuration           | Expected | Actual                                                                                                                  | Distinct states | Depth |
| ----------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------- | --------------- | ----- |
| SqlRank.cfg             | PASS     | PASS, state space complete, no error found                                                                              | 1,029,883       | 6     |
| SqlRankSameBodyKeep.cfg | FAIL     | FAIL `RowIsFold` in 3 states (`traces/SqlRankSameBodyKeep.txt`): a pulled identical body at a higher ordinal is dropped | 33 at failure   | 3     |
| SqlRankOwnReplace.cfg   | FAIL     | FAIL `RowIsFold` in 3 states (`traces/SqlRankOwnReplace.txt`): the run's lower batch replaces a pulled higher one       | 80 at failure   | 3     |

Rules the passing model fixes, and the code that carries them:

- One order, `rankAfter` in `merge.ts` (stamp, ordinal, body hash). Pulled
  operations, an identical body at a higher ordinal included, advance the stored
  row. `replaceOwnRunRows` replaces only when the incoming batch ranks above
  the row by the same function. The stream-sync fold uses `upsertAfter`, the
  same order in TypeScript. `equal-stamp-order.test.ts` runs the SQL and the
  fold on the same operations: every sequence of up to three observations and
  200 random sequences of eight, drawn from a 32-bit generator. The test also
  counts the shapes in that corpus (every kind of step, an identical body at a
  higher ordinal, mixed alternation), so a degenerate generator fails it.
- A database's own batch with a body the row already holds is a sighting, not a
  change. It moves no ordinal and publishes nothing. So the ordinal a row holds
  is always one that is in the log or waiting to be published. Two writers that
  share a run id and both emit one body at different ordinals both publish, and
  the log then orders them. The alternative (the own sighting advances the
  ordinal and publishes the same body again) costs a log entry for each
  re-emitted unchanged row and fixes nothing the fold can see.
- Pulled operations apply to the row under origin `remote`. That already logged
  nothing for publish, so advancing the ordinal on an identical body needs no
  publish step.

Not modelled: the SEEN stamp, `promoteSeen` and a stored stamp older than the
run's. They act between different stamps. The older-stamp case of
`replaceOwnRunRows` is covered by the same `rankAfter`: a row with an older
stamp ranks below the run's batch whatever its ordinal. The `LogProtocol.tla`
rank packing takes its radices from the corpus (one more than the largest
ordinal and body it uses; kinds have three ranks), so it is exact for any
corpus. `SqlRank.tla` compares the tuple and packs nothing.

## Per-stream heads beside the log (`apply.ts`)

A head's parts carry no ordinal, and the server does not serialize `stamp_n` in
a head (`stamp_n` is read only by `log-publish.ts` and written by intake,
admission, the merge and the log's apply). `apply.ts` stages a part's row with
`stamp_n = 0`, so in the merge it is a legacy log entry: one `Pull` of
`SqlRank.tla` with ordinal 0. A log-on device applies the registry's heads
before the log (`applyConnection`), then the log, so a first load meets both. The
order is one total order, so a part and a log entry arriving in either order
give one row. `equal-stamp-order.test.ts` has a `part` step (same SQL options as
`applyOneOnce`) in its exhaustive and random sequences, and
`log-protocol.test.ts` loads a head and a log naming one key at one stamp
through a first load, a progressive first load and a compacted snapshot. Those
tests assert first-load devices only. The writer and a reader that already
followed the log are cycled and asserted in the head-beside-the-log tests (below).

A log-on device that already follows the log reads a registry head it has not
consumed, as a first load does, whatever the head's registry version is beside
its own local version (`applyOneOnce`, `stream_state.consumed_*`; see HeadCursor
below). It then reads the log over the head. `log-protocol.test.ts` asserts all
four devices (writer, early reader, fresh, progressive) end on the head's row,
at an equal stamp and at a later one, and stay there over repeated cycles.

What publishes a head beside a log is not only the flag. A log-off device does.
So does a log-on device whose registry has no batch route, or that cached "no
batch route" earlier: `publishLog` returns `null` and the caller publishes per
stream (`log-publish.ts:184-185`, `232-234`). A fleet whose flags are all on is
not by that fact free of this case, for example during a gateway rollout.
No test here drives that fallback. A device that flips from log on to log off on
one database also fails its per-stream publish with a `UNIQUE` error on
`stream_versions` (the log's apply allocates versions there); that refusal
predates the ordinal. Whether it leaves the records, the remote head and the
retry consistent is not verified here.

With the log off and admission on (`publishWhileCollecting`) a device stores
`stamp_n` in its own rows and orders its own bodies by it. No log segment is
written and a head holds no ordinal. A device that turns the log on after it
published a head, then a first load, both hold the final body (the test asserts
bodies only).

## HeadCursor: a per-stream head that predates the log

`HeadCursor.tla` is a separate small model (one stream, three devices). It adds
what this model leaves out: a registry per-stream head committed by another
device before any log row exists (the gateway refuses it afterwards), the log
writer's rounds, and the two numbers a device keeps: `lver` (the local
`head_version`, which log rounds and applied segments advance) and `cons` (the
last registry head consumed). A row is `[rank, live]`; a head apply merges the
head's rows and then drops rows the head lacks whose rank is at or below its
cutoff. Pending unpublished local changes, compaction and snapshots are not
modelled. The corpus (two heads, two rounds) is a model limit, not a claim.

| Configuration                | Skip rule              | After admitting a head                    | TLC result (EventuallyConverged)                                                                                        |
| ---------------------------- | ---------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| HeadCursor-today.cfg         | `lver > head version`  | log not replayed                          | FAIL                                                                                                                    |
| HeadCursor-todayRebase.cfg   | `lver > head version`  | log replayed from 0                       | FAIL: the writer keeps `cons=1`, `lver=3`, never reads head 2                                                           |
| HeadCursor-fixedNoRebase.cfg | `head version <= cons` | log not replayed                          | FAIL: the head's cutoff drops the writer's own row `a`; position stays, replay never restores it                        |
| HeadCursor-fixed.cfg         | `head version <= cons` | log replayed from 0                       | PASS: 4568 states generated, 658 distinct, depth complete                                                               |
| HeadCursor-fixedSplit.cfg    | `head version <= cons` | head step and log step are two operations | FAIL InvReplayed: a device holds the head and lacks the replay (a single-stream apply that returns after the head step) |

`InvReplayed` (a device holding the current head holds the head's rows with the log's rows over them) is checked in `fixed` and `fixedSplit`. The code keeps them in one job: a job that admits a head also reads the log before it returns, and the batch stores the obligation for the case where it cannot (next section).

### The stored replay obligation

`fixed` makes head and replay one transition. The code cannot: the head batch
commits, and the log pass is a later call that can fail, crash, or find a
registry that moved. Modes `durable` and `memory` split them (`AdmitHead`,
`Replay`) and add a registry rollback (`Rollback`, then a log of another history,
`ForeignRound`) and a crash that loses memory (`MemCrash`).

- `durable` (the code): the head batch also writes the obligation and the cursor
  it replaces (`evPos`, `evId`; `log_replay`), for a device with a cursor and for
  one without. `Replay` runs whenever the obligation exists or the log is ahead,
  refuses a registry that does not fit the cursor and the evidence, and clears
  both only after a validated replay. The registry log is also read just before
  the batch.
- `memory` (what the earlier head had): the obligation lived in the job and only
  for a device that had a cursor row, and the cursor row, with its position, went
  with the head.

| Configuration                  | Result                                                                                                          |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| HeadCursor-durable.cfg         | PASS: InvReplayedOrOwed, InvKept, EventuallyConverged (44343 states generated, 10318 distinct)                  |
| HeadCursor-durableRollback.cfg | PASS: InvReplayedOrOwed, InvKept with a rollback and a foreign log anywhere (357343 generated, 101618 distinct) |
| HeadCursor-memory.cfg          | FAIL InvKept: the cursor is below the position it applied and the evidence is gone                              |
| HeadCursor-memoryReplay.cfg    | FAIL InvReplayedOrOwed: a crash, or a device that held no cursor, holds the head and owes no replay             |
| HeadCursor-memoryRollback.cfg  | FAIL InvKept: a rollback during the window passes unnoticed                                                     |

`InvKept`: a cursor below the highest position the device applied keeps that
position and its segment as evidence, with the obligation owed.
`InvReplayedOrOwed`: a device that holds the current head owes the replay or
holds the head's rows with the log's rows over them. Not modelled: pending local
changes, compaction, and other log bookkeeping that the head batch must leave
alone (a keyed first load's pending rows are the log pass's, not the head's; the
head batch deletes none of them).

Run on 2026-11-16, TLC 2.19 (`tla2tools.jar` 1.7.4, Java 17), `-workers 4`.
Traces: `traces/head-cursor-*.txt`. The two mutants show that both halves of the
fix are needed: the cursor (skip by consumption) and the replay (a head applied
over log rows can drop them).

## Progressive first load shows only rows the finished log keeps (`PartialView.tla`, host run, 2026-11-17)

A progressive first load applies the segments of a log tail in position order
and shows the rows of the applied prefix. Row 3b of the stream-sync plan starts
that load from the first downloaded segment, so the reader cannot know, at that
point, what the later segments hold. The head's refs carry one fact per segment,
`removes`: whether the segment holds a delete or an omission. The reader reads
the segments that say they remove first, before it applies a batch, and hides
the keys they remove until its last batch commits. The segments that remove
nothing arrive in any order while the batches apply.

The model chooses a corpus of `N = 3` segments, each any set of
`{k1, k2} x {up, del}` operations, and which segments the head says remove.
`Exact`: every row the view shows is in the finished fold, at every step.
`Complete`: after the last segment the view is the fold. The stamp is the
position, later wins, and a delete outranks an upsert inside one segment (the
log's rank).

| Config                  | Constants                     | Expected                                                         | TLC result                                         |
| ----------------------- | ----------------------------- | ---------------------------------------------------------------- | -------------------------------------------------- |
| `PartialView.cfg`       | `Lie = FALSE`, `Hold = TRUE`  | no error                                                         | no error; 20,480 states generated, 16,384 distinct |
| `PartialViewLie.cfg`    | `Lie = TRUE`, `Hold = TRUE`   | `Exact` violated: a segment removes but its ref says it does not | `Exact` violated                                   |
| `PartialViewNoHold.cfg` | `Lie = FALSE`, `Hold = FALSE` | `Exact` violated: the view ignores later removals                | `Exact` violated                                   |

Outcome: as expected. The model holds the head's facts true. The code meets a
false fact (`removes: false` on a segment that removes) at the moment it stages
that segment, and then refuses the segment: the load stops and marks its streams
unfinished instead of finishing. Rows a load showed before it reached that
segment stay shown until a retry ends (the writer is the owner's own device, so
a false fact is a writer bug, not an attack). A ref with no `removes` field
(a log written before the fact existed) counts as removing, so such a log is
read in full before its first apply, as before.

Run: `java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers 2 -config
PartialView.cfg PartialView` (and the other two configs), with `nice -n 19`.

## Anchor with next-tick wait (2026-11-30)

Waiting for the next clock tick removes the future timestamp created when two local runs
start in one tick in reverse run-ID order. It does not stop a device from copying an already
accepted future timestamp into a new change. Other devices can still lose to that new change
until registry time catches up.

**Recommendation: build refined D; reject anchor-wait with the inherited-maximum copy rule.**
The fresh-data checks below cover the next-tick fix, but an inherited future maximum gives
anchor-wait a finished `DragAccepted` counterexample while D preserves that property. This
triggers the requested stop rule. No production code or gateway was changed.

### Rule and code mapping

`Design = "anchorWait"` is implemented in both `PendingQueue` and `PendingClock`.
For estimate `e` and held maximum `(h.o,h.r)`, including pending rows:

- If `(e,r) > (h.o,h.r)`, begin at `e`.
- Otherwise, if `r > h.r`, begin at `h.o`; this copies an existing stamp without `+1`.
- Otherwise, disable `Begin` until `e > h.o`, then begin at `e`.

Thus every branch that used to require `h.o + 1` waits. Merely removing the increment and
allowing a smaller run ID to begin at `h.o` would lose the begin-after-wins promise. The rule
also specifies the above-estimate case: an ID that wins the tie copies the held stamp; one
that loses waits for the estimate to exceed it. That wait need not be one tick when the held
stamp is above the estimate. An unconditional one-tick promise in that case is false.

The held read, guard and run insertion are one `Begin` transition. An implementation must
wait outside the database transaction and recheck the held maximum inside the begin
transaction; another apply or begin can raise it during the wait. `localdb/admit.ts:392`
contains the current `ELSE h.o + 1` branch this guard would replace. No new ordering field,
seal clamp, refusal or rewrite is added to anchor-wait.

Both models keep restart option **b**: durable run stamps survive, the monotonic epoch is
lost, and new stamps block until a fresh response. Each registry tick permits zero or one
monotonic tick per device. Zero represents sleep or lag; no process begins a run while it is
actually asleep. A waiting run does not become eligible merely because registry time passed
with zero monotonic advance. Responses can carry any trusted sample from `1..t`, modelling
network delay. Refresh takes `max(valid estimate, response time)`; acceptance and apply also
refresh. `AnchorNeverBackwards` concerns a valid epoch, not continuity across a restart.

Expect it to work because: removing the synthesized tick means that, when all held stamps
are at or below the estimate, a new stamp cannot exceed the estimate. A trusted initial
anchor plus exact-or-slow monotonic advance keeps that estimate at or below registry time.
The full clamp still preserves run-ID order by disabling the losing begin. The
likeliest-wrong assumption is an above-estimate held stamp; the inherited-data checks below
settle that assumption rather than imposing it as a model precondition.

### TLC results

| Config | Result / property | Generated / distinct | Depth | Seconds |
| --- | --- | ---: | ---: | ---: |
| `PendingQueueAnchorWait` | PASS, exhausted | 37480 / 6078 | 14 | 1.02 |
| `PendingQueueGood` | PASS, exhausted | 1348 / 540 | 12 | 1.01 |
| `PendingQueueAnchorWaitWitness` | REACHED `NoBeginWait` | 80 / 46 | 3 | 0.81 |
| `PendingQueueAnchorWaitProgress` | REACHED `NoReverseAccepted` | 18310 / 3670 | 10 | 1.0 |
| `PendingQueueAnchorWaitNoPending` | FAIL `BeginAfterPendingWins` | 17399 / 3895 | 9 | 1.13 |
| `PendingQueueAnchorWaitBackwards` | FAIL `AnchorNeverBackwards` | 44 / 28 | 3 | 0.74 |
| `PendingQueueAnchorWaitWall` | FAIL `DragAccepted` | 1202 / 523 | 5 | 0.79 |
| `PendingAnchorWaitGood` | TIMEOUT, unfinished | no final totals | — | 180.44 |
| `PendingAnchorWaitDControl` | PASS, exhausted | 591366 / 264060 | 22 | 60.86 |
| `PendingAnchorWaitDOneSegment` | PASS, exhausted | 22772 / 10872 | 14 | 3.3 |
| `PendingAnchorWaitSameTick` | PASS, exhausted | 431365 / 82892 | 22 | 38.04 |
| `PendingAnchorWaitDSameTick` | PASS, exhausted | 57674 / 25386 | 19 | 7.8 |
| `PendingAnchorWaitOneSegment` | PASS, exhausted | 2134749 / 297604 | 20 | 88.61 |
| `PendingQueueAnchorWaitPlusOne` | FAIL `DragAccepted` | 5157 / 1391 | 7 | 0.94 |
| `PendingQueueDFuture` | PASS, exhausted | 718 / 258 | 13 | 0.88 |
| `PendingAnchorWaitDFuture` | PASS, exhausted | 175040 / 62912 | 16 | 9.27 |
| `PendingAnchorWaitDFutureEff` | FAIL `DragEff` | initial state | initial | 0.79 |
| `PendingQueueDFutureWitness` | REACHED `NoTwoAccepted` | 708 / 255 | 12 | 1.06 |
| `PendingAnchorWaitDFutureRetry` | FAIL `RetryBound` | 731 / 438 | 5 | 1.12 |
| `PendingAnchorWaitFuture` | FAIL `DragAccepted` | 12553 / 5066 | 6 | 1.53 |

The first `PendingAnchorWaitOneSegment` attempt also timed out at 60.42 seconds; the row
above is its completed 180-second-budget rerun. Depth is the reported search depth; a
counterexample path can be shorter.

| Property | Fresh-data anchor-wait | Refined D control |
| --- | --- | --- |
| `Converged`, `BeginAfterWins` | PASS in both smaller clock checks | PASS at the same bounds and the combined bound |
| `SameRunOrder`, `DeleteWinsTie` | PASS in the two-segment, single-tick check; one-segment antecedents are vacuous | PASS in the two-segment checks |
| `SeedLoses`, `CausalNoFlip`, `ConcurrentNoFlip`, `ReaderAgrees` | PASS in both smaller clock checks | PASS at the same bounds and the combined bound |
| `DragAccepted`, `DragEff`, `AcceptedImmutable` | PASS in both smaller clock checks; inherited-data exceptions below | PASS at the same bounds; inherited `DragEff` exception below |
| `BeginAfterPendingWins` | PASS in the queue check | PASS in the paired queue check |
| `AnchorBound`, `AnchorNeverBackwards` | PASS in both smaller clock checks and the queue check | Not applicable: no device anchor |

Every requested property is enabled in a completed applicable check. The combined
clock check for anchor-wait remains **incomplete**, not a larger-bound PASS.

Reported jobs used tools 1.7.4 / TLC 2.19, OpenJDK 17.0.21.1, jar SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`, two workers,
`-Xmx1g`, `-fp 0`, `-seed 1`, `nice -n 19 ionice -c3`, and one reported job at a time. Main
good, elapsed-time good, and D-control jobs use the existing 180-second budget; the other jobs use 60 seconds,
except the inherited two-device D control, which also uses 180 seconds. Scratch and Java
temporary files were under `~/.tmp/clock-anchor-tlc/` and were deleted after retaining
receipts. A timeout is not a PASS. `anchorWaitStamps` in
[`PendingClock.results.json`](PendingClock.results.json) pins each model/config/trace and
records completed totals or the last partial progress snapshot.

The two-device checks have two keys, one run per device, skew 2/0, no extra wall-clock jump,
no protocol switch and no append spacing. The main job combines ticks `1..2` with two
segments per run. The smaller checks separate ticks `1..2` with one segment from one tick
with two segments. `SameRunOrder` and `DeleteWinsTie` need the two-segment check to exercise
their antecedents. These separate completed checks do not establish their composition at
the larger bound. D uses the same bounds in every paired control. The queue checks have
one device, two ended local runs in either ID order and ticks `1..3`.

The four required mutants are finished intended failures: overwriting a newer anchor with a
delayed older response breaks `AnchorNeverBackwards`; using wall time breaks
`DragAccepted`; ignoring pending rows breaks `BeginAfterPendingWins`; restoring `+1`
(`Design = "anchor"`) breaks `DragAccepted`. `NoBeginWait` fails when run 2 has ended at
the current estimate and run 1 is disabled by its losing ID. `NoReverseAccepted` also fails:
both runs can finish and be accepted in reverse ID order. These are reachability witnesses,
not fairness or eventual-publication proofs. Their complete traces are retained under
`traces/PendingQueueAnchorWait*.txt`.

Reproduce with a trusted jar and fresh disk-backed scratch, using the same invocation as the
preceding section. Run `PendingAnchorWait*.cfg` with `PendingClock`, and
`PendingQueueAnchorWait*.cfg`, `PendingQueueDFuture*.cfg`, and `PendingQueueGood.cfg` with
`PendingQueue`. Run the inherited anchor checks last, after their D controls, to preserve
the stop rule. The receipt lists the exact order and command arguments. Only
`PendingAnchorWaitFuture` is the inherited anchor check; run it last. The expected inherited
`DragEff` and `RetryBound` failures are separate D limit checks, not failures of the
fresh-data control. Expected exits are
0 for completed safety checks, 12 for invariant counterexamples/witnesses, 13 for the
backwards action-property mutant, and 124 for an unfinished timeout. Parse/runtime errors
are invalid attempts, never passes or mutant kills.

### Inherited future maximum: the designs differ

The inherited-data fixture starts at registry time 1 with an already accepted maximum at
stamp 4, ahead of the fresh anchor estimate 1. `PendingClock` represents it as a seed from
before enforcement (`acc = FALSE`); the new-run properties still apply to every newly
accepted segment. `PendingQueue` includes the same external maximum in its held set. This
also stands for a stamp from another device whose anchor is ahead of the authority used
here; a fleet of independent registry clocks is not otherwise modelled.

1. Anchor-wait begins a higher-ID run at 4 by copying the held maximum. It stores and sends
   4 without synthesis or rewriting. The unchanged gateway accepts it at time 1.
   `DragAccepted` fails for **this device's newly created change**, not just the inherited
   row. `AnchorBound` remains true. Merely weakening the bound on inherited rows cannot fix
   this counterexample. The weaker statement is only that no begin stamp exceeds
   `max(estimate, held.o)`; that permits propagation of a future maximum.
2. D can propose 4 from the same accepted maximum, but the gateway refuses it while
   `4 > serverTime`. Re-measuring does not lower the accepted maximum. The pending proposal
   stays at least 4 and acceptance must wait for registry time to catch up. D does not
   accept a new future stamp. Its usual one-tick retry bound does **not** cover inherited
   future maxima.
3. Both designs retain the inherited future row and use raw order, so `DragEff` fails
   immediately for that row. With authenticated declarations bound to payloads and validated
   by readers, D prevents further future acceptance; it does not repair old
   accepted data or make it stop dominating later lower-stamped edits. Accepted immutability
   is preserved. An ID that loses the inherited run-ID tie must wait beyond that held stamp
   (or D must propose above it); no constant one-tick catch-up bound follows.

The five-state counterexample is retained in
[`traces/PendingAnchorWaitFuture.txt`](traces/PendingAnchorWaitFuture.txt). The D
old-data and retry-bound failures are in
[`traces/PendingAnchorWaitDFutureEff.txt`](traces/PendingAnchorWaitDFutureEff.txt) and
[`traces/PendingAnchorWaitDFutureRetry.txt`](traces/PendingAnchorWaitDFutureRetry.txt).
`PendingQueueDFutureWitness` reaches both accepted runs at registry time 4, so the
D acceptance bound is not obtained by forbidding all publication in the fixture.

The first inherited anchor-wait failure ends design work under the stop rule. No stronger
rule that blocks **all** above-estimate copies, migration of accepted data, or new gateway
policy was designed or checked after it.

### Guarantees, limits and code surface

For held maxima at or below the estimate and a maximum that does not advance during the
wait, a losing same-tick begin needs at most **one tick of monotonic advance**. Sleep adds
no advance; network availability, scheduling fairness and eventual wakeup are outside this
TLC safety check. An above-estimate maximum, restart with a delayed response, or repeated
newly applied maxima invalidates that one-tick bound. Slow monotonic time can lag registry
time without a wall-time bound. A later collection may rank below an edit it has not
applied; no upstream-freshness guarantee is proved.

An unchanged gateway accepts future stamps from dishonest or buggy clients. Trusted response
time, client compliance, and all stamp producers using the clock owner are assumptions.
The inherited counterexample shows why an honest new client alone is also insufficient
once accepted future stamps exist. As with the earlier models, SQL, crypto, lost replies,
CAS ambiguity, full crashes, compaction, clone identities, SEEN/omission details and
composition with the other protocol models are not proved.

Using the earlier audit's counting unit, anchor-wait has **8 Core stamp sites**:
`run-intake.ts:477`; `admit.ts:345,390`; and `system-streams.ts:213,261,331,350,367`.
Add **the begin wait and transactional recheck**, Lite's stamp forwarding (`sync.ts:707`),
one response hook (`registry.ts:217`), a dedicated clock port/state owner, and clock
injection at Server `bootstrap.ts:971` and Lite `sync.ts:631`. The wait is additional
control flow at the existing begin boundary, not a ninth stamp-taking site. All outbox
creation/replacement/floor producers in the eight-site subset need the same rule; leaving
one on wall time or `+1` would evade the checked design.

Refined D's comparison inventory is **46 Core / 1 Lite**, plus accepted-provenance storage,
pending projection rebuild, queue sealing, authenticated stamp declarations, reader
validation and gateway refusal. These are audited sites and responsibilities, not counts
of files or mandatory edits. Anchor-wait is smaller but does not meet D's new-acceptance
bound in the inherited-data case.

The wait itself changes **nothing on the gateway or wire** relative to anchor: no run
stamp declaration, refusal response or ordering field. The broader anchor design still
requires a trusted, sufficiently precise registry-time sample on responses. The current
adapter does not read one, and its availability was not verified by this design task; if
none exists, a response field/header would be needed. Thus an entirely unchanged gateway
and wire remains conditional on that prerequisite, not established here.

## Anchored HLC with registry bound (2026-11-30)

An older device can leave a future timestamp in saved data. New collections must rank above
data they already hold, so even a device with a correct clock can copy that future time. This
design keeps those collections local until the registry can accept their unchanged timestamps.
It does not repair the old saved data.

This section supersedes the preceding recommendation to build refined D for this clock problem.
It checks `Design = "anchorBound"`: anchor-wait's pending-inclusive begin and next-tick guard,
plus an authenticated run-stamp declaration and an all-or-nothing registry bound. No production
code, gateway implementation or PR is part of this change. The starting source is `a1871dcc6`;
the receipt pins the exact checked model and configuration bytes.

### Rule and assumptions

Each new publication declares every run stamp it carries, including cutoffs and historical
copies. As in D, canonical metadata binds the declarations to the data hash, owner, scope,
connection lifetime, key-check and expected position. A gateway can read the declaration; it
cannot read the encrypted operation stamps. Any stamp declared by a new publication above
`registryNow + tolerance` refuses the whole append/batch, with no log or declaration write.
Accepted history and its already bound declarations are never re-stamped or subjected to a
fresh clock check on exact replay. An existing run binding is not a clock exemption for new
operations in that run: a legacy partially accepted future-stamped run must hold its new
operations too. A new snapshot or compaction publication that declares a still-future stamp
also holds; this candidate grants no blanket historical-copy exemption. Existing accepted
objects remain readable and unchanged. Any more permissive copy rule would need a separate
proof tying it to already accepted operations and is outside this candidate. The initialized
fixtures do not include an open, partly accepted legacy run; that rollout case remains an
implementation obligation. This sharpens the older D wire section's "new declaration" rule for
pre-enforcement history.

The strict candidate uses **tolerance 0**. A definitive refusal holds the run and its pending
rows at the same stamp; it neither remeasures and rewrites the run as D does nor rebuilds its
projection. Retry is eligible when registry time reaches the held stamp. The immutable payload
and declaration stay the same; ordinary CAS/lifetime changes can still require the existing
candidate rebase. A hold must yield the publication loop rather than busy-retry or keep a
database transaction open. Other queued runs retain anchor-wait's begin order guarantees
without D's mandatory first-send sealing order.

`PendingClock.RefuseBound` models the hold and refreshes the trusted anchor from the refusal
response. Its `rt` records first refusal and survives acceptance only as proof history.
`PendingQueue` additionally admits two ended local runs; `held` and `heldAt` are proof history,
not a proposal for an accepted-provenance database. Registry acceptance reads the public
declaration only. In the clock model the hash is an opaque commitment to the stored body tuple,
exactly as in D. In the queue model `o[sent]` is the frozen declaration and `bodyO[sent]` the
committed payload stamp; their equality is a producer assumption.

Expect it to work because: an honest anchor-wait producer on fresh data chooses no stamp above
its exact-or-slow anchored estimate, which stays at or below registry time. The registry bound
therefore never refuses fresh data. An inherited future maximum can still raise a new run, but
holding preserves its begin-after-wins rank until the authority catches up. The two uncertain
points are progress after that hold and the equality between declared and encrypted stamps; the
reachability and declaration checks below address them separately.

The trusted authority is one nondecreasing registry clock. A delayed response samples `1..t`;
refresh takes the maximum with a still-valid estimate. Restart loses only the monotonic epoch
and prevents new stamps until contact. Each registry tick permits zero or one monotonic tick
per device. These assumptions are inherited from anchor-wait, including its atomic held-maximum
read/guard/insert and wait outside the database transaction. `NoRefusalOnFreshData` needs this
exact-or-slow elapsed-time assumption; an ordinary monotonic clock can drift fast, and this
task does not establish a real clock-rate bound.

### TLC results

| Configuration | Result | Generated / distinct | Depth | Seconds |
| --- | --- | ---: | ---: | ---: |
| `PendingQueueAnchorBound` | PASS, exhausted | 37,542 / 6,078 | 14 | 2.98 |
| `PendingQueueAnchorBoundToleranceOne` | PASS, exhausted | 37,542 / 6,078 | 15 | 3.17 |
| `PendingQueueGood` | PASS, exhausted | 1,484 / 540 | 12 | 1.86 |
| `PendingAnchorBoundSameTick` | PASS, exhausted | 484,869 / 82,892 | 22 | 59.64 |
| `PendingAnchorBoundOneSegment` | PASS, exhausted | 2,328,221 / 297,604 | 20 | 128.73 |
| `PendingAnchorBoundGood` | TIMEOUT | — | — | 180.79 |
| `PendingAnchorBoundSameTickToleranceOne` | TIMEOUT | — | — | 60.73 |
| `PendingAnchorBoundOneSegmentToleranceOne` | PASS, exhausted | 2,328,221 / 297,604 | 20 | 173.91 |
| `PendingAnchorBoundGoodToleranceOne` | TIMEOUT | — | — | 180.45 |
| `PendingAnchorWaitDControl` | PASS, exhausted | 906,998 / 264,060 | 22 | 79.47 |
| `PendingAnchorWaitDOneSegment` | PASS, exhausted | 34,340 / 10,872 | 14 | 2.72 |
| `PendingAnchorWaitDSameTick` | PASS, exhausted | 89,530 / 25,386 | 19 | 9.22 |
| `PendingAnchorWaitDFuture` | PASS, exhausted | 241,600 / 62,912 | 16 | 8.8 |
| `PendingQueueDFuture` | PASS, exhausted | 750 / 258 | 13 | 0.78 |
| `PendingQueueAnchorBoundProgress` | REACHED `NoReverseAccepted` | 18,600 / 3,642 | 10 | 0.97 |
| `PendingQueueAnchorBoundFutureReverse` | REACHED `NoReverseAccepted` | 76,330 / 12,061 | 13 | 1.58 |
| `PendingAnchorBoundFuture` | TIMEOUT | — | — | 180.44 |
| `PendingQueueAnchorBoundFuture` | PASS, exhausted | 58,696 / 8,562 | 19 | 1.78 |
| `PendingAnchorBoundFutureWitness` | REACHED `NoHeldAccepted` | 741,738 / 176,796 | 9 | 3.59 |
| `PendingQueueAnchorBoundFutureWitness` | REACHED `NoHeldPairAccepted` | 49,192 / 7,663 | 16 | 1.17 |
| `PendingAnchorBoundFutureEff` | FAIL `DragEff` | — | initial | 0.79 |
| `PendingAnchorBoundFutureRetry` | FAIL `RetryBound` | 14,792 / 5,941 | 6 | 1.34 |
| `PendingAnchorBoundLowerRefusal` | FAIL `BeginAfterWins` | 386,657 / 101,241 | 8 | 4.27 |
| `PendingAnchorBoundNoRefusal` | FAIL `DragAccepted` | 14,526 / 5,863 | 6 | 1.17 |
| `PendingAnchorBoundFutureToleranceOne` | TIMEOUT | — | — | 180.42 |
| `PendingAnchorBoundStrictToleranceOne` | FAIL `DragAccepted` | 39,678 / 13,972 | 7 | 1.41 |
| `PendingAnchorBoundFutureToleranceWide` | TIMEOUT | — | — | 180.74 |
| `PendingAnchorBoundStrictToleranceWide` | FAIL `DragAccepted` | 15,695 / 6,330 | 6 | 2.75 |
| `AnchorDeclarationGood` | PASS, exhausted | 3 / 3 | 3 | 2.08 |
| `AnchorDeclarationReader` | PASS, exhausted | 2 / 2 | 2 | 1.72 |
| `AnchorDeclarationNoReader` | FAIL `AppliedBound` | 3 / 3 | 3 | 1.7 |
| `AnchorDeclarationCiphertext` | FAIL `NoMismatchAccepted` | 2 / 2 | 2 | 1.56 |
| `PendingAnchorWaitFuture` | FAIL `DragAccepted` | 15,737 / 6,333 | 6 | 1.78 |
| `PendingQueueOverlapWait` | PASS, exhausted | 50,210 / 7,384 | 14 | 1.38 |
| `PendingQueueOverlapBound` | PASS, exhausted | 45,658 / 7,384 | 14 | 1.41 |
| `PendingQueueOverlapWaitFuture` | PASS, exhausted | 39,588 / 5,640 | 15 | 1.21 |
| `PendingQueueOverlapBoundFuture` | PASS, exhausted | 65,884 / 9,566 | 19 | 1.57 |
| `PendingQueueOverlapSkipOpen` | FAIL `BeginAfterPendingWins` | 28,771 / 5,996 | 10 | 1.31 |
| `PendingQueueOverlapWitness` | REACHED `NoTwoOpen` | 77 / 45 | 3 | 0.84 |
| `PendingAnchorBoundGoodView` | TIMEOUT | — | — | 180.6 |
| `PendingAnchorBoundGoodToleranceOneView` | TIMEOUT | — | — | 180.53 |
| `PendingAnchorBoundSameTickToleranceOneView` | PASS, exhausted | 484,869 / 82,892 | 22 | 43.23 |
| `PendingAnchorBoundFutureView` | TIMEOUT | — | — | 180.46 |
| `PendingAnchorBoundFutureToleranceOneView` | TIMEOUT | — | — | 180.51 |
| `PendingAnchorBoundFutureToleranceWideView` | TIMEOUT | — | — | 180.42 |
| `PendingAnchorBoundLowerRefusalView` | FAIL `BeginAfterWins` | 100,434 / 19,566 | 8 | 1.93 |
| `PendingAnchorBoundNoRefusalView` | FAIL `DragAccepted` | 7,336 / 2,240 | 6 | 1.01 |
| `PendingAnchorBoundDFutureMatrix` | PASS, exhausted | 241,600 / 62,912 | 16 | 9.27 |
| `PendingAnchorWaitDFutureEff` | FAIL `DragEff` | — | initial | 0.69 |
| `PendingAnchorWaitDFutureRetry` | FAIL `RetryBound` | 866 / 510 | 5 | 0.82 |
| `PendingAnchorBoundFutureSafetyView` | PASS, exhausted | 741,585 / 63,114 | 20 | 30.96 |
| `PendingAnchorBoundFutureToleranceOneSafetyView` | PASS, relaxed bound | 1,170,857 / 100,306 | 20 | 56.45 |
| `PendingAnchorBoundFutureToleranceWideSafetyView` | PASS, relaxed bound | 1,720,321 / 149,770 | 18 | 86.5 |
| `PendingAnchorBoundLowerRefusalSafetyView` | FAIL `BeginAfterWins` | 39,948 / 6,284 | 8 | 2.14 |
| `PendingAnchorBoundNoRefusalSafetyView` | FAIL `DragAccepted` | 5,357 / 1,243 | 6 | 1.17 |
| `PendingQueueAnchorBoundFutureToleranceOne` | PASS, relaxed bound | 50,608 / 7,352 | 19 | 1.41 |
| `PendingQueueAnchorBoundFutureToleranceWide` | PASS, relaxed bound | 32,606 / 4,892 | 15 | 1.13 |

The fresh property PASS cells use the completed smaller clock checks (including the same-tick
tolerance-1 view) and queue/overlap checks. They do not establish the combined
two-tick/two-segment composition, which times out even with the epoch view. Inherited clock
PASS cells use `PendingAnchorBoundFutureSafetyView` at the original two-device, two-key,
one-segment, ticks `1..4` bounds; D's full inherited matrix uses those same bounds.
Positive-tolerance inherited safety-view checks exhaust their relaxed property lists.

Every receipt is a new run on the model hashes in
[`PendingAnchorBound.results.json`](PendingAnchorBound.results.json), including the D controls.
Logs are retained under `traces/*-bound-check.txt`. Initial overlapping attempts were discarded
after finding another lane's pre-existing TLC job; reported jobs began only after that process
exited. Jobs used tools 1.7.4 / TLC 2.19, the verified jar SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`, two workers, `-Xmx1g`,
`-XX:+UseParallelGC`, `-fp 0`, `-seed 1`, `nice -n 19 ionice -c3`, and one job at a time. Log
and command paths use `<scratch>` in place of the local absolute path. To reproduce, copy the
checked `.tla`/`.cfg` files and trusted jar into fresh disk-backed scratch, substitute its path
for `<scratch>` in each receipt command, and run those commands sequentially with their
recorded timeout. Java temporary files and search state were under `~/.tmp/clock-ideal-tlc/`,
deleted after recording receipts. A timeout is not a PASS.

The fresh clock bounds match anchor-wait: two devices and keys, one run per device, skew 2/0,
no wall-clock jump, no protocol switch and no append spacing. The combined check uses ticks
`1..2` with two segments. The smaller checks separate ticks `1..2` / one segment from one tick
/ two segments. Queue checks have one device, two ended runs in either ID order and ticks
`1..3`. Inherited checks start at registry time 1 with accepted stamp 4 and allow ticks `1..4`;
the extra reverse-ID queue witness extends to tick 5 to cross the losing run-ID tie. This extra
witness is not a larger exhaustive safety result.

The epoch-only view configurations use `PendingClockView`, the same `Spec`, bounds and complete
property lists, with an exact state quotient. It retains all non-clock variables, validity and
each valid estimate. The omitted epoch origins affect no other action: Tick adds 0/1 to a valid
estimate; refresh/receipt takes `max(estimate,response)` or replaces an invalid epoch; restart
invalidates it. `monotonic[d] <= t-1` follows from Init/Tick/Restart, so the finite monotonic
cap cannot distinguish reachable epochs at equal views. Every checked clock property observes
those same estimates and validity. Distinct counts for these rows are equivalence classes, not
raw clock representations. The original timeouts remain unfinished; a separate completed view
run does not relabel them as passes.

`PendingClockSafetyView` further removes `run.bt` (unused by enabled actions or requested
properties) and retains only zero/nonzero for first-refusal time. Under anchorBound no enabled
action reads that time numerically: begin sets zero, refusal sets positive time, and
publish/close preserve it. All requested safety predicates observe the same bit. This view
therefore keeps the original scenario and requested safety matrix. It deliberately omits the
extra `HoldDistance` predicate, which observes numeric first-refusal time; the queue checks
retain that time and exhaust the full hold-distance state graph. `RetryBound` was checked
separately without this view; raw-begin-age limits are not part of this matrix. The lower-stamp
and no-refusal mutants still fail under this quotient.

| Property | Fresh anchorBound, tolerance 0 and 1 | Inherited anchorBound, tolerance 0 | D fresh / inherited |
| --- | --- | --- | --- |
| `Converged` | PASS | PASS | PASS / PASS |
| `BeginAfterWins` | PASS | PASS | PASS / PASS |
| `SameRunOrder` | PASS | Vacuous: one segment per run | PASS / vacuous |
| `DeleteWinsTie` | PASS | Vacuous: one segment per run | PASS / vacuous |
| `SeedLoses` | PASS | PASS | PASS / PASS |
| `CausalNoFlip` | PASS | PASS | PASS / PASS |
| `ConcurrentNoFlip` | PASS | PASS | PASS / PASS |
| `ReaderAgrees` | PASS | PASS | PASS / PASS |
| `DragAccepted` | PASS | PASS | PASS / PASS |
| `DragEff` | PASS | FAIL: initial inherited row | PASS / FAIL: inherited row |
| `AcceptedImmutable` | PASS | PASS | PASS / PASS |
| `BeginAfterPendingWins` | PASS: queue and overlap | PASS: queue and overlap | PASS / PASS |
| `AnchorBound` | PASS | PASS | Not applicable: D has no anchor |
| `AnchorNeverBackwards` | PASS | PASS | Not applicable: D has no anchor |
| `NoRefusalOnFreshData` | PASS | Not applicable: not fresh data | Not a D guarantee |

`DragAccepted` always means **new acceptances**: each protocol-on accepted operation has `o <=
F`, its registry acceptance time. The pre-enforcement future seed is excluded with `acc =
FALSE`, as in the previous section. It is still present in every read and clamp. A fresh-only
no-refusal property is conditional on `InheritedO = 0`; it makes no claim in the inherited
fixtures. The queue now checks its acceptance bound against the recorded acceptance time,
rather than merely the later current time.

### Holds, progress and intentional failures

`PendingAnchorBoundFutureWitness` reaches a real refusal at time 3 followed by unchanged stamp
4 accepted at time 4. `PendingQueueAnchorBoundFutureWitness` reaches two ended runs, both
stamped 4, both refused at time 3, then both accepted at time 4. The stamp, body and
declaration do not decrease. `PendingQueueAnchorBoundProgress` reaches both reverse-ID runs
accepted on fresh data; the inherited reverse-ID witness reaches both by time 5.

A fixed run with stamp `s`, first refused at time `a`, is clock-eligible after exactly
`max(s-a, 0)` registry ticks. In the fixture, stamp 4 refused at time 1 becomes eligible at
time 4, three ticks later. `HoldDistance` checks that the needed distance is no more than
`max(inheritedStamp-a, 0)`; `HoldReady` checks the registry cannot clock-refuse the held stamp
after reaching it. The queue witness has both later-clamped runs held and then accepted, so
this is not obtained by disabling all publication. The reverse-ID witness needs estimate
greater than 4 before the losing ID can begin: reaching the inherited stamp alone is
insufficient for that begin. A fresh authoritative response can advance a slow estimate;
registry time advancing during sleep alone does not advance monotonic time.

These are reachability and enabledness checks, **not unconditional eventual acceptance**.
Acceptance still needs registry progress, wakeup/contact, retries to be scheduled and a
successful CAS after catching up with the log. An unfair scheduler, permanent network loss or
continuous CAS contention can delay acceptance forever. A run stamp does not increase during
its hold; a new external future maximum can delay a later begin. There is no fixed one-tick
retry promise with inherited future data. Already accepted future rows keep dominating lower
stamps until real time catches up: both anchorBound and D retain that `DragEff` failure and
accepted immutability.

The required mutants are completed intended failures:

| Mutant | Observed trace in code terms |
| --- | --- |
| Lower on refusal | Hold inherited 4 at time 1, rewrite the unaccepted delete and run to 1, send again, accept at 1. The delete ranks below the held row it began after: `BeginAfterWins` fails. |
| No refusal | Begin from inherited 4, send and accept 4 at time 1: `DragAccepted` fails. The unchanged anchor-wait reference fails the same way. |
| Tolerance 1 | First attempt declares 4 at registry time 3, which accepts it: strict `DragAccepted` fails. |
| Tolerance 3, above skew 2 | First attempt declares 4 at time 1, which accepts it: strict `DragAccepted` fails. |

The two lower/no-refusal mutants also fail with both clock quotients. D's full inherited matrix
completes with 62,912 states, while its separate `DragEff` and `RetryBound` checks fail exactly
as anchorBound's do. There is no unmutated strict-candidate counterexample that D passes on the
same input.

Positive tolerance changes the promise for **any** client that inherits future data, even if
tolerance is smaller than the wall-clock skew. The correct statement is `newAcceptedStamp <=
acceptanceTime + tolerance`. Tolerance 1 permits stamp 4 at time 3; tolerance 3 (larger than
skew 2) permits it at time 1. Both intentionally violate strict `DragAccepted` and pass
`DragAcceptedWithinTolerance`. An already-refused client in this design still waits until time
reaches its stamp; it can instead be accepted early on its first attempt within tolerance.
Fresh honest data needs no tolerance for availability in this model. Positive tolerance is a
checked relaxation, not the recommended strict design.

### Overlapping local runs

Production can have two collectors open on one device, while the main clock model admits one.
`PendingQueueOverlap` removes only the queue model's ended-before-begin guard. The held maximum
already includes **all begun runs**, even an open run whose rows are not yet materialized. The
rest of the anchor-wait/anchorBound transitions stay unchanged. A witness reaches two
simultaneously open runs; it is not a vacuous extension.

Both designs pass `BeginAfterPendingWins` on fresh data (7,384 distinct states each) and
inherited-future input (5,640 for anchor-wait, 9,566 for anchorBound). The anchorBound jobs
also pass their acceptance, anchor and hold checks. The inherited anchor-wait overlap check
intentionally checks pending order without its already-known `DragAccepted` failure.

`PendingQueueOverlapSkipOpen` replaces the held maximum with accepted plus ended runs only and
fails `BeginAfterPendingWins`. Run 2 begins at stamp 1 and stays open. Lower-ID run 1 begins in
the same tick at 1 because it cannot see run 2. They end and both are accepted; run 1 ranks
below its predecessor. Including open runs forces that losing-ID begin to wait for estimate
greater than 1. This was a separate small check; no finished job was restarted. The build must
include begun-but-not-ended stamps in its transactional held read, regardless of whether staged
rows have reached the materialized records table. It is part of the anchor-wait begin contract,
not an extra registry-bound rewrite or seal.

### Reader validation is required for buggy producers too

A valid authenticated hash can bind a declaration of 1 to an encrypted body stamped 4. The
signature proves that those exact bytes belong together; it does not prove their stamps agree.
A stale payload, one stamp producer missed during migration or a wrong run association can
produce this on an owner's honest-but-buggy device. No dishonest device is required. The
gateway accepts the declared 1 because it cannot decrypt the body.

`AnchorDeclaration` isolates this relation with a correctly bound commitment.
`AnchorDeclarationNoReader` lets that body apply and fails `AppliedBound`;
`AnchorDeclarationReader` blocks it before any row or cursor applies and exhausts its state
graph. `AnchorDeclarationCiphertext` still fails `NoMismatchAccepted`, even with reader
validation: an encrypted mismatch can be stored remotely. Thus the unconditional gateway
guarantee concerns **declarations**. The main model's raw `DragAccepted` requires a correct
producer. Reader validation enforces declaration equality at apply even when that producer
assumption fails. Reader checks cannot retrospectively make a bad ciphertext never have been
accepted, nor repair the buggy author's existing speculative local rows.

Require a shared producer check before encryption/signing **and** reader equality checks before
applying any operation, omission cutoff, floor, watermark or cursor. Pin run id to stamp within
the connection lifetime and validate snapshot/compaction entries against their accepted
declarations. A reader must validate equality to the declaration accepted with that data, not
compare an old body to the reader's current clock. Pre-enforcement history needs an explicit
compatibility policy; do not silently invent a safe declaration for it. If the threat model
assumed perfectly correct producers, equality would follow by construction, as in
`PendingClock`; that assumption is too weak a fault boundary for a feature intended to catch
missed or future buggy stamp paths.

### Code surface versus refined D

This design retains anchor-wait's audited **8 Core stamp sites**, Lite forwarding and the clock
response/injection work. It adds the following responsibilities; these are sites and contracts,
not an edit-count estimate:

| Addition over anchor-wait | Code owner / sites at the starting source |
| --- | --- |
| Versioned authenticated declarations for every run in a candidate, including all cutoffs | `packages/core/src/localdb/log-publish.ts:1262,1336,1767,2034,2080`; the current aggregate `observedAt` is insufficient. Metadata hashing at `packages/core/src/localdb/publish.ts:82`; protocol encoding in `packages/stream-sync/src`, and `packages/core/src/stream-sync/ports.ts:26,145,503` for request/result and signer types. |
| Single/batch serialization and typed all-or-nothing clock refusal with trusted time | `packages/core/src/stream-sync/registry.ts:398,507`; memory gateway contract at `packages/core/src/stream-sync/memory-registry.ts:143`; external gateway single/batch write handlers, durable declaration binding and capability gating. The gateway is outside this repository. |
| Hold/retry without rewriting run or rows, while retaining existing ambiguous-outcome reconciliation | `packages/core/src/localdb/log-publish.ts:343,505,591,774,2034,2438`; candidate lifecycle and scheduling must preserve the held stamp through restart/rebase. Existing CAS/lifetime checks still run at retry. |
| Producer consistency and reader validation before materialized state/cursors | Candidate construction in `log-publish.ts`; `packages/stream-sync/src/log.ts:1419,1578` validation entry points, called from `packages/core/src/localdb/log-apply.ts:634,672`; include bootstrap/keyed loads and snapshot/compaction paths through the same boundary. |

The 8-site anchor-wait subset is `localdb/run-intake.ts:477`, `admit.ts:345,390` and
`system-streams.ts:213,261,331,350,367`; Lite forwards at `sync.ts:707`. Supporting work is
`core/src/stream-sync/registry.ts:217`, a separate clock port/state owner and injection at
Server `bootstrap.ts:971` / Lite `sync.ts:631`. Those supporting paths already belong to
anchor-wait and are not additions caused by the bound. Trusted response-time availability and
precision remain implementation prerequisites, not findings established by TLC.

Refined D's audit spans **46 Core / 1 Lite** plus gateway work. Both designs need the wire
declarations, gateway refusal and reader validation. D also corrects arbitrary pending
wall-clock proposals, retains accepted provenance separately, rebuilds pending projection and
seals the queued first sends in stable begin order. anchorBound does none of those because its
pending stamps never change. Its cost for a bad inherited or buggy stamp is waiting for that
stamp, potentially years, rather than rewriting pending-only bad time. D can correct a
pending-only future proposal immediately; neither design can lower an already accepted future
maximum while preserving begin-after-wins and accepted immutability.

The bounded checks do not cover real SQL transactions, cryptography, lost replies, full crash
persistence, mixed-client rollout, multiple authority clocks, compaction, SEEN and omission
semantics, clones or a refinement to production code. Overlap is checked only in the queue
extension, not composed with the two-device key/segment clock model. No upstream-freshness
claim follows from ordering observations. Confidence in the checked safety distinction is
bounded by the completed configurations; timeout rows remain open at their larger composition.

**Recommendation: add the registry bound to anchor-wait with tolerance 0, immutable hold/retry,
producer consistency checks and reader declaration validation; keep refined D's rewrite and
accepted-provenance machinery out of this design.**
