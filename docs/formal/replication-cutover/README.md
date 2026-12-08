# Legacy log → record replication cutover

Switch one existing connection without losing records, replaying edits, or forcing a reader to start over when it already has the signed legacy basis. A device can crash after the Gateway retires the old log and still install the same successor. The old client can keep trying the old path, but cannot mutate the successor.

## Boundary and sources

Read pin: `vana-com/personal-server-ts@d00d7ae8075bc9cf97213198bf982d112de28b14`. The model has seeder A, peer B, an old client, a single grant reader, Gateway, and chain. Head 0 starts finalized; one old append can race before acceptance and require finalization. A genesis at successor position 0 uses base 0 and is compare-and-set to the finalized legacy head. It may take A's pending edit at position 1; otherwise A publishes the edit normally. B may own a distinct pending edit. Gateway atomically remembers the accepted successor, retires old appends/deletes, and serves the same signed binding on lookup. These are assumptions about the other repository, not Gateway verification.

| Boundary                                                          | Pinned source or assumption                                                                                                                                                                                                                                                                         |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Finalized basis, retained attempt, exact authorized slot recovery | `log-cutover.ts:161–169,187–225,246–261,272–274,350–361`; finalize/compare-and-set behavior is the Gateway contract                                                                                                                                                                                 |
| Verified peer binding, crash before binding, rebase before fence  | `log-cutover-host.ts:90–95` verified-successor read wiring; `log-cutover.ts:79–126,295–316` local serialized, transactional install; `log-cutover-pending.ts:28–75,81–105` remaps owned owed changes and pending run metadata                                                                       |
| Link target and no obsolete response                              | `log-cutover-state.ts:30–41`; `connection-link.ts:28–47,49–90,152–178` successor translation plus late validation; the model's read covers the identity part of key/blob/delete, not each caller                                                                                                    |
| Exact cursor proof                                                | `log-cutover-cursors.ts:16–49` connection-local proof and legacy horizon; `:53–105` finalized-genesis binding, no post-basis local changes, and both directions of row equality. `connection-link.ts:135–150` rejects mismatched public list-view revisions, separate from the changes-feed cursor. |
| Other-connection write                                            | Adversarially interleaved no-op for the modeled connection; `log-cutover-cursors.ts:17–21,29–32,89–103` connection-specific predicates. No claim about an uninspected cursor consumer or globally compacted retention.                                                                              |

Crashes before/after an atomic durable action are represented by interruption between actions; the only volatile evidence modeled is the verified lookup result, explicitly lost by `Crash`. A lost acceptance reply is the state with Gateway accepted and no local binding. Duplicate **identities** are abstracted as finite sets, and per-edit application counts are only 0/1. The model guards the actions that update them; it cannot prove SQL deduplication, complete row-fold construction, the full stream/hash/tombstone schema, byte attestation, or that a concrete retry is fair. Obsolete-identity routing is prohibited by the model's action definition; it does not independently validate the actual caller routing. It uses a one-shot cursor consumer and does not model arbitrarily many pages, retention compaction, or polling schedules. `NoFoldLoss` intentionally assumes that a finalized genesis is the exact signed fold; that executor/refinement obligation is independent of this oracle. Eventual reads do not imply immediate read availability.

## Checker

The grant advertised no check selector. No TLC or everystate run, syntax validation by either, or liveness verification was available. In the granted tool's in-memory JS V8 isolate I independently enumerated the protocol transitions by breadth-first search with visited-state deduplication. No network, shell, or execution of repository code. Generated counts include the initial state and every enabled transition before deduplication; depth is measured in transitions. Search ran to exhaustion after continuing past the first failure:

| JS mode     | Generated | Distinct | Maximum shortest depth | First safety violation           |
| ----------- | --------: | -------: | ---------------------: | -------------------------------- |
| reference   |    28,085 |    8,560 |                     19 | none in the bounded checks below |
| cursorFence |    25,685 |    7,536 |                     19 | `CursorContinuity`, depth 8      |
| earlyRead   |    28,085 |    8,560 |                     19 | `NoVisibleGap`, depth 5          |

All other checked predicates (unique successor/basis binding, activation count/binding, retained reply, finalized fold inclusion, edit application/rebase counts, no returned obsolete identity, and old writes leaving the accepted basis unchanged) had no violating JS state. JS did not independently check the TLA type invariant or temporal properties. The reference traversal visited 40 typed-retry states, 3,776 accepted-before-A-activation states, and 1,280 states with both tracked edits applied. These are reachability counts, not production measurements.

To run TLC in an authorized environment with the tools jar:

```sh
cd docs/formal/replication-cutover
java -cp "$TLA_TOOLS_JAR" tlc2.TLC -config ReplicationCutover.cfg ReplicationCutover.tla
```

Repeat on copies of the cfg replacing only the `Model` constant by `"cursorFence"` and `"earlyRead"`, respectively. The reference cfg asks TLC to check every named invariant plus three leads-to properties. It assumes fair finalization, lookup, and publication; installation has strong fairness because crashes can repeatedly discard verification. It does not promise progress through indefinite outage, permanent refusal, or endless restart. The only typed response modeled is stale-basis retry; permanent permissions and refusal variants are outside this model. Terminal quiescence is allowed, so TLC's deadlock check is disabled and the temporal properties carry the progress obligation. No TLC state count is claimed.

## Shortest bounded counterexamples and minimal changes

### C1. A basis cursor expires when local pending work is introduced after issuance

1. The grant reader obtains a checkpoint exactly at the finalized old head.
2. Peer B collects a local edit after that cursor was issued, but it is not published.
3. A retains an attempt for the still-current finalized old head.
4. The Gateway accepts position-0 genesis and retires old writes.
5. The chain finalizes the successor genesis.
6. B verifies the signed successor.
7. B binds the successor, rebases its pending edit, and tries to pin the old cursor.
8. The reader tries to resume; its exact-basis checkpoint expires instead of translating.

The extra local change fails the basis CTE's no-eligible-unpublished-change condition (`log-cutover-cursors.ts:28–33`), so no horizon is pinned at `:35–42`; the genesis bridge requires that horizon at `:64–69`. This code establishes missing cursor-translation evidence; the expected reject is represented as expiration, but the actual caller's HTTP 410 mapping is outside the grant. Smallest fix that preserves safety: keep the signed, finalized legacy checkpoint and its stable finalized projection independently from mutable local pending rows, then compare that checkpoint to the position-0 successor projection before translating. If that evidence is not retained, specify the narrower guarantee and keep expiration; simply dropping the pending-work or row-equality checks can introduce gaps or duplicates.

### C2. A successor can be known before its finalized data is ready (conditional)

1. A retains a finalized-basis attempt.
2. The Gateway accepts genesis and retires legacy.
3. B verifies the accepted successor.
4. B installs the active successor binding locally before finalized genesis is installed.
5. An immediate lookup routed to the successor can return an empty success if its caller treats the binding alone as proof of finalized read readiness.

The split is present: `log-cutover.ts:101–126` writes an active connection and successor binding, while `log-cutover-cursors.ts:53–67` documents the later finalized-genesis transaction. `connection-link.ts:31–45,86–90,168` resolves linked keys to the successor and revalidates link/generation; it does not by itself prove the selected read mode's visibility. This is a conditional trace, not a reproduced code failure: the actual record-query internals, accepted-read fallback, blob, and owner single-delete handlers were outside this grant. Smallest safe fix if the caller lacks a guard: fence old writes immediately, but report retry/not-ready for successor-dependent reads or deletes until the installed read view demonstrates finalized-genesis readiness. Do not silently report a missing key or fall back to the retired write path. Add exact-source regressions for key, blob, and owner single delete at this boundary.

Release follow-up: run TLC and verify both mutation witnesses, then test Gateway compare-and-set and finalization/retirement, lost reply, stale-generation peer rebase/refusal, and cursor/read callers across the actual transaction boundaries. The code skips rebase when local generation differs from the acceptance or there is a delete intent (`log-cutover.ts:92–100`); the model assumes matching-generation, nondeleted legacy edits and makes no losslessness claim for excluded cases.

## TLC results (supersede the "No TLC" note above)

TLC 2.19, config `ReplicationCutover.cfg` (`Model = "reference"`), safety and
liveness (`SeedTerminates`, `PeerConverges`, `EditsConverge`): PASS, exhaustive,
8,560 distinct states, depth 20. The two counterfactual models
(`cursorFence`, `earlyRead`) are checked by replacing `Model` in a copy of the
cfg; they violate `CursorContinuity` and `NoVisibleGap` as the table above states.
