----------------------------- MODULE RefusedRun -----------------------------
\* One device, one connection's log. The device's own run is accepted at its
\* end and refused after the device applies a newer connector version. What the
\* refusal must leave behind: the log's rows, and no answer that says "saved".
\* See README.md for the source map and what is left out.
EXTENDS Naturals, Sequences

CONSTANTS
  Keys,        \* record keys
  MaxLog,      \* segments of the log
  Start,       \* "new": this build from the start. "old": an older build, then Upgrade
  \* The parts of the design, each TRUE in the real one:
  Reread,      \* a refusal owes a read of the whole log
  Keep,        \* withdrawn rows stay readable until that read is complete
  Durable,     \* the debt is written with the withdrawal, not kept in memory
  Whole,       \* what is still withdrawn goes only after the whole log was read
  Recognise,   \* Upgrade recognises a run an older build refused
  Correct      \* a refusal corrects the stored answer of end

None == [from |-> "none", at |-> 0]
Withdrawn == [from |-> "withdrawn", at |-> 0]
Row(from, at) == [from |-> from, at |-> at]

VARIABLES
  log,      \* segments: [at: stamp, keys: SUBSET Keys, newer: BOOLEAN]
  clock,    \* the last stamp given
  build,    \* "old" or "new"
  rows,     \* the device's row of each key
  position, \* segments applied
  run,      \* "none", "collecting", "accepted", "refused"
  runAt,    \* the run's stamp
  runKeys,  \* the keys it collected
  answer,   \* what end's stored answer says: "none", "saved", "update"
  owed,     \* the debt
  reread    \* segments read again so far, in this process

vars == <<log, clock, build, rows, position, run, runAt, runKeys, answer, owed, reread>>

Merge(row, k, segment) ==
  IF k \in segment.keys /\ segment.at > row.at
  THEN Row("log", segment.at) ELSE row

RECURSIVE Fold(_, _)
Fold(k, n) == IF n = 0 THEN None ELSE Merge(Fold(k, n - 1), k, log[n])

KnowsNewer == \E i \in 1..position : log[i].newer

Init ==
  /\ log = <<>> /\ clock = 0 /\ build = Start
  /\ rows = [k \in Keys |-> None] /\ position = 0
  /\ run = "none" /\ runAt = 0 /\ runKeys = {} /\ answer = "none"
  /\ owed = FALSE /\ reread = 0

\* Another device publishes. Its stamp can be of a run begun before ours.
Publish(ks, newer, at) ==
  /\ Len(log) < MaxLog /\ ks # {}
  /\ at \in 1..(clock + 1) /\ at # runAt
  /\ \A i \in DOMAIN log : log[i].at # at
  /\ (\E i \in DOMAIN log : log[i].newer) => newer
  /\ log' = Append(log, [at |-> at, keys |-> ks, newer |-> newer])
  /\ clock' = IF at > clock THEN at ELSE clock
  /\ UNCHANGED <<build, rows, position, run, runAt, runKeys, answer, owed, reread>>

Begin(ks) ==
  /\ run = "none" /\ ks # {}
  /\ clock' = clock + 1 /\ runAt' = clock + 1 /\ runKeys' = ks
  /\ run' = "collecting"
  /\ UNCHANGED <<log, build, rows, position, answer, owed, reread>>

\* end judges by what the device knows. It stores rows only if it accepts.
End ==
  /\ run = "collecting"
  /\ IF KnowsNewer
     THEN run' = "refused" /\ answer' = "update" /\ UNCHANGED rows
     ELSE /\ run' = "accepted" /\ answer' = "saved"
          /\ rows' = [k \in Keys |->
               IF k \in runKeys /\ runAt > rows[k].at
               THEN Row("run", runAt) ELSE rows[k]]
  /\ UNCHANGED <<log, clock, build, position, runAt, runKeys, owed, reread>>

\* The next segment, on top of what the device holds.
Apply ==
  /\ position < Len(log) /\ ~owed
  /\ position' = position + 1
  /\ rows' = [k \in Keys |-> Merge(rows[k], k, log[position + 1])]
  /\ UNCHANGED <<log, clock, build, run, runAt, runKeys, answer, owed, reread>>

\* The publish that follows meets the newer version. One batch.
Refuse ==
  /\ run = "accepted" /\ KnowsNewer
  /\ run' = "refused"
  /\ LET fixed == build = "new" /\ Reread IN
     /\ rows' = [k \in Keys |->
          IF rows[k].from # "run" THEN rows[k]
          ELSE IF fixed /\ Keep THEN Withdrawn ELSE None]
     /\ owed' = fixed
  /\ answer' = IF build = "new" /\ Correct THEN "update" ELSE answer
  /\ reread' = 0
  /\ UNCHANGED <<log, clock, build, position, runAt, runKeys>>

\* The read of the whole log: from its base, through its end.
ReadAgain ==
  /\ owed /\ reread < Len(log)
  /\ reread' = reread + 1
  /\ rows' = [k \in Keys |-> Merge(rows[k], k, log[reread + 1])]
  /\ UNCHANGED <<log, clock, build, position, run, runAt, runKeys, answer, owed>>

Settle ==
  /\ owed /\ (Whole => reread = Len(log))
  /\ rows' = [k \in Keys |->
       IF rows[k].from = "withdrawn" THEN None ELSE rows[k]]
  /\ position' = IF reread > position THEN reread ELSE position
  /\ owed' = FALSE /\ reread' = 0
  /\ UNCHANGED <<log, clock, build, run, runAt, runKeys, answer>>

\* The process ends. What it had read again it reads again; the debt stays
\* only if it was written.
Crash ==
  /\ owed
  /\ reread' = 0 /\ owed' = Durable
  /\ UNCHANGED <<log, clock, build, rows, position, run, runAt, runKeys, answer>>

\* The app is updated and starts over the same database.
Upgrade ==
  /\ build = "old" /\ build' = "new"
  /\ LET left == Recognise /\ run = "refused" /\ answer = "saved" IN
     /\ owed' = left
     /\ answer' = IF left /\ Correct THEN "update" ELSE answer
  /\ reread' = 0
  /\ UNCHANGED <<log, clock, rows, position, run, runAt, runKeys>>

Next ==
  \/ \E ks \in SUBSET Keys, newer \in BOOLEAN, at \in 1..(clock + 1) : Publish(ks, newer, at)
  \/ \E ks \in SUBSET Keys : Begin(ks)
  \/ End \/ Apply \/ Refuse \/ ReadAgain \/ Settle \/ Crash \/ Upgrade

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ position \in 0..Len(log) /\ reread \in 0..Len(log)
  /\ run \in {"none", "collecting", "accepted", "refused"}
  /\ answer \in {"none", "saved", "update"}
  /\ \A k \in Keys : rows[k].from \in {"none", "log", "run", "withdrawn"}

\* Once the refusal is settled the device holds exactly the log it applied.
HoldsTheLog ==
  (build = "new" /\ run = "refused" /\ ~owed)
    => \A k \in Keys : rows[k] = Fold(k, position)

\* A key the device has applied from the log never reads as absent.
NeverEmpty ==
  build = "new"
    => \A k \in Keys :
         (rows[k] = None /\ ~(Start = "old" /\ owed)) => Fold(k, position) = None

\* A refused run's answer does not say it is saved.
NotReportedSaved ==
  (build = "new" /\ run = "refused") => answer # "saved"
=============================================================================
