---- MODULE DurableApply ----
EXTENDS Naturals, TLC
CONSTANTS Scenario, Fixed
VARIABLE s

MarkerScenario == Scenario \in {"marker-restore", "marker-crash"}
Target == IF Scenario = "rebase-delete" THEN 4 ELSE 2
Prefix == IF MarkerScenario THEN 0 ELSE 2
Init ==
  s = [live |-> 3, observed |-> 3, phase |-> "ready", marker |-> 0,
       cursor |-> Prefix, verified |-> Prefix, afterCommitCheck |-> FALSE,
       provisional |-> FALSE, obsoleteEffect |-> FALSE,
       reposted |-> FALSE, seeded |-> FALSE, crashed |-> FALSE]

\* The first SQL batch persists a declaration ahead of the records.
SubmitMarker ==
  /\ MarkerScenario /\ s.phase = "ready"
  /\ s' = [s EXCEPT !.phase = "marker-sent"]

CommitMarker ==
  /\ s.phase = "marker-sent"
  /\ (Scenario # "marker-restore" \/ s.observed = Target)
  /\ s' = [s EXCEPT !.phase = IF s.crashed THEN "retry" ELSE "marker-landed", !.marker = 3]

\* These observations can race either SQLite submission independently.
Restore ==
  /\ s.phase \in {"marker-sent", "marker-landed", "rows-sent", "committed", "retry"}
  /\ s.live = 3
  /\ s' = [s EXCEPT !.live = Target]

Receive ==
  /\ s.observed # s.live
  /\ s' = [s EXCEPT !.observed = s.live]

SubmitRows ==
  /\ s.phase = IF MarkerScenario THEN "marker-landed" ELSE "ready"
  /\ s.observed = 3
  /\ s' = [s EXCEPT !.phase = "rows-sent"]

CommitRows ==
  /\ s.phase = "rows-sent"
  /\ s' = [s EXCEPT !.phase = IF s.crashed THEN "retry" ELSE "committed",
            !.cursor = 3, !.obsoleteEffect = TRUE,
            !.provisional = Fixed, !.verified = IF Fixed THEN @ ELSE 3]

\* A crash can precede or follow the worker's commit. A sent transaction
\* may commit without the process, leaving its journal for the next open.
Crash ==
  /\ ~s.crashed /\ Scenario # "marker-restore"
  /\ (Scenario # "marker-crash" \/ s.phase # "marker-sent")
  /\ s.phase \in {"marker-sent", "marker-landed", "rows-sent", "committed"}
  /\ s' = [s EXCEPT !.crashed = TRUE,
            !.phase = IF @ \in {"marker-sent", "rows-sent"} THEN @ ELSE "retry"]

\* Only a successful check after the worker replies confirms the suffix.
Confirm ==
  /\ s.phase = "committed" /\ s.observed = 3
  /\ s' = [s EXCEPT !.phase = "retry", !.verified = 3,
            !.provisional = FALSE, !.afterCommitCheck = TRUE]

Reject ==
  /\ s.observed # 3
  /\ s.phase = "committed" \/ (s.phase = "marker-landed" /\ Scenario = "marker-restore")
  /\ s' = [s EXCEPT !.phase = "retry"]

\* A provisional row effect is removed along with its cursor and refs.
\* The storage owner undoes it before serving a read that could seed.
Undo ==
  /\ s.phase = "retry" /\ s.provisional
  /\ s' = [s EXCEPT !.cursor = Prefix, !.provisional = FALSE, !.obsoleteEffect = FALSE]

Retry ==
  /\ s.phase = "retry" /\ s.live = Target /\ s.observed = Target /\ ~s.provisional
  /\ IF Scenario = "marker-crash" THEN s.crashed ELSE TRUE
  /\ LET blocked == MarkerScenario /\ ~Fixed /\ s.marker = 3
         eligible == s.cursor = 3 /\ s.verified = 3
         unverified == eligible /\ ~s.afterCommitCheck
     IN s' = [s EXCEPT !.phase = "done",
              !.reposted = unverified /\ Target = 2,
              !.seeded = unverified /\ Target = 4,
              !.live = IF eligible /\ Target = 2 THEN 3 ELSE @,
              !.cursor = IF blocked \/ (eligible /\ Target = 2) THEN @ ELSE Target]

Next == SubmitMarker \/ CommitMarker \/ Restore \/ Receive \/ SubmitRows \/
        CommitRows \/ Crash \/ Confirm \/ Reject \/ Undo \/ Retry
Spec == Init /\ [][Next]_s
TypeOK == s.cursor \in 0..4 /\ s.verified \in 0..3 /\ s.marker \in {0, 3}
ReachRestoredHead == (s.phase = "done" /\ MarkerScenario) =>
  (s.cursor = 2 \/ (s.cursor = 3 /\ s.afterCommitCheck))
NoObsoleteRecovery == ~s.reposted /\ ~s.seeded
NoLeakedEffect == (s.phase = "done" /\ ~s.afterCommitCheck) => ~s.obsoleteEffect
====
