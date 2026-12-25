---- MODULE EvidenceReadiness ----
\* Compose two ordinary connection operations. The account can report ready
\* only while the evidence for both required outcomes is still current.
CONSTANTS Policy, InitialLog, NextLog, InitialControl, NextControl,
          InitialCursor, Sources, Outcomes, Required, CheckAll
VARIABLES a, b, ready, invalid
A == INSTANCE EvidenceSettlement WITH s <- a
B == INSTANCE EvidenceSettlement WITH s <- b
vars == <<a, b, ready, invalid>>
Init == A!Init /\ B!Init /\ ready = FALSE /\ invalid = FALSE

ReturnReady ==
  /\ ~ready /\ a.phase = "done" /\ b.phase = "done"
  /\ ~CheckAll \/ (A!Current /\ B!Current)
  /\ ready' = TRUE
  /\ invalid' = ~(A!Current /\ B!Current)
  /\ UNCHANGED <<a, b>>

Next == (A!Next /\ UNCHANGED <<b, ready, invalid>>) \/
        (B!Next /\ UNCHANGED <<a, ready, invalid>>) \/ ReturnReady
Spec == Init /\ [][Next]_vars
ReadyUsesEveryOutcome == ~invalid
====
