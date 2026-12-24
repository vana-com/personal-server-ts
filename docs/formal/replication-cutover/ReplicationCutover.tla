------------------------- MODULE ReplicationCutover -------------------------
EXTENDS Naturals, TLC

CONSTANT Model
ASSUME Model \in {"reference", "cursorFence", "earlyRead"}

VARIABLE s
vars == <<s>>
NoBasis == 2
Devices == {"A", "B"}
IDs == {"basis-row", "old-edit", "A-edit", "B-edit"}
AttemptStates == {"none", "prepared", "retry", "activated"}
ViewStates == {"unset", "legacy", "unready", "successor"}
CursorStates == {"unset", "resumed", "expired"}

Fold(b) == IF b = 0 THEN {"basis-row"} ELSE {"basis-row", "old-edit"}
Published == {d \in Devices : s.applied[d] = 1}
Edit(d) == IF d = "A" THEN "A-edit" ELSE "B-edit"
View == Fold(s.basis) \cup {Edit(d) : d \in Published}

Init ==
  s = [head |-> 0, finalHead |-> 0, attempt |-> "none",
       retained |-> NoBasis, basis |-> NoBasis, accepted |-> 0,
       verified |-> {}, bound |-> {}, activation |-> [d \in Devices |-> 0],
       genesisReady |-> FALSE, carryA |-> FALSE, pendingB |-> FALSE,
       rebased |-> [d \in Devices |-> 0], applied |-> [d \in Devices |-> 0],
       oldRefused |-> FALSE, otherWrites |-> 0,
       cursorBasis |-> NoBasis, cursor |-> "unset", stale |-> "unset",
       cursorOutput |-> {}, read |-> "unset", observed |-> {}]

OldAppend ==
  /\ s.accepted = 0 /\ s.head = 0
  /\ s' = [s EXCEPT !.head = 1]
FinalizeLegacy ==
  /\ s.accepted = 0 /\ s.finalHead # s.head
  /\ s' = [s EXCEPT !.finalHead = s.head]
GrantCursor ==
  /\ s.accepted = 0 /\ s.cursorBasis = NoBasis
  /\ s' = [s EXCEPT !.cursorBasis = s.finalHead]
PendingPeer ==
  /\ s.accepted = 0 /\ ~s.pendingB
  /\ s' = [s EXCEPT !.pendingB = TRUE]
ChooseTail ==
  /\ s.attempt = "none" /\ ~s.carryA
  /\ s' = [s EXCEPT !.carryA = TRUE]
Prepare ==
  /\ s.attempt \in {"none", "retry"} /\ s.accepted = 0
  /\ s.head = s.finalHead
  /\ s' = [s EXCEPT !.retained = s.finalHead, !.attempt = "prepared"]
Submit ==
  /\ s.attempt = "prepared" /\ s.accepted = 0
  /\ s' = IF s.retained = s.head /\ s.head = s.finalHead
          THEN [s EXCEPT !.basis = s.retained, !.accepted = @ + 1]
          ELSE [s EXCEPT !.retained = NoBasis, !.attempt = "retry"]
FinalizeGenesis ==
  /\ s.accepted = 1 /\ ~s.genesisReady
  /\ s' = [s EXCEPT !.genesisReady = TRUE]
Lookup(d) ==
  /\ s.accepted = 1 /\ d \notin (s.verified \cup s.bound)
  /\ s' = [s EXCEPT !.verified = @ \cup {d}]
Crash(d) ==
  /\ d \in s.verified
  /\ s' = [s EXCEPT !.verified = @ \ {d}]
Install(d) ==
  /\ d \in s.verified /\ d \notin s.bound
  /\ s' = [s EXCEPT !.bound = @ \cup {d}, !.verified = @ \ {d},
           !.activation[d] = @ + 1,
           !.rebased[d] = IF d = "A" \/ s.pendingB THEN 1 ELSE 0,
           !.attempt = IF d = "A" THEN "activated" ELSE @]
ActivateAcceptedTail ==
  /\ s.genesisReady /\ s.carryA /\ "A" \in s.bound
  /\ s.applied["A"] = 0
  /\ s' = [s EXCEPT !.applied["A"] = 1]
Publish(d) ==
  /\ s.genesisReady /\ d \in s.bound
  /\ s.rebased[d] = 1 /\ s.applied[d] = 0 /\ ~(d = "A" /\ s.carryA)
  /\ s' = [s EXCEPT !.applied[d] = 1]
OldMutationRefused ==
  /\ s.accepted = 1 /\ ~s.oldRefused
  /\ s' = [s EXCEPT !.oldRefused = TRUE]
OtherConnectionWrite ==
  /\ s.otherWrites = 0
  /\ s' = [s EXCEPT !.otherWrites = 1]
UseCursor ==
  /\ "B" \in s.bound /\ s.genesisReady
  /\ s.cursorBasis # NoBasis /\ s.cursor = "unset"
  /\ LET equal == s.cursorBasis = s.basis
         admitted == equal /\ ~(Model = "cursorFence" /\ s.pendingB)
     IN s' = [s EXCEPT !.cursor = IF admitted THEN "resumed" ELSE "expired",
                        !.cursorOutput = IF admitted THEN View \ Fold(s.basis) ELSE {}]
UseStale ==
  /\ "B" \in s.bound /\ s.genesisReady /\ s.stale = "unset"
  /\ s' = [s EXCEPT !.stale = "expired"]
ReadByIdentity ==
  /\ "B" \in s.bound /\ s.read = "unset"
  /\ s' = IF s.genesisReady THEN [s EXCEPT !.read = "successor", !.observed = View]
          ELSE IF Model = "earlyRead" THEN [s EXCEPT !.read = "successor", !.observed = {}]
          ELSE [s EXCEPT !.read = "unready"]

Next == OldAppend \/ FinalizeLegacy \/ GrantCursor \/ PendingPeer \/ ChooseTail \/ Prepare \/ Submit
        \/ FinalizeGenesis \/ ActivateAcceptedTail \/ OldMutationRefused \/ OtherConnectionWrite
        \/ UseCursor \/ UseStale \/ ReadByIdentity
        \/ (\E d \in Devices : Lookup(d) \/ Crash(d) \/ Install(d) \/ Publish(d))

Spec == Init /\ [][Next]_vars
        /\ WF_vars(FinalizeLegacy) /\ WF_vars(Prepare) /\ WF_vars(Submit)
        /\ WF_vars(FinalizeGenesis) /\ WF_vars(ActivateAcceptedTail)
        /\ (\A d \in Devices : WF_vars(Lookup(d)) /\ SF_vars(Install(d)) /\ WF_vars(Publish(d)))

TypeOK ==
  /\ s.head \in 0..1 /\ s.finalHead \in 0..s.head
  /\ s.retained \in 0..NoBasis /\ s.basis \in 0..NoBasis
  /\ s.attempt \in AttemptStates /\ s.accepted \in 0..1
  /\ s.verified \subseteq Devices /\ s.bound \subseteq Devices
  /\ s.activation \in [Devices -> 0..1] /\ s.rebased \in [Devices -> 0..1]
  /\ s.applied \in [Devices -> 0..1] /\ s.cursorBasis \in 0..NoBasis
  /\ s.cursor \in CursorStates /\ s.stale \in CursorStates
  /\ s.read \in ViewStates /\ s.observed \subseteq IDs /\ s.cursorOutput \subseteq IDs
  /\ s.genesisReady \in BOOLEAN /\ s.carryA \in BOOLEAN /\ s.pendingB \in BOOLEAN /\ s.oldRefused \in BOOLEAN
  /\ s.otherWrites \in 0..1

UniqueSuccessor == s.accepted <= 1 /\ (s.accepted = 1 => s.basis = s.head /\ s.head = s.finalHead)
VerifiedExactlyOnce == \A d \in Devices : (s.activation[d] = 1) <=> (d \in s.bound)
RetainedReply == s.accepted = 1 => s.retained = s.basis
NoFoldLoss == s.genesisReady => Fold(s.basis) \subseteq View
NoEditDuplication ==
   \A d \in Devices :
      /\ s.applied[d] <= s.rebased[d]
      /\ (s.rebased[d] = 1 => d \in s.bound)
      /\ (d \in s.bound => s.rebased[d] = (IF d = "A" \/ s.pendingB THEN 1 ELSE 0))
CursorContinuity ==
   /\ (s.cursor # "unset" => ((s.cursor = "resumed") <=> (s.cursorBasis = s.basis)))
   /\ (s.stale # "unset" => s.stale = "expired")
   /\ s.cursorOutput \cap Fold(s.basis) = {}
   /\ s.cursorOutput \subseteq {Edit(d) : d \in Published}
NoStaleIdentity == s.read # "legacy"
NoVisibleGap == s.read = "successor" => Fold(s.basis) \subseteq s.observed
OldNeverChangesSuccessor == s.oldRefused => s.accepted = 1 /\ s.head = s.basis

SeedTerminates == (s.attempt = "prepared") ~> (s.attempt \in {"retry", "activated"})
PeerConverges == (s.accepted = 1) ~> (s.bound = Devices)
EditsConverge ==
  (s.accepted = 1) ~> (s.applied["A"] = 1 /\ (s.pendingB => s.applied["B"] = 1))
=============================================================================
