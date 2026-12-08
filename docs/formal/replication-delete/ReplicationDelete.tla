------------------------- MODULE ReplicationDelete -------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Fault
Devices == {"owner", "peer"}
Objects == {"a", "b"}

VARIABLE s
vars == <<s>>

Init ==
  s = [known |-> {}, flying |-> {}, admitted |-> {}, marked |-> {},
       online |-> Devices, seenDelete |-> {}, suppressed |-> {}, visible |-> Devices,
       fresh |-> {}, inherited |-> {}, deleted |-> FALSE, gateway |-> FALSE,
       fenced |-> FALSE, late |-> FALSE, receipt |-> FALSE, confirmed |-> FALSE,
       legacy |-> "pending", chain |-> FALSE]

(* Address is durable before starting create-only custody. *)
Remember(o) ==
  /\ ~s.deleted /\ "owner" \in s.online /\ o \notin s.known
  /\ s' = [s EXCEPT !.known = @ \cup {o}]
StartUpload(o) ==
  /\ ~s.deleted /\ "owner" \in s.online /\ o \in s.known \ (s.flying \cup s.admitted)
  /\ s' = [s EXCEPT !.flying = @ \cup {o}]
ResolveUpload(o) ==
  /\ o \in s.flying
  /\ IF ~s.fenced \/ Fault = "late-upload"
        THEN s' = [s EXCEPT !.flying = @ \ {o}, !.admitted = @ \cup {o},
                           !.late = @ \/ s.fenced]
        ELSE s' = [s EXCEPT !.flying = @ \ {o}]

OwnerDelete ==
  /\ ~s.deleted /\ "owner" \in s.online
  /\ s' = [s EXCEPT !.deleted = TRUE, !.seenDelete = @ \cup {"owner"}, !.suppressed = @ \cup {"owner"},
                    !.visible = @ \ {"owner"}]
TellGateway ==
  /\ s.deleted /\ ~s.gateway
  /\ s' = [s EXCEPT !.gateway = TRUE]
Learn(d) ==
  /\ s.gateway /\ d \in s.online \ s.suppressed
  /\ s' = [s EXCEPT !.seenDelete = @ \cup {d}, !.suppressed = @ \cup {d}, !.visible = @ \ {d}]

InstallFence ==
  /\ s.gateway /\ ~s.fenced
  /\ s' = [s EXCEPT !.fenced = TRUE]
Mark(o) ==
  /\ s.fenced /\ o \in s.admitted \ s.marked
  /\ s' = [s EXCEPT !.marked = @ \cup {o}]
Sign ==
  /\ s.fenced /\ ~s.receipt /\ s.marked = s.admitted
  /\ s' = [s EXCEPT !.receipt = TRUE]
(* Receipt abstracts signer, lifetime path, hashes and counts already verified;
   unverified receipts cannot enable this action. *)
Confirm ==
  /\ s.receipt /\ ~s.confirmed /\ "owner" \in s.online
  /\ (Fault # "missing-local-blocks" \/ s.known \subseteq s.marked)
  /\ s' = [s EXCEPT !.confirmed = TRUE]
Legacy(outcome) ==
  /\ s.deleted /\ s.legacy = "pending"
  /\ s' = [s EXCEPT !.legacy = outcome]
PublishFresh ==
  /\ s.confirmed /\ ~s.chain
  /\ (Fault # "legacy-blocks" \/ s.legacy = "complete")
  /\ s' = [s EXCEPT !.chain = TRUE]
Adopt(d) ==
  /\ s.chain /\ d \in (s.online \cap s.suppressed) \ s.fresh
  /\ s' = [s EXCEPT !.fresh = @ \cup {d},
                   !.inherited = IF Fault = "inherit" THEN @ \cup {d} ELSE @]

Crash(d) ==
  /\ d \in s.online
  /\ s' = [s EXCEPT !.online = @ \ {d}]
Restart(d) ==
  /\ d \notin s.online
  /\ s' = [s EXCEPT !.online = @ \cup {d},
                   !.suppressed = IF Fault = "suppression-lost" THEN @ \ {d} ELSE @]
ReplayOrCompact(d) ==
  /\ d \in s.online \ s.suppressed /\ d \notin s.visible
  /\ s' = [s EXCEPT !.visible = @ \cup {d}]

Next ==
  \/ OwnerDelete \/ TellGateway \/ InstallFence \/ Sign \/ Confirm \/ PublishFresh
  \/ Legacy("complete") \/ Legacy("terminal-incomplete")
  \/ \E o \in Objects : Remember(o) \/ StartUpload(o) \/ ResolveUpload(o) \/ Mark(o)
  \/ \E d \in Devices : Learn(d) \/ Adopt(d) \/ Crash(d) \/ Restart(d) \/ ReplayOrCompact(d)

Safety == Init /\ [][Next]_vars

Fair ==
  /\ WF_vars(TellGateway) /\ WF_vars(InstallFence) /\ WF_vars(Sign)
  /\ SF_vars(Confirm) /\ WF_vars(PublishFresh)
  /\ \A o \in Objects : WF_vars(Mark(o))
  /\ \A d \in Devices : WF_vars(Restart(d)) /\ SF_vars(Learn(d)) /\ SF_vars(Adopt(d))

Spec == Safety /\ Fair

EraseReportIsSound == s.confirmed => s.admitted \subseteq s.marked
NoPostFenceUpload == ~s.late
OldHiddenWhenKnown ==
  /\ s.seenDelete \subseteq s.suppressed
  /\ s.seenDelete \cap s.visible = {}
  /\ (s.deleted => ("owner" \in s.suppressed /\ "owner" \notin s.visible))
NewNeverInherits == s.inherited = {}

DeleteEventuallyConfirms == s.deleted ~> s.confirmed
DeleteEventuallyReconnects == s.deleted ~> s.chain
FreshEventuallyUsed == s.chain ~> (s.fresh = Devices)
=============================================================================
