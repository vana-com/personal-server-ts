---- MODULE HintAdmission ----
EXTENDS Naturals, Sequences, FiniteSets, TLC
CONSTANTS Fixed, Scenario, GuardKeyed
VARIABLE s

Passes == {"A", "B"}
EmptyHead == [life |-> 1, pos |-> 0, rows |-> <<>>]
Old == [life |-> 1, pos |-> 3, rows |-> <<1, 2, 3>>]
Restored == [life |-> 1, pos |-> 2, rows |-> <<1, 2>>]
New == [life |-> 2, pos |-> 3, rows |-> <<4>>]
Heads == {
  EmptyHead, [life |-> 1, pos |-> 1, rows |-> <<1>>], Restored, Old,
  [life |-> 2, pos |-> 0, rows |-> <<>>], New
}
NoRead == [started |-> 0, received |-> 0, head |-> EmptyHead]
Prefixes(h) == {SubSeq(h.rows, 1, i) : i \in 0..Len(h.rows)}
Prefix(a, b) == a = SubSeq(b, 1, Len(a))
AtQuietHead == s.phone.life = s.registry.life /\
  IF s.active THEN s.phone = s.registry ELSE s.phone.rows = <<>>

Init ==
  s = [registry |-> CASE Scenario = "repair" -> New
                        [] Scenario = "pending-load" -> [Old EXCEPT !.rows = <<>>]
                        [] OTHER -> Old,
       active |-> TRUE, restored |-> FALSE, quiet |-> FALSE,
       phone |-> CASE Scenario = "repair" -> [New EXCEPT !.rows = <<>>]
                     [] Scenario = "pending-load" -> EmptyHead
                     [] OTHER -> [life |-> 1, pos |-> 1, rows |-> <<1>>],
       keyedPending |-> Scenario = "pending-load",
       verified |-> TRUE, badRecommit |-> FALSE,
       served |-> [g \in 1..2 |-> UNION {Prefixes(h) : h \in {f \in Heads : f.life = g /\
                                    (f.life = 1 \/ Scenario = "repair")}}],
       phase |-> [p \in Passes |-> "idle"],
       requests |-> [p \in Passes |-> NoRead],
       hints |-> [p \in Passes |-> NoRead],
       latest |-> NoRead, conflict |-> 0, processed |-> 0, boundary |-> 0,
       serial |-> 0, owner |-> "none", basis |-> EmptyHead,
       chosen |-> EmptyHead, accepted |-> TRUE]

\* A listing request samples the registry. Its response may be delivered later.
Read(p) ==
  /\ s.phase[p] = "idle" /\ ~s.quiet /\ s.serial < 6
  /\ (Scenario # "restore" \/ p = "A" \/ s.restored)
  /\ (Scenario # "reconnect" \/ p = "A" \/ s.registry.life = 2)
  /\ s' = [s EXCEPT !.phase[p] = "reading", !.serial = @ + 1,
            !.requests[p] = [NoRead EXCEPT !.started = s.serial + 1,
                             !.head = IF s.active THEN s.registry
                                      ELSE [s.registry EXCEPT !.rows = <<>>, !.pos = 0]]]

Receive(p) ==
  /\ s.phase[p] = "reading"
  /\ LET received == [s.requests[p] EXCEPT !.received = s.serial + 1]
     IN s' = [s EXCEPT !.phase[p] = "waiting", !.serial = @ + 1,
          !.hints[p] = received, !.latest = received,
          !.conflict = IF received.head # s.latest.head THEN s.latest.received ELSE @]

Rollback ==
  /\ ~s.quiet /\ s.active /\ ~s.restored /\ s.registry = Old
  /\ (Scenario = "all" \/ s.hints["A"].head = Old)
  /\ s' = [s EXCEPT !.registry = Restored, !.restored = TRUE]

AppendReplacement ==
  /\ Scenario = "all" /\ ~s.quiet /\ s.active /\ s.registry = Restored
  /\ \E h \in { [Old EXCEPT !.rows = <<1, 2, 5>>] } :
       s' = [s EXCEPT !.registry = h, !.served[1] = @ \cup Prefixes(h)]

Tombstone ==
  /\ ~s.quiet /\ s.active /\ s.registry.life = 1 /\ s.restored
  /\ Scenario \in {"all", "reconnect"}
  /\ s' = [s EXCEPT !.active = FALSE]

Purge ==
  /\ ~s.active /\ s.owner = "none"
  /\ (s.phone.rows # <<>> \/ s.phone.pos # 0)
  /\ s' = [s EXCEPT !.phone = EmptyHead, !.verified = TRUE,
            !.serial = @ + 1, !.boundary = IF Fixed THEN s.serial + 1 ELSE @]

Reconnect ==
  /\ ~s.quiet /\ ~s.active /\ s.registry.life = 1
  /\ (Scenario = "all" \/ s.phone.rows = <<>>)
  /\ s' = [s EXCEPT !.registry = New, !.active = TRUE,
            !.served[2] = Prefixes(New)]

Known(h) ==
  h.head = s.latest.head /\ h.started > s.conflict /\
  h.started > s.boundary /\
  (h.received = s.processed \/ h.started > s.processed) /\
  h.head.life = s.registry.life

\* Sample control and select a head under the connection turn. A suspect
\* hint is replaced by an authoritative observation at this step.
Select(p) ==
  /\ s.phase[p] = "waiting" /\ s.owner = "none"
  /\ IF Scenario = "restore" /\ p = "A" THEN s.hints["B"].head = Restored ELSE TRUE
  /\ IF Scenario = "restore" /\ p = "B" THEN s.phase["A"] = "idle" ELSE TRUE
  /\ IF Scenario = "reconnect" /\ p = "A" THEN s.registry.life = 2 ELSE TRUE
  /\ LET h == s.hints[p]
         registry == IF s.active THEN s.registry
                      ELSE [s.registry EXCEPT !.rows = <<>>, !.pos = 0]
         fresh == IF Fixed THEN ~Known(h) \/ s.phone.life # registry.life ELSE h.received < s.processed
     IN s' = [s EXCEPT !.owner = p, !.basis = registry,
              !.chosen = IF fresh THEN registry ELSE h.head,
              !.accepted = fresh \/ Known(h),
              !.processed = IF fresh THEN s.serial + 1 ELSE h.received,
              !.serial = IF s.quiet THEN @ ELSE @ + 1,
              !.phone = IF s.phone.life = registry.life THEN @
                        ELSE [registry EXCEPT !.rows = <<>>, !.pos = 0],
              !.boundary = IF Fixed /\ s.phone.life # registry.life THEN s.serial + 1 ELSE @]

\* A previously verified local suffix is eligible for restore. The registry
\* write compares the live head and lifetime to the verified basis.
NeedsRestore == s.basis.pos > 0 /\ s.chosen.life = s.phone.life /\
  s.chosen.pos < s.phone.pos /\ Prefix(s.chosen.rows, s.phone.rows) /\
  s.chosen.rows # s.phone.rows

Land ==
  /\ s.owner \in Passes
  /\ ~NeedsRestore
  /\ LET h == s.chosen
         next == IF GuardKeyed /\ s.keyedPending /\ h.rows = <<>> THEN s.phone
                 ELSE IF s.basis.pos = 0 THEN s.basis
                 ELSE IF h.life # s.phone.life
                 THEN [s.phone EXCEPT !.pos = IF h.pos > @ THEN h.pos ELSE @]
                 ELSE IF ~Fixed /\ s.phone.pos = h.pos /\ s.phone.rows = <<>>
                      THEN s.phone ELSE h
     IN s' = [s EXCEPT !.phone = next, !.verified = IF next = s.phone THEN @ ELSE s.accepted,
              !.phase[s.owner] = "idle", !.owner = "none"]

Recommit ==
  /\ s.owner \in Passes /\ NeedsRestore
  /\ LET can == s.active /\ s.registry = s.basis /\ s.chosen = s.basis /\
                (~Fixed \/ s.verified)
     IN s' = [s EXCEPT !.registry = IF can THEN s.phone ELSE @,
              !.badRecommit = @ \/ (can /\ ~s.verified),
              !.phone = IF Fixed /\ ~s.verified THEN s.chosen ELSE @,
              !.phase[s.owner] = "idle", !.owner = "none"]

\* Once edits stop, fair retry enters the same select/apply path. The
\* bounded adversarial request serial no longer grows.
Quiet == /\ ~s.quiet
         /\ (Scenario = "all" \/ Scenario = "repair" \/ s.registry.life = 2)
         /\ s' = [s EXCEPT !.quiet = TRUE]

RetryQuiet ==
  /\ s.quiet /\ s.owner = "none"
  /\ \A p \in Passes : s.phase[p] = "idle"
  /\ ~AtQuietHead
  /\ s' = [s EXCEPT !.phase["A"] = "waiting", !.hints["A"] = NoRead]


Next ==
  \/ \E p \in Passes : Read(p) \/ Receive(p) \/ Select(p)
  \/ Rollback \/ AppendReplacement \/ Tombstone \/ Purge \/ Reconnect
  \/ Land \/ Recommit \/ Quiet \/ RetryQuiet

Spec == Init /\ [][Next]_s /\ WF_s(Land \/ Recommit) /\ WF_s(RetryQuiet)
        /\ \A p \in Passes : WF_s(Receive(p)) /\ WF_s(Select(p))

TypeOK == /\ s.owner \in Passes \cup {"none"}
          /\ s.phone.life \in 1..2 /\ s.registry.life \in 1..2
          /\ s.phone.pos \in 0..3 /\ s.registry.pos \in 0..3
PendingLoadPinsCursor == ~s.keyedPending \/ s.phone.pos = 0
VisibleIsServedPrefix == s.phone.rows \in s.served[s.phone.life]
RecommitsVerifiedCurrentLifetime == ~s.badRecommit
ConvergesWhenQuiet == s.quiet ~> AtQuietHead
====
