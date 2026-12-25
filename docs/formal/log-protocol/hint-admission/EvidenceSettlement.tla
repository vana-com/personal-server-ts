---- MODULE EvidenceSettlement ----
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Policy, InitialLog, NextLog, InitialControl, NextControl, InitialCursor,
          Sources, Outcomes, Required
VARIABLE s

Scopes == {"log", "control"}
Facts == [Scopes -> 0..4]
Empty == [k \in Scopes |-> 0]
NoSample == [k \in Scopes |-> -1]
Start == [log |-> InitialLog, control |-> InitialControl]
NextFacts == [log |-> NextLog, control |-> NextControl]
Init ==
  s = [phase |-> "reading", live |-> Start, received |-> Start, latest |-> Start,
       sample |-> NoSample, awaiting |-> {}, basis |-> Empty, used |-> {},
       source |-> [k \in Scopes |-> "none"], overlap |-> {},
       outcome |-> "none", attempts |-> 1, submitted |-> "none",
       cursor |-> InitialCursor, saved |-> InitialCursor, verified |-> InitialCursor,
       marker |-> 0, dead |-> FALSE, invalid |-> FALSE, restored |-> FALSE,
       blocked |-> FALSE, seedInvalid |-> FALSE]

\* Sample and finish are separate for point, listing and copied hints.
Sample(k, source) ==
  /\ s.phase = "reading" /\ s.sample[k] = -1
  /\ s' = [s EXCEPT !.sample[k] = IF source = "hint" THEN s.received[k] ELSE s.live[k],
                    !.source[k] = source,
                    !.awaiting = @ \cup {k}]
Finish(k) ==
  /\ k \in s.awaiting
  /\ s' = [s EXCEPT !.basis[k] = s.sample[k], !.awaiting = @ \ {k},
                    !.latest[k] = IF s.source[k] = "hint" THEN @ ELSE s.sample[k],
                    !.received[k] = IF s.source[k] # "hint" /\ k \notin s.overlap THEN s.sample[k] ELSE @]
RegistryWrite(k) ==
  /\ s.live[k] # NextFacts[k]
  /\ s' = [s EXCEPT !.live[k] = NextFacts[k]]
\* Another request or poll can receive evidence at any phase. A delayed
\* Finish may overwrite latest but cannot erase a known overlap.
Receive(k) ==
  /\ s.received[k] # s.live[k]
  /\ s' = [s EXCEPT !.received[k] = s.live[k], !.latest[k] = s.live[k],
                    !.overlap = IF s.sample[k] \in {-1, s.live[k]} THEN @ ELSE @ \cup {k}]
Current == \A k \in s.used : s.basis[k] = s.received[k] /\ k \notin s.overlap
Latest(keys) == \A k \in keys : s.basis[k] = s.latest[k]
KeysRead == {k \in Scopes : s.sample[k] # -1}
Select(outcome) ==
  /\ s.phase = "reading" /\ ~s.dead /\ s.awaiting = {} /\ KeysRead = Required
  /\ CASE outcome = "deleted" -> s.basis.control = 2
       [] outcome = "deferred" -> s.basis.control = 0
       [] outcome = "ready" -> s.basis.log = 0
       [] outcome = "no-work" -> s.basis.log = 0 \/ s.basis.log = s.cursor
       [] OTHER -> s.basis.log > 0 /\ s.basis.control \in {1, 3}
  /\ s' = [s EXCEPT !.phase = "selected", !.used = KeysRead, !.outcome = outcome]

\* Restore authenticates a lower declared head. Here heads 2..4 are declared.
AcceptedHead == s.marker = 0 \/ s.basis.log >= s.marker \/
                (Policy # "before-journal" /\ s.basis.log >= 2)
\* Current means the pre-rebuild guard profile. It guards log writes and
\* both-absent shortcuts, but uses the latest classified control for writes
\* and has no general gate for a deleted/deferred report.
PreWrite ==
  CASE Policy = "evidence" -> Current
    [] Policy = "before-guard" -> TRUE
    [] OTHER -> Latest(s.used) /\ "log" \notin s.overlap
PreReturn ==
  CASE Policy = "evidence" -> Current
    [] Policy = "before-guard" -> TRUE
    [] OTHER -> IF s.outcome \in {"deleted", "deferred"} THEN TRUE ELSE PreWrite

Submit(kind) ==
  /\ s.phase = "selected" /\ ~s.dead /\ PreWrite
  /\ IF kind = "marker" THEN s.marker = 0 /\ s.cursor = 0 /\ s.basis.log >= 2
     ELSE s.outcome \in {"applied", "deleted"} /\ AcceptedHead
  /\ s' = [s EXCEPT !.phase = "submitted", !.submitted = kind]
Commit ==
  /\ s.phase = "submitted"
  /\ s' = [s EXCEPT !.phase = IF s.dead THEN "reopen" ELSE "committed",
       !.marker = IF s.submitted = "marker" THEN s.basis.log ELSE @,
       !.cursor = IF s.submitted = "rows" THEN
                    (IF s.outcome = "deleted" THEN 0 ELSE s.basis.log) ELSE @,
       !.verified = IF s.submitted = "rows" /\ s.outcome = "applied" /\
                       Policy = "before-journal" THEN s.basis.log ELSE @]
Crash ==
  /\ s.phase \in {"submitted", "committed"} /\ ~s.dead
  /\ s' = [s EXCEPT !.dead = TRUE, !.phase = IF @ = "committed" THEN "reopen" ELSE @]
Retry ==
  /\ s.phase \in {"selected", "committed", "reopen"}
  /\ s.phase = "reopen" \/ ~PreReturn \/ ~AcceptedHead
  /\ s' = [s EXCEPT !.phase = IF s.attempts = 1 THEN "reading" ELSE "error",
       !.attempts = 2, !.outcome = "none", !.sample = NoSample,
       !.basis = Empty, !.used = {}, !.overlap = {}, !.dead = FALSE,
       !.cursor = IF Policy = "before-journal" THEN @ ELSE s.saved,
       !.submitted = "none",
       !.blocked = s.attempts = 2 /\ Current /\ ~AcceptedHead]
Continue ==
  /\ s.phase = "committed" /\ s.submitted = "marker" /\ PreWrite
  /\ s' = [s EXCEPT !.phase = "selected", !.submitted = "none"]
Settle ==
  /\ ~s.dead /\ s.outcome # "none" /\ PreReturn
  /\ (s.phase = "committed" /\ s.submitted = "rows") \/
      (s.outcome # "applied" /\ s.phase = "selected")
  /\ s' = [s EXCEPT !.phase = "done", !.invalid = ~Current,
       !.saved = s.cursor, !.verified = s.cursor]
\* Recommit and rebase both seed from confirmed local history.
Seed ==
  /\ s.phase \in {"reading", "error", "done"}
  /\ s.received.log # s.verified /\ s.verified > InitialCursor
  /\ s.received.control = 1 /\ ~s.restored
  /\ s' = [s EXCEPT !.restored = TRUE, !.seedInvalid = s.verified # s.saved]
Next ==
  (\E k \in Scopes : RegistryWrite(k) \/ Receive(k) \/ Finish(k) \/
                       (\E source \in Sources : Sample(k, source))) \/
  (\E outcome \in Outcomes : Select(outcome)) \/
  (\E kind \in {"marker", "rows"} : Submit(kind)) \/
  Commit \/ Crash \/ Retry \/ Continue \/ Settle \/ Seed
Spec == Init /\ [][Next]_s
TypeOK == /\ s.live \in Facts /\ s.received \in Facts /\ s.latest \in Facts
          /\ s.attempts \in 1..2 /\ s.used \subseteq Scopes
ValidatedOutcome == ~s.invalid
DeclaredHeadCanRetry == ~s.blocked
NoUnconfirmedSeed == ~s.seedInvalid
====
