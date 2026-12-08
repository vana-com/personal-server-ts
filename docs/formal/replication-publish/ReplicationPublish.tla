------------------------- MODULE ReplicationPublish -------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANT Mode
ASSUME Mode \in {"current", "ruling"}

(* Two writers, one owner/lifetime, one local save per writer. Slot numbers
   are ordered Gateway receipt epochs, not reusable on-chain version numbers. *)
Authors == {"A", "B"}
Items == {1, 2}
Item(d) == IF d = "A" THEN 1 ELSE 2
Empty == [phase |-> "empty", basis |-> 0, mask |-> 0, serial |-> 0]
Attempt(p, k, m, n) == [phase |-> p, basis |-> k, mask |-> m, serial |-> n]
Statuses == {"idle", "saved", "accepted", "final", "withdrawn", "deleted", "refused"}
Entry(d, n, k) == [writer |-> d, serial |-> n, item |-> k]
DeleteEntry(k) == Entry("owner", 0, k)

VARIABLE s
vars == <<s>>
GwHead == Len(s.receipts)
Opened(d) == s.journal[d].phase # "empty"
OwnReceipt(d, n) ==
  {i \in 1..GwHead : s.receipts[i].writer = d /\ s.receipts[i].serial = n}
Terminal == {"final", "withdrawn", "deleted", "refused"}
PendingIndex == s.cut + 1
CanPlan(d) ==
  /\ s.alive[d] /\ s.outcome[d] = "saved" /\ ~Opened(d)
  /\ s.serial[d] < 5

Init ==
  s = [outcome |-> [d \in Authors |-> "idle"],
       journal |-> [d \in Authors |-> Empty],
       wire |-> [d \in Authors |-> Empty],
       serial |-> [d \in Authors |-> 0],
       alive |-> [d \in Authors |-> TRUE],
       crashed |-> {},
       transientUsed |-> {},
       parked |-> {},
       revoked |-> {},
       deletion |-> 0,
       deleteQueued |-> FALSE,
       learned |-> [d \in Authors |-> 0],
       receipts |-> <<>>,
       cut |-> 0,
       finalized |-> {},
       observedTip |-> [d \in Authors |-> 0],
       observedCut |-> [d \in Authors |-> 0],
       observedFinal |-> [d \in Authors |-> {}],
       discardedMaySend |-> {}]

Save(d) ==
  /\ s.alive[d] /\ s.outcome[d] = "idle"
  /\ s' = [s EXCEPT !.outcome[d] = "saved"]

Plan(d) ==
  /\ CanPlan(d) /\ s.learned[d] # Item(d)
  /\ s' = [s EXCEPT !.serial[d] = @ + 1,
                    !.journal[d] = Attempt("retained", GwHead, s.learned[d], s.serial[d] + 1)]

Mark(d) ==
  LET j == s.journal[d] IN
  /\ s.alive[d] /\ j.phase = "retained" /\ d \notin s.parked
  /\ (Mode = "ruling" \/ j.mask = s.learned[d])
  /\ s.learned[d] # Item(d)
  /\ s' = [s EXCEPT !.journal[d].phase = "marked"]

Send(d) ==
  LET j == s.journal[d] IN
  /\ s.alive[d] /\ j.phase = "marked" /\ d \notin s.parked
  /\ s.wire[d] = Empty /\ j.basis = GwHead
  /\ s.learned[d] # Item(d)
  /\ (Mode = "ruling" \/ j.mask = s.learned[d])
  /\ OwnReceipt(d, j.serial) = {}
  /\ s' = [s EXCEPT !.wire[d] = j]

Crash(d) ==
  /\ s.alive[d] /\ d \notin s.crashed
  /\ s' = [s EXCEPT !.alive[d] = FALSE, !.crashed = @ \cup {d}]
Restart(d) ==
  /\ ~s.alive[d]
  /\ s' = [s EXCEPT !.alive[d] = TRUE]

OwnerDelete(d, k) ==
  /\ s.alive[d] /\ s.deletion = 0
  /\ s' = [s EXCEPT !.deletion = k, !.deleteQueued = TRUE, !.learned[d] = k]
AcceptDelete ==
  /\ s.deleteQueued
  /\ s' = [s EXCEPT !.deleteQueued = FALSE,
                    !.receipts = Append(@, DeleteEntry(s.deletion))]
LearnDelete(d) ==
  /\ s.alive[d] /\ s.deletion # 0 /\ ~s.deleteQueued /\ s.learned[d] = 0
  /\ s' = [s EXCEPT !.learned[d] = s.deletion]
Superseded(d) ==
  /\ s.alive[d] /\ s.learned[d] = Item(d)
  /\ s.outcome[d] \in {"saved", "accepted"}
  /\ s' = [s EXCEPT !.outcome[d] = "deleted"]

Revoke(d) ==
  /\ d \notin s.revoked
  /\ s' = [s EXCEPT !.revoked = @ \cup {d}]

Gateway(d) ==
  LET packet == s.wire[d] IN
  /\ packet # Empty
  /\ ~s.deleteQueued
  /\ IF OwnReceipt(d, packet.serial) # {}
        \/ packet.basis # GwHead \/ s.deletion = Item(d) \/ d \in s.revoked
     THEN s' = [s EXCEPT !.wire[d] = Empty]
     ELSE s' = [s EXCEPT !.wire[d] = Empty,
                        !.receipts = Append(@, Entry(d, packet.serial, Item(d)))]

GenericRefusal(d) ==
  /\ s.wire[d] # Empty /\ d \notin s.transientUsed
  /\ s' = [s EXCEPT !.wire[d] = Empty, !.transientUsed = @ \cup {d},
                    !.parked = IF Mode = "current" THEN @ \cup {d} ELSE @]

Receipt(d) ==
  LET j == s.journal[d] IN
  /\ s.alive[d] /\ Opened(d) /\ OwnReceipt(d, j.serial) # {}
  /\ s' = [s EXCEPT !.journal[d] = Empty,
                    !.outcome[d] = IF @ = "saved" THEN "accepted" ELSE @]

RefuseRevoked(d) ==
  /\ s.alive[d] /\ d \in s.revoked /\ s.outcome[d] = "saved"
  /\ OwnReceipt(d, s.journal[d].serial) = {}
  /\ s' = [s EXCEPT !.outcome[d] = "refused"]

Discard(d) ==
  LET j == s.journal[d] IN
  /\ s.alive[d] /\ Opened(d) /\ OwnReceipt(d, j.serial) = {}
  /\ IF Mode = "current"
        THEN j.phase = "retained" /\ j.mask # s.learned[d]
        ELSE j.basis < GwHead
  /\ s' = [s EXCEPT !.journal[d] = Empty,
                   !.discardedMaySend =
                       IF j.phase = "marked" THEN @ \cup {<<d, j.serial, j.basis>>} ELSE @]

Finalize ==
  /\ PendingIndex \in 1..GwHead
  /\ LET row == s.receipts[PendingIndex] IN
     row.writer = "owner" \/ (row.writer \notin s.revoked /\ row.item # s.deletion)
  /\ s' = [s EXCEPT !.cut = @ + 1, !.finalized = @ \cup {PendingIndex}]

CompetingWinner ==
  /\ PendingIndex \in 1..GwHead
  (* No new user post follows from the competitor in this abstraction. It
     only decides the disposition of the pending suffix. *)
  /\ s.receipts[PendingIndex].writer # "owner"
  /\ s' = [s EXCEPT !.cut = GwHead]

LearnState(d) ==
  /\ s.alive[d] /\ (s.observedTip[d] # GwHead \/ s.observedCut[d] # s.cut)
  /\ s' = [s EXCEPT !.observedTip[d] = GwHead, !.observedCut[d] = s.cut,
                    !.observedFinal[d] = s.finalized,
                    !.learned[d] = IF s.deletion # 0 /\ ~s.deleteQueued THEN s.deletion ELSE @]

ReportDisposition(d) ==
  /\ s.alive[d] /\ s.outcome[d] \in {"saved", "accepted"}
  /\ \E i \in 1..s.observedCut[d] :
       /\ s.receipts[i].writer = d
       /\ s' = [s EXCEPT !.outcome[d] =
                      IF i \in s.observedFinal[d] THEN "final" ELSE "withdrawn"]

Next ==
  \/ AcceptDelete \/ Finalize \/ CompetingWinner
  \/ \E d \in Authors :
       \/ Save(d) \/ Plan(d) \/ Mark(d) \/ Send(d)
       \/ Crash(d) \/ Restart(d)
       \/ \E k \in Items : OwnerDelete(d, k)
       \/ LearnDelete(d) \/ Superseded(d) \/ Revoke(d)
       \/ Gateway(d) \/ GenericRefusal(d) \/ Receipt(d)
       \/ RefuseRevoked(d) \/ Discard(d) \/ LearnState(d) \/ ReportDisposition(d)

Chain == Finalize \/ CompetingWinner
Progress ==
  /\ WF_vars(AcceptDelete) /\ WF_vars(Chain)
  /\ \A d \in Authors :
       /\ WF_vars(Restart(d)) /\ WF_vars(Gateway(d)) /\ WF_vars(LearnDelete(d))
       /\ WF_vars(Plan(d)) /\ WF_vars(Mark(d)) /\ WF_vars(Send(d))
       /\ WF_vars(Receipt(d)) /\ WF_vars(Discard(d)) /\ WF_vars(RefuseRevoked(d))
       /\ WF_vars(Superseded(d)) /\ WF_vars(LearnState(d)) /\ WF_vars(ReportDisposition(d))
Spec == Init /\ [][Next]_vars /\ Progress

RawFinal(d) ==
  {s.receipts[i].item : i \in {n \in s.observedFinal[d] : s.receipts[n].writer # "owner"}}
    \ {s.receipts[i].item : i \in {n \in s.observedFinal[d] : s.receipts[n].writer = "owner"}}
PaidView(d) == RawFinal(d) \ {s.learned[d]}
AcceptedVisible(d) ==
  {s.receipts[i].item : i \in {n \in 1..s.observedTip[d] :
     s.receipts[n].writer # "owner" /\ (n > s.observedCut[d] \/ n \in s.observedFinal[d])}}
GrantView(d) == AcceptedVisible(d) \ {s.learned[d]}

TypeOK ==
  /\ s.outcome \in [Authors -> Statuses]
  /\ s.alive \in [Authors -> BOOLEAN]
  /\ s.deletion \in 0..2 /\ s.learned \in [Authors -> 0..2]
  /\ s.cut \in 0..GwHead /\ s.finalized \subseteq 1..s.cut
  /\ GwHead <= 3
  /\ \A d \in Authors :
       /\ s.journal[d].phase \in {"empty", "retained", "marked"}
       /\ s.wire[d].phase \in {"empty", "marked"}
       /\ s.observedFinal[d] \subseteq 1..s.observedCut[d]
       /\ s.observedCut[d] <= s.observedTip[d] /\ s.observedTip[d] <= GwHead

ExclusiveReceipt ==
  \A i, j \in 1..GwHead :
      s.receipts[i] = s.receipts[j] => i = j
NoUnacceptedExposure ==
  \A d \in Authors :
      GrantView(d) \subseteq {s.receipts[i].item : i \in 1..GwHead}
NoUnfinalizedPaidRead ==
  \A d \in Authors :
      PaidView(d) \subseteq {s.receipts[i].item : i \in s.finalized}
NoResurrection ==
  \A d \in Authors : s.learned[d] \notin (GrantView(d) \cup PaidView(d))
SameFinalEvidence ==
  \A a,b \in Authors :
       /\ (s.observedFinal[a] = s.observedFinal[b] => RawFinal(a) = RawFinal(b))
       /\ ((s.observedFinal[a] = s.observedFinal[b] /\ s.learned[a] = s.learned[b])
            => PaidView(a) = PaidView(b))
NoDiscardStillAdmissible ==
  \A x \in s.discardedMaySend :
       x[3] < GwHead /\ OwnReceipt(x[1], x[2]) = {}

(* Revocation and immutable slots are action properties; TLC checks these
   over actual transitions, not by comparing only the current writer set. *)
AuthorityAndAppendOnly ==
  [] [ /\ \A i \in 1..GwHead : s'.receipts[i] = s.receipts[i]
       /\ \A i \in (GwHead+1)..Len(s'.receipts) : s'.receipts[i].writer \notin s.revoked
       /\ \A i \in (s'.finalized \ s.finalized) : s'.receipts[i].writer \notin s.revoked ]_vars

EverySaveResolves ==
  \A d \in Authors : (s.outcome[d] \in {"saved", "accepted"}) ~> (s.outcome[d] \in Terminal)
Bound == Len(s.receipts) <= 4 /\ \A d \in Authors : s.serial[d] <= 2
Bound3 == Len(s.receipts) <= 3 /\ \A d \in Authors : s.serial[d] <= 2
Bound1 == Len(s.receipts) <= 3 /\ \A d \in Authors : s.serial[d] <= 1
LiveBound == Bound1 /\ Cardinality(s.crashed) <= 1 /\ Cardinality(s.transientUsed) <= 1
LiveBoundNoRevoke == LiveBound /\ s.revoked = {}
LiveOne == LiveBound /\ s.outcome["B"] = "idle" /\ "B" \notin s.crashed
LiveOne2 == Len(s.receipts) <= 4 /\ s.serial["A"] <= 2 /\ s.serial["B"] = 0 /\ s.outcome["B"] = "idle" /\ "B" \notin s.crashed /\ Cardinality(s.crashed) <= 1 /\ Cardinality(s.transientUsed) <= 1
=============================================================================
