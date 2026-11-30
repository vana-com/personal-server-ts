---------------------------- MODULE PendingQueue ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
\* Isolates an extra real-code seam: ended runs can queue before upload. A new
\* run must eventually outrank its LOCAL pending predecessor as well as accepted
\* remote rows. PendingClock keeps the historical one-open-run bound; this model
\* admits two ended local runs. Raw future proposals are deliberately provisional.
\* The minimal accepted-only clamp + refusal is insufficient for this promise.
\* The proposed D extension seals queued runs in durable local begin order and
\* clamps again before first Send, even when no skew refusal would be needed.
\* Anchor variant keeps the current pending-inclusive begin clamp, with no
\* declaration, refusal, first-send clamp or mandatory queue publication order.
\* anchorBound adds declaration/refusal/hold only; the held receipts are proof history.
\* Its new restart step loses only the monotonic epoch (not durable run data).
\* All rows of the run are represented by bodyO. No crypto, SQL or CAS.
CONSTANT Design, Mode, MaxT
ASSUME Design \in {"D","cap","anchor","anchorWait","anchorBound"} /\ Mode \in {"good","minimal","noSealClamp","rewriteAccepted","noPending","backwards","wall","future","noRefuse"} /\ MaxT \in 2..5
Runs == {1,2}
Max2(a,b) == IF a > b THEN a ELSE b
Min2(a,b) == IF a < b THEN a ELSE b
VARIABLES t, begun, ended, accepted, o, bodyO, snap, queue, sent, off, finality
VARIABLES held, heldAt
VARIABLES anchorRegistry, anchorMonotonic, monotonic, anchorValid
holds == <<held,heldAt>>
vars == <<held,heldAt,t,begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality,
          anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
\* Registry time at receipt plus monotonic elapsed. Tick admits sleep, never fast elapsed.
Anchored == Design \in {"anchor","anchorWait","anchorBound"}
Estimate == IF Mode = "wall" THEN t+2 ELSE anchorRegistry + monotonic - anchorMonotonic
\* External accepted data can predate the new clock rule. It is not a new local run.
Bounded == Design = "anchorBound"
BoundTolerance == 0
ToleranceOne == 1
ToleranceWide == 3
InheritedO == IF Mode = "future" THEN 4 ELSE 0
\* Any gateway response refreshes the estimate without moving it backwards.
Refresh(response) == /\ Anchored /\ response \in 1..t
           /\ anchorRegistry' = (IF Mode = "backwards" THEN response ELSE
                Max2(IF anchorValid THEN Estimate ELSE 0,response))
           /\ anchorMonotonic' = monotonic /\ anchorValid' = TRUE
           /\ UNCHANGED <<t,begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality,monotonic>>
  /\ UNCHANGED holds
\* Restart option b: lose the monotonic epoch; block new stamps until contact.
\* Existing durable run stamps survive. Unstamped collection is outside this abstraction.
Restart == /\ Anchored /\ anchorValid
           /\ anchorValid' = FALSE /\ monotonic' = 0 /\ anchorMonotonic' = 0
           /\ UNCHANGED <<t,begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality,anchorRegistry>>
  /\ UNCHANGED holds
Pair(stamp,r) == stamp * 4 + r
Eff(r) == IF Design = "cap" THEN Min2(o[r],finality[r]) ELSE o[r]
AcceptedPairs == {Pair(Eff(r),r) : r \in accepted} \cup {Pair(InheritedO,0)}
\* Existing begin clamp includes the device's pending predecessors.
ClampPairs == AcceptedPairs \cup
  (IF Anchored /\ Mode # "noPending" THEN {Pair(o[r],r) : r \in begun} ELSE {})
Hwm == CHOOSE m \in ClampPairs : \A n \in ClampPairs : n <= m
Clamp(r,c) == IF Pair(c,r) > Hwm THEN c
              ELSE IF r > Hwm % 4 THEN Hwm \div 4 ELSE Hwm \div 4 + 1
\* No synthesized tick: losing the held run-id tie blocks Begin until Estimate > held.o.
\* If held.o > Estimate and the id wins, copying held.o is allowed (checked separately).
CanBegin(r) == Pair(Estimate,r) > Hwm \/ r > Hwm % 4
Start(r,c) == IF Design \in {"anchorWait","anchorBound"} THEN Max2(c,Hwm \div 4) ELSE Clamp(r,c)
Init == /\ held = {} /\ heldAt = [r \in Runs |-> 0]
        /\ t = 1 /\ begun = {} /\ ended = {} /\ accepted = {}
        /\ o = [r \in Runs |-> 0] /\ bodyO = o /\ snap = [r \in Runs |-> {}]
        /\ queue = <<>> /\ sent = 0 /\ off \in {0,-2}
        /\ finality = [r \in Runs |-> 0]
        /\ anchorRegistry = 1 /\ anchorMonotonic = 0 /\ monotonic = 0 /\ anchorValid = TRUE
Tick == /\ t < MaxT /\ t' = t + 1
        /\ monotonic' \in IF Anchored THEN {monotonic,monotonic+1} ELSE {monotonic}
        /\ UNCHANGED <<anchorRegistry,anchorMonotonic,anchorValid>>
        /\ UNCHANGED <<begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality>>
  /\ UNCHANGED holds
\* Begin can follow an ended-but-unaccepted run (the production retainedRuns path).
Begin(r) ==
  /\ r \notin begun /\ begun \subseteq ended
  /\ (~Anchored \/ anchorValid)
  /\ (Design \notin {"anchorWait","anchorBound"} \/ CanBegin(r))
  /\ begun' = begun \cup {r}
  /\ o' = [o EXCEPT ![r] = Start(r,IF Anchored THEN Estimate ELSE t+2+off)]
  /\ bodyO' = [bodyO EXCEPT ![r] = o'[r]]
  /\ snap' = [snap EXCEPT ![r] = begun]
  /\ queue' = Append(queue,r)
  /\ UNCHANGED <<t,ended,accepted,sent,off,finality>>
  /\ UNCHANGED <<anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
  /\ UNCHANGED holds
End(r) == /\ r \in begun \ ended /\ ended' = ended \cup {r}
          /\ UNCHANGED <<t,begun,accepted,o,bodyO,snap,queue,sent,off,finality>>
          /\ UNCHANGED <<anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
  /\ UNCHANGED holds
\* Stable begin order, NOT a sort on mutable provisional (o,runId). The retry
\* cannot swap two queued runs. Seal rewrites only a never-accepted run's rows.
Send(r) ==
  /\ r \in ended \ accepted /\ sent = 0
  /\ (r \notin held \/ t >= o[r])
  /\ (Anchored \/ Mode = "minimal" \/ \A i \in 1..Len(queue) :
        (queue[i] = r => \A j \in 1..(i-1) : queue[j] \in accepted))
  /\ LET c == IF Anchored \/ Mode \in {"minimal","noSealClamp"} THEN o[r] ELSE Clamp(r,o[r])
     IN /\ o' = [o EXCEPT ![r] = c]
        /\ bodyO' = [bodyO EXCEPT ![r] = c]
  /\ sent' = r
  /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,off,finality>>
  /\ UNCHANGED <<anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
  /\ UNCHANGED holds
\* For bound, o[sent] is the public declaration frozen at Send, bodyO its hash commitment.
\* Neither changes during a hold. The gateway reads the declaration, not ciphertext.
Accept == /\ sent # 0
          /\ (IF Bounded THEN Mode = "noRefuse" \/ o[sent] <= t + BoundTolerance
               ELSE Design \in {"cap","anchor","anchorWait"} \/ o[sent] <= t)
          /\ (Design \in {"D","anchor","anchorWait","anchorBound"} \/ \A r \in accepted : finality[r] < t)
          /\ accepted' = accepted \cup {sent} /\ sent' = 0
          /\ finality' = [finality EXCEPT ![sent] = t]
          /\ anchorRegistry' = IF Anchored THEN
               Max2(IF anchorValid THEN Estimate ELSE 0,t) ELSE anchorRegistry
          /\ anchorMonotonic' = IF Anchored THEN monotonic ELSE anchorMonotonic
          /\ anchorValid' = IF Anchored THEN TRUE ELSE anchorValid
          /\ UNCHANGED monotonic
          /\ UNCHANGED <<t,begun,ended,o,bodyO,snap,queue,off>>
  /\ UNCHANGED holds
RefuseD == /\ Design = "D" /\ sent # 0 /\ o[sent] > t
          /\ off' = -2
          /\ o' = [o EXCEPT ![sent] = Clamp(sent,t)]
          /\ bodyO' = [bodyO EXCEPT ![sent] = o'[sent]]
          /\ sent' = 0
          /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,finality>>
          /\ UNCHANGED <<anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
  /\ UNCHANGED holds
RefuseBound == /\ Bounded /\ Mode # "noRefuse" /\ sent # 0
               /\ o[sent] > t + BoundTolerance
               /\ held' = held \cup {sent}
               /\ heldAt' = [heldAt EXCEPT ![sent] = IF heldAt[sent] = 0 THEN t ELSE heldAt[sent]]
               /\ sent' = 0
               /\ UNCHANGED <<t,begun,ended,accepted,o,bodyO,snap,queue,off,finality>>
               /\ anchorRegistry' = Max2(IF anchorValid THEN Estimate ELSE 0,t)
               /\ anchorMonotonic' = monotonic /\ anchorValid' = TRUE
               /\ UNCHANGED monotonic
\* Intentional mutant of the accepted immutability promise.
Retake(r) == /\ Mode = "rewriteAccepted" /\ r \in accepted
             /\ o' = [o EXCEPT ![r] = o[r]+1]
             /\ bodyO' = [bodyO EXCEPT ![r] = o'[r]]
             /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,sent,off,finality>>
  /\ UNCHANGED <<anchorRegistry,anchorMonotonic,monotonic,anchorValid>>
  /\ UNCHANGED holds
Next == \/ (\E response \in 1..t : Refresh(response))
        \/ Restart \/ Tick
        \/ (\E r \in Runs : Begin(r) \/ End(r) \/ Send(r) \/ Retake(r))
        \/ Accept \/ RefuseD \/ RefuseBound
Spec == Init /\ [][Next]_vars
TypeOK == /\ t \in 1..MaxT /\ accepted \subseteq ended /\ ended \subseteq begun
          /\ begun \subseteq Runs /\ sent \in Runs \cup {0}
          /\ held \subseteq ended /\ \A r \in held : heldAt[r] \in 1..t
          /\ \A r \in Runs : bodyO[r] = o[r]
BeginAfterPendingWins == \A r,q \in accepted : q \in snap[r] => Pair(Eff(r),r) > Pair(Eff(q),q)
DragAccepted == \A r \in accepted : Eff(r) <= finality[r]
AcceptedImmutable == [][\A r \in accepted : o'[r] = o[r]]_vars
\* The anchor estimate may be safe even while a clamped run stamp is in the future.
AnchorBound == anchorValid => Estimate <= t
AnchorNeverBackwards == [][(anchorValid /\ anchorValid') =>
  anchorRegistry' + monotonic' - anchorMonotonic' >= Estimate]_vars
\* Must be reachable: two queued runs BOTH accepted, including reverse-sorting ids.
\* Expected violation: run 2 ended, run 1 would lose a same-tick tie and is blocked.
NoBeginWait == ~(Design = "anchorWait" /\ anchorValid /\ 2 \in ended /\ 1 \notin begun
                 /\ Estimate = o[2] /\ ~CanBegin(1))
\* Stronger witness: both accepted in reverse id order, so waiting can complete.
NoReverseAccepted == ~(accepted = Runs /\ queue = <<2,1>>)
DragEff == InheritedO <= t /\ DragAccepted
NoTwoAccepted == Cardinality(accepted) < 2
DragAcceptedWithinTolerance == \A r \in accepted : o[r] <= finality[r] + BoundTolerance
NoRefusalOnFreshData == InheritedO = 0 => held = {} /\
  (sent # 0 => o[sent] <= t + BoundTolerance)
HoldDistance == \A r \in held :
  Max2(o[r]-heldAt[r],0) <= Max2(InheritedO-heldAt[r],0)
HoldReady == \A r \in held : t >= o[r] => o[r] <= t + BoundTolerance
HeldStampFixed == [][\A r \in held : o'[r] = o[r] /\ bodyO'[r] = bodyO[r]]_vars
NoHeldAccepted == held \cap accepted = {}
NoHeldPairAccepted == ~(accepted = Runs /\ held = Runs)
=============================================================================
