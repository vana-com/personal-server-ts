---------------------------- MODULE PendingQueue ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
\* Isolates an extra real-code seam: ended runs can queue before upload. A new
\* run must eventually outrank its LOCAL pending predecessor as well as accepted
\* remote rows. PendingClock keeps the historical one-open-run bound; this model
\* admits two ended local runs. Raw future proposals are deliberately provisional.
\* The minimal accepted-only clamp + refusal is insufficient for this promise.
\* The proposed D extension seals queued runs in durable local begin order and
\* clamps again before first Send, even when no skew refusal would be needed.
\* All rows of the run are represented by bodyO. No crypto, SQL, crashes or CAS.
CONSTANT Design, Mode, MaxT
ASSUME Design \in {"D","cap"} /\ Mode \in {"good","minimal","noSealClamp","rewriteAccepted"} /\ MaxT \in 2..4
Runs == {1,2}
Max2(a,b) == IF a > b THEN a ELSE b
Min2(a,b) == IF a < b THEN a ELSE b
VARIABLES t, begun, ended, accepted, o, bodyO, snap, queue, sent, off, finality
vars == <<t,begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality>>
Pair(stamp,r) == stamp * 4 + r
Eff(r) == IF Design = "cap" THEN Min2(o[r],finality[r]) ELSE o[r]
AcceptedPairs == {Pair(Eff(r),r) : r \in accepted} \cup {0}
Hwm == CHOOSE m \in AcceptedPairs : \A n \in AcceptedPairs : n <= m
Clamp(r,c) == IF Pair(c,r) > Hwm THEN c
              ELSE IF r > Hwm % 4 THEN Hwm \div 4 ELSE Hwm \div 4 + 1
Init == /\ t = 1 /\ begun = {} /\ ended = {} /\ accepted = {}
        /\ o = [r \in Runs |-> 0] /\ bodyO = o /\ snap = [r \in Runs |-> {}]
        /\ queue = <<>> /\ sent = 0 /\ off \in {0,-2}
        /\ finality = [r \in Runs |-> 0]
Tick == /\ t < MaxT /\ t' = t + 1
        /\ UNCHANGED <<begun,ended,accepted,o,bodyO,snap,queue,sent,off,finality>>
\* Begin can follow an ended-but-unaccepted run (the production retainedRuns path).
Begin(r) ==
  /\ r \notin begun /\ begun \subseteq ended
  /\ begun' = begun \cup {r} /\ o' = [o EXCEPT ![r] = Clamp(r,t+2+off)]
  /\ bodyO' = [bodyO EXCEPT ![r] = o'[r]]
  /\ snap' = [snap EXCEPT ![r] = begun]
  /\ queue' = Append(queue,r)
  /\ UNCHANGED <<t,ended,accepted,sent,off,finality>>
End(r) == /\ r \in begun \ ended /\ ended' = ended \cup {r}
          /\ UNCHANGED <<t,begun,accepted,o,bodyO,snap,queue,sent,off,finality>>
\* Stable begin order, NOT a sort on mutable provisional (o,runId). The retry
\* cannot swap two queued runs. Seal rewrites only a never-accepted run's rows.
Send(r) ==
  /\ r \in ended \ accepted /\ sent = 0
  /\ (Mode = "minimal" \/ \A i \in 1..Len(queue) :
        (queue[i] = r => \A j \in 1..(i-1) : queue[j] \in accepted))
  /\ LET c == IF Mode \in {"minimal","noSealClamp"} THEN o[r] ELSE Clamp(r,o[r])
     IN /\ o' = [o EXCEPT ![r] = c]
        /\ bodyO' = [bodyO EXCEPT ![r] = c]
  /\ sent' = r
  /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,off,finality>>
Accept == /\ sent # 0 /\ (Design = "cap" \/ o[sent] <= t)
          /\ (Design = "D" \/ \A r \in accepted : finality[r] < t)
          /\ accepted' = accepted \cup {sent} /\ sent' = 0
          /\ finality' = [finality EXCEPT ![sent] = t]
          /\ UNCHANGED <<t,begun,ended,o,bodyO,snap,queue,off>>
Refuse == /\ Design = "D" /\ sent # 0 /\ o[sent] > t
          /\ off' = -2
          /\ o' = [o EXCEPT ![sent] = Clamp(sent,t)]
          /\ bodyO' = [bodyO EXCEPT ![sent] = o'[sent]]
          /\ sent' = 0
          /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,finality>>
\* Intentional mutant of the accepted immutability promise.
Retake(r) == /\ Mode = "rewriteAccepted" /\ r \in accepted
             /\ o' = [o EXCEPT ![r] = o[r]+1]
             /\ bodyO' = [bodyO EXCEPT ![r] = o'[r]]
             /\ UNCHANGED <<t,begun,ended,accepted,snap,queue,sent,off,finality>>
Next == \/ Tick \/ \E r \in Runs : Begin(r) \/ End(r) \/ Send(r) \/ Retake(r)
        \/ Accept \/ Refuse
Spec == Init /\ [][Next]_vars
TypeOK == /\ t \in 1..MaxT /\ accepted \subseteq ended /\ ended \subseteq begun
          /\ begun \subseteq Runs /\ sent \in Runs \cup {0}
          /\ \A r \in Runs : bodyO[r] = o[r]
BeginAfterPendingWins == \A r,q \in accepted : q \in snap[r] => Pair(Eff(r),r) > Pair(Eff(q),q)
DragAccepted == \A r \in accepted : Eff(r) <= t
AcceptedImmutable == [][\A r \in accepted : o'[r] = o[r]]_vars
\* Must be reachable: two queued runs BOTH accepted, including reverse-sorting ids.
NoTwoAccepted == Cardinality(accepted) < 2
=============================================================================
