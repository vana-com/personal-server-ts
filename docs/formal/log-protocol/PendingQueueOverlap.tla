------------------------ MODULE PendingQueueOverlap ------------------------
EXTENDS PendingQueue
\* Production permits overlapping collectors. The first open run may have no
\* materialized record yet: Begin must hold every begun run's durable stamp.
\* PendingQueue.ClampPairs already contains ALL begun runs, including open ones.
\* The only change is removing `begun \subseteq ended` from the Begin guard.
BeginOverlap(r) ==
  /\ r \notin begun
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
\* Mutant excludes only open predecessors, retaining ended pending runs.
EndedHwm == LET pairs == AcceptedPairs \cup {Pair(o[r],r) : r \in ended}
            IN CHOOSE m \in pairs : \A n \in pairs : n <= m
NextOverlap == \/ (\E response \in 1..t : Refresh(response))
               \/ Restart \/ Tick
               \/ (\E r \in Runs : BeginOverlap(r) \/ End(r) \/ Send(r) \/ Retake(r))
               \/ Accept \/ RefuseD \/ RefuseBound
NoTwoOpen == Cardinality(begun \ ended) < 2
SpecOverlap == Init /\ [][NextOverlap]_vars
=============================================================================
