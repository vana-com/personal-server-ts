----------------------------- MODULE DeleteFence -----------------------------
EXTENDS Integers, FiniteSets
CONSTANTS w1, w2, s1, s2, Broken, BrokenScope
Writers == {w1, w2}
Scopes == {s1, s2}
Scope(w) == IF w = w1 THEN s1 ELSE s2
VARIABLES global, epoch, phase, target, bound, alive, records, lastOldWrite, desktop
vars == <<global, epoch, phase, target, bound, alive, records, lastOldWrite, desktop>>
Init == /\ global = 0 /\ epoch = [s \in Scopes |-> 0]
        /\ phase = "idle" /\ target = "none"
        /\ bound = [w \in Writers |-> <<-1, -1>>]
        /\ alive = Writers /\ records = {} /\ lastOldWrite = FALSE /\ desktop = FALSE
Begin(w) == /\ w \in alive /\ bound[w][1] = -1 /\ phase = "idle"
            /\ bound' = [bound EXCEPT ![w] = <<global, epoch[Scope(w)]>>]
            /\ UNCHANGED <<global, epoch, phase, target, alive, records, lastOldWrite, desktop>>
Vanish(w) == /\ w \in alive /\ alive' = alive \ {w}
             /\ UNCHANGED <<global, epoch, phase, target, bound, records, lastOldWrite, desktop>>
Write(w) == /\ w \in alive /\ bound[w][1] >= 0
            /\ ((bound[w][1] = global /\ bound[w][2] = epoch[Scope(w)]) \/ Broken)
            /\ records' = records \cup {<<Scope(w), bound[w][1], bound[w][2]>>}
            /\ lastOldWrite' = (bound[w][1] < global \/ bound[w][2] < epoch[Scope(w)])
            /\ UNCHANGED <<global, epoch, phase, target, bound, alive, desktop>>
Bump(t) == /\ phase = "idle" /\ t \in Scopes \cup {"all"}
           /\ global' = IF t = "all" \/ BrokenScope THEN global + 1 ELSE global
           /\ epoch' = IF t = "all" THEN epoch ELSE [epoch EXCEPT ![t] = @ + 1]
           /\ phase' = "purge" /\ target' = t /\ lastOldWrite' = FALSE
           /\ UNCHANGED <<bound, alive, records, desktop>>
Purge == /\ phase = "purge"
         /\ records' = IF target = "all" THEN {} ELSE {r \in records : r[1] # target}
         /\ phase' = "finish"
         /\ UNCHANGED <<global, epoch, target, bound, alive, lastOldWrite, desktop>>
Finish == /\ phase = "finish" /\ phase' = "done"
          /\ UNCHANGED <<global, epoch, target, bound, alive, records, lastOldWrite, desktop>>
Desktop == /\ phase = "done" /\ ~desktop /\ desktop' = TRUE
           /\ UNCHANGED <<global, epoch, phase, target, bound, alive, records, lastOldWrite>>
AnyBump == \E t \in Scopes \cup {"all"} : Bump(t)
Next == (\E w \in Writers : Begin(w) \/ Vanish(w) \/ Write(w)) \/ AnyBump \/ Purge \/ Finish \/ Desktop
Spec == Init /\ [][Next]_vars /\ WF_vars(AnyBump) /\ WF_vars(Purge) /\ WF_vars(Finish) /\ WF_vars(Desktop)
NoOldAfterFinish == phase = "done" => \A r \in records : r[2] = global /\ r[3] = epoch[r[1]]
NoStaleWrite == ~lastOldWrite
UnrelatedStillCurrent == \A w \in Writers :
  (phase # "idle" /\ target # "all" /\ target # Scope(w) /\ bound[w][1] >= 0)
    => (bound[w][1] = global /\ bound[w][2] = epoch[Scope(w)])
EventuallyDone == <> desktop
=============================================================================
