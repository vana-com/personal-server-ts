----------------------------- MODULE DeleteFence -----------------------------
EXTENDS Integers, FiniteSets
CONSTANTS Writers, Broken
VARIABLES epoch, phase, bound, alive, records, lastOldWrite, desktop
vars == <<epoch, phase, bound, alive, records, lastOldWrite, desktop>>
Init == /\ epoch = 0 /\ phase = "idle" /\ bound = [w \in Writers |-> -1]
        /\ alive = Writers /\ records = {} /\ lastOldWrite = FALSE /\ desktop = FALSE
Begin(w) == /\ w \in alive /\ bound[w] = -1 /\ phase = "idle"
            /\ bound' = [bound EXCEPT ![w] = epoch]
            /\ UNCHANGED <<epoch, phase, alive, records, lastOldWrite, desktop>>
Vanish(w) == /\ w \in alive /\ alive' = alive \ {w}
             /\ UNCHANGED <<epoch, phase, bound, records, lastOldWrite, desktop>>
Write(w) == /\ w \in alive /\ bound[w] >= 0
            /\ (bound[w] = epoch \/ Broken)
            /\ records' = records \cup {bound[w]}
            /\ lastOldWrite' = (bound[w] < epoch)
            /\ UNCHANGED <<epoch, phase, bound, alive, desktop>>
Bump == /\ phase = "idle" /\ epoch' = epoch + 1 /\ phase' = "purge"
        /\ lastOldWrite' = FALSE /\ UNCHANGED <<bound, alive, records, desktop>>
Purge == /\ phase = "purge" /\ records' = {} /\ phase' = "finish"
         /\ UNCHANGED <<epoch, bound, alive, lastOldWrite, desktop>>
Finish == /\ phase = "finish" /\ phase' = "done"
          /\ UNCHANGED <<epoch, bound, alive, records, lastOldWrite, desktop>>
Desktop == /\ phase = "done" /\ ~desktop /\ desktop' = TRUE
           /\ UNCHANGED <<epoch, phase, bound, alive, records, lastOldWrite>>
Next == (\E w \in Writers : Begin(w) \/ Vanish(w) \/ Write(w)) \/ Bump \/ Purge \/ Finish \/ Desktop
Spec == Init /\ [][Next]_vars /\ WF_vars(Bump) /\ WF_vars(Purge) /\ WF_vars(Finish) /\ WF_vars(Desktop)
NoOldAfterFinish == phase = "done" => \A r \in records : r >= epoch
NoStaleWrite == ~lastOldWrite
EventuallyDone == <> desktop
=============================================================================
