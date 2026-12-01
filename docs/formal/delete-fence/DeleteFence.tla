----------------------------- MODULE DeleteFence -----------------------------
EXTENDS Integers, FiniteSets
CONSTANTS Writers, Broken, BrokenCursor
VARIABLES epoch, phase, observed, bound, alive, records, cursor, lastOldWrite, desktop
vars == <<epoch, phase, observed, bound, alive, records, cursor, lastOldWrite, desktop>>
Init == /\ epoch = 0 /\ phase = "idle"
        /\ observed = [w \in Writers |-> -1] /\ bound = [w \in Writers |-> -1]
        /\ alive = Writers /\ records = {} /\ cursor = {} /\ lastOldWrite = FALSE /\ desktop = FALSE
ReadBegin(w) == /\ w \in alive /\ observed[w] = -1 /\ phase = "idle"
                /\ observed' = [observed EXCEPT ![w] = epoch]
                /\ UNCHANGED <<epoch, phase, bound, alive, records, cursor, lastOldWrite, desktop>>
Fold(w) == /\ w \in alive /\ observed[w] >= 0
           /\ (observed[w] = epoch \/ BrokenCursor)
           /\ cursor' = cursor \cup {observed[w]}
           /\ UNCHANGED <<epoch, phase, observed, bound, alive, records, lastOldWrite, desktop>>
Begin(w) == /\ w \in alive /\ observed[w] = epoch /\ bound[w] = -1 /\ phase = "idle"
            /\ bound' = [bound EXCEPT ![w] = observed[w]]
            /\ UNCHANGED <<epoch, phase, observed, alive, records, cursor, lastOldWrite, desktop>>
Vanish(w) == /\ w \in alive /\ alive' = alive \ {w}
             /\ UNCHANGED <<epoch, phase, observed, bound, records, cursor, lastOldWrite, desktop>>
Write(w) == /\ w \in alive /\ bound[w] >= 0
            /\ (bound[w] = epoch \/ Broken)
            /\ records' = records \cup {bound[w]}
            /\ lastOldWrite' = (bound[w] < epoch)
            /\ UNCHANGED <<epoch, phase, observed, bound, alive, cursor, desktop>>
Bump == /\ phase = "idle" /\ epoch' = epoch + 1 /\ phase' = "purge"
        /\ lastOldWrite' = FALSE /\ UNCHANGED <<observed, bound, alive, records, cursor, desktop>>
Purge == /\ phase = "purge" /\ records' = {} /\ cursor' = {} /\ phase' = "finish"
         /\ UNCHANGED <<epoch, observed, bound, alive, lastOldWrite, desktop>>
Finish == /\ phase = "finish" /\ phase' = "done"
          /\ UNCHANGED <<epoch, observed, bound, alive, records, cursor, lastOldWrite, desktop>>
Desktop == /\ phase = "done" /\ ~desktop /\ desktop' = TRUE
           /\ UNCHANGED <<epoch, phase, observed, bound, alive, records, cursor, lastOldWrite>>
Next == (\E w \in Writers : ReadBegin(w) \/ Fold(w) \/ Begin(w) \/ Vanish(w) \/ Write(w)) \/ Bump \/ Purge \/ Finish \/ Desktop
Spec == Init /\ [][Next]_vars /\ WF_vars(Bump) /\ WF_vars(Purge) /\ WF_vars(Finish) /\ WF_vars(Desktop)
NoOldAfterFinish == phase = "done" => \A r \in records : r >= epoch
NoOldCursorAfterPurge == phase \in {"finish", "done"} => \A c \in cursor : c >= epoch
NoStaleWrite == ~lastOldWrite
EventuallyDone == <> desktop
=============================================================================
