-------------------- MODULE SourceDeleteProtocol --------------------
EXTENDS FiniteSets

(* Both configurations check the fence before writing. DrainWriters controls
   whether deletion waits for the critical sections of admitted writers.
   A writer spends "admitted" through commit inside its transaction, seal, or
   connection queue. The two synchronous SQLite writers share the transaction. *)
CONSTANT DrainWriters

Selected == "selected"
Other == "other"
Sources == {Selected, Other}
Writers == {"canonical", "registration", "legacy", "local"}
Sections == [canonical |-> "sqlite", registration |-> "sqlite",
             legacy |-> "seal", local |-> "queue"]
Phases == {"start", "fenced", "drained", "pass1", "pass2", "reset",
           "crashed", "success", "refused"}

VARIABLES phase, intent, writers, data, nullBinding, nullHeldSources, repairRequired
vars == <<phase, intent, writers, data, nullBinding, nullHeldSources, repairRequired>>

Init ==
  /\ phase = "start"
  /\ intent = FALSE
  /\ writers = [w \in Writers |-> "ready"]
  /\ data = [w \in Writers |-> IF w = "legacy" THEN Sources ELSE {Other}]
  /\ nullBinding = "unbound"
  /\ repairRequired \in BOOLEAN
  /\ nullHeldSources = IF repairRequired THEN Sources ELSE {Selected}

(* Inspect held streams and verified declarations before any durable action.
   An unambiguous binding is backed by existing selected-source records.
   A mixed/unknown one leaves the binding, data and intent unchanged. *)
RefuseBeforeWrite ==
  /\ phase = "start"
  /\ repairRequired
  /\ phase' = "refused"
  /\ UNCHANGED <<intent, writers, data, nullBinding, nullHeldSources, repairRequired>>

PersistIntentAndFence ==
  /\ phase = "start"
  /\ ~repairRequired
  /\ (~DrainWriters \/
      (writers["canonical"] # "admitted" /\ writers["registration"] # "admitted"))
  /\ intent' = TRUE
  /\ nullBinding' = "selected"
  /\ phase' = "fenced"
  /\ UNCHANGED <<writers, data, nullHeldSources, repairRequired>>

DrainCriticalSections ==
  /\ phase = "fenced"
  /\ (~DrainWriters \/ \A w \in Writers: writers[w] # "admitted")
  /\ phase' = "drained"
  /\ UNCHANGED <<intent, writers, data, nullBinding, nullHeldSources, repairRequired>>

DeletePass1 ==
  /\ phase = "drained"
  /\ data' = [data EXCEPT !["legacy"] = @ \ {Selected}]
  /\ phase' = "pass1"
  /\ UNCHANGED <<intent, writers, nullBinding, nullHeldSources, repairRequired>>

DeletePass2 ==
  /\ phase = "pass1"
  /\ data' = [data EXCEPT !["legacy"] = @ \ {Selected}]
  /\ phase' = "pass2"
  /\ UNCHANGED <<intent, writers, nullBinding, nullHeldSources, repairRequired>>

FinalReset ==
  /\ phase = "pass2"
  /\ data' = [w \in Writers |-> IF w = "legacy" THEN data[w] ELSE data[w] \ {Selected}]
  /\ nullBinding' = "reset"
  /\ nullHeldSources' = nullHeldSources \ {Selected}
  /\ phase' = "reset"
  /\ UNCHANGED <<intent, writers, repairRequired>>

CompleteAndRelease ==
  /\ phase = "reset"
  /\ phase' = "success"
  /\ intent' = FALSE
  /\ UNCHANGED <<writers, data, nullBinding, nullHeldSources, repairRequired>>

CheckWriter(w) ==
  /\ writers[w] = "ready"
  /\ phase \notin {"crashed", "success", "refused"}
  /\ ~intent
  /\ \A p \in Writers: Sections[p] = Sections[w] => writers[p] # "admitted"
  /\ writers' = [writers EXCEPT ![w] = "admitted"]
  /\ UNCHANGED <<phase, intent, data, nullBinding, nullHeldSources, repairRequired>>

CommitWriter(w) ==
  /\ writers[w] = "admitted"
  /\ phase # "success"
  /\ data' = [data EXCEPT ![w] = @ \cup {Selected}]
  /\ writers' = [writers EXCEPT ![w] = "done"]
  /\ UNCHANGED <<phase, intent, nullBinding, nullHeldSources, repairRequired>>

Crash ==
  /\ phase \in {"fenced", "drained", "pass1", "pass2", "reset"}
  /\ phase' = "crashed"
  /\ writers' = [w \in Writers |-> IF writers[w] = "admitted" THEN "ready" ELSE writers[w]]
  /\ UNCHANGED <<intent, data, nullBinding, nullHeldSources, repairRequired>>

Restart ==
  /\ phase = "crashed"
  /\ phase' = "fenced"
  /\ UNCHANGED <<intent, writers, data, nullBinding, nullHeldSources, repairRequired>>

Next ==
  \/ PersistIntentAndFence \/ RefuseBeforeWrite \/ DrainCriticalSections
  \/ DeletePass1 \/ DeletePass2 \/ FinalReset \/ CompleteAndRelease
  \/ Crash \/ Restart
  \/ \E w \in Writers: CheckWriter(w) \/ CommitWriter(w)

TypeOK ==
  /\ phase \in Phases
  /\ intent \in BOOLEAN
  /\ writers \in [Writers -> {"ready", "admitted", "done"}]
  /\ data \in [Writers -> SUBSET Sources]
  /\ nullBinding \in {"unbound", "selected", "reset"}
  /\ repairRequired \in BOOLEAN
  /\ nullHeldSources \in SUBSET Sources

SelectedSourceOnly ==
  /\ \A w \in Writers: Other \in data[w]
  /\ repairRequired => Other \in nullHeldSources
CleanSuccess ==
  phase = "success" =>
    /\ ~intent
    /\ nullBinding = "reset"
    /\ Selected \notin nullHeldSources
    /\ \A w \in Writers: Selected \notin data[w]
RefusalBeforeDurableChange ==
  phase = "refused" =>
    /\ ~intent
    /\ nullBinding = "unbound"
    /\ repairRequired
    /\ nullHeldSources = Sources
FenceHasIntent ==
  intent <=> phase \in {"fenced", "drained", "pass1", "pass2", "reset", "crashed"}

Spec == Init /\ [][Next]_vars
=====================================================================
