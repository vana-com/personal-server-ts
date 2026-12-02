-------------------- MODULE SourceDeleteProtocol --------------------
EXTENDS FiniteSets

(* Each initial state chooses the writer to interleave with the delete.
   Enrollment and durable store erasure are separate checks. The fault
   configs omit writer enrollment, store erasure, the drain, or the
   first-baseline hold or early switched reservation independently. *)
CONSTANTS DrainWriters, UnenrolledWriter, SkippedStore, HoldFirstBaseline, ReserveBeforeAdmission

Selected == "selected"
Other == "other"
Sources == {Selected, Other}
Effects == [canonical |-> {"records"},
            registration |-> {"binding"},
            legacy |-> {"files"},
            chunk |-> {"upload"},
            finalize |-> {"files", "upload"},
            attachment |-> {"attachments"},
            replica |-> {"replicaHistory", "replicaBytes"},
            replicaStage |-> {"replicaStaging", "replicaBytes"},
            additions |-> {"additions"},
            ledger |-> {"sidecar"},
            local |-> {"localRows"},
            localBlob |-> {"localBlobs"},
            seed |-> {"seedStaging"}]
Writers == DOMAIN Effects
Stores == UNION {Effects[w] : w \in Writers}
ReplicaWriters == {"replica", "replicaStage"}
LocalWriters == {"local", "localBlob", "seed"}
SQLiteWriters == {"canonical", "registration", "attachment"} \cup ReplicaWriters
ReplicaStores == UNION {Effects[w] : w \in ReplicaWriters}
LocalStores == UNION {Effects[w] : w \in LocalWriters}
ScopeStores == {"files", "upload", "additions", "sidecar"}
RecordStores == {"records", "binding", "attachments"}
Phases == {"start", "switchedAdmitted", "fenced", "drained", "scopes", "reset", "crashed", "success", "refused"}
ReplicaStates == {"off", "awaitingBaseline", "baselined"}

VARIABLES phase, intent, writer, status, data, nullBinding, nullHeld,
  ambiguous, replicaState, switched, switchedMarker
vars == <<phase, intent, writer, status, data, nullBinding, nullHeld,
  ambiguous, replicaState, switched, switchedMarker>>
WriterAllowed ==
  /\ (writer \in ReplicaWriters => replicaState = "baselined")
  /\ (writer \in LocalWriters => switched)

Init ==
  /\ phase = "start"
  /\ intent = FALSE
  /\ switchedMarker = FALSE
  /\ writer \in Writers
  /\ status = "ready"
  /\ ambiguous \in BOOLEAN
  /\ replicaState \in ReplicaStates
  /\ switched \in BOOLEAN
  /\ data = [s \in Stores |->
        IF (s \in ReplicaStores /\ replicaState # "baselined") \/
           (s \in LocalStores /\ ~switched)
        THEN {Other} ELSE Sources]
  /\ nullBinding = "unbound"
  /\ nullHeld = IF ambiguous THEN Sources ELSE {Selected}

RefuseBeforeWrite ==
  /\ phase = "start"
  /\ ambiguous \/ replicaState # "off" \/ switched
  /\ phase' = "refused"
  /\ UNCHANGED <<intent, writer, status, data, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

PersistIntentAndFence ==
  /\ phase = "start"
  /\ ~(ambiguous \/ replicaState # "off" \/ switched)
  /\ (~DrainWriters \/ writer \notin SQLiteWriters \/ status # "admitted")
  /\ intent' = TRUE
  /\ nullBinding' = "selected"
  /\ phase' = "fenced"
  /\ UNCHANGED <<writer, status, data, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

(* The host holds the stream-sync writer. Closing its in-process marker
   and checking the replica schema are synchronous, with no scheduling
   point between them. Planning and saving the intent can then suspend. *)
AdmitSwitchedDelete ==
  /\ phase = "start"
  /\ switched /\ ~ambiguous /\ replicaState = "off"
  /\ phase' = "switchedAdmitted"
  /\ switchedMarker' = ReserveBeforeAdmission
  /\ UNCHANGED <<intent, writer, status, data, nullBinding, nullHeld, ambiguous, replicaState, switched>>

(* The same boot can run a replica write after that schema check returned.
   Model replica activation and one committing payload write at this cut. *)
CommitReplicaAtAdmissionCut ==
  /\ phase = "switchedAdmitted"
  /\ ~switchedMarker
  /\ replicaState = "off"
  /\ writer \in ReplicaWriters
  /\ status = "ready"
  /\ replicaState' = "baselined"
  /\ status' = "done"
  /\ data' = [s \in Stores |-> IF s \in Effects[writer] THEN data[s] \cup {Selected} ELSE data[s]]
  /\ UNCHANGED <<phase, intent, writer, nullBinding, nullHeld, ambiguous, switched, switchedMarker>>

PersistSwitchedIntent ==
  /\ phase = "switchedAdmitted"
  /\ (~DrainWriters \/ writer \notin SQLiteWriters \/ status # "admitted")
  /\ intent' = TRUE
  /\ switchedMarker' = TRUE
  /\ nullBinding' = "selected"
  /\ phase' = "fenced"
  /\ UNCHANGED <<writer, status, data, nullHeld, ambiguous, replicaState, switched>>

(* A saved delete can outlive the storage-mode switch. Local writers become
   eligible but their new admission still has to check that same intent. *)
EnableLocal ==
  /\ intent
  /\ ~switched
  /\ switched' = TRUE
  /\ UNCHANGED <<phase, intent, writer, status, data, nullBinding, nullHeld, ambiguous, replicaState, switchedMarker>>

DrainCriticalSections ==
  /\ phase = "fenced"
  /\ (~DrainWriters \/ status # "admitted" \/ writer = UnenrolledWriter)
  /\ phase' = "drained"
  /\ UNCHANGED <<intent, writer, status, data, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

Erase(stores) ==
  [s \in Stores |-> IF s \in stores \ {SkippedStore} THEN data[s] \ {Selected} ELSE data[s]]

EraseScopeStores ==
  /\ phase = "drained"
  /\ data' = Erase(ScopeStores)
  /\ phase' = "scopes"
  /\ UNCHANGED <<intent, writer, status, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

FinalReset ==
  /\ phase = "scopes"
  /\ data' = Erase(RecordStores \cup (IF switchedMarker THEN LocalStores ELSE {}))
  /\ nullBinding' = "reset"
  /\ nullHeld' = nullHeld \ {Selected}
  /\ phase' = "reset"
  /\ UNCHANGED <<intent, writer, status, ambiguous, replicaState, switched, switchedMarker>>

CompleteAndRelease ==
  /\ phase = "reset"
  /\ phase' = "success"
  /\ intent' = FALSE
  /\ switchedMarker' = FALSE
  /\ UNCHANGED <<writer, status, data, nullBinding, nullHeld, ambiguous, replicaState, switched>>

(* The journal's baseline capture reads the store predicate in its
   transaction. Restart can enable replication while a delete is owed. *)
FirstReplicaBaseline ==
  /\ phase # "crashed"
  /\ replicaState = "awaitingBaseline"
  /\ ~switchedMarker
  /\ ~HoldFirstBaseline \/ ~intent
  /\ replicaState' = "baselined"
  /\ data' = [data EXCEPT !["replicaHistory"] = data["records"]]
  /\ UNCHANGED <<phase, intent, writer, status, nullBinding, nullHeld, ambiguous, switched, switchedMarker>>

CheckWriter ==
  /\ status = "ready"
  /\ phase \notin {"crashed", "success", "refused"}
  /\ WriterAllowed
  /\ (writer \in ReplicaWriters => ~switchedMarker)
  /\ ~intent \/ writer = UnenrolledWriter
  /\ status' = "admitted"
  /\ UNCHANGED <<phase, intent, writer, data, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

CommitWriter ==
  /\ status = "admitted"
  /\ phase # "success"
  /\ (writer \in ReplicaWriters => ~switchedMarker)
  /\ data' = [s \in Stores |-> IF s \in Effects[writer] THEN data[s] \cup {Selected} ELSE data[s]]
  /\ status' = "done"
  /\ UNCHANGED <<phase, intent, writer, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

Crash ==
  /\ phase \in {"fenced", "drained", "scopes", "reset"}
  /\ phase' = "crashed"
  /\ status' = IF status = "admitted" THEN "ready" ELSE status
  /\ UNCHANGED <<intent, writer, data, nullBinding, nullHeld, ambiguous, replicaState, switched, switchedMarker>>

(* Bootstrap resolves the replication flag at each boot
   (packages/server/src/bootstrap.ts:1693). A restart can enable replication
   for the first time while the saved delete is still owed. *)
Restart ==
  /\ phase = "crashed"
  /\ phase' = "fenced"
  /\ IF replicaState = "off"
       THEN replicaState' \in {"off", "awaitingBaseline"}
       ELSE UNCHANGED replicaState
  /\ UNCHANGED <<intent, writer, status, data, nullBinding, nullHeld, ambiguous, switched, switchedMarker>>

Next ==
  \/ PersistIntentAndFence \/ RefuseBeforeWrite \/ EnableLocal
  \/ AdmitSwitchedDelete \/ CommitReplicaAtAdmissionCut \/ PersistSwitchedIntent
  \/ DrainCriticalSections \/ EraseScopeStores \/ FinalReset \/ CompleteAndRelease
  \/ Crash \/ Restart \/ FirstReplicaBaseline \/ CheckWriter \/ CommitWriter

TypeOK ==
  /\ phase \in Phases
  /\ intent \in BOOLEAN
  /\ writer \in Writers
  /\ status \in {"ready", "admitted", "done"}
  /\ data \in [Stores -> SUBSET Sources]
  /\ nullBinding \in {"unbound", "selected", "reset"}
  /\ nullHeld \in SUBSET Sources
  /\ ambiguous \in BOOLEAN
  /\ replicaState \in ReplicaStates
  /\ switched \in BOOLEAN
  /\ switchedMarker \in BOOLEAN

SelectedSourceOnly ==
  /\ \A s \in Stores: Other \in data[s]
  /\ ambiguous => Other \in nullHeld

CleanSuccess ==
  phase = "success" =>
    /\ ~intent
    /\ nullBinding = "reset"
    /\ Selected \notin nullHeld
    /\ \A s \in Stores: Selected \notin data[s]

RefusalBeforeDurableChange ==
  phase = "refused" =>
    /\ ~intent
    /\ nullBinding = "unbound"
    /\ ScopeStores \cup RecordStores \subseteq {s \in Stores: Selected \in data[s]}

FenceHasIntent == intent <=> phase \in {"fenced", "drained", "scopes", "reset", "crashed"}
Spec == Init /\ [][Next]_vars
=====================================================================
