---------------- MODULE ConnectorDeleteQueueOrder ----------------
EXTENDS FiniteSets

(* Code map:
   DeleteLocal: localdb/delete.ts:812-825 and :1517-1519
     (holdingConnections wraps the empty-plan decide callback).
   DeletePersistAndRelease: localdb/delete.ts:1489-1496 (bump, purge, save
     the zero-pin intent, return; holdingConnections then releases the queue).
   DeleteManager: sync/engine/sync-manager.ts:1816-1837 (deleteScope enters
     exclusive mutation queue).
   DeleteSeal / DeleteScope: sync/workers/delete.ts:267 and :384 (seal and
     per-scope lock); storage/import-operations.ts:422-423 takes seal then
     scope lock, and :467 is the legacy-removal seal boundary.
   ApplyManager / ApplyLocal: localdb/apply.ts:204 onward (switched apply
     holds the manager cycle while it enters the local connection queue).
*)

CONSTANT ReleaseLocalBeforeManager
Processes == {"delete", "apply"}
Locks == {"local", "manager", "seal", "scope"}
PcValues == {"start", "local", "waitManager", "manager", "seal", "scope", "done"}
OwnerValues == Processes \cup {"none"}

VARIABLES pc, localQueue, managerQueue, legacySeal, scopeLock, cleanupObligation
vars == <<pc, localQueue, managerQueue, legacySeal, scopeLock, cleanupObligation>>

Init ==
  /\ pc = [p \in Processes |-> "start"]
  /\ localQueue = "none"
  /\ managerQueue = "none"
  /\ legacySeal = "none"
  /\ scopeLock = "none"
  /\ cleanupObligation = FALSE

(* delete.ts holdingConnections: acquire the local connection queue. *)
DeleteLocal ==
  /\ pc["delete"] = "start"
  /\ localQueue = "none"
  /\ localQueue' = "delete"
  /\ pc' = [pc EXCEPT !["delete"] = "local"]
  /\ UNCHANGED <<managerQueue, legacySeal, scopeLock, cleanupObligation>>

(* Fixed order: persist the obligation, then release holdingConnections before manager.deleteScope. *)
DeletePersistAndRelease ==
  /\ pc["delete"] = "local"
  /\ localQueue = "delete"
  /\ cleanupObligation = FALSE
  /\ cleanupObligation' = TRUE
  /\ localQueue' = IF ReleaseLocalBeforeManager THEN "none" ELSE localQueue
  /\ pc' = [pc EXCEPT !["delete"] = "waitManager"]
  /\ UNCHANGED <<managerQueue, legacySeal, scopeLock>>

(* delete.ts -> SyncManager.deleteScope: wait for the mutation queue. *)
DeleteManager ==
  /\ pc["delete"] = "waitManager"
  /\ managerQueue = "none"
  /\ managerQueue' = "delete"
  /\ pc' = [pc EXCEPT !["delete"] = "seal"]
  /\ UNCHANGED <<localQueue, legacySeal, scopeLock, cleanupObligation>>

(* sync-manager.ts deleteScope -> delete.ts: take the shared legacy seal. *)
DeleteSeal ==
  /\ pc["delete"] = "seal"
  /\ legacySeal = "none"
  /\ legacySeal' = "delete"
  /\ pc' = [pc EXCEPT !["delete"] = "scope"]
  /\ UNCHANGED <<localQueue, managerQueue, scopeLock, cleanupObligation>>

(* deleteScope/delete.ts: take the per-scope lock after the seal. *)
DeleteScope ==
  /\ pc["delete"] = "scope"
  /\ scopeLock = "none"
  /\ scopeLock' = "delete"
  /\ pc' = [pc EXCEPT !["delete"] = "done"]
  /\ UNCHANGED <<localQueue, managerQueue, legacySeal, cleanupObligation>>

DeleteDone ==
  /\ pc["delete"] = "done"
  /\ localQueue' = "none"
  /\ managerQueue' = "none"
  /\ legacySeal' = "none"
  /\ scopeLock' = "none"
  /\ cleanupObligation' = FALSE
  /\ UNCHANGED pc

(* apply.ts switched cycle: hold manager mutation queue, then await local connection queue. *)
ApplyManager ==
  /\ pc["apply"] = "start"
  /\ managerQueue = "none"
  /\ managerQueue' = "apply"
  /\ pc' = [pc EXCEPT !["apply"] = "manager"]
  /\ UNCHANGED <<localQueue, legacySeal, scopeLock, cleanupObligation>>

ApplyLocal ==
  /\ pc["apply"] = "manager"
  /\ localQueue = "none"
  /\ localQueue' = "apply"
  /\ pc' = [pc EXCEPT !["apply"] = "local"]
  /\ UNCHANGED <<managerQueue, legacySeal, scopeLock, cleanupObligation>>

ApplyDone ==
  /\ pc["apply"] = "local"
  /\ managerQueue' = "none"
  /\ localQueue' = "none"
  /\ pc' = [pc EXCEPT !["apply"] = "done"]
  /\ UNCHANGED <<legacySeal, scopeLock, cleanupObligation>>

DeleteBlocked ==
  \/ pc["delete"] = "start" /\ localQueue # "none"
  \/ pc["delete"] = "waitManager" /\ managerQueue # "none"
  \/ pc["delete"] = "manager" /\ legacySeal # "none"
  \/ pc["delete"] = "seal" /\ scopeLock # "none"
  \/ pc["delete"] = "scope" /\ FALSE
  \/ pc["delete"] = "done" /\ FALSE

ApplyBlocked ==
  \/ pc["apply"] = "start" /\ managerQueue # "none"
  \/ pc["apply"] = "manager" /\ localQueue # "none"
  \/ pc["apply"] = "local" /\ FALSE
  \/ pc["apply"] = "done" /\ FALSE

Next == DeleteLocal \/ DeletePersistAndRelease \/ DeleteManager \/ DeleteSeal \/ DeleteScope \/ DeleteDone \/ ApplyManager \/ ApplyLocal \/ ApplyDone

TypeOK ==
  /\ pc \in [Processes -> PcValues]
  /\ localQueue \in OwnerValues
  /\ managerQueue \in OwnerValues
  /\ legacySeal \in OwnerValues
  /\ scopeLock \in OwnerValues
  /\ cleanupObligation \in BOOLEAN

NoAllProcessesBlocked == ~(DeleteBlocked /\ ApplyBlocked)
ObligationBeforeManagerDelete ==
  pc["delete"] \in {"manager", "seal", "scope"} => cleanupObligation

Spec == Init /\ [][Next]_vars
===============================================================
