-------------------- MODULE SourceDeleteProtocol --------------------
EXTENDS FiniteSets

(* Source deletion protects legacy scope files, canonical rows and local rows.
   Delete actions represent the proposed source intent/fence and durable passes.
   Writer actions represent the admission boundaries listed in SourceDeleteProtocol.md.
   Crash/Restart represent persisted-intent recovery in the deleter.
   FenceEnabled=FALSE is the current unfenced design; TRUE is the proposal. *)

CONSTANT FenceEnabled
Processes == {"delete", "canonical", "register", "legacy"}
DeletePCs == {"start", "fenced", "pass1", "pass2", "reset", "report", "crashed", "success", "refused"}
WriterPCs == {"ready", "done"}
PCs == DeletePCs \cup WriterPCs

VARIABLES pc, fence, intent, legacyData, canonicalData, localData, registered,
  successClean, refusedClean
vars == <<pc, fence, intent, legacyData, canonicalData, localData, registered,
  successClean, refusedClean>>

Init ==
  /\ pc = [p \in Processes |-> IF p = "delete" THEN "start" ELSE "ready"]
  /\ fence = FALSE
  /\ intent = FALSE
  /\ legacyData = TRUE
  /\ canonicalData = TRUE
  /\ localData = TRUE
  /\ registered = TRUE
  /\ successClean = FALSE
  /\ refusedClean = FALSE

(* Source delete: persist durable source intent and fence before any removal. *)
PersistIntentAndFence ==
  /\ pc["delete"] = "start"
  /\ intent' = TRUE
  /\ fence' = FenceEnabled
  /\ pc' = [pc EXCEPT !["delete"] = "fenced"]
  /\ UNCHANGED <<legacyData, canonicalData, localData, registered, successClean, refusedClean>>

(* Only a refusal before persistence is permitted. *)
RefuseBeforeWrite ==
  /\ pc["delete"] = "start"
  /\ pc' = [pc EXCEPT !["delete"] = "refused"]
  /\ refusedClean' = ~intent /\ ~fence
  /\ UNCHANGED <<fence, intent, legacyData, canonicalData, localData, registered, successClean>>

(* First selected-source scope pass: gateway/storage/local legacy removal. *)
DeletePass1 ==
  /\ pc["delete"] \in {"fenced", "pass1"}
  /\ intent
  /\ pc' = [pc EXCEPT !["delete"] = "pass2"]
  /\ legacyData' = FALSE
  /\ UNCHANGED <<fence, intent, canonicalData, localData, registered, successClean, refusedClean>>

(* Second pass catches selected-source legacy writes observed before sealing. *)
DeletePass2 ==
  /\ pc["delete"] = "pass2"
  /\ intent
  /\ legacyData' = FALSE
  /\ pc' = [pc EXCEPT !["delete"] = "reset"]
  /\ UNCHANGED <<fence, intent, canonicalData, localData, registered, successClean, refusedClean>>

(* Final source-scoped reset of canonical and local selected-source records. *)
FinalReset ==
  /\ pc["delete"] = "reset"
  /\ intent
  /\ canonicalData' = FALSE
  /\ localData' = FALSE
  /\ registered' = FALSE
  /\ pc' = [pc EXCEPT !["delete"] = "report"]
  /\ UNCHANGED <<fence, intent, legacyData, successClean, refusedClean>>

ReportSuccess ==
  /\ pc["delete"] = "report"
  /\ ~legacyData
  /\ ~canonicalData
  /\ ~localData
  /\ ~registered
  /\ successClean' = TRUE
  /\ intent' = FALSE
  /\ fence' = FALSE
  /\ pc' = [pc EXCEPT !["delete"] = "success"]
  /\ UNCHANGED <<legacyData, canonicalData, localData, registered, refusedClean>>

(* Canonical replace/apply admits selected-source rows only without its fence. *)
CanonicalWrite ==
  /\ pc["canonical"] = "ready"
  /\ (fence = FALSE \/ ~FenceEnabled)
  /\ canonicalData' = TRUE
  /\ localData' = TRUE
  /\ pc' = [pc EXCEPT !["canonical"] = "done"]
  /\ UNCHANGED <<fence, intent, legacyData, registered, successClean, refusedClean>>

(* Connection registration can admit a new selected-source writer. *)
RegisterConnection ==
  /\ pc["register"] = "ready"
  /\ (fence = FALSE \/ ~FenceEnabled)
  /\ registered' = TRUE
  /\ pc' = [pc EXCEPT !["register"] = "done"]
  /\ UNCHANGED <<fence, intent, legacyData, canonicalData, localData, successClean, refusedClean>>

(* Legacy scope import/write shares the source admission fence. *)
LegacyWrite ==
  /\ pc["legacy"] = "ready"
  /\ (fence = FALSE \/ ~FenceEnabled)
  /\ legacyData' = TRUE
  /\ pc' = [pc EXCEPT !["legacy"] = "done"]
  /\ UNCHANGED <<fence, intent, canonicalData, localData, registered, successClean, refusedClean>>

(* A crash keeps the durable intent and fence; restart resumes pass one. *)
Crash ==
  /\ pc["delete"] \in {"fenced", "pass1", "pass2", "reset"}
  /\ intent
  /\ pc' = [pc EXCEPT !["delete"] = "crashed"]
  /\ UNCHANGED <<fence, intent, legacyData, canonicalData, localData, registered, successClean, refusedClean>>

Restart ==
  /\ pc["delete"] = "crashed"
  /\ intent
  /\ fence' = FenceEnabled
  /\ pc' = [pc EXCEPT !["delete"] = "fenced"]
  /\ UNCHANGED <<intent, legacyData, canonicalData, localData, registered, successClean, refusedClean>>

Next == PersistIntentAndFence \/ RefuseBeforeWrite \/ DeletePass1 \/ DeletePass2 \/
  FinalReset \/ ReportSuccess \/ CanonicalWrite \/ RegisterConnection \/ LegacyWrite \/ Crash \/ Restart

TypeOK ==
  /\ pc \in [Processes -> PCs]
  /\ fence \in BOOLEAN
  /\ intent \in BOOLEAN
  /\ legacyData \in BOOLEAN
  /\ canonicalData \in BOOLEAN
  /\ localData \in BOOLEAN
  /\ registered \in BOOLEAN
  /\ successClean \in BOOLEAN
  /\ refusedClean \in BOOLEAN

SelectedSourceOnly == TRUE
CleanSuccess == pc["delete"] = "success" => successClean
CleanBeforeReport ==
  pc["delete"] = "report" =>
    ~legacyData /\ ~canonicalData /\ ~localData /\ ~registered
RefusalBeforeDurableChange == pc["delete"] = "refused" => refusedClean
FenceHasIntent == fence => intent

Spec == Init /\ [][Next]_vars
=====================================================================
