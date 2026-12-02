------------------- MODULE SwitchedDeleteRefresh -------------------
EXTENDS Naturals

CONSTANTS KeepLastCheck, RejectStaleProbe

(* Authority values distinguish a mode change and a same-mode Account
   reset. The probe counter allows overlapping reads and one admission. *)
Authorities == 0..2
MaxProbeId == 3
ProbeIds == 1..MaxProbeId
Unknown == "unknown"
Clear == "clear"
Held == "held"
Check(authority, result) == [authority |-> authority, result |-> result]
NoCheck == Check(0, Unknown)
NoProbe == [check |-> NoCheck, wasOpen |-> FALSE]

VARIABLES authority, planning, journal, admitted, checked, failed, latest, probes
vars == <<authority, planning, journal, admitted, checked, failed, latest, probes>>

WriteOpen == ~planning /\ checked = Check(authority, Clear)

Init ==
  /\ authority = 0
  /\ planning = FALSE
  /\ journal = FALSE
  /\ admitted = FALSE
  /\ checked = NoCheck
  /\ failed = FALSE
  /\ latest = 0
  /\ probes = [p \in ProbeIds |-> NoProbe]

(* refresh: sample a result that might be delayed before publication. *)
StartProbe ==
  /\ ~planning
  /\ latest < MaxProbeId
  /\ latest' = latest + 1
  /\ probes' = [probes EXCEPT ![latest'] =
        [check |-> Check(authority, IF journal THEN Held ELSE Clear),
         wasOpen |-> WriteOpen]]
  /\ checked' = IF KeepLastCheck THEN checked ELSE NoCheck
  /\ UNCHANGED <<authority, planning, journal, admitted, failed>>

(* requestDelete: invalidate every earlier read before saving an intent. *)
AdmitDelete ==
  /\ ~admitted
  /\ latest < MaxProbeId
  /\ planning' = TRUE
  /\ admitted' = TRUE
  /\ latest' = latest + 1
  /\ checked' = NoCheck
  /\ UNCHANGED <<authority, journal, failed, probes>>

SaveIntent ==
  /\ planning
  /\ planning' = FALSE
  /\ journal' = TRUE
  /\ UNCHANGED <<authority, admitted, checked, failed, latest, probes>>

LandDelete ==
  /\ journal
  /\ journal' = FALSE
  /\ UNCHANGED <<authority, planning, admitted, checked, failed, latest, probes>>

ChangeAuthority ==
  /\ authority < 2
  /\ authority' = authority + 1
  /\ UNCHANGED <<planning, journal, admitted, checked, failed, latest, probes>>

(* refresh publishes a success or failure only for the current read.
   Abort simply discards the probe. *)
SettleProbe(p, outcome) ==
  /\ probes[p] # NoProbe
  /\ probes' = [probes EXCEPT ![p] = NoProbe]
  /\ IF outcome # "aborted" /\
        (~RejectStaleProbe \/ p = latest) /\ probes[p].check.authority = authority
     THEN /\ checked' = IF outcome = "failed" THEN Check(authority, Held)
                       ELSE probes[p].check
          /\ failed' = (outcome = "failed")
     ELSE UNCHANGED <<checked, failed>>
  /\ UNCHANGED <<authority, planning, journal, admitted, latest>>

Next ==
  \/ StartProbe \/ AdmitDelete \/ SaveIntent \/ LandDelete \/ ChangeAuthority
  \/ \E p \in ProbeIds, outcome \in {"read", "failed", "aborted"}:
       SettleProbe(p, outcome)

TypeOK ==
  /\ authority \in Authorities
  /\ planning \in BOOLEAN
  /\ journal \in BOOLEAN
  /\ admitted \in BOOLEAN
  /\ checked \in [authority: Authorities, result: {Unknown, Clear, Held}]
  /\ failed \in BOOLEAN
  /\ latest \in 0..MaxProbeId
  /\ probes \in [ProbeIds ->
       [check: [authority: Authorities, result: {Unknown, Clear, Held}],
        wasOpen: BOOLEAN]]

WritesRequireClearJournal == WriteOpen => ~journal
FailedProbeHoldsWrites == failed => ~WriteOpen
HealthyRefreshKeepsWritesOpen ==
  \A p \in ProbeIds:
    IF p = latest /\ probes[p] # NoProbe
    THEN (probes[p].wasOpen /\ probes[p].check.authority = authority) => WriteOpen
    ELSE TRUE

Spec == Init /\ [][Next]_vars
=====================================================================
