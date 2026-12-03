---- MODULE EvidenceScope ----
\* The storage key and the registry address are separate inputs to an attempt.
EXTENDS Integers
CONSTANT UseRegistryScope
VARIABLES sampled, result
vars == <<sampled, result>>
StoredControl == 1
Registry == [localKey |-> 0, controlScope |-> StoredControl]
Init == sampled = -1 /\ result = "pending"
Read == /\ sampled = -1
        /\ sampled' = Registry[IF UseRegistryScope THEN "controlScope" ELSE "localKey"]
        /\ UNCHANGED result
Settle == /\ sampled >= 0 /\ result = "pending"
          /\ result' = IF sampled < StoredControl THEN "unavailable" ELSE "applied"
          /\ UNCHANGED sampled
Spec == Init /\ [][Read \/ Settle]_vars
CorrectScopeSettles == result # "unavailable"
====
