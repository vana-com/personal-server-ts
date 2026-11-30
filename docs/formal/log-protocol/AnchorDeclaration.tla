-------------------------- MODULE AnchorDeclaration --------------------------
EXTENDS Integers, TLC
\* Isolate the encrypted boundary, not the clock or cryptographic implementation.
\* A hash binds BOTH declaration and payload exactly. It does not prove equality.
\* BuggyProducer is an owner's device with a stale row/body or omitted stamp path.
CONSTANTS ReaderValidates, BuggyProducer
VARIABLES phase, commitment, acceptedAt
vars == <<phase,commitment,acceptedAt>>
RegistryNow == 1
Init == /\ phase = "prepared"
        /\ commitment = [declaration |-> 1,
                           payload |-> IF BuggyProducer THEN 4 ELSE 1]
        /\ acceptedAt = 0
\* Authenticated hash preimage is valid even if its two stamp fields disagree.
Accept == /\ phase = "prepared" /\ commitment.declaration <= RegistryNow
          /\ phase' = "accepted" /\ acceptedAt' = RegistryNow
          /\ UNCHANGED commitment
\* Decrypt and validate before applying ANY row, floor, watermark or cursor.
Apply == /\ phase = "accepted"
         /\ (~ReaderValidates \/ commitment.payload = commitment.declaration)
         /\ phase' = "applied" /\ UNCHANGED <<commitment,acceptedAt>>
Next == Accept \/ Apply
Spec == Init /\ [][Next]_vars
TypeOK == /\ phase \in {"prepared","accepted","applied"}
          /\ commitment.declaration = 1 /\ commitment.payload \in {1,4}
          /\ acceptedAt \in {0,1}
DeclaredBound == phase # "prepared" => commitment.declaration <= acceptedAt
AppliedBound == phase = "applied" => commitment.payload <= acceptedAt
NoMismatchAccepted == phase # "prepared" => commitment.payload = commitment.declaration
=============================================================================
