---------------------------- MODULE GrantRead ----------------------------
(***************************************************************************)
(* The Personal Server read decision for ONE grant id (one owner O, one    *)
(* grantee G), against a gateway that may lie.                             *)
(*                                                                         *)
(* Real system it models (personal-server-ts, data-gateway, 9 Dec 2026):   *)
(*   - The owner (or a delegate key) signs EIP-712 GrantRegistration       *)
(*     {grantor, grantee, scopes, grantVersion, expiresAt} and             *)
(*     GrantRevocation {grantor, grantId, grantVersion}. Both share one    *)
(*     monotonic grantVersion counter per (O, G).                          *)
(*   - The gateway stores one row per (O, G) and returns it on             *)
(*     GET /v1/grants/:id. A revoked row carries the revocation's version  *)
(*     and the revocation signature.                                       *)
(*   - The PS fetches the row on every read and decides.                   *)
(*                                                                         *)
(* Design selects the PS decision rule:                                    *)
(*   "current"  - origin/main fe4271e1: trusts row fields (revoked,        *)
(*                scopes, expiry). No signature check.                     *)
(*   "sigOnly"  - verifies the registration signature, no local state.     *)
(*   "sigFloor" - verifies the signature AND keeps a local version floor   *)
(*                raised by every verified registration / revocation.      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Design,        \* "current" | "sigOnly" | "sigFloor"
    Scopes,        \* e.g. {"a", "b"}
    MaxV,          \* bound on grantVersion
    MaxT,          \* bound on the PS clock
    Exps,          \* signed expiries; 0 = never expires
    StolenKey,     \* TRUE: an attacker holds a delegate (server) key
    PersistFloor,  \* TRUE: the floor survives a PS restart
    HonestGateway, \* TRUE: the gateway always returns the true row
    MaxRaces       \* bound on losing-race signatures per behavior

MyDomain    == "mine"     \* (chainId, PermissionsV2) of this deployment
OtherDomain == "other"    \* e.g. the same wallet on a dev deployment
Domains     == {MyDomain, OtherDomain}
Versions    == 1..MaxV
ScopeSets   == SUBSET Scopes \ {{}}
NoRow       == [kind |-> "none"]
\* One record shape for "no witness yet" (TLC cannot print a function whose
\* values mix strings and records).
NoWitness   == [scope |-> "-", row |-> NoRow, served |-> FALSE, at |-> 0,
                ownerLatest |-> [kind |-> "none"]]
PropNames   == {"NoForgedGrant", "NoRollback", "OwnerIntent", "Fresh",
                "HonestCompleteness"}

\* A registration message as the signer signs it (plus who signed it).
RegMsg(d, v, sc, e) == [d |-> d, v |-> v, sc |-> sc, exp |-> e]

\* Every row shape a lying gateway can return. The signature itself is not
\* a field: the PS recomputes the digest from the row, so a row "carries a
\* valid signature" iff its fields equal a message somebody signed.
RowSpace == [kind : {"grant"}, d : Domains, v : Versions, sc : ScopeSets,
             exp : Exps, revoked : BOOLEAN]

VARIABLES
    regSigned,    \* set of [msg, by] - registrations signed so far
    revSigned,    \* set of [d, v, by] - revocations signed so far
    ownerVer,     \* the owner's counter: last version used
    truth,        \* the owner's latest intent (what an honest gateway shows)
    now,          \* PS clock
    revFloor,     \* PS local: highest verified revocation version
    regFloor,     \* PS local: highest verified registration version
    ghostRev,     \* ghost: highest validly-signed revocation the PS was shown
    ghostReg,     \* ghost: highest validly-signed registration the PS was shown
    races,        \* losing-race signatures made so far (bounded by MaxRaces)
    bad,          \* ghost: names of properties some read has broken (sticky)
    witness       \* ghost: per property, the read that first broke it

vars == <<regSigned, revSigned, ownerVer, truth, now, revFloor, regFloor,
          ghostRev, ghostReg, bad, witness, races>>

Signers == IF StolenKey THEN {"owner", "thief"} ELSE {"owner"}

-----------------------------------------------------------------------------
(* Signature checks the PS can do locally (ecrecover + accepted signers).  *)

RegOf(row) == RegMsg(row.d, row.v, row.sc, row.exp)

\* Recovered signer is the owner or an accepted delegate, AND the digest uses
\* this deployment's domain (a signature for another domain recovers to a
\* random address, so it fails).
RegSigValid(row) ==
    /\ row.d = MyDomain
    /\ \E s \in regSigned : s.msg = RegOf(row)

RevSigValid(row) ==
    /\ row.revoked
    /\ row.d = MyDomain
    /\ \E s \in revSigned : s.d = MyDomain /\ s.v = row.v

Unexpired(e) == e = 0 \/ now < e

HonestRow ==
    IF truth.kind = "none" THEN NoRow
    ELSE [kind |-> "grant", d |-> MyDomain, v |-> truth.v, sc |-> truth.sc,
          exp |-> truth.exp, revoked |-> truth.kind = "rev"]

\* What the owner's latest intent allows right now.
TruthAllows(s) ==
    /\ truth.kind = "reg"
    /\ s \in truth.sc
    /\ Unexpired(truth.exp)

-----------------------------------------------------------------------------
(* The PS decision rule under test.                                        *)

Serve(row, s) ==
    /\ row.kind = "grant"
    /\ ~row.revoked
    /\ s \in row.sc
    /\ Unexpired(row.exp)
    /\ Design \in {"sigOnly", "sigFloor", "mutRevGe", "mutNoRegFloor"} => RegSigValid(row)
    /\ Design = "sigFloor"      => (row.v > revFloor /\ row.v >= regFloor)
    \* Mutants: each weakens ONE comparison. The checker must catch both.
    /\ Design = "mutRevGe"      => (row.v >= revFloor /\ row.v >= regFloor)
    /\ Design = "mutNoRegFloor" => (row.v > revFloor)

Max(a, b) == IF a > b THEN a ELSE b
FloorDesigns == {"sigFloor", "mutRevGe", "mutNoRegFloor"}

-----------------------------------------------------------------------------
\* Worst case for the PS, fixed up front instead of branching on it: the same
\* wallet has signed EVERY message on another deployment, and (if StolenKey)
\* the thief has signed EVERY message on this one.
AllMsgs(d) == {RegMsg(d, v, sc, e) : v \in Versions, sc \in ScopeSets, e \in Exps}
PreSigned ==
    {[msg |-> m, by |-> "owner"] : m \in AllMsgs(OtherDomain)}
    \cup (IF StolenKey THEN {[msg |-> m, by |-> "thief"] : m \in AllMsgs(MyDomain)} ELSE {})

Init ==
    /\ regSigned = PreSigned
    /\ revSigned = {}
    /\ ownerVer  = 0
    /\ truth     = [kind |-> "none"]
    /\ now       = 0
    /\ revFloor  = 0
    /\ regFloor  = 0
    /\ ghostRev  = 0
    /\ ghostReg  = 0
    /\ bad       = {}
    /\ races     = 0
    /\ witness   = [p \in PropNames |-> NoWitness]

\* Owner approves (first time or replacing scopes) at the next version.
OwnerRegister(sc, e) ==
    /\ ownerVer < MaxV
    /\ LET v == ownerVer + 1 IN
       /\ ownerVer'  = v
       /\ regSigned' = regSigned \cup {[msg |-> RegMsg(MyDomain, v, sc, e), by |-> "owner"]}
       /\ truth'     = [kind |-> "reg", v |-> v, sc |-> sc, exp |-> e]
    /\ UNCHANGED <<revSigned, now, revFloor, regFloor, ghostRev, ghostReg, bad, witness, races>>

\* Owner withdraws the grant at the next version.
OwnerRevoke ==
    /\ truth.kind = "reg"
    /\ ownerVer < MaxV
    /\ LET v == ownerVer + 1 IN
       /\ ownerVer'  = v
       /\ revSigned' = revSigned \cup {[d |-> MyDomain, v |-> v, by |-> "owner"]}
       /\ truth'     = [kind |-> "rev", v |-> v, sc |-> truth.sc, exp |-> truth.exp]
    /\ UNCHANGED <<regSigned, now, revFloor, regFloor, ghostRev, ghostReg, bad, witness, races>>

\* A second device (or a retry) signs a registration at a version the gateway
\* then refuses as stale (409). The signature still exists, and a lying
\* gateway can replay it later. Bounded: versions already used.
OwnerSignsLosingRace(v, sc, e) ==
    /\ races < MaxRaces
    /\ v \in 1..ownerVer
    /\ races' = races + 1
    /\ regSigned' = regSigned \cup {[msg |-> RegMsg(MyDomain, v, sc, e), by |-> "owner"]}
    /\ UNCHANGED <<revSigned, ownerVer, truth, now, revFloor, regFloor, ghostRev, ghostReg, bad, witness>>

Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ UNCHANGED <<regSigned, revSigned, ownerVer, truth, revFloor, regFloor, ghostRev, ghostReg, bad, witness, races>>

\* PS process restarts. A floor kept only in memory is lost.
Restart ==
    /\ ~PersistFloor
    /\ revFloor' = 0
    /\ regFloor' = 0
    /\ UNCHANGED <<regSigned, revSigned, ownerVer, truth, now, ghostRev, ghostReg, bad, witness, races>>

-----------------------------------------------------------------------------
(* PROPERTIES, judged on each read against the state BEFORE the read.      *)
(* Each one is an invariant "no read so far has broken P" (P \notin bad).  *)


ReadOK(p, s, row, served) ==
    CASE
    \* S1 - a served read rests on a registration signed for THIS deployment
    \* by the owner or an accepted delegate, covering the scope, unexpired at
    \* serve time on the PS clock.
      p = "NoForgedGrant" ->
        served => /\ row.d = MyDomain
                  /\ \E x \in regSigned : x.msg = RegOf(row)
                  /\ s \in row.sc
                  /\ Unexpired(row.exp)
    \* S2 - the served registration is newer than every withdrawal, and not
    \* older than any registration, the PS has been SHOWN with a valid
    \* signature (the brief's invariant, plus the scope-downgrade half).
    [] p = "NoRollback" ->
        served => (row.v > ghostRev /\ row.v >= ghostReg)
    \* S3 - signed by the owner, not by a stolen delegate key. Expected to
    \* break when StolenKey: a delegate key is owner power until deregistered.
    [] p = "OwnerIntent" ->
        served => \E x \in regSigned : x.msg = RegOf(row) /\ x.by = "owner"
    \* S4 - matches the owner's latest intent. Expected to break against a
    \* lying gateway in every design: a withdrawal the PS was never shown
    \* cannot be enforced from the gateway alone (freeze / withholding).
    [] p = "Fresh" ->
        served => TruthAllows(s)
    \* A1 - with an honest row, serve exactly what the owner's latest intent
    \* allows: the new checks never over-reject.
    [] p = "HonestCompleteness" ->
        row = HonestRow => (served = TruthAllows(s))

NoForgedGrant      == "NoForgedGrant" \notin bad
NoRollback         == "NoRollback" \notin bad
OwnerIntent        == "OwnerIntent" \notin bad
Fresh              == "Fresh" \notin bad
HonestCompleteness == "HonestCompleteness" \notin bad

\* A builder reads scope s. The gateway returns `row`: the true one, or (if
\* not honest) anything at all, including forged, replayed or rolled-back.
Read(s, row) ==
    LET served == Serve(row, s)
        seesRev == row.kind = "grant" /\ RevSigValid(row)
        seesReg == row.kind = "grant" /\ ~row.revoked /\ RegSigValid(row)
        broken == {p \in PropNames : ~ReadOK(p, s, row, served)}
    IN
    /\ bad' = bad \cup broken
    \* For each property, keep the read that first broke it.
    /\ witness' = [p \in PropNames |->
                    IF p \in broken /\ p \notin bad
                    THEN [scope |-> s, row |-> row, served |-> served, at |-> now,
                          ownerLatest |-> truth]
                    ELSE witness[p]]
    \* Ghosts: what the PS has been SHOWN with a valid signature, whatever
    \* the design does with it. The invariant is stated against these.
    /\ ghostRev' = IF seesRev THEN Max(ghostRev, row.v) ELSE ghostRev
    /\ ghostReg' = IF seesReg THEN Max(ghostReg, row.v) ELSE ghostReg
    \* The PS's own floor (only the sigFloor design keeps one).
    /\ revFloor' = IF Design \in FloorDesigns /\ seesRev THEN Max(revFloor, row.v) ELSE revFloor
    /\ regFloor' = IF Design \in FloorDesigns /\ seesReg /\ row.v > revFloor
                   THEN Max(regFloor, row.v) ELSE regFloor
    /\ UNCHANGED <<regSigned, revSigned, ownerVer, truth, now, races>>

GatewayRows ==
    IF HonestGateway THEN {HonestRow} ELSE RowSpace \cup {NoRow, HonestRow}

Next ==
    \/ \E sc \in ScopeSets, e \in Exps : OwnerRegister(sc, e)
    \/ OwnerRevoke
    \/ \E v \in Versions, sc \in ScopeSets, e \in Exps : OwnerSignsLosingRace(v, sc, e)
    \/ Tick
    \/ Restart
    \/ \E s \in Scopes, row \in GatewayRows : Read(s, row)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ ownerVer \in 0..MaxV
    /\ now \in 0..MaxT
    /\ revFloor \in 0..MaxV /\ regFloor \in 0..MaxV
=============================================================================
