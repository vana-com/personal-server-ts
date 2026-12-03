--------------------------- MODULE MaintenanceFold ---------------------------
EXTENDS Integers, TLC

CONSTANTS Guard, None
VARIABLES remote, local, fold, send, installed

Heads == [generation : 1..2, active : BOOLEAN, position : 0..3, digest : 0..5]
InitialHead == [generation |-> 1, active |-> TRUE, position |-> 1, digest |-> 1]

Init ==
  /\ remote = InitialHead
  /\ local = remote
  /\ fold = None
  /\ send = None
  /\ installed = None

\* Publisher ack captures the current validated lineage; preparation does no write.
Capture ==
  /\ fold = None /\ send = None
  /\ local.active /\ local.position > 0
  /\ fold' = [head |-> local, ready |-> FALSE]
  /\ UNCHANGED <<remote, local, send, installed>>

Prepare ==
  /\ fold # None /\ ~fold.ready
  /\ fold' = [fold EXCEPT !.ready = TRUE]
  /\ UNCHANGED <<remote, local, send, installed>>

\* Snapshot planning consumes the preparation only for the exact local basis.
Attach ==
  /\ fold # None /\ fold.ready
  /\ send = None /\ local.active /\ local.position < 3
  /\ Guard = "noLocalBasis" \/ fold.head = local
  /\ send' = [basis |-> local, snapshot |-> fold.head]
  /\ fold' = None
  /\ UNCHANGED <<remote, local, installed>>

\* Local apply can observe a newer append, a delete or restored history.
Apply == /\ local' = remote /\ UNCHANGED <<remote, fold, send, installed>>

Append ==
  /\ remote.active /\ remote.position < 3
  /\ remote' = [remote EXCEPT !.position = @ + 1, !.digest = remote.position + 1]
  /\ UNCHANGED <<local, fold, send, installed>>

Delete ==
  /\ remote.active
  /\ remote' = [remote EXCEPT !.active = FALSE]
  /\ UNCHANGED <<local, fold, send, installed>>

Restore ==
  /\ remote' \in {
       [InitialHead EXCEPT !.position = 0, !.digest = 0],
       [InitialHead EXCEPT !.digest = 4],
       [InitialHead EXCEPT !.generation = 2]}
  /\ UNCHANGED <<local, fold, send, installed>>

\* commitRound's guarded batch checks the control and expected log predecessor.
Install ==
  /\ send # None /\ installed = None
  /\ (Guard = "noHead" \/
      <<remote.position, remote.digest>> = <<send.basis.position, send.basis.digest>>)
  /\ (Guard = "noControl" \/
      (remote.active /\ remote.generation = send.basis.generation))
  /\ installed' = [prior |-> remote, snapshot |-> send.snapshot]
  /\ remote' = [remote EXCEPT !.position = send.basis.position + 1, !.digest = 5]
  /\ send' = None
  /\ UNCHANGED <<local, fold>>

Next == Capture \/ Prepare \/ Attach \/ Apply \/ Append \/ Delete \/ Restore \/ Install
vars == <<remote, local, fold, send, installed>>
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ remote \in Heads /\ local \in Heads
  /\ fold \in {None} \cup [head : Heads, ready : BOOLEAN]
  /\ send \in {None} \cup [basis : Heads, snapshot : Heads]
  /\ installed \in {None} \cup [prior : Heads, snapshot : Heads]

ExactPrefix == installed = None \/ installed.snapshot = installed.prior
=============================================================================
