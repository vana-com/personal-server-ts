----------------------------- MODULE RefusedRun -----------------------------
\* One device, one connection's log. The device's own run is accepted at its
\* end and refused later, by a newer connector version. What the refusal must
\* leave behind: the log's rows, what a later run saw, and no answer that says
\* "saved". The run writes keys and deletes keys. The person can delete one key.
\* See README.md for the source map and what is left out.
EXTENDS Naturals, Sequences

CONSTANTS
  Keys,        \* record keys
  MaxLog,      \* segments of the log
  Start,       \* "new": this build from the start. "old": an older build, then Upgrade
  \* The parts of the design, each TRUE in the real one:
  Reread,      \* a refusal owes a read of the whole log
  Keep,        \* withdrawn rows stay readable until that read is complete
  Durable,     \* the debt is written with the withdrawal, not kept in memory
  Whole,       \* what is still withdrawn goes only after the whole log was read
  Forget,      \* a refusal forgets the run's deletes that were not sent
  Sighting,    \* a row a later run saw again becomes that run's row
  Hashless,    \* a run that sees a withdrawn row writes it as its own
  Recognise,   \* Upgrade recognises a run an older build refused
  Correct,     \* a refusal corrects the stored answer of end
  Thrifty,     \* no read is owed when the run displaced nothing
  Skipped,     \* an apply over the accepted run counts as displacing
  Exempt,      \* no connector version refuses the person's delete
  Hide         \* what an older build refused of it stays hidden

None == [from |-> "none", at |-> 0, seen |-> 0]
Withdrawn == [from |-> "withdrawn", at |-> 0, seen |-> 0]
Row(from, at) == [from |-> from, at |-> at, seen |-> 0]

VARIABLES
  log,      \* segments: [at: stamp, keys: SUBSET Keys, newer: BOOLEAN]
  clock,    \* the last stamp given
  build,    \* "old" or "new"
  rows,     \* the device's row of each key
  position, \* segments applied
  run,      \* "none", "collecting", "accepted", "refused"
  runAt,    \* the run's stamp
  runKeys,  \* the keys it collected
  runDels,  \* the keys it deletes
  pending,  \* the deletes of it that still keep older rows of the log away
  laterAt,  \* the stamp of a later run by the newer version, 0 without one
  laterKeys, \* the keys where it saw the body the refused run had written
  answer,   \* what end's stored answer says: "none", "saved", "update"
  owed,     \* the debt
  reread,   \* segments read again so far, in this process
  displaced, \* the run may stand where the log has a row
  asked,    \* the person's delete: its key and stamp, at = 0 without one
  delete    \* "none", "waiting", "sent", "refused" (by an older build), "forgotten",
            \* "listed": refused, and another segment brought the key since

mine == <<runAt, runKeys, runDels>>
later == <<laterAt, laterKeys>>
person == <<asked, delete>>
vars == <<log, clock, build, rows, position, run, mine, pending, later, answer, owed, reread, displaced, person>>

Max(a, b) == IF a > b THEN a ELSE b

\* The newest observation wins. A row seen later than an incoming write that is
\* itself newer than the row's stamp becomes the row of that sighting.
Merge(row, segment) ==
  IF segment.at > Max(row.at, row.seen) THEN Row("log", segment.at)
  ELSE IF segment.at > row.at THEN Row("later", row.seen)
  ELSE row

\* A person's delete keeps older rows of its key away, before it is sent (the
\* change that waits) and after (the log's own delete).
Deleted(k, at) ==
  k = asked.key /\ asked.at > at /\ delete \in {"waiting", "sent"}

\* An older build refused the person's delete: the row is absent, unexplained.
Hidden == delete \in {"refused", "listed"}

\* A delete not sent yet keeps older rows away.
Take(row, k, segment) ==
  IF /\ k \in segment.keys
     /\ ~(k \in pending /\ segment.at < runAt)
     /\ ~Deleted(k, segment.at)
  THEN Merge(row, segment) ELSE row

RECURSIVE Fold(_, _)
Fold(k, n) ==
  IF n = 0 THEN None
  ELSE IF k \in log[n].keys THEN Merge(Fold(k, n - 1), log[n])
  ELSE Fold(k, n - 1)

\* What the device must hold of a key: the log's row, unless the later run saw
\* the key after it, and nothing the person deleted since.
Due(k) ==
  LET last == IF k \in laterKeys /\ laterAt > Fold(k, position).at
              THEN Row("later", laterAt) ELSE Fold(k, position)
  IN IF Deleted(k, last.at) THEN None ELSE last

KnowsNewer == \E i \in 1..position : log[i].newer

Init ==
  /\ log = <<>> /\ clock = 0 /\ build = Start
  /\ rows = [k \in Keys |-> None] /\ position = 0
  /\ run = "none" /\ runAt = 0 /\ runKeys = {} /\ runDels = {} /\ answer = "none"
  /\ pending = {} /\ laterAt = 0 /\ laterKeys = {}
  /\ owed = FALSE /\ reread = 0 /\ displaced = FALSE
  /\ asked = [key |-> CHOOSE k \in Keys : TRUE, at |-> 0] /\ delete = "none"

\* Another device publishes. Its stamp can be of a run begun before ours.
Publish(ks, newer, at) ==
  /\ Len(log) < MaxLog /\ ks # {}
  /\ at \in 1..(clock + 1) /\ at \notin {runAt, laterAt, asked.at}
  /\ \A i \in DOMAIN log : log[i].at # at
  /\ (\E i \in DOMAIN log : log[i].newer) => newer
  /\ log' = Append(log, [at |-> at, keys |-> ks, newer |-> newer])
  /\ clock' = IF at > clock THEN at ELSE clock
  /\ UNCHANGED <<build, rows, position, run, mine, pending, later, answer, owed, reread, displaced, person>>

Begin(ks, dels) ==
  /\ run = "none" /\ ks \cup dels # {} /\ ks \cap dels = {}
  /\ clock' = clock + 1 /\ runAt' = clock + 1 /\ runKeys' = ks /\ runDels' = dels
  /\ run' = "collecting"
  /\ UNCHANGED <<log, build, rows, position, pending, later, answer, owed, reread, displaced, person>>

\* end judges by what the device knows. It stores rows only if it accepts.
End ==
  /\ run = "collecting"
  /\ IF KnowsNewer
     THEN run' = "refused" /\ answer' = "update" /\ UNCHANGED <<rows, pending>>
     ELSE /\ run' = "accepted" /\ answer' = "saved" /\ pending' = runDels
          /\ rows' = [k \in Keys |->
               IF runAt < rows[k].at THEN rows[k]
               ELSE IF k \in runKeys THEN Row("run", runAt)
               ELSE IF k \in runDels THEN None ELSE rows[k]]
  /\ displaced' = (~KnowsNewer /\ (runDels # {} \/ \E k \in runKeys : rows[k] # None))
  /\ UNCHANGED <<log, clock, build, position, mine, later, owed, reread, person>>

\* A later run, by the newer version, is accepted. It sees bodies the refused
\* run wrote. Equal bodies are one fact: only the row's seen stamp moves.
Later(ks) ==
  /\ laterAt = 0 /\ ks # {} /\ run \in {"accepted", "refused"}
  /\ \A k \in ks : rows[k].from \in {"run", "withdrawn"}
  /\ clock' = clock + 1 /\ laterAt' = clock + 1 /\ laterKeys' = ks
  /\ rows' = [k \in Keys |->
       IF k \notin ks THEN rows[k]
       ELSE IF rows[k].from = "withdrawn" /\ Hashless THEN Row("later", clock + 1)
       ELSE [rows[k] EXCEPT !.seen = clock + 1]]
  /\ UNCHANGED <<log, build, position, run, mine, pending, answer, owed, reread, displaced, person>>

\* The next segment, on top of what the device holds. A debt does not stop it.
Apply ==
  /\ position < Len(log)
  /\ position' = position + 1
  /\ rows' = [k \in Keys |-> Take(rows[k], k, log[position + 1])]
  /\ displaced' = (displaced \/ (Skipped /\ run = "accepted"))
  /\ UNCHANGED <<log, clock, build, run, mine, pending, later, answer, owed, reread, asked>>
  \* Nobody knows the key of a delete that an older build refused.
  /\ delete' = IF delete = "refused" /\ asked.key \in log[position + 1].keys
               THEN "listed" ELSE delete

\* The publish meets the newer version: the log's, or the later run's. One batch.
Refuse ==
  /\ run = "accepted" /\ (KnowsNewer \/ laterAt > 0)
  /\ run' = "refused"
  /\ LET fixed == build = "new" /\ Reread /\ (Thrifty => displaced) IN
     /\ rows' = [k \in Keys |->
          IF rows[k].from # "run" THEN rows[k]
          ELSE IF build = "new" /\ Sighting /\ rows[k].seen > 0
            THEN Row("later", rows[k].seen)
          ELSE IF fixed /\ Keep THEN Withdrawn ELSE None]
     /\ owed' = fixed
  /\ pending' = IF build = "new" /\ Forget THEN {} ELSE pending
  /\ answer' = IF build = "new" /\ Correct THEN "update" ELSE answer
  /\ reread' = 0
  /\ UNCHANGED <<log, clock, build, position, mine, later, displaced, person>>

\* The read of what the device applied of the log.
ReadAgain ==
  /\ owed /\ reread < position
  /\ reread' = reread + 1
  /\ rows' = [k \in Keys |->
       IF Hide /\ Hidden /\ rows[k].from # "withdrawn"
       THEN rows[k] ELSE Take(rows[k], k, log[reread + 1])]
  /\ UNCHANGED <<log, clock, build, position, run, mine, pending, later, answer, owed, displaced, person>>

Settle ==
  /\ owed /\ (Whole => reread = position)
  /\ rows' = [k \in Keys |->
       IF rows[k].from = "withdrawn" THEN None ELSE rows[k]]
  /\ owed' = FALSE /\ reread' = 0
  /\ UNCHANGED <<log, clock, build, position, run, mine, pending, later, answer, displaced, person>>

\* The process ends. What it had read again it reads again; the debt stays
\* only if it was written.
Crash ==
  /\ owed
  /\ reread' = 0 /\ owed' = Durable
  /\ UNCHANGED <<log, clock, build, rows, position, run, mine, pending, later, answer, displaced, person>>

\* The app is updated and starts over the same database. What a later run saw
\* before an older build refused the run is gone with the row.
Upgrade ==
  /\ build = "old" /\ build' = "new"
  /\ LET left == Recognise /\ run = "refused" /\ answer = "saved" IN
     /\ owed' = left
     /\ pending' = IF left /\ Forget THEN {} ELSE pending
     /\ answer' = IF left /\ Correct THEN "update" ELSE answer
     /\ laterKeys' = IF left
          THEN {k \in laterKeys : rows[k].from = "later"} ELSE laterKeys
  /\ reread' = 0
  /\ UNCHANGED <<log, clock, rows, position, run, mine, laterAt, displaced, person>>

\* The person deletes a key this device shows. Any connector version may be
\* the one last used here.
PersonDeletes(k) ==
  /\ asked.at = 0 /\ rows[k] # None /\ run # "collecting"
  /\ clock' = clock + 1 /\ asked' = [key |-> k, at |-> clock + 1]
  /\ delete' = "waiting" /\ rows' = [rows EXCEPT ![k] = None]
  /\ UNCHANGED <<log, build, position, run, mine, pending, later, answer, owed, reread, displaced>>

\* The publish sends the delete, whatever version the log has.
SendDelete ==
  /\ delete = "waiting" /\ ((Exempt /\ build = "new") \/ ~KnowsNewer)
  /\ delete' = "sent"
  /\ UNCHANGED <<log, clock, build, rows, position, run, mine, pending, later, answer, owed, reread, displaced, asked>>

\* The version refuses it. An older build then hides the row and says nothing.
\* Forgotten, the log's row is read again as any other.
RefuseDelete ==
  /\ delete = "waiting" /\ ~(Exempt /\ build = "new") /\ KnowsNewer
  /\ delete' = IF build = "old" THEN "refused" ELSE "forgotten"
  /\ owed' = (owed \/ build = "new") /\ reread' = 0
  /\ UNCHANGED <<log, clock, build, rows, position, run, mine, pending, later, answer, displaced, asked>>

Next ==
  \/ \E ks \in SUBSET Keys, newer \in BOOLEAN, at \in 1..(clock + 1) : Publish(ks, newer, at)
  \/ \E ks, dels \in SUBSET Keys : Begin(ks, dels)
  \/ \E ks \in SUBSET Keys : Later(ks)
  \/ \E k \in Keys : PersonDeletes(k)
  \/ SendDelete \/ RefuseDelete
  \/ End \/ Apply \/ Refuse \/ ReadAgain \/ Settle \/ Crash \/ Upgrade

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ position \in 0..Len(log) /\ reread \in 0..Len(log)
  /\ run \in {"none", "collecting", "accepted", "refused"}
  /\ answer \in {"none", "saved", "update"}
  /\ \A k \in Keys : rows[k].from \in {"none", "log", "run", "withdrawn", "later"}

\* Once the refusal is settled the device holds exactly the log it applied, and
\* what the later run saw since.
HoldsTheLog ==
  (build = "new" /\ run = "refused" /\ ~owed /\ ~Hidden)
    => \A k \in Keys : [rows[k] EXCEPT !.seen = 0] = Due(k)

\* A key the device has applied from the log never reads as absent, except one
\* its own import deleted, until that import is refused and settled.
NeverEmpty ==
  build = "new"
    => \A k \in Keys :
         (/\ rows[k] = None
          /\ ~(Start = "old" /\ owed)
          /\ ~(k \in runDels /\ (run = "accepted" \/ owed)))
           => \/ Fold(k, position) = None
              \/ Deleted(k, Fold(k, position).at) \/ Hidden

\* A refused run's answer does not say it is saved.
NotReportedSaved ==
  (build = "new" /\ run = "refused") => answer # "saved"
\* A key the person deleted shows again only when a later observation lists it.
\* One the refused import listed after the delete is that import's own.
PersonsDeleteHolds ==
  (build = "new" /\ asked.at > 0 /\ delete # "listed" /\ ~(asked.key \in runKeys /\ runAt > asked.at))
    => LET row == rows[asked.key] IN row = None \/ Max(row.at, row.seen) > asked.at

\* It is waiting or sent. Only what an older build refused never leaves.
PersonsDeleteLeaves == delete # "forgotten"
=============================================================================
