---- MODULE WideApply2 ----
\* Review model for PR #935 at 661e428. Two devices share one registry log.
\* Each device has its own SQLite writer (logApplyWriter) and #933 receipt.
\* Head tokens: prefix@2, old@3, replacement@3 (same position, new hash), tail@4.
EXTENDS Naturals, TLC
CONSTANTS Devices, MaxPasses, Bypass

VARIABLES head, restored, d, badPost, badSeed

Pos(h) == CASE h = "prefix" -> 2
            [] h \in {"old", "replacement"} -> 3
            [] h = "tail" -> 4

Dev == [phase |-> "idle", db |-> "prefix", clean |-> "prefix",
        basis |-> "prefix", seen |-> "old", conflict |-> FALSE,
        off |-> FALSE, passes |-> 0, receipt |-> "owed",
        confirmed |-> {"prefix"}, postRef |-> "none", cutUndo |-> FALSE]

Init == /\ head = "old" /\ restored = FALSE
        /\ d = [i \in Devices |-> Dev]
        /\ badPost = FALSE /\ badSeed = FALSE

vars == <<head, restored, d, badPost, badSeed>>

\* Environment: one restore to 2, then another device appends a new hash at
\* position 3, then position 4.
Change ==
  /\ head' = CASE head = "old" /\ ~restored -> "prefix"
               [] head = "prefix" /\ restored -> "replacement"
               [] head = "replacement" -> "tail"
               [] OTHER -> head
  /\ head' # head
  /\ restored' = TRUE
  /\ UNCHANGED <<d, badPost, badSeed>>

\* Any registry reply this process receives (apply reads, listings, deltas,
\* #933 point reads). A reply that differs from the selected head is a
\* conflict for the guarded batch (guardLogWrites check).
Busy(p) == p \in {"selected", "sent", "prov", "post-sent"}
Observe(i, h) ==
  [d[i] EXCEPT !.seen = h,
               !.conflict = @ \/ (Busy(d[i].phase) /\ h # d[i].basis)]

Receive(i) ==
  /\ ~d[i].off /\ d[i].seen # head
  /\ d' = [d EXCEPT ![i] = Observe(i, head)]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* A read that plans a write waits for the writer queue: idle only, unless
\* Bypass models a reader that skips the settlement wait.
CanPlan(i) == ~d[i].off /\ (d[i].phase = "idle" \/
                (Bypass /\ d[i].phase \in {"prov", "orphan", "confirm-sent", "undo-sent"}))

Chain(h) == CASE h = "prefix" -> {"prefix"}
               [] h = "old" -> {"prefix", "old"}
               [] h = "replacement" -> {"prefix", "replacement"}
               [] h = "tail" -> {"prefix", "replacement", "tail"}

Start(i) ==
  /\ CanPlan(i) /\ d[i].passes < MaxPasses
  /\ d[i].postRef = "none"
  /\ d[i].seen # d[i].db
  /\ LET local == d[i].db
         seen == d[i].seen
         behind == seen \in Chain(local)
         forward == local \in Chain(seen)
     IN
     IF behind
     THEN \* Recommit the local suffix the registry lost (log-recommit.ts).
          /\ d' = [d EXCEPT ![i].phase = "post-sent", ![i].postRef = local,
                            ![i].passes = @ + 1, ![i].conflict = FALSE,
                            ![i].basis = seen]
          /\ badPost' = (badPost \/ local \notin d[i].confirmed)
          /\ UNCHANGED badSeed
     ELSE \* Forward apply, or rebase: a rebase seeds from local records.
          /\ d' = [d EXCEPT ![i].phase = "selected", ![i].basis = seen,
                            ![i].passes = @ + 1, ![i].conflict = FALSE]
          /\ badSeed' = (badSeed \/ (~forward /\ local \notin d[i].confirmed))
          /\ UNCHANGED badPost
  /\ UNCHANGED <<head, restored>>

\* Synchronous pre-submission check, then submission to SQLite.
Submit(i) ==
  /\ d[i].phase = "selected" /\ ~d[i].off
  /\ d' = [d EXCEPT ![i].phase = IF d[i].conflict THEN "idle" ELSE "sent"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* The worker commits the journaled batch, possibly after the process exits.
Commit(i) ==
  /\ d[i].phase = "sent"
  /\ d' = [d EXCEPT ![i].phase = IF d[i].off THEN "orphan" ELSE "prov",
                    ![i].clean = d[i].db, ![i].db = d[i].basis]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* A sent batch fails as a whole (crash before commit or SQL error).
Abort(i) ==
  /\ d[i].phase = "sent"
  /\ d' = [d EXCEPT ![i].phase = "idle"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* The reply is lost after the commit (unknownCommit): next op recovers.
LostReply(i) ==
  /\ d[i].phase \in {"prov", "confirm-sent", "undo-sent"}
  /\ d' = [d EXCEPT ![i].phase = "orphan",
                    ![i].cutUndo = @ \/ (d[i].phase = "undo-sent" /\ d[i].off)]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* afterCommit check, synchronous after the reply.
Check(i) ==
  /\ d[i].phase = "prov" /\ ~d[i].off
  /\ d' = [d EXCEPT ![i].phase = IF d[i].conflict THEN "undo-sent" ELSE "confirm-sent"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* DELETE FROM log_apply_journal commits.
Confirm(i) ==
  /\ d[i].phase = "confirm-sent"
  /\ d' = [d EXCEPT ![i].phase = "idle", ![i].clean = d[i].db,
                    ![i].confirmed = @ \cup {d[i].db}]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* The rollback batch commits atomically and restores the before-image.
Undo(i) ==
  /\ d[i].phase = "undo-sent"
  /\ d' = [d EXCEPT ![i].phase = "idle", ![i].db = d[i].clean]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* The next query or batch through the writer, or openLocalDb, runs
\* recoverLogApply before anything else.
Recover(i) ==
  /\ d[i].phase = "orphan" /\ ~d[i].off
  /\ d' = [d EXCEPT ![i].phase = "undo-sent"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

Crash(i) ==
  /\ ~d[i].off
  /\ d' = [d EXCEPT ![i].off = TRUE,
            ![i].phase = CASE @ \in {"selected"} -> "idle"
                           [] @ = "prov" -> "orphan"
                           [] @ = "post-sent" -> "idle"
                           [] OTHER -> @,
            ![i].receipt = IF @ \in {"read", "history"} THEN "owed" ELSE @]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* Reopen runs recoverLogApply before exposing the writer.
Reopen(i) ==
  /\ d[i].off /\ d[i].phase \in {"idle", "orphan"}
  /\ d' = [d EXCEPT ![i].off = FALSE, ![i].conflict = FALSE,
            ![i].phase = IF @ = "orphan" THEN "undo-sent" ELSE "idle"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

\* The registry CAS of a recommit, which may land after a crash.
PostLand(i) ==
  /\ d[i].postRef # "none"
  /\ LET ok == head = d[i].basis /\ ~(d[i].conflict /\ ~d[i].off) IN
     /\ head' = IF ok THEN d[i].postRef ELSE head
     /\ d' = [d EXCEPT ![i].postRef = "none",
                       ![i].phase = IF @ = "post-sent" THEN "idle" ELSE @]
  /\ UNCHANGED <<restored, badPost, badSeed>>

\* PR #933 interrupted-publication recovery: point read, then history,
\* then a settle write through the same writer. It applies nothing.
ResolveHead(i) ==
  /\ ~d[i].off /\ d[i].receipt = "owed"
  /\ d' = [d EXCEPT ![i] = [Observe(i, head) EXCEPT !.receipt =
                              IF head = "old" THEN "history" ELSE "read"]]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>
ResolveHistory(i) ==
  /\ ~d[i].off /\ d[i].receipt = "read"
  /\ d' = [d EXCEPT ![i].receipt = "history"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>
Settle(i) ==
  /\ ~d[i].off /\ d[i].receipt = "history"
  /\ d[i].phase \in {"idle", "selected", "post-sent"}
  /\ d' = [d EXCEPT ![i].receipt = "settled"]
  /\ UNCHANGED <<head, restored, badPost, badSeed>>

Next ==
  \/ Change
  \/ \E i \in Devices :
       \/ Receive(i) \/ Start(i) \/ Submit(i) \/ Commit(i) \/ Abort(i)
       \/ LostReply(i) \/ Check(i) \/ Confirm(i) \/ Undo(i) \/ Recover(i)
       \/ Crash(i) \/ Reopen(i) \/ PostLand(i)
       \/ ResolveHead(i) \/ ResolveHistory(i) \/ Settle(i)

Spec == Init /\ [][Next]_vars

NoUnconfirmedReshare == ~badPost
NoUnconfirmedSeed == ~badSeed
\* Anything a planning read can see is the confirmed state.
SettledWhenReadable == \A i \in Devices :
  (d[i].phase \in {"idle", "selected", "post-sent"} /\ ~d[i].off) =>
     d[i].db = d[i].clean /\ d[i].db \in d[i].confirmed
\* Rollback restores a confirmed state and never one newer than confirmed.
RollbackTarget == \A i \in Devices : d[i].clean \in d[i].confirmed

\* Non-vacuity witnesses (expected to be VIOLATED, i.e. reachable).
W1 == ~((\A i \in Devices : d[i].receipt = "history") /\
        (\E i \in Devices : d[i].phase = "undo-sent"))
W6 == ~(\E i \in Devices : d[i].cutUndo /\ d[i].phase = "idle" /\ ~d[i].off /\ d[i].db # d[i].basis)
W2 == ~(\E i \in Devices : d[i].passes = MaxPasses /\ d[i].confirmed = {"prefix", "old", "replacement", "tail"})
W3 == ~(\E i \in Devices : d[i].postRef = "old" /\ head = "replacement")
W4 == ~(\E i, j \in Devices : i # j /\ d[i].phase = "orphan" /\ d[i].off /\ d[j].phase = "prov" /\ d[j].receipt = "history")
W5 == ~(head = "old" /\ restored)
====
