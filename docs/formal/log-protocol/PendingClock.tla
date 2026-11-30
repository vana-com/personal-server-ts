---------------------------- MODULE PendingClock ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC
\* Shared pending-row / gateway-boundary extension of SourceClock and FinalityCap.
\* Historical modules stay unchanged so their recorded hashes remain reproducible.
\* See README, "Pending local rows and gateway visibility (2026-11-30)".
\* Good D clamps ONLY accepted stamps, rewrites only unaccepted data on definitive
\* refusal, then rebuilds the candidate. Accepted run stamps and log bytes are fixed.
\* Good cap uses exactly the SAME Store/Send/Publish pipeline, orders accepted rows by
\* min(o,F), and discards the author's speculative raw layer on acknowledgement.
\* Both clamp over registry-accepted rows; pendingClamp reproduces the reported bug.
\* A hash is represented by its committed tuple to avoid crypto, but the gateway's
\* decision reads wire.stamp ONLY. No hash-to-stamp oracle is available to it.
\* No crashes, lost replies, overlapping local runs, queued later offline runs, real
\* SQL, SEEN/omission semantics or malicious authors. One pending segment is an
\* aggregate for all its rows, pending tombstones, floors and watermarks: the code
\* must preserve accepted provenance separately, including overwritten winners.
CONSTANTS Design, Mode, MaxT, SkewA, SkewB, RunsA, RunsB, MaxSegs, MaxJump, Flip, OnePerTick
ASSUME /\ Design \in {"D","cap","anchorWait","anchorBound"}
       /\ Mode \in {"good","pendingClamp","noRewrite","hashesOnly","unboundStamp",
                    "noRefuse","noRemeasure","noOffset","devTime","slack",
                    "noClamp","retakeNoClamp","noCap","rawClamp","ownRaw",
                    "localFinality","tieFinality","midDelete","backwards","wall","future","lowerRefusal"}
       /\ MaxSegs \in 1..2 /\ RunsA + RunsB \in 1..7 /\ MaxT \in 1..8
       /\ SkewA \in 0..4 /\ SkewB \in 0..4 /\ MaxJump \in 0..3
       /\ Flip \in {"none","off","on"} /\ OnePerTick \in BOOLEAN

Devs == {1,2}
Keys == {1,2}
Skew(d) == IF d = 1 THEN SkewA ELSE SkewB
Runs(d) == IF d = 1 THEN RunsA ELSE RunsB
RunIds == 1..(RunsA + RunsB)
Max2(a,b) == IF a > b THEN a ELSE b
Min2(a,b) == IF a < b THEN a ELSE b

\* Segment fields: key, kind (up or del), r (run id, 0 = seed), ord (intake ordinal of an
\* upsert, 0 for a delete), dev (author, 0 = seed), o (the run's stored start stamp), F (the
\* registry time at which the registry accepted it), acc (the protocol was on when it was
\* accepted). F is read by cap order; acc records whether the protocol was on.
\* BoundTolerance and InheritedO can be overridden in dedicated boundary configs.
BoundTolerance == 0
ToleranceOne == 1
ToleranceWide == 3
InheritedO == IF Mode = "future" THEN 4 ELSE 0
FutureStamp == 4
Seed(k) == [key |-> k, kind |-> "up", r |-> 0, ord |-> 0, dev |-> 0, o |-> IF k = 1 THEN InheritedO ELSE 0, F |-> 0,
            acc |-> InheritedO = 0]

VARIABLES t, log, h, run, off, jmp, on, lastF,
          pending, \* One next local segment per run; stands for all rows/floors at its stamp.
          wire,    \* Immutable request: hash commitment plus explicit public run stamp for D.
          fin      \* Per-device receipt times, read only by the localFinality mutant.
VARIABLES anchorRegistry, anchorMonotonic, monotonic, anchorValid
anchors == <<anchorRegistry, anchorMonotonic, monotonic, anchorValid>>
vars == <<t, log, h, run, off, jmp, on, lastF, pending, wire, fin,
          anchorRegistry, anchorMonotonic, monotonic, anchorValid>>
Anchored == Design \in {"anchorWait","anchorBound"}
Bounded == Design = "anchorBound"
Empty == [present |-> FALSE, key |-> 1, kind |-> "up", o |-> 0, ord |-> 0]
NoWire == [present |-> FALSE, hash |-> Empty, stamp |-> -1]
NewRun == [st |-> "new", dev |-> 0, o |-> 0, bt |-> 0, n |-> 0, snap |-> 0, rt |-> 0]

\* Device clock now, and the offset it would measure now (registry time - device clock).
Clk(d) == t + Skew(d) + jmp[d]
Meas(d) == t - Clk(d)
Estimate(d) == IF Mode = "wall" THEN Clk(d) ELSE
                anchorRegistry[d] + monotonic[d] - anchorMonotonic[d]
ResponseAnchor(d,response) == IF Mode = "backwards" THEN response ELSE
                Max2(IF anchorValid[d] THEN Estimate(d) ELSE 0,response)
UseOffset == on /\ Design = "D" /\ Mode # "noOffset"
Spaced == OnePerTick \/ (Design = "cap" /\ Mode # "tieFinality")
Refuses == on /\ Design \in {"D","anchorBound"} /\ Mode # "noRefuse"
\* The stamp the device reads off its clock, corrected by the offset `od` when D is on.
Raw(d,od) == IF Anchored THEN Estimate(d) ELSE IF UseOffset THEN Clk(d) + od ELSE Clk(d)
\* The registry's check. In devTime the reference is the device's clock.
Limit(d) == IF Mode = "devTime" THEN Clk(d) ELSE t
Over(d,o) == Refuses /\ (IF Bounded THEN o > Limit(d) + BoundTolerance
                                ELSE IF Mode = "slack" THEN o > Limit(d) + 1 ELSE o > Limit(d))

\* The stamp a device orders a position by. D uses the raw accepted stamp; cap uses one stable registry receipt.
OrdIn(L,i) == IF Design = "cap" /\ Mode # "noCap" THEN Min2(L[i].o, L[i].F) ELSE L[i].o
Ord(i) == OrdIn(log, i)
Eff(d,i) == CASE Design # "cap" \/ Mode = "noCap" -> log[i].o
             [] Mode = "ownRaw" /\ log[i].dev = d -> log[i].o
             [] Mode = "localFinality" -> Min2(log[i].o, fin[d][i])
             [] OTHER -> Ord(i)

\* The order of one key's segments as one number. Radices: run id < 8, kind rank < 3,
\* ordinal < 2, position < 32. The last field, the position, stands for the body tie-break.
\* Delete ranks above upsert.
KindRank(s) == IF s.kind = "del" THEN 2 ELSE 1
RankAt(stamp,s,i) == (((stamp * 8 + s.r) * 3 + KindRank(s)) * 2 + s.ord) * 32 + i
RkIn(L,i) == RankAt(OrdIn(L,i), L[i], i)
Rk(i) == RkIn(log, i)
Rkd(d,i) == RankAt(Eff(d,i), log[i], i)
RawRk(i) == RankAt(log[i].o, log[i], i)

Held(d) == 1..h[d]
\* The newest (stamp, run id) pair the device holds, as stamp * 8 + run id.
HeldPair(d,i) == (IF Mode = "rawClamp" THEN log[i].o ELSE Eff(d,i)) * 8 + log[i].r
Hwm(d) == LET accepted == {HeldPair(d,i) : i \in Held(d)}
              local == {pending[q].o * 8 + q : q \in {q \in RunIds :
                          run[q].dev = d /\ pending[q].present}}
              S == IF (Mode = "pendingClamp" \/ Anchored) THEN accepted \cup local ELSE accepted
          IN CHOOSE m \in S : \A x \in S : x <= m
\* `clampRunStart`: keep the stamp when above the held one; at a tie on the stamp, start AT the
\* held `o` when the run id sorts after the held run id, else one above.
Clamp(d,r,c) ==
  LET hv == Hwm(d) IN
  IF c * 8 + r > hv THEN c ELSE IF r > hv % 8 THEN hv \div 8 ELSE hv \div 8 + 1
CanBegin(d,r) == LET hv == Hwm(d) IN Estimate(d)*8+r > hv \/ r > hv % 8
StartO(d,r,od,doClamp) == LET c == Raw(d,od) IN
  IF Anchored THEN Max2(c,Hwm(d) \div 8) ELSE IF doClamp THEN Clamp(d,r,c) ELSE c
BeginClamp == Mode # "noClamp"
RetryClamp == Mode \notin {"noClamp","retakeNoClamp"}

Init == /\ t = 1
        /\ log = <<Seed(1), Seed(2)>>
        /\ h = [d \in Devs |-> 2]
        /\ run = [r \in RunIds |-> NewRun]
        \* A device starts with no measured offset (0) or the exact offset at time 1.
        /\ off \in IF Anchored THEN {[d \in Devs |-> 0]} ELSE
             {f \in [Devs -> -4..0] : \A d \in Devs : f[d] = 0 \/ f[d] = -Skew(d)}
        /\ jmp = [d \in Devs |-> 0]
        /\ on = (Flip # "on")
        /\ lastF = 0
        /\ pending = [r \in RunIds |-> Empty]
        /\ wire = [r \in RunIds |-> NoWire]
        /\ fin = [d \in Devs |-> <<0,0>>]
        /\ anchorRegistry = [d \in Devs |-> 1]
        /\ anchorMonotonic = [d \in Devs |-> 0]
        /\ monotonic = [d \in Devs |-> 0]
        /\ anchorValid = [d \in Devs |-> TRUE]

Tick == /\ t < MaxT /\ t' = t + 1
        /\ monotonic' \in {f \in [Devs -> 0..MaxT] : \A d \in Devs :
              IF Anchored THEN f[d] \in {monotonic[d],monotonic[d]+1} ELSE f[d] = monotonic[d]}
        /\ UNCHANGED <<log, h, run, off, jmp, on, lastF, pending, wire, fin>>
  /\ UNCHANGED <<anchorRegistry,anchorMonotonic,anchorValid>>

\* A device clock jumps ahead by one. The offset it measured earlier is now stale.
Jump(d) == /\ (~Anchored \/ Mode = "wall") /\ jmp[d] < MaxJump
           /\ jmp' = [jmp EXCEPT ![d] = jmp[d] + 1]
           /\ UNCHANGED <<t, log, h, run, off, on, lastF, pending, wire, fin>>
  /\ UNCHANGED anchors

\* The whole protocol is switched, once: off (Flip = "off", it starts on) or on (Flip = "on", it
\* starts off).
SwitchProtocol == /\ ((Flip = "off" /\ on) \/ (Flip = "on" /\ ~on))
                  /\ on' = ~on
                  /\ UNCHANGED <<t, log, h, run, off, jmp, lastF, pending, wire, fin>>
  /\ UNCHANGED anchors

\* A device begins a run; it has no other run open and has runs left.
Begin(d,r) ==
  /\ run[r].st = "new"
  /\ (~Anchored \/ (anchorValid[d] /\ CanBegin(d,r)))
  /\ \A q \in RunIds : ~(run[q].st = "open" /\ run[q].dev = d)
  /\ Cardinality({q \in RunIds : run[q].st # "new" /\ run[q].dev = d}) < Runs(d)
  /\ run' = [run EXCEPT ![r] = [st |-> "open", dev |-> d, o |-> StartO(d,r,off[d],BeginClamp),
                                bt |-> t, n |-> 0, snap |-> h[d], rt |-> 0]]
  /\ UNCHANGED <<t, log, h, off, jmp, on, lastF, pending, wire, fin>>
  /\ UNCHANGED anchors

\* Local intake/run-end commits BEFORE upload; rows and floors may already be visible.
\* Only one queued segment per run is bounded here. It can contain either key and either kind.
Store(r,k,kind) ==
  /\ run[r].st = "open" /\ run[r].n < MaxSegs
  /\ ~pending[r].present /\ ~wire[r].present
  /\ pending' = [pending EXCEPT ![r] =
       [present |-> TRUE, key |-> k, kind |-> kind, o |-> run[r].o,
        ord |-> IF kind = "up" THEN run[r].n ELSE 0]]
  /\ UNCHANGED <<t, log, h, run, off, jmp, on, lastF, wire, fin>>
  /\ UNCHANGED anchors

\* Encryption/hash/upload/signing freezes a candidate. A hash is an opaque commitment to
\* this tuple, NOT a numeric stamp that the gateway can inspect. D adds stamp metadata;
\* anchorBound declares the immutable run stamp too; cap and hashesOnly send no stamp (-1). Subsequent D requests use the pinned run stamp.
Send(r) ==
  /\ run[r].st = "open" /\ pending[r].present /\ ~wire[r].present
  /\ wire' = [wire EXCEPT ![r] = [present |-> TRUE, hash |-> pending[r],
       stamp |-> IF Design \in {"cap","anchorWait"} \/ Mode = "hashesOnly" THEN -1
                 ELSE IF Mode = "unboundStamp" THEN 0 ELSE run[r].o]]
  /\ UNCHANGED <<t, log, h, run, off, jmp, on, lastF, pending, fin>>
  /\ UNCHANGED anchors

\* The gateway reads ONLY the public stamp, never wire.hash.o.
WireOver(r) == wire[r].stamp # -1 /\ Over(run[r].dev, wire[r].stamp)

\* CAS success/author acknowledgement are atomic here (not a crash/ambiguous-outcome model).
\* Bytes come from the frozen hash, not from the run row. D pins the first accepted stamp;
\* readers must validate that every operation matches its authenticated run declaration.
Publish(r) ==
  LET d == run[r].dev
      body == wire[r].hash IN
  /\ run[r].st = "open" /\ wire[r].present
  /\ h[d] = Len(log) /\ ~WireOver(r)
  \* A refused bound candidate retries at its stamp, even with positive tolerance.
  /\ (~Bounded \/ run[r].rt = 0 \/ t >= run[r].o)
  /\ (~Spaced \/ lastF < t)
  /\ LET s == [key |-> body.key, kind |-> body.kind, r |-> r, ord |-> body.ord,
               dev |-> d, o |-> body.o, F |-> t, acc |-> on]
     IN /\ log' = Append(log, s)
        /\ h' = [h EXCEPT ![d] = Len(log) + 1]
        /\ fin' = [fin EXCEPT ![d] = Append(fin[d],
                     IF Mode = "localFinality" THEN Clk(d) ELSE t)]
  /\ off' = IF Anchored THEN off ELSE [off EXCEPT ![d] = Meas(d)]
  /\ run' = [run EXCEPT ![r].n = run[r].n + 1,
                        ![r].st = IF (body.kind = "del" /\ Mode # "midDelete")
                                     \/ run[r].n + 1 = MaxSegs THEN "closed" ELSE "open",
                        ![r].rt = IF Bounded THEN run[r].rt ELSE 0]
  /\ pending' = [pending EXCEPT ![r] = Empty]
  /\ wire' = [wire EXCEPT ![r] = NoWire]
  /\ lastF' = IF Spaced THEN t ELSE lastF
  /\ UNCHANGED <<t, jmp, on>>
  /\ anchorRegistry' = IF Anchored THEN [anchorRegistry EXCEPT ![d] = ResponseAnchor(d,t)] ELSE anchorRegistry
  /\ anchorMonotonic' = IF Anchored THEN [anchorMonotonic EXCEPT ![d] = monotonic[d]] ELSE anchorMonotonic
  /\ anchorValid' = IF Anchored THEN [anchorValid EXCEPT ![d] = TRUE] ELSE anchorValid
  /\ UNCHANGED monotonic

\* A definitive refusal permits a new candidate. No accepted stamp is rewritten.
\* The retry transaction rewrites ALL this run's pending rows/floors and discards old
\* candidate bytes/hashes. There is no old request still able to land in this model.
\* anchorBound instead retains immutable pending data and waits at the registry boundary.
RefuseD(r) ==
  LET d == run[r].dev
      od == IF Mode = "noRemeasure" THEN off[d] ELSE Meas(d)
      o == StartO(d,r,od,RetryClamp) IN
  /\ ~Bounded
  /\ run[r].st = "open" /\ run[r].n = 0 /\ wire[r].present
  /\ h[d] = Len(log) /\ WireOver(r)
  /\ off' = [off EXCEPT ![d] = od]
  /\ run' = [run EXCEPT ![r].o = o, ![r].snap = h[d], ![r].rt = t]
  /\ pending' = IF Mode = "noRewrite" THEN pending
                ELSE [pending EXCEPT ![r].o = o]
  /\ wire' = [wire EXCEPT ![r] = NoWire]
  /\ UNCHANGED <<t, log, h, jmp, on, lastF, fin>>
  /\ UNCHANGED anchors

\* A clock refusal writes NOTHING remotely. Hold freezes the local run and candidate:
\* rt records the first refusal, retained after acceptance only as a proof receipt.
\* lowerRefusal is the intentional mutant: lower all unaccepted carriers to t.
RefuseBound(r) ==
  /\ Bounded /\ run[r].st = "open" /\ wire[r].present
  /\ run[r].rt = 0 /\ h[run[r].dev] = Len(log) /\ WireOver(r)
  /\ run' = [run EXCEPT ![r].rt = t,
       ![r].o = IF Mode = "lowerRefusal" THEN t ELSE run[r].o]
  /\ pending' = IF Mode = "lowerRefusal" THEN [pending EXCEPT ![r].o = t] ELSE pending
  /\ wire' = IF Mode = "lowerRefusal" THEN [wire EXCEPT ![r] = NoWire] ELSE wire
  /\ UNCHANGED <<t,log,h,off,jmp,on,lastF,fin,monotonic>>
  /\ anchorRegistry' = [anchorRegistry EXCEPT ![run[r].dev] = ResponseAnchor(run[r].dev,t)]
  /\ anchorMonotonic' = [anchorMonotonic EXCEPT ![run[r].dev] = monotonic[run[r].dev]]
  /\ anchorValid' = [anchorValid EXCEPT ![run[r].dev] = TRUE]
Refuse(r) == RefuseD(r) \/ RefuseBound(r)

Close(r) == /\ run[r].st = "open" /\ run[r].n >= 1 /\ ~pending[r].present /\ ~wire[r].present
            /\ run' = [run EXCEPT ![r].st = "closed"]
            /\ UNCHANGED <<t, log, h, off, jmp, on, lastF, pending, wire, fin>>
  /\ UNCHANGED anchors

\* A device applies the next position of the log (a read: it measures the offset).
Apply(d) ==
  /\ h[d] < Len(log)
  /\ h' = [h EXCEPT ![d] = h[d] + 1]
  /\ off' = IF Anchored THEN off ELSE [off EXCEPT ![d] = Meas(d)]
  /\ fin' = [fin EXCEPT ![d] = Append(fin[d], IF Mode = "localFinality" THEN Clk(d) ELSE log[h[d]+1].F)]
  /\ UNCHANGED <<t, log, run, jmp, on, lastF, pending, wire>>
  /\ anchorRegistry' = IF Anchored THEN [anchorRegistry EXCEPT ![d] = ResponseAnchor(d,t)] ELSE anchorRegistry
  /\ anchorMonotonic' = IF Anchored THEN [anchorMonotonic EXCEPT ![d] = monotonic[d]] ELSE anchorMonotonic
  /\ anchorValid' = IF Anchored THEN [anchorValid EXCEPT ![d] = TRUE] ELSE anchorValid
  /\ UNCHANGED monotonic

\* Delayed responses exercise max refresh. Restart option b blocks stamping until a response.
Refresh(d,response) ==
  /\ Anchored /\ response \in 1..t
  /\ anchorRegistry' = [anchorRegistry EXCEPT ![d] = ResponseAnchor(d,response)]
  /\ anchorMonotonic' = [anchorMonotonic EXCEPT ![d] = monotonic[d]]
  /\ anchorValid' = [anchorValid EXCEPT ![d] = TRUE]
  /\ UNCHANGED <<t,log,h,run,off,jmp,on,lastF,pending,wire,fin,monotonic>>
Restart(d) ==
  /\ Anchored /\ anchorValid[d]
  /\ anchorValid' = [anchorValid EXCEPT ![d] = FALSE]
  /\ monotonic' = [monotonic EXCEPT ![d] = 0]
  /\ anchorMonotonic' = [anchorMonotonic EXCEPT ![d] = 0]
  /\ UNCHANGED <<t,log,h,run,off,jmp,on,lastF,pending,wire,fin,anchorRegistry>>

Next == \/ Tick
        \/ \E d \in Devs, response \in 1..t : Refresh(d,response)
        \/ \E d \in Devs : Restart(d)
        \/ \E d \in Devs : Jump(d)
        \/ SwitchProtocol
        \/ \E d \in Devs, r \in RunIds : Begin(d,r)
        \/ \E r \in RunIds, k \in Keys, kind \in {"up","del"} : Store(r,k,kind)
        \/ \E r \in RunIds : Send(r)
        \/ \E r \in RunIds : Publish(r)
        \/ \E r \in RunIds : Refuse(r)
        \/ \E r \in RunIds : Close(r)
        \/ \E d \in Devs : Apply(d)
Spec == Init /\ [][Next]_vars

TypeOK == /\ t \in 1..MaxT
          /\ \A d \in Devs : h[d] \in 2..Len(log) /\ off[d] <= 0 /\ jmp[d] \in 0..MaxJump
          /\ Len(log) <= 2 + (RunsA + RunsB) * MaxSegs

\* The winner of a key on a device: the position of the greatest segment it holds. A delete
\* that wins means the key is deleted.
Win(d,k) == CHOOSE i \in Held(d) : log[i].key = k /\ \A j \in Held(d) : log[j].key = k => Rkd(d,j) <= Rkd(d,i)

\* (a) Convergence: two devices holding the same segments hold the same winners.
Converged == \A d1, d2 \in Devs : h[d1] = h[d2] => \A k \in Keys : Win(d1,k) = Win(d2,k)

\* (b) A run that begins (or retries) after applying version v ranks above v at every device
\* that holds both. `snap` is the prefix the run's device held at its begin or last retry.
BeginAfterWins ==
  \A e \in Devs : \A i \in Held(e) :
    log[i].r > 0 => \A j \in 1..run[log[i].r].snap :
      log[j].key = log[i].key => Rkd(e,i) > Rkd(e,j)

\* (c) The equal-stamp rules.
SameRunOrder ==
  \A e \in Devs : \A i \in Held(e), j \in Held(e) :
    (i < j /\ log[i].r > 0 /\ log[i].r = log[j].r /\ log[i].key = log[j].key) => Rkd(e,j) > Rkd(e,i)
DeleteWinsTie ==
  \A e \in Devs : \A i \in Held(e), j \in Held(e) :
    (log[i].kind = "del" /\ log[j].kind = "up" /\ log[i].r > 0 /\ log[i].r = log[j].r
       /\ log[i].key = log[j].key) => Rkd(e,i) > Rkd(e,j)
SeedLoses ==
  \A e \in Devs : \A i \in Held(e) : log[i].r > 0 => Rkd(e,i) > Rkd(e,log[i].key)

\* (d) Drag. DragAccepted: no stamp accepted while the protocol was on is above the registry
\* time at its acceptance. DragEff: no stamp a device orders by is above the registry time now
\* (the same name and meaning as in FinalityCap.tla).
DragAccepted == \A i \in 1..Len(log) : log[i].acc => log[i].o <= log[i].F
DragEff == \A d \in Devs : \A i \in Held(d) : Eff(d,i) <= t

\* Progress, as an invariant. A retried run's new stamp is at most one above the registry time
\* of the retry, whatever the clock skew is. So the next attempt after one tick is accepted.
\* (A refusal is only ever caused by a stamp above the registry time.)
RetryBound == \A r \in RunIds :
  (run[r].st # "new" /\ run[r].rt > 0 /\ run[r].n = 0) => run[r].o <= run[r].rt + 1
\* RetryAccepts: one registry tick after a retry, the run's first append is acceptable (the
\* registry would not refuse it), if its device holds the whole log. This is the enabledness
\* half of "eventually accepted": the registry time passes, nothing else is needed.
RetryAccepts == \A r \in RunIds :
  (run[r].st = "open" /\ run[r].rt > 0 /\ run[r].n = 0 /\ t > run[r].rt /\ h[run[r].dev] = Len(log))
    => ~Over(run[r].dev, pending[r].o)

\* No-flip. RawRk is the order by the stamp the author took. Rk is the order every device uses.
\* CausalNoFlip: for a pair where j's run began after i was applied, no device puts j below i
\*   when the author's stamps have j above i.
\* ConcurrentNoFlip: for two writes of different runs where neither run began after applying
\*   the other, the author-stamp order and the device order agree.
\* ReaderAgrees: for EVERY pair of one key, a reader that orders by the raw stored stamps
\*   (for example a device with the protocol switched off) agrees with the protocol's order.
\* RawCausalMonotone: for a causal pair, the raw stamps have the later write above.
CausalNoFlip ==
  \A e \in Devs : \A i \in Held(e), j \in Held(e) :
    (i < j /\ log[j].r > 0 /\ i <= run[log[j].r].snap /\ log[i].key = log[j].key)
      => ~(RawRk(j) > RawRk(i) /\ Rkd(e,j) < Rkd(e,i))
ConcurrentNoFlip ==
  \A e \in Devs : \A i \in Held(e), j \in Held(e) :
    (i < j /\ log[i].r > 0 /\ log[j].r > 0 /\ log[i].r # log[j].r
       /\ i > run[log[j].r].snap /\ log[i].key = log[j].key)
      => (RawRk(i) > RawRk(j) <=> Rkd(e,i) > Rkd(e,j))
ReaderAgrees ==
  \A i \in 1..Len(log), j \in 1..Len(log) :
    log[i].key = log[j].key => (RawRk(i) > RawRk(j) <=> Rk(i) > Rk(j))
RawCausalMonotone ==
  \A e \in Devs : \A i \in Held(e), j \in Held(e) :
    (i < j /\ log[j].r > 0 /\ i <= run[log[j].r].snap /\ log[i].key = log[j].key)
      => RawRk(j) > RawRk(i)

\* A winner a device has applied only ever changes to a higher-ranked segment. Checked as a
\* property of every step.
WinIn(L,H,d,k) ==
  CHOOSE i \in 1..H[d] : L[i].key = k /\ \A j \in 1..H[d] : L[j].key = k => RkIn(L,j) <= RkIn(L,i)
WinnerOnlyRises ==
  [][\A d \in Devs, k \in Keys :
       RkIn(log', WinIn(log', h', d, k)) >= RkIn(log, WinIn(log, h, d, k))]_vars

\* New checks for the implementation gaps. Bounds concern accepted order; local speculative
\* rows can re-rank. The original WinnerOnlyRises applies ONLY to accepted log winners.
PendingStampMatchesRun == \A r \in RunIds : pending[r].present => pending[r].o = run[r].o
WireMatches == \A r \in RunIds : wire[r].present =>
  (Design \in {"cap","anchorWait"} \/ (wire[r].stamp = wire[r].hash.o /\ wire[r].stamp >= 0))
AcceptedRunPinned == \A i \in 1..Len(log) : log[i].r > 0 => log[i].o = run[log[i].r].o
AcceptedImmutable == [][\A i \in 1..Len(log) : log'[i] = log[i]]_vars
DragRaw == \A r \in RunIds : run[r].st # "new" =>
  run[r].o <= Max2(run[r].bt + Skew(run[r].dev) + jmp[run[r].dev], run[r].bt + 1)
DragSlow == \A r \in RunIds :
  (run[r].st # "new" /\ Skew(run[r].dev) = Min2(SkewA,SkewB)) =>
    run[r].o <= Max2(run[r].bt + Skew(run[r].dev) + jmp[run[r].dev], run[r].bt + 1)
\* A witness invariant: its expected violation proves the pending/refusal path is reachable.
AnchorBound == \A d \in Devs : anchorValid[d] => Estimate(d) <= t
AnchorNeverBackwards == [][\A d \in Devs : (anchorValid[d] /\ anchorValid'[d]) =>
  anchorRegistry'[d] + monotonic'[d] - anchorMonotonic'[d] >= Estimate(d)]_vars
NoPendingRetry == \A r \in RunIds : run[r].rt = 0
\* Strict DragAccepted above always concerns NEW acceptances (seed acc is false).
DragAcceptedWithinTolerance == \A i \in 1..Len(log) :
  log[i].acc => log[i].o <= log[i].F + BoundTolerance
\* This is enabledness, not liveness: no finite clock promises a scheduled retry.
HoldReady == \A r \in RunIds :
  (run[r].rt > 0 /\ t >= run[r].o) => ~Over(run[r].dev,run[r].o)
HoldDistance == \A r \in RunIds : run[r].rt > 0 =>
  Max2(run[r].o-run[r].rt,0) <= Max2(InheritedO-run[r].rt,0)
NoRefusalOnFreshData == InheritedO = 0 => \A r \in RunIds :
  run[r].rt = 0 /\ (wire[r].present => ~WireOver(r))
NoHeldAccepted == \A r \in RunIds : run[r].rt > 0 => run[r].n = 0
HeldStampFixed == [][\A r \in RunIds : run[r].rt > 0 =>
  run'[r].o = run[r].o]_vars
=============================================================================
