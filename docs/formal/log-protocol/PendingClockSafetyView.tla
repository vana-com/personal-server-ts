----------------------- MODULE PendingClockSafetyView -----------------------
EXTENDS PendingClock
ASSUME Bounded /\ Mode \in {"good","future","lowerRefusal","noRefuse"}
\* Exact quotient for the requested safety matrix, not for RetryBound,
\* DragRaw/DragSlow or HoldDistance. Those observe numeric ghost history.
\* No enabled anchorBound action reads run.bt. It reads rt only as zero/nonzero:
\* Begin sets zero, first refusal sets positive t, and later actions preserve it.
\* All requested state/action properties make the same zero/nonzero observation.
\* HoldDistance remains checked with full history in the separate queue model.
SafetyRun(r) == [run[r] EXCEPT !.bt = 0, !.rt = IF run[r].rt = 0 THEN 0 ELSE 1]
\* Epoch projection has the same successor argument as PendingClockView:
\* monotonic <= t-1, valid estimate + {0,1}, max on refresh, reset on restart.
SafetyView == <<t,log,h,[r \in RunIds |-> SafetyRun(r)],off,jmp,on,lastF,
  pending,wire,fin,[d \in Devs |-> IF anchorValid[d] THEN Estimate(d) ELSE 0],anchorValid>>
=============================================================================
