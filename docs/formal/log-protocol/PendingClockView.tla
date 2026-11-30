-------------------------- MODULE PendingClockView --------------------------
EXTENDS PendingClock
\* Exact state quotient of the clock representation, not a smaller scenario.
\* All non-clock state is retained. A valid epoch is observed only via Estimate;
\* an invalid epoch is ignored until a response replaces it (restart option b).
\* Tick's monotonic <= MaxT limit never binds: monotonic[d] <= t-1 on every
\* reachable state. Thus equal views have identical sets of successor views:
\* Tick: valid estimate + {0,1}; Refresh/receipt: max(estimate,response), or
\* response if invalid; Restart: invalid; all other actions preserve the epoch.
\* The checked state and action properties observe clocks only through the
\* valid estimate, so their truth is constant across each equivalence class.
ClockView == <<t,log,h,run,off,jmp,on,lastF,pending,wire,fin,
  [d \in Devs |-> IF anchorValid[d] THEN Estimate(d) ELSE 0],anchorValid>>
=============================================================================
