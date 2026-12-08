# A save must not get stuck after a restart

A record can be saved on a device without having reached the Gateway. The
journal must survive a crash without losing the save, showing it too soon,
or submitting different bytes under an existing identity. If a delete or a
different accepted save advances the head, the device needs proof that its
old submission can no longer be accepted before it replans.

Source pin: `d00d7ae8075bc9cf97213198bf982d112de28b14`. One model, two modes:
`current` models the pinned marker, suppression gate and HTTP-class
parking. `ruling` models the proposed decision: honor exact receipt;
replan only after exact absence and strictly newer authoritative head;
with unchanged predecessor keep the immutable ID/body and retry. Unknown
is neither absence nor refusal. A matching refusal must be typed, final
and scoped to that attempt. The unchanged-head path still respects local
suppression and current authority; the priority delete first advances the
head rather than resending a deleted record.

## Boundaries and checking

Two devices of one owner, two records (one saved by each device), one
lifetime and one delete. A journal binds its ID, predecessor and abstract
bytes before any external request. Crash is available at each phase,
including after marking, acceptance without reading the receipt, and
after receipt before finality; one crash and one non-final refusal per
device keep the exploration finite. Accepting an attempt appends a durable
receipt independently of the device observation. Chain resolution either
finalizes the next entry or withdraws its pending suffix; a competitor
does not itself publish a new user row here. Receipt indices represent
ordered accepted reservation epochs, not the registry's raw version reuse.
Same finalized proof has the same canonical view; served views additionally
require the same learned delete. Otherwise the owner that just learned a
delete intentionally hides its record sooner. Authorization and paid/read
gates model the supplied contract, not cryptography or every route.
Absence and head are one coherent observation in the ruling, and advances
cannot roll back; a delayed packet cannot admit against an obsolete head.
A production implementation must ensure these prerequisites or use a
durable admission fence; a cached empty read or transport timeout is unsafe.
Transient failure recurrence beyond this finite bound, version reuse,
backfill, devices joining/leaving, and transport authentication are outside
this model. A typed final refusal is a visible terminal result.

**TLC was not run:** no approved checker in this grant. No TLC counts or
property verdicts. To run from this directory in a lane with a local
`tla2tools.jar` (example commands; not executed here):

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers 1 -config ReplicationPublish.cfg ReplicationPublish.tla
sed 's/Mode = "current"/Mode = "ruling"/' ReplicationPublish.cfg > /tmp/ReplicationPublish-ruling.cfg
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers 1 -config /tmp/ReplicationPublish-ruling.cfg ReplicationPublish.tla
```

The comparison below **was executed** as an independent, smaller V8 graph,
not as a translation checked against the TLA+ module. Breadth-first
enumeration counts reachable states, labeled edges, and maximum shortest
path; reverse reachability counts states with a local save and **no**
path to observed finality.

| Mode    | States | Edges | Max shortest depth | Stranded save states |
| ------- | -----: | ----: | -----------------: | -------------------: |
| current |    450 |   959 |                 13 |                  135 |
| ruling  |    765 | 1,734 |                 15 |                    0 |

The reduction tracks only one focal durable save; the other device is a
single permissible head advance. It covers the marker/retry failure
classes below. Zero stranded states is an existential reachability
result, not weak-fairness liveness, implementation validation, or a
verdict for the complete model's safety properties. The proposed ruling
had no stranded save in that reduction; full TLC safety and liveness
are unverified in both modes.

## Current-code counterexample classes

1. **Marked, never sent, then suppressed.** (1) Save record 1. (2) Retain
   its immutable attempt. (3) Persist the submitted marker. (4) Crash
   before dispatch. (5) Restart. (6) The owner deletes a different
   record; local suppression changes. (7) Gateway admits that delete.
   There is no receipt for record 1, but the journal is retained, no new
   candidate can be planned, and the older body cannot be sent.
   `log-attempt.ts:103–115,135–147`;
   `log-gateway-writer.ts:93–107`; `log-publish.ts:963–969,1037–1040`.
   Smallest fix: require authoritative exact absence plus advanced head
   to retire a maybe-sent attempt and replan from suppressed local state.
   Moving the marker after transport exchanges this wedge for an unsafe
   discard window. The same failure can occur after marking with no
   crash if dispatch is cut short before reaching transport.

2. **A recoverable HTTP response parks the connection.** (1) Save.
   (2) Retain. (3) Mark. (4) Send. (5) Receive a temporary rollout
   refusal (e.g. a 426 before service capability is restored). No
   receipt exists. The journal durably parks even after the service
   recovers. `log-gateway-writer.ts:135–146`;
   `log-attempt.ts:148–155`; `log-publish.ts:1030–1036`.
   Smallest fix: persist only a verified, typed terminal attempt
   disposition, leaving generic HTTP responses retryable.

3. **Another device wins the predecessor first.** (1) Save. (2) Retain
   the exact attempt. (3) Mark. (4) Another legitimate append advances the
   head. The model stops stale sends before dispatch; in the source a
   backend may answer 409 instead. 409 returns from transport without
   establishing a receipt or a durable replan decision. If the exact
   receipt remains absent, the old attempt is still chosen and its
   predecessor cannot ever become live again.
   `log-publish.ts:963–969,1009–1038,1096–1110`;
   `log-gateway-writer.ts:135–136`.
   Smallest fix: use the same exact-absence plus newer-head rule, without
   assuming all 409s prove any particular outcome.

No trace above demonstrates a safety violation; they demonstrate no
path to progress in the reduced current state graph. The full model
also names append-only/authority, acceptance/finality visibility,
suppression, canonical convergence and no-admissible-discard checks.
Evidence anchors: verified receipts and conflict / suppressed preview
handling `log-replication-apply.ts:175–182,279–289,342`, view labels and
owner suppression `log-preview.ts:355–372`, durable suppression
`log-owner-suppression.ts:46–77`.

## Reproduce the reduced graph

Run this self-contained JavaScript function with
`for (const mode of ["current", "ruling"]) console.log(explore(mode))`.
No network, package dependencies or fixture access is required.

```js
const explore = (mode) => {
  const init = {
    saved: false,
    phase: 0,
    basis: 0,
    mask: false,
    wire: false,
    startedDelete: false,
    acceptedDelete: false,
    other: false,
    alive: true,
    crashed: false,
    fault: false,
    parked: false,
    accepted: false,
    final: false,
    reported: false,
  };
  const key = (s) => Object.values(s).join(","),
    states = [init],
    index = new Map([[key(init), 0]]),
    prev = [null],
    reverse = [[]],
    depth = [0],
    edges = [];
  for (let i = 0; i < states.length; i++) {
    const s = states[i],
      out = [],
      head = Number(s.acceptedDelete) + Number(s.other) + Number(s.accepted),
      floor = s.mask === s.startedDelete;
    const a = (label, cond, update) => {
      if (!cond) return;
      const next = { ...s, ...update },
        k = key(next);
      let j = index.get(k);
      if (j === undefined) {
        j = states.length;
        states.push(next);
        index.set(k, j);
        prev.push([i, label]);
        reverse.push([]);
        depth.push(depth[i] + 1);
      }
      out.push(j);
      reverse[j].push(i);
    };
    a("save record 1", s.alive && !s.saved, { saved: true });
    a(
      "retain exact attempt",
      s.saved && s.alive && s.phase === 0 && !s.accepted,
      { phase: 1, basis: head, mask: s.startedDelete },
    );
    a(
      "durably mark possible send",
      s.alive && s.phase === 1 && (mode === "ruling" || floor),
      { phase: 2 },
    );
    a(
      "dispatch exact body",
      s.alive &&
        s.phase === 2 &&
        !s.wire &&
        !s.parked &&
        !s.accepted &&
        s.basis === head &&
        (mode === "ruling" || floor),
      { wire: true },
    );
    a(
      "Gateway accepts exact body; reply may be lost",
      s.wire &&
        s.basis === head &&
        s.startedDelete === s.acceptedDelete &&
        !s.accepted,
      { wire: false, accepted: true },
    );
    a("Gateway refuses stale packet", s.wire && s.basis !== head, {
      wire: false,
    });
    a("Gateway returns rollout refusal", s.wire && !s.fault, {
      wire: false,
      fault: true,
      parked: mode === "current",
    });
    a("crash before or after transport", s.alive && !s.crashed, {
      alive: false,
      crashed: true,
    });
    a("restart", !s.alive, { alive: true });
    a("owner suppresses separate record 2", s.alive && !s.startedDelete, {
      startedDelete: true,
    });
    a("Gateway admits priority delete", s.startedDelete && !s.acceptedDelete, {
      acceptedDelete: true,
    });
    a(
      "a different permitted writer advances head",
      !s.other && s.startedDelete === s.acceptedDelete,
      { other: true },
    );
    // Conservative durable mailbox abstraction: the old packet, if present, can only be refused once its basis is stale.
    a(
      "discard and replan from trusted evidence",
      s.alive &&
        s.phase !== 0 &&
        !s.accepted &&
        (mode === "current" ? s.phase === 1 && !floor : s.basis < head),
      { phase: 0, wire: false },
    );
    a("observe durable receipt", s.alive && s.accepted && s.phase !== 0, {
      phase: 0,
    });
    a("chain finalizes", s.accepted && !s.final, { final: true });
    a("device observes finality", s.final && s.alive && !s.reported, {
      reported: true,
    });
    edges.push(out);
  }
  const can = new Set(),
    queue = [];
  for (let i = 0; i < states.length; i++)
    if (states[i].reported) {
      can.add(i);
      queue.push(i);
    }
  for (let k = 0; k < queue.length; k++)
    for (let from of reverse[queue[k]])
      if (!can.has(from)) {
        can.add(from);
        queue.push(from);
      }
  const bad = states.flatMap((s, i) => (s.saved && !can.has(i) ? [i] : [])),
    trace = (i) => {
      let a = [];
      for (; prev[i]; i = prev[i][0]) a.push(prev[i][1]);
      return a.reverse();
    };
  const choose = (pred) => {
    let i = bad.find((i) => pred(states[i]));
    return i === undefined ? null : trace(i);
  };
  return {
    mode,
    states: states.length,
    transitions: edges.reduce((n, a) => n + a.length, 0),
    depth: Math.max(...depth),
    stranded: bad.length,
    markCrash: choose(
      (s) =>
        s.crashed &&
        s.alive &&
        s.acceptedDelete &&
        s.phase === 2 &&
        !s.fault &&
        !s.wire &&
        !s.other,
    ),
    refusal: choose(
      (s) => s.parked && !s.startedDelete && !s.crashed && !s.other,
    ),
    stale: choose((s) => s.other && !s.startedDelete && !s.fault && !s.crashed),
  };
};
for (const mode of ["current", "ruling"]) console.log(explore(mode));
```

## TLC results (supersede every "TLC was not run" note above)

TLC 2.19 (tla2tools 1.7.4), 4 workers. Run from this folder, e.g.
`java -cp tla2tools.jar tlc2.TLC -workers 4 -config safety-ruling-bound1.cfg ReplicationPublish.tla`.
Constraints are defined at the end of the `.tla` file.

| Config                              | Mode    | Bound                                           | Checks                                                  | Result                                                                |
| ----------------------------------- | ------- | ----------------------------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------- |
| `ReplicationPublish.cfg`            | current | none                                            | safety + `EverySaveResolves`                            | `EverySaveResolves` violated quickly: the stuck-attempt classes above |
| `safety-current-bound.cfg`          | current | `Bound` (receipts ≤ 4, ≤ 2 attempts per device) | safety only                                             | PASS, exhaustive, 11.77M distinct states, depth 31                    |
| `safety-ruling-bound1.cfg`          | ruling  | `Bound1` (receipts ≤ 3, 1 attempt per device)   | safety only                                             | PASS, exhaustive, 35,214,714 distinct states, depth 33                |
| `sim-ruling-bound.cfg`              | ruling  | `Bound`, random, depth 60, 20 min               | safety only                                             | no violation in 171M states; not exhaustive                           |
| `live-ruling-one-writer.cfg`        | ruling  | `LiveOne`                                       | safety + `AuthorityAndAppendOnly` + `EverySaveResolves` | PASS, exhaustive, 81,186 distinct states, depth 21                    |
| `live-ruling-one-writer-replan.cfg` | ruling  | `LiveOne2`                                      | same                                                    | PASS, exhaustive, 119,562 distinct states, depth 23                   |

Ruling mode at receipts ≤ 3 or 4 with two attempts per device did not finish
within a 3 GB metadir cap (no violation through 45.9M distinct states).

### Liveness bound (`LiveOne`, `LiveOne2`) and what it drops

`LiveBound` (both devices save, one crash in total, one transient refusal in
total, `Bound1`) hit the 3 GB cap at about 4.9M distinct states with no
violation, so it proves nothing. `LiveOne` and `LiveOne2` therefore keep
**one saving device** (A):

- Device B never saves, never crashes. B still learns state and the owner may
  delete either record, so the head still moves by a delete and B's record can
  be the one deleted.
- At most one crash in total and one transient (non-final) refusal in total.
- `LiveOne`: receipts ≤ 3, A makes one attempt. `LiveOne2`: receipts ≤ 4, A
  makes up to two attempts (a replan after the head moves).
- Fairness is the spec's own `Progress` (weak fairness on every action the real
  code retries); nothing was added.

Dropped: a second device's save racing A's for the same predecessor, a second
crash, a second transient refusal, a crash of B. Kept: receipt found, exact
absence with the head moved (replan), absence with the head unchanged (resend
the same immutable attempt), delete first, revocation, crash and restart of A
at every phase. Liveness at this size says: with a fair Gateway, chain and
restarts, every saved record on one device reaches a terminal outcome through
each distinct resolution path. It does not show liveness for two writers
contending, or for repeated crashes. Safety for two writers is covered by the
exhaustive `Bound1` run above.
