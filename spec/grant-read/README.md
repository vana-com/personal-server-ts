# Grant read: the Personal Server checks signatures itself

**Tier: Critical.** This covers signatures, typed data, revocation and data access.

Before this change, the gateway decided two things for every builder read, from unsigned data:

1. **What the owner granted:** the grant row (scopes, expiry, revoked or not).
2. **Who the requester is:** the builder row for the request signer's address.

The Personal Server (PS) checked that the grant named this server's owner, and that the builder id matched the grant's grantee. It never checked a signature on either row.

After this change, the PS checks both signatures itself:

- **Grant.** It rebuilds the EIP-712 `GrantRegistration` from the row and recovers the signer. The signer must be the owner or this server's own key.
- **Builder.** It rebuilds the `BuilderRegistration`, checks the builder owner signed it, checks the registered public key is the key that signed the request, and re-derives the builder id from the signed fields.
- **Version floor.** It keeps a durable floor per (owner, grantee): the highest verified revocation version, the highest verified registration version, and the digest of the first registration seen at that version. A gateway cannot roll a grant back, or swap in a different message at a version the PS has already served.
- **Grant id binding.** A revocation only teaches the floor if the row's id is the id the permissions contract derives for (owner, grantee). A revocation for one app cannot be relabelled onto another.

Code: `packages/core/src/grants/owner-signed-grant.ts`, wired into `packages/core/src/policy/data-read.ts` (read and list), the server (`bootstrap.ts`, SQLite floor store) and PS-Lite (`browser-runtime.ts`, state-store floor store).

## Threat model

| Attacker                                                                                | Can do                                                                                              | Result after this change                                                                                                                                                                                                                                                                                |
| --------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Malicious or compromised gateway, or DB write access                                    | Return any grant row or builder row: forged, edited, replayed, rolled back, relabelled, or withheld | Forged or edited rows are refused (no valid signature). A key the gateway claims is a builder is refused unless that builder's signed registration names the key. A rollback to a version the PS has already seen is refused. **A withdrawal the PS has never seen can still be withheld** (config 06). |
| Same wallet on another deployment (dev vs prod)                                         | Replay a signature made for another chain or contract                                               | Refused: the EIP-712 domain (chainId + DataPortabilityPermissions address) differs.                                                                                                                                                                                                                     |
| A second device, or a request the gateway refused after receiving the signature         | Leaves an owner signature that never became the gateway's row                                       | At or below a version the PS has seen: refused (floor and digest pin). **Above every version the PS has seen: served** (it is a real owner signature; config 13 and limit 1).                                                                                                                           |
| Stolen delegate key (this server's key, e.g. the Phala CVM case)                        | Sign any grant                                                                                      | **Accepted, as owner power** (config 07). It can also raise the floor and lock a pair out (config 16). This server's key is a delegate on purpose: it signs grants it creates for MCP and API approvals.                                                                                                |
| Compromised Vana Account service (Web signs with the user's Privy wallet on the server) | Sign as the owner                                                                                   | **Out of scope.** The signature is real. This is the next trust boundary.                                                                                                                                                                                                                               |
| Clock skew                                                                              | —                                                                                                   | Expiry uses the _signed_ whole seconds against the PS clock. A sub-second expiry (which the gateway never writes) is refused.                                                                                                                                                                           |

## Invariants

| Id                      | Property                                                                                                                                                                   | Where checked                                                                                                        |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| S1 NoForgedGrant        | A served read rests on a `GrantRegistration` signed for this deployment by the owner or an accepted delegate, covering the scope, unexpired at serve time on the PS clock. | TLC (all configs), conformance test, unit tests                                                                      |
| S2 NoRollback           | The served version is greater than every withdrawal, and at least every registration, the PS has been shown with a valid signature.                                        | TLC, conformance test, unit tests, e2e                                                                               |
| S2b NoEquivocation      | At the newest registration version the PS has been shown, it serves only the message it was shown first.                                                                   | TLC (config 12 catches the design without it), conformance test, unit tests, e2e                                     |
| S5 ServedToGrantee      | A read is served only to the key that the builder's signed registration names, for the builder id derived from it.                                                         | Conformance test (random stranger requests), unit tests, e2e. **Not in the TLA+ model** (one grantee, no requester). |
| S6 NoCrossGrantLearning | A revocation raises the floor only of the (owner, grantee) pair whose derived grant id it signs.                                                                           | Unit tests. **Not in the TLA+ model** (one grant id).                                                                |
| A1 HonestCompleteness   | While the gateway has never lied, the PS serves exactly what the owner's latest intent allows.                                                                             | TLC config 08, conformance test (until the first lie in a trace)                                                     |
| S3 OwnerIntent          | Served registrations were signed by the owner, not a stolen delegate key. _Fails when a delegate key is stolen (config 07), as stated._                                    | TLC                                                                                                                  |
| S4 Fresh                | The read matches the owner's latest intent. _Fails against a gateway that withholds a revocation (config 06), as stated._                                                  | TLC                                                                                                                  |

**What TLC proves, and what the bounds mean.** With a persistent floor, `IndInv` (`revFloor = ghostRev` and `ghostReg <= Max(regFloor, revFloor)`) holds in every reachable state that TLC explores (configs 04 and 14). Argued by hand, it is inductive: each action keeps it. So S1 and S2 hold for every bound, not only the ones TLC enumerates. The bounds matter for completeness and for catching mutants: config 14 uses MaxV=4 so a behaviour fits two revocations, which config 15 needs to catch a floor that is not monotonic.

Availability: when the gateway is down, reads fail closed, the same as before. The PS has no cached grant.

## Model: `GrantRead.tla` (TLA+, checked with TLC 2.19)

The model covers one grant id (one owner, one grantee). The adversarial gateway may return any row in the bounded space on each read. The owner registers, revokes, signs on another deployment, and leaves refused signatures (registration or revocation, at versions 1..ownerVer+1). The PS clock ticks and the PS can restart.

PS decision rules (`Design`):

- `current`: origin/main `fe4271e1`. It trusts the row.
- `sigOnly`: signature only.
- `sigFloorV1`: signature plus a version floor (the first version of this change).
- `sigFloor`: `sigFloorV1` plus the same-version digest pin. **This is what the code implements.**
- `mutRevGe`, `mutNoRegFloor`, `mutRevNoMax`: one weakened comparison each.

`CheckProps` names the properties a run tracks. Untracked properties keep no ghost state, which keeps the state space small enough to finish.

### Run it

```bash
spec/grant-read/run.sh                 # all 16 configurations, compares with the expected outcome
spec/grant-read/run.sh 04-sigfloor-safe
TLC_TIMEOUT=600 spec/grant-read/run.sh # per-config timeout in seconds (default 1200)
```

A run that neither completes nor finds a violation reports `INCOMPLETE`, never a pass. Needs Java 17+ and `tla2tools.jar` (`JAVA` / `TLA2TOOLS`, or the defaults in `~/.local/share/formal-tools/`).

Bounds unless stated: 2 scopes, versions 1..3, clock 0..2, expiries {never, 2}, one refused signature per behaviour.

| Config                         | Design                       | Expected                                | Meaning                                                                                  |
| ------------------------------ | ---------------------------- | --------------------------------------- | ---------------------------------------------------------------------------------------- |
| 01-current-forgery             | current                      | **NoForgedGrant violated**              | Today's PS serves a row the gateway invented.                                            |
| 02-sigonly-forgery             | sigOnly                      | holds                                   |                                                                                          |
| 03-sigonly-rollback            | sigOnly                      | **NoRollback violated**                 | Owner narrows scopes at v3; the gateway replays v1.                                      |
| 04-sigfloor-safe               | sigFloor                     | holds (S1, S2, S2b, IndInv)             | The shipped rule.                                                                        |
| 05-sigfloor-memory-only        | sigFloor, floor in memory    | **NoRollback violated**                 | After a restart. Why the floor is durable.                                               |
| 06-sigfloor-withholding        | sigFloor                     | **Fresh violated**                      | Freeze attack (limit 2).                                                                 |
| 07-sigfloor-stolen-key         | sigFloor                     | **OwnerIntent violated**                | Stolen delegate key = owner power.                                                       |
| 08-sigfloor-honest-gateway     | sigFloor                     | holds (incl. Fresh, HonestCompleteness) | No over-refusal while the gateway is honest.                                             |
| 09-current-honest-gateway      | current                      | holds                                   |                                                                                          |
| 10-mutant-rev-ge               | `>=` on the revocation floor | **caught** (NoRollback)                 |                                                                                          |
| 11-mutant-no-reg-floor         | no registration floor        | **caught** (NoRollback)                 |                                                                                          |
| 12-sigfloorv1-equivocation     | sigFloorV1                   | **NoEquivocation violated**             | Attacker review finding 2a: a refused second-device signature at the served version.     |
| 13-sigfloor-lockout-after-lie  | sigFloor                     | **HonestCompleteness violated**         | Limit 1: after a gateway lie, the honest row can be refused until the owner re-approves. |
| 14-sigfloor-two-revocations    | sigFloor, MaxV=4             | holds (S1, S2, S2b, IndInv)             | Two revocations in one behaviour.                                                        |
| 15-mutant-rev-no-max           | floor set, not raised        | **caught** (NoRollback)                 | Needs MaxV=4.                                                                            |
| 16-sigfloor-stolen-key-lockout | sigFloor, stolen key         | **HonestCompleteness violated**         | A stolen delegate key can raise the floor and lock a pair out.                           |

## Model ↔ code link (runs in CI with the normal vitest suite)

- `packages/core/src/policy/data-read.model.test.ts`: random traces built from the model's actions run against the **real** `verifyDataReadPolicy` with **real** EIP-712 signatures (viem) and a real signed builder row. On every read, the implementation must serve exactly when the model's `Serve` serves (conformance), and S1, S2, S2b, S5 and A1 (until the first lie) must hold. 60 fixed seeds × 40 steps; the test fails if the traces do not exercise forgeries, rollbacks, same-version replays and stranger requests. `GRANT_MODEL_SEEDS=500` adds random seeds; `GRANT_MODEL_SEED=<s>` replays one.
- `packages/core/src/grants/owner-signed-grant.test.ts`: negative cases per attack, one test per attacker-review finding, floor-store monotonicity and corrupt-value refusal.
- `tests/e2e/lying-gateway.e2e.test.ts`: a real PS over HTTP against a mock gateway that lies, including a restart with the same data directory.
- `spec/grant-read/mutate.sh`: 15 code mutants, each weakening one check. It refuses to run on a red baseline, restores the source on exit or interrupt, and names the test file that killed each mutant. Output: `out/mutate-code.txt`.

The TypeScript `ModelState` in the conformance test is a hand port of `Serve` and `Read`. Nothing generates it from the `.tla` file; a change to one must be made in the other. Replaying TLC-generated traces would remove that gap.

## Concurrency: why the sequential model still applies

TLC checks one read at a time. The code keeps that true per (owner, grantee): each read makes ONE atomic call, `floors.raise(...)`, which merges the offered version into the stored floor and returns the merged floor, and the read is decided on that returned value (`owner-signed-grant.ts`, "Freshness"). The SQLite store runs the merge in one `BEGIN IMMEDIATE` transaction; PS-Lite runs it under a per-key promise chain and, across tabs, a Web Lock. Two concurrent reads therefore behave as some sequential order of the model's `Read` action. The earlier design decided on a read taken before the raise; the re-review showed two messages at one new version both served under PS-Lite (`owner-signed-grant.test.ts`, "concurrent reads cannot both win"; mutant M16).

## Not covered (stated limits)

1. **A refused owner signature above every version the PS has seen is served.** The gateway holds every signature it received, including ones it refused (409, in-flight guard, step cap, 5xx). If the owner then believes the grant is revoked, a lying gateway can still serve that signature once. With the digest pin, a gateway that shows a refused signature first also locks the honest row out until the owner signs a higher version (config 13).
2. **Withholding (freeze).** A withdrawal the PS was never shown cannot be enforced from the gateway alone (config 06). Closing it needs a second source: the owner's client pushes the signed revocation to the PS, or the PS reads on-chain withdrawal once data-gateway PR #215 lands (`GRANT_REVOCATION_ONCHAIN_ENABLED` is `false` today).
3. **Other servers of the same owner.** This server accepts the owner and its own key. A grant or revocation signed by another of the owner's registered servers is refused (grant) or not learned (revocation). The gateway accepts both. The gateway's `GET /v1/servers/:address` does not return the owner's `ServerRegistration` signature, so the PS cannot verify the other server today.
4. **Stolen delegate key.** Owner power (config 07), and it can lock a pair out permanently (config 16). There is no owner-authenticated floor reset.
5. **Listing.** `GET /v1/data` judges rows one by one in gateway order. Two rows for one pair in ascending version order both pass. This is equal in power to withholding.
6. **Write path and MCP session minting.** `verifyDataWritePolicy` and the MCP handshake still trust the gateway row. Reads under an MCP session are verified.
7. **Account service.** On Web, the Account service signs with the user's Privy wallet on the server. A compromised Account service produces real signatures.
8. **Grants signed before `expiresAt` entered the signed type** (data-gateway migration 0016, about 2026-07-01) do not verify. Not checked against production data.
9. **PS-Lite without Web Locks.** Two runtimes on one state store with no `navigator.locks` can interleave the read-modify-write, and a later write can drop a floor the other just stored. One runtime per store is safe (per-key promise chain).
10. **The live row's grant id is gateway-chosen.** Only a revocation's id is bound to `candidateGrantIds(owner, granteeId)`. The live id is returned to callers (access log, PDPP binding). Scopes, owner and grantee come from the signed message, so no data-access gain was found; binding it is cheap hardening.
11. **Hosts that build their own policy ports fail closed until wired.** The Web PS-Lite host and the Mobile harness (unity-surfaces) pass no `grantAuthenticity`, so every builder read returns `SERVER_NOT_CONFIGURED`. They must wire `createPsLiteGrantAuthenticity` (exported from `@opendatalabs/personal-server-ts-lite`) before they take this release; an in-memory floor store brings back config 05.
