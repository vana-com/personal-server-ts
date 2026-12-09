# Grant read: the Personal Server checks the user's signature itself

**Tier: Critical.** This covers signatures, typed data, revocation and data access.

Before this change, the gateway's database row decided whether a builder could read a user's data. The Personal Server (PS) checked that the row named this server's owner. It never checked that the owner signed the row.

After this change, the PS rebuilds the EIP-712 `GrantRegistration` from the row and recovers the signer. It refuses the read unless the signer is the owner or this server's own key. It also keeps a durable **version floor** per (owner, grantee), so a gateway cannot roll a grant back to an older version.

Code: `packages/core/src/grants/owner-signed-grant.ts`, wired into `packages/core/src/policy/data-read.ts` (read and list).

## Threat model

| Attacker                                                                                | Can do                                                               | Result after this change                                                                                                                                                                                      |
| --------------------------------------------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Malicious or compromised gateway, or DB write access                                    | Return any row: forged, edited, replayed, rolled back, or withheld   | Forged or edited rows are refused (no valid signature). A rollback to a version the PS has already seen is refused (floor). **A withdrawal the PS has never seen can still be withheld** (see "Not covered"). |
| Same wallet on another deployment (dev vs prod)                                         | Replay a signature made for another chain or contract                | Refused: the EIP-712 domain (chainId + DataPortabilityPermissions address) differs, so the recovered signer differs.                                                                                          |
| A second device or a retry                                                              | Signs a registration at a version the gateway refused as stale (409) | Refused if its version is ≤ a revocation the PS has seen, or < a registration the PS has seen.                                                                                                                |
| Stolen delegate key (this server's key, e.g. the Phala CVM case)                        | Sign any grant                                                       | **Accepted, as owner power, until the owner deregisters the server.** This server's key is a delegate on purpose: it signs grants that it creates for MCP and API approvals.                                  |
| Compromised Vana Account service (Web signs with the user's Privy wallet on the server) | Sign as the owner                                                    | **Out of scope.** The signature is real. This is the next trust boundary.                                                                                                                                     |
| Clock skew                                                                              | —                                                                    | Expiry uses the _signed_ whole seconds against the PS clock. A sub-second expiry (which the gateway never writes) is refused. PS clock skew shifts expiry by the size of the skew.                            |

## Invariants (all checked with TLC; S1, S2 and A1 also checked on the real code)

- **S1 NoForgedGrant.** A served read rests on a `GrantRegistration` signed for this deployment by the owner or an accepted delegate. That registration covers the scope and is unexpired at serve time on the PS clock.
- **S2 NoRollback.** The served registration's version is greater than every withdrawal the PS has been shown with a valid signature. It is also at least every registration version the PS has been shown.
- **A1 HonestCompleteness.** With an honest gateway row, the PS serves exactly what the owner's latest intent allows. The new checks never refuse a valid grant.
- **S3 OwnerIntent.** The served registration was signed by the owner, not a stolen delegate key. _This fails when a delegate key is stolen, as expected and stated._
- **S4 Fresh.** The read matches the owner's latest intent. _This fails against a gateway that withholds a revocation, as expected and stated._

Availability: when the gateway is down, reads fail closed, the same as today. The PS has no cached grant to fall back on.

## Model: `GrantRead.tla` (TLA+, checked with TLC)

**Why TLA+/TLC:** it was already installed on this machine (`~/.local/share/formal-tools`), so no new toolchain was needed. TLC gives exhaustive bounded checks and readable counterexample traces. Quint would also work, but it needs an npm install.

The model covers one grant id (one owner, one grantee) and three PS decision rules (`Design`):

- `current`: origin/main `fe4271e1`. It trusts the row.
- `sigOnly`: it checks the signature only.
- `sigFloor`: it checks the signature plus a version floor. **This is what the code implements.**

The adversarial gateway may return any row in the bounded space on each read. The owner registers, revokes, signs on another deployment, or signs a losing-race registration. The PS clock ticks and the PS can restart.

Bounds: 2 scopes, versions 1..3, clock 0..2, expiries {never, 2}, one losing-race signature per behavior.

### Run it

```bash
spec/grant-read/run.sh                 # all 11 configurations, compares with the expected outcome
spec/grant-read/run.sh 04-sigfloor-safe
```

Needs Java 17+ and `tla2tools.jar`. Set `JAVA` / `TLA2TOOLS`, or use the defaults in `~/.local/share/formal-tools/`.

| Config                  | Design                                     | Expected                                                                             |
| ----------------------- | ------------------------------------------ | ------------------------------------------------------------------------------------ |
| 01-current-forgery      | current                                    | **NoForgedGrant violated.** The gateway invents a row, and the PS serves it.         |
| 02-sigonly-forgery      | sigOnly                                    | holds                                                                                |
| 03-sigonly-rollback     | sigOnly                                    | **NoRollback violated.** The owner narrows scopes at v3, and the gateway replays v1. |
| 04-sigfloor-safe        | sigFloor                                   | NoForgedGrant + NoRollback + HonestCompleteness hold                                 |
| 05-sigfloor-memory-only | sigFloor, floor not persisted              | **NoRollback violated** after a restart. This is why the floor is durable.           |
| 06-sigfloor-withholding | sigFloor                                   | **Fresh violated.** This is the freeze attack (see "Not covered").                   |
| 07-sigfloor-stolen-key  | sigFloor                                   | **OwnerIntent violated.** A stolen delegate key acts as owner power.                 |
| 08 / 09 honest gateway  | sigFloor / current                         | everything holds, including Fresh                                                    |
| 10-mutant-rev-ge        | sigFloor with `>=` on the revocation floor | **must be caught** (losing-race signature at the revocation's version)               |
| 11-mutant-no-reg-floor  | sigFloor without the registration floor    | **must be caught**                                                                   |

## Model ↔ code link (runs in CI with the normal vitest suite)

- `packages/core/src/policy/data-read.model.test.ts`: random traces built from the model's actions run against the **real** `verifyDataReadPolicy` with **real** EIP-712 signatures (viem). On every read, the implementation must serve exactly when the model's `Serve` serves (conformance), and S1, S2 and A1 must hold. It uses 60 fixed seeds × 40 steps. Set `GRANT_MODEL_SEEDS=500` for extra random seeds, or `GRANT_MODEL_SEED=<s>` to replay one seed.
- `packages/core/src/grants/owner-signed-grant.test.ts`: negative cases (no signature, stranger, other server, widened scopes, extended expiry, swapped grantee, other chain, other contract, other owner, sub-second expiry, expired, revoked, rollback, losing race, scope downgrade, grant-id swap).
- `spec/grant-read/mutate.sh`: five code mutants. Each one weakens one check, and each must make a test fail.

## Not covered (stated limits)

1. **Withholding (freeze).** A withdrawal the PS was never shown cannot be enforced from the gateway alone (config 06). To close it, add a second source: the owner's client pushes the signed revocation to the PS directly, or the PS reads on-chain withdrawal once data-gateway PR #215 lands (`GRANT_REVOCATION_ONCHAIN_ENABLED` is `false` today).
2. **Delegate keys.** This server's own key is accepted. Grants that another of the owner's servers signed are **refused**. If such grants exist in production, those reads break.
3. **Account service.** On Web, the Account service signs with the user's Privy wallet on the server. A compromised Account service produces real signatures.
4. **Write path.** `verifyDataWritePolicy` still trusts the gateway row for builder writes. The same port can be added there next.
