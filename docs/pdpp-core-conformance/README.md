# Running the PDPP Core conformance suite against the Personal Server

If you run the Personal Server's PDPP side, this check shows which parts of the
locked PDPP Core v0.1.0 a real client would see working today, and which parts
it would not. It starts a throwaway server on your own machine, with made-up
data and a made-up owner, and never touches a personal or deployed account.

## Run it

Use Node 24. Check out the suite at the pinned commit
`b9bd815ff70dac5ac5b1d35c7abc18bcbe823613` of `PDP-Connect/pdpp`, then:

```sh
PDPP_CONFORMANCE_SUITE_DIR=<suite checkout>/packages/conformance-suite \
  node scripts/run-pdpp-conformance-suite.mjs --out <new empty directory>
```

The script exits with the suite's own code: `0` complete, `1` a failure was
observed, `2` evidence incomplete. Read `evidence.json` in the output directory.
A clean checkout is pinned by a deployment manifest; a dirty tree or
`--allow-dirty` runs unpinned diagnostics.

An opt-in test runs the same script and checks the evidence is consistent. It
does not assert a verdict:

```sh
PDPP_CONFORMANCE_SUITE_DIR=<suite>/packages/conformance-suite \
  npx vitest run packages/server/src/pdpp-conformance
```

## What the run covers

How it works: `packages/server/src/pdpp-conformance/vana-suite-adapter.harness.ts`
is a target adapter. It boots `createServer` on `127.0.0.1` port 0 with a fresh
SQLite store, seeds synthetic records through the owner ingest route, and issues
every grant through the ordinary authorize, review, approve, PKCE token flow.
The owner proof is the public dev key signature from `.env.example`.

Scope claimed: `resource-server` and `authorization-server`, meaning this
server's own `/pdpp/v1` and `/v1` endpoints. Not claimed: `client`, and the
consent-screen obligations that need the Vana Account (the consent web, "CW").
Hooks the server cannot honestly supply are left out, so the suite reports
those cases as skipped, not passed.

## What the output contains

`report.json` and `requirements.json` are the suite's shareable reports: target
identity appears only as digests. `private-diagnostics.json` holds raw captures
and must not be published or committed. `evidence.json` lists every case with
its outcome and the digests of the reports, the deployment manifest and the
adapter fixture manifest.

## Results

All runs use suite commit `b9bd815ff70dac5ac5b1d35c7abc18bcbe823613`, Node 24,
the same adapter source, and 290 registered cases. The suite lists 17 of them
under clauses only; the evidence includes both lists. The suite exit code is
the verdict: `1` a failure was observed, `2` evidence incomplete, no failure.

| Run              | Target                                                                                | Exit | Pass | Fail | Skip | Unsupported |
| ---------------- | ------------------------------------------------------------------------------------- | ---- | ---- | ---- | ---- | ----------- |
| `main-7197808/`  | `main` `3fc28f67f` plus the adapter, commit `7197808c7`                               | 1    | 3    | 6    | 269  | 12          |
| `pr895-8a51763/` | draft #895 at `8a517632b22f85c55e86c81587be5ad82f5da919`, adapter copied in untracked | 2    | 41   | 0    | 236  | 13          |

**`main`:** fails AS-3, AS-11, AS-32 and RS-11. These are the locked-Core wire
changes `main` lacks: `PDPP-Version` 0.1 negotiation and the `{ type, grant }`
authorization result. Most RS cases skip because the suite confirms version
negotiation first.

**#895:** no failures. 41 cases pass; the rest skip or are unsupported. The AS
role shows no requirement fully tested, because the remaining AS cases need
hooks this adapter does not supply: selection and declaration fixtures, staged
approval, the lifecycle deployment (76 cases) and the separated AS/RS boundary
(14). Skipped is incomplete evidence, not a pass. This run does not clear the
consent-screen items that need the Vana Account, AS-54 timing, or the RS-18 and
RS-23 reading that the spec owner has not confirmed.

Adapter differences for the locked rules: the declaration carries a date-time
schema for the consent time field (locked AS item 27) and revocation sends
`disposition=keep`. Older servers ignore both. Without them #895 refused every
grant review, and an earlier sample judged almost nothing there.

Reproduce #895 without touching its branch: `git worktree add --detach <dir>
<head sha>`, `npm ci && npm run build`, copy
`packages/server/src/pdpp-conformance/vana-suite-adapter.harness.ts` and
`scripts/run-pdpp-conformance-suite.mjs` in as untracked files, then run the
command above. Untracked files do not unpin the run; the adapter source digest
is in the fixture manifest.

Check the digests with `sha256sum` against each `evidence.json`. The manifests
are the exact bytes the suite hashed into its review identity.
`requirements.json` and the private diagnostics are not committed.
