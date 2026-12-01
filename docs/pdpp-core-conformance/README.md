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

## Result on `main` plus this adapter

Run `run-2c23859/` binds to target commit
`2c23859763dc7354170451c35bf666ef77ddc97d` (the adapter commit on top of `main`
at `3fc28f67f`) and suite commit `b9bd815ff70dac5ac5b1d35c7abc18bcbe823613`.
The suite exited `1`: a failure was observed. Of 273 registered case outcomes,
3 passed, 5 failed, 253 were skipped and 12 were unsupported.

The failures are the locked-Core wire changes that `main` does not carry yet:
`PDPP-Version: 0.1` negotiation (RS-11) and the `{ type, grant }` authorization
result in token and introspection responses (AS-3, AS-11, AS-32). Draft PR #895
implements those. Because the suite confirms version negotiation first, most
resource-server cases are skipped on `main`, not passed.

Most skips name a hook this adapter does not supply yet (selection and
declaration fixtures, staged approval, the lifecycle deployment). Skipped is
not passed; the suite counts it as incomplete evidence.

Check the digests with `sha256sum` against `evidence.json`:
`report.json`, `deployment-manifest.json` and `adapter-fixture-manifest.json`.
The manifests are the exact bytes the suite hashed into its review identity.
`requirements.json` and the private diagnostics are not committed.
