# Stored-state faults (package life)

`state-fault.mjs <name> <serverStateDir> [argument]` makes the faults the lifecycle and failure cases need on a stopped
Personal Server: the history store lost, the record table's pages damaged, a stored grant of an older writer or damaged,
the authorization store's version row damaged or replaced by an empty store, and a database-only copy and restore. The
names and exit codes (3 = not offered) are at the top of the script.

Calls the launcher must make (package `flip` owns `launch`):

- `up --config '{"historyLoss":true}'`: boot once, stop, run `history-loss <state>/server`, boot again.
- `up --config '{"storeFault":"internal-fault"}'`: boot once, stop, run `internal-fault <state>/server`, boot again.
  `legacy-authorization` is the same shape. `field-lookup`, `unsafe-projection`, `expired-checkpoint` and
  `invalid-stored-time` exit 3 here, so `up` must exit 3 for them.
- The stored-row faults on an instance that already holds grants (missing binding, version, text, unsealed, version row,
  empty store, database copy and restore) need a launcher action the contract does not yet name: see
  `docs/flip-needs/life.md` in the suite branch `conf/av-flip-life-1215`, need 1.

`grantErase` in `parameters.base.json` ends the grant with `disposition: delete`. The product's erasure route is
`POST /pdpp/v1/owner/grants/erasure` with `{ "grant_id": "{grantId}", "advance": "{advance}" }`
(packages/core/src/pdpp-http/pdpp-auth.ts); binding it lets the erase case ask for erasure at the end of a grant.
