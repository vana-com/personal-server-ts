# Package pages: what the launcher and Account bring-up must do

`parts/pages.json` lets the suite's own browser act as the owner on Account: the `history`, `end` and `erase` tasks on
`{app}/apps`, signed in with Account's session cookie and the owner's wallet. No kit code stays for this. The launcher's
`up` (package flip) and Account bring-up must:

1. Write `ACCOUNT_SESSION` (the `vana_account_session` value scripts/vana-account.sh makes, today
   `PDPP_VANA_ACCOUNT_SESSION`) and `OWNER_SIGNER_KEY` (the owner wallet key, today `PDPP_VANA_OWNER_KEY`) to
   `$PDPP_ENV_FILE`. Names may not start with `PDPP_`.
2. Serve Account at the origin the suite reaches as `{app}` (`{listener.APP}`). Account's completion route compares the
   request's Origin with its own name; the old kit opened the page as `localhost` for that reason (vana-ps-page.ts
   OwnerPage constructor). If the suite's `{app}` is `127.0.0.1`, start Account under that name.
3. Leave the seeded source listed and its apps shown on `/apps`. The page tasks are linear: they cannot add the source
   or press "Show apps" only when the page needs it (openGrantsList in vana-account-screens.ts did both).
4. Make the Gateway fake name the measured server for the owner (selectGatewayServer), since the suite has no `select` step.

Not covered by the part (stay with the kit or not run until the contract has a place): the end-access dialog's
contents before confirm (affected set, keep/delete statements), the narrowing steps, pending and security-ending rows on
the grants screen, and the erasure stage lines. See pdpp `packages/conformance-suite/docs/flip-needs/pages.md`.
