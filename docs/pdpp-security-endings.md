# PDPP security endings: the operator ends an app's access

`POST /pdpp/security-endings` lets the operator of this Personal Server end an
app's access for a security reason, for example a compromised or delisted app,
without each owner ending it by hand. The route is in
`packages/server/src/routes/pdpp-security-endings.ts`; the ending itself is
`GrantLifecycleService.securityEnd` in `packages/core/src/pdpp/lifecycle.ts`.

## Who may call it

Only the operator credential (`PS_ACCESS_TOKEN`), the credential that
`POST /pdpp/declarations` uses. An owner token or an app token gets `401`. With
no operator credential configured the route is not mounted, so every request
gets `404`.

## Request

```json
{
  "client_id": "https://app.example/client",
  "reason": "Client delisted: key leak"
}
```

or, to end named grants:

```json
{ "grant_ids": ["grt_..."], "reason": "Client delisted: key leak" }
```

- Give exactly one of `client_id` (every grant that app holds on this server)
  or `grant_ids` (1 to 1000 ids).
- `reason` is required plain text, 1 to 300 characters. The owner sees it as
  text; markup is stored, never interpreted. Control, format and line-separator
  characters are rejected.
- A malformed body gets `400 {"error":"invalid_request", ...}`.

## Reply

`200` with the grants this call ended, those that had already ended, and the
ids that matched no grant (a `client_id` with no grants is listed there):

```json
{ "ended": ["grt_1"], "already_ended": ["grt_2"], "not_found": [] }
```

Unknown ids never stop the rest from ending. A repeat request ends nothing
twice: it returns `200` with the grants under `already_ended`, and the first
ending and its reason stand.

## What happens

- Each grant ends with reason `security`. Its access tokens and refresh-token
  families stop working in the same transaction.
- The ending is written to the durable history like an owner's revocation (a
  `grant_revoked` entry with reason `security`).
- No erasure instruction is created or sent to the app.
- The owner sees the grant as ended, with the reason you gave, and is offered
  the choice to keep the data the app holds or ask for it to be deleted, as for
  any ended grant.
- The app learns through the grant lifecycle query: `read_state: "revoked"`,
  held data `permitted` until the owner chooses.
