# Durable evidence for one PDPP approval

## What is missing

A grant can show which review the owner accepted and which fields and
window appeared in that review. It does not prove which exact original
authorization request led to that grant. Pending authorization sessions
are an in-memory store with snapshots; a session can expire. Do not use
the continued existence of the session as the proof.

The Personal Server receives a JSON request at its own authorization
route. If Account fronts that server, Account advertises and receives
pushed requests on its own origin. A digest of the parsed Personal Server
body must not be labeled the original Account request without a separate
receipt from Account for the same session.

## Durable link

1. At each real ingress, retain a commitment to the accepted canonical
   parameters at that ingress before creating or normalizing the session.
   Identify the ingress role. Store only the digest, an internal
   authorization-attempt ID, its owner-scope binding and the receive time.
   Use the existing canonical JSON and SHA-256 functions. Do not retain
   the request body, authorization material or a callback URL.
2. Bind the attempt to the pending session internally. Store the evidence
   separately from the transient session so it survives session expiry.
3. In the same transaction that inserts the approved grant and
   authorization code, bind the grant to that one attempt and exact review
   digest. Take the approved minimum from the digest-verified review that
   the owner saw, not from the requested ceiling, later declaration or
   resolver projection. Do not write evidence for a denied approval.

## Who can read it

The existing owner consent reader must verify subject, source and
instances before selecting or counting matches. It may return the
request digest, review digest, and the approved minimum's stream,
required field names and window. It never reveals another scope's
existence, session ID, record values or credentials. No matching
observable grant and an out-of-scope match look the same. More than one
matching approved grant *within the allowed scope* gives ambiguity
without a list of grant IDs. Older grants show explicit nulls for
evidence they never captured; no backfill from current state.

## Decision before migration

A request digest is a content commitment, not a unique authorization
attempt. Two requests in one scope can have identical parameters. Two
different scopes may also send the same parameters. If
`request_digest` is the sole primary key and each row stores one
`session_id` and one owner scope, the second request must be rejected,
overwrite the first, or share its link. That cannot also support two
in-scope grants with an identical digest, and a global uniqueness check
must not make an owner's request depend on a different owner's prior
request.

Approve a stable internal attempt key scoped to the issuer/owner
boundary, with a non-unique owner-scope plus request-digest lookup index,
or an equivalent separate attempt relation. Keep explicit same-attempt
idempotency distinct from repeated equal content. Agree the retention
period for abandoned attempts as well as approved links and how the
separate Account ingress sends its exact link. Do not migrate or expose
this evidence until those choices are bound to the deployment.

## Verification

Use isolated fixtures for repeated same-content requests in one and two
scopes, idempotent replay of one attempt, cross-scope absence, old grant
nulls, canonical key order and session expiry. Confirm the authority and
transaction at the actual Personal Server/Account boundary separately.
Until then, rule 6.15-18 remains Not run.

## Decisions (owner, 2026-12-14)

- The attempt key is a random internal attempt ID made at ingress. A non-unique
  index on (owner scope, request digest) serves the owner read. Replaying one
  attempt (same attempt ID) writes nothing new; an equal request that arrives
  as a new attempt is a new row, so repeated equal content in one scope reads
  as ambiguous, never merged.
- An attempt that no approval binds is deleted 24 hours after it was received.
  An attempt bound to a grant lives as long as the grant record.
- The Account-origin link is not built here. This change records what the
  Personal Server received. A digest of what Account received is a separate
  receipt, and the kit compares the two only when Account supplies it.
