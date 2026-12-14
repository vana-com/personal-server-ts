# Deploying the DRK owner keys

This server can hold the owner's data root key (DRK, DRK Minimum spec 4.9) beside or instead of the owner's v1 master signature. Blobs written under the DRK start with a 24-byte frame (`56 44 4B 01 || flags || drkId16 || 00 00 00`); blobs written under the signature stay unframed, byte for byte as before. This page is for whoever deploys a server, an enclave image or an app that reads an owner's data.

## Readers first

Every server, enclave image and app that reads an owner's data must run a build that understands the frame **before anything writes that owner's data framed**. A reader that predates the frame sees a framed blob as an OpenPGP parse failure. That failure is deterministic, so the blob is quarantined, not retried.

A writer goes framed when its writer flag is on: `active: true` in the stanza, `VANA_DRK_ACTIVE=1`, a DRK-only server (see below), or an enclave that received a v2 delivery (the enclave sets `VANA_DRK_ACTIVE=1` for its sandbox server). Do not turn the flag on for an owner until every reader of that owner's data is deployed.

## Rolling back

Once any writer is active for an owner, rolling back any reader of that owner (server, enclave image, PS-Lite) to a build without the frame quarantines that owner's framed blobs on the rolled-back reader. Roll writers back to inactive first, and only roll a reader back if no framed blob exists for the owners it serves.

## Boot order

The server resolves the owner and the owner's keys once at boot, in this order:

1. `VANA_DRK` with `OWNER_ADDRESS` (and optionally `VANA_DRK_CAPSULE`, `VANA_STREAM_ROOT`, `VANA_DRK_ACTIVE`). Development and enclave injection.
2. `<root>/drk-stanza.json`, the stanza a device delivered earlier. Its wrap opens with `key.json`'s key.
3. `VANA_MASTER_KEY_SIGNATURE`, exactly as before the DRK.
4. `OWNER_ADDRESS` alone: the owner is known but the server holds no key. Owner routes work, so it can take its first stanza.

Boot fails when:

- a capsule (env or stored) does not hold the owner's own master-key signature, or holds other bytes than `VANA_MASTER_KEY_SIGNATURE` when that is set (`OwnerKeyError`, code `CAPSULE_INVALID`). One signature has several valid encodings, and each encoding is a different legacy key, so only the held bytes are accepted;
- the DRK is the only key and the writer flag is off (`VANA_DRK_ACTIVE=0`, or a stored stanza with `active: false`): code `ACTIVE_REQUIRED`. Such a server could write nothing. With `VANA_DRK_ACTIVE` unset, a DRK-only server is active; a server that also holds the legacy signature stays inactive unless the flag says `1`.

`.env.example` lists the variables with their defaults.

## `PUT /v1/owner/drk-stanza`

Owner only (Web3Signed from the owner wallet, an owner session, the dev token or `PS_ACCESS_TOKEN`). Body at most 64 KiB (413 above it); other methods answer 405.

```
{ owner, drkId, streamRoot, wrap?, active, capsule? }
-> 200 { ok: true, drkId, active, streamRoot, restartRequired }
```

`wrap` is this server's delegate wrap record plus its `ct`; it is required on the first stanza and may be left out of a re-send. `capsule` is `{ nonce, ct }`, the `legacy-v1` wrap of the owner's key_state.

The server refuses, in this order, and stores and swaps nothing on a refusal:

| Status | Code                    | When                                                                                                                                                                                                                                                    |
| ------ | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | `INVALID_BODY`          | the body is not a valid stanza                                                                                                                                                                                                                          |
| 400    | `OWNER_MISMATCH`        | `owner` is not this server's owner                                                                                                                                                                                                                      |
| 400    | `DRK_ID_MISMATCH`       | the server already holds a DRK (stored stanza or `VANA_DRK`) with another drkId, with or without a wrap. The DRK cannot rotate in this version                                                                                                          |
| 400    | `STREAM_ROOT_CHANGED`   | `streamRoot` differs from the stored one, or from the root the server runs on                                                                                                                                                                           |
| 400    | `WRAP_REQUIRED`         | no wrap in the body and none stored                                                                                                                                                                                                                     |
| 400    | `CAPSULE_REQUIRED`      | `legacy-v1` root with no capsule on a server without the signature                                                                                                                                                                                      |
| 400    | `ACTIVE_REQUIRED`       | `active: false` with no capsule and no signature: the DRK would be the only key                                                                                                                                                                         |
| 400    | `WRAP_INVALID`          | the wrap does not open with `key.json`'s key                                                                                                                                                                                                            |
| 400    | `DRK_ID_MISMATCH`       | the wrap names another owner or drkId, or opens to a DRK that does not hash to `drkId`, or the capsule does not open under the DRK                                                                                                                      |
| 400    | `CAPSULE_INVALID`       | the capsule does not hold the owner's master-key signature, or holds other bytes than the signature the server has                                                                                                                                      |
| 503    | `KEY_STATE_UNAVAILABLE` | the gateway's key_state could not be read; retry (with the gateway's `Retry-After` when it rate limited the read)                                                                                                                                       |
| 409    | `KEY_STATE_NOT_FOUND`   | the owner has no key_state at the gateway: the device must `PUT /v1/key-state/{owner}` first                                                                                                                                                            |
| 400    | `KEY_STATE_MISMATCH`    | the record does not verify for this owner, or names another drkId or stream root, or holds no delegate wrap whose `pub` is this server's key and whose `ctHash` is SHA-256 of the delivered ciphertext, or holds another capsule than the one delivered |

The three key_state checks run for a first stanza and for any stanza that brings a wrap or capsule the server does not already hold. The server reads `GET {gateway.url}/v1/key-state/{owner}` (public) and verifies the owner's EIP-712 `KeyState` signature itself under the configured gateway domain (`gateway.chainId`, `gateway.contracts`), so the gateway is not trusted. A re-send that changes only `active` needs no read.

The gateway limits `GET /v1/key-state/{owner}` per client address. Hosted fleets whose servers share one egress address can meet that limit when many owners deliver stanzas at once. The server then answers 503 `KEY_STATE_UNAVAILABLE`, with the gateway's `Retry-After` header when the gateway sent one; nothing is stored, so the device can send the same stanza again after that delay.

An accepted stanza is written to `<root>/drk-stanza.json` (never with the plaintext DRK) and swaps the live keys: readers and writers use the new keys from the next operation, and `active` flips the writer flag without a restart. `/health` reports `drk: { drkId, active, streamRoot, restartRequired }`.

## `restartRequired`

`true` when the server booted with no owner key (`OWNER_ADDRESS` alone). Sync, additions, replication, stream-sync and MCP state are built at boot only when a key exists, so on such a server the stanza is stored and the keys are held, but nothing reads or writes with them until the server restarts. After the restart it boots from the stored stanza (step 2 above). The server logs one warning the first time this happens.

## Enclave

The enclave seals a v2 `DrkDelivery` only when the gateway's request carries `boundSigner` equal to the delivery's owner (otherwise 422 `OWNER_MISMATCH`), since a v2 delivery proves no owner in-band. A delivered capsule must open under the delivered DRK and hold the owner's master-key signature (otherwise 400 `CAPSULE_INVALID`). When the request also carries `drkId` (32 lowercase hex characters; the gateway sends the drkId of the owner's signed key_state record, which it has already checked), it must equal the delivery's drkId (otherwise 400 `DELIVERY_INVALID`, nothing sealed); a malformed `drkId` is refused as 400 `BAD_REQUEST`. A request without `drkId` (older gateways) skips that check, and v1 seals ignore it. The sandbox server then boots from `VANA_DRK` with `VANA_DRK_ACTIVE=1`, so a v2 delivery makes the enclave a framed writer at once: deliver v2 to an enclave only after every reader of that owner is deployed.
