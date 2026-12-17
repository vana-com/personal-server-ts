# Handoff protocol, version `handoff-v3`

How a front door gives one person's secret to one person sandbox, and how the
two then carry bytes. This file is the contract. `vectors/handoff-v3.json` fixes
every value in it; the Rust tests read that file, and `vectors/generate.mjs`
makes it with a second, independent implementation.

Both sides are the same measured image (same PCR0). The role, `front` or `user`,
is locked into PCR17 at boot. Everything between the two, the host included, is
untrusted: it may read, change, drop, replay or redirect any byte. It can always
stop a handoff. It must never learn a secret or be accepted as a peer.

## 1. Encodings

| Name          | Meaning                                                                                                                                                   |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `a \| b`      | the bytes of `a`, then the bytes of `b`                                                                                                                   |
| `"text"`      | its UTF-8 bytes, no terminator                                                                                                                            |
| `enc(p, ...)` | for each part: `u32be(len(p)) \| p`                                                                                                                       |
| `H(p, ...)`   | `SHA-256(enc(p, ...))`                                                                                                                                    |
| `PCR(x)`      | `SHA-384(48 zero bytes \| x)`, the value of a PCR extended once with `x`                                                                                  |
| `HPKE(pk, m)` | RFC 9180 base mode, X25519-HKDF-SHA256, HKDF-SHA256, AES-256-GCM, `info` = `tr` (section 4), empty AAD. The 32-byte encapsulated key, then the ciphertext |

Integers are unsigned and big endian. Hex is lowercase without `0x`.

## 2. Frames

TCP, port 7000 of the person sandbox. The front door opens both connections.

```
frame = u32 length | u8 type | payload        length = 1 + len(payload)
```

| Type | Name   | From   | Payload                                                  | Largest payload |
| ---- | ------ | ------ | -------------------------------------------------------- | --------------- |
| 11   | `A2`   | front  | JSON `{"v":1,"assignment":"<hex32>","nonceF":"<hex32>"}` | 256             |
| 12   | `D2`   | person | `nonceS(32) \| docS`                                     | 32 + 16384      |
| 13   | `F2`   | front  | `u32 len(docF) \| docF \| HPKE(pkS, a)`                  | 4 + 16384 + 80  |
| 14   | `C2`   | person | `u32 80 \| HPKE(pkF, b) \| record("confirm")`            | 115             |
| 15   | `LINK` | front  | JSON `{"assignment":"<hex32>"}`                          | 128             |
| 4    | `REC`  | both   | one record (section 5)                                   | 24 + 1048576    |
| 5    | `ERR`  | both   | a refusal name                                           | 64              |

The secret may be up to 1048576 bytes. Every other `REC` carries at most 65536.

The receiver checks type and length before it reads the payload. JSON with an
unknown, missing or repeated field is refused. `ERR` is not authenticated. It
only explains a failure, and a name that is not in `REFUSAL_REASONS` reads as
`failed`.

## 3. Messages

```
requests connection                          callbacks connection
front  --- A2 ------------------> person
front  <-- D2 ------------------- person      person checks nothing yet: A2 is public
front  --- F2 ------------------> person      front has checked docS
front  <-- C2 ------------------- person      person has checked docF
                                              front  --- LINK ------------> person
                                              front  --- REC "link" ------> person
                                              front  <-- REC "link-ok" ---- person
front  --- REC secret ----------> person
front  <-- REC "ready" ---------- person      or REC "refused:bad-secret" / "refused:failed"
       === bytes both ways ===                       === bytes both ways ===
```

1. `assignment`, `nonceF`, `nonceS`, `a` and `b` are 32 random bytes each. Both
   sides make a new X25519 key pair for every handoff. The assignment is random
   so that the host learns nothing about the person from PCR16.
2. On the first `A2`, well formed or not, the person sandbox is used up for good.
   It extends PCR16 with the 32 raw assignment bytes and locks it before it makes
   `docS`.
3. The front door opens the callbacks connection only after it has checked
   `confirm`, and sends the secret only after it has checked `link-ok`. So a
   sandbox that holds only one of the two connections gets nothing.
4. The secret is the JSON text of `OwnerHandoff`. The keeper does not read it.
5. `ready` is sent when the person's Node process says so. Neither side moves
   bytes for Node before that.
6. Every failure ends the handoff: wrong type, wrong length, bad record, lost
   connection, timeout. Nothing is retried on the same sandbox. The side that
   notices sends `ERR` if it can, then closes both connections.

While it waits for `LINK`, the person sandbox answers another `A2` with
`already-assigned` and goes on waiting. The first `LINK` is final. A used
sandbox answers `A2` with `already-assigned` and anything else with
`not-waiting`.

| Limit                                                         | Time |
| ------------------------------------------------------------- | ---- |
| First frame on a new connection                               | 2 s  |
| The whole handoff, from `A2` to `ready`, each side for itself | 10 s |

The second limit is `handoffTimeoutMs` in the image's settings. If the person's
Node says nothing in time, or names another session, both connections end and the
answer is `failed`.

## 4. Proofs and keys

```
t1 = H("handoff-v3", "sandbox", assignment, nonceF)
docS: nonce = t1, public_key = pkS (32 bytes), user_data = "handoff-v3-sandbox"

t2 = H("handoff-v3", "front", assignment, nonceF, nonceS, pkS, SHA-256(docS))
docF: nonce = t2, public_key = pkF (32 bytes), user_data = "handoff-v3-front"

tr = H(t2, SHA-256(docF))

K[label][direction] = HKDF-SHA256(ikm = a | b | tr, salt = empty,
                                  info = enc("handoff-v3", label, direction), length = 32)
     label     "requests" or "callbacks"
     direction "fd->sb" or "sb->fd"
```

`a` and `b` come from opposite sides, so both contribute. All four keys cover the
whole transcript.

A document is checked in this order. The first failure is the answer.

| #   | Check                                                                                                                           | Refusal              |
| --- | ------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| 1   | At most 16384 bytes, and a COSE_Sign1                                                                                           | `cose-parse`         |
| 2   | It has a payload                                                                                                                | `payload`            |
| 3   | The payload is an attestation document                                                                                          | `doc-parse`          |
| 4   | 1 to 8 chain certificates, each certificate at most 1024 bytes; chain leads to the AWS Nitro root in the image and is valid now | `chain`              |
| 5   | The leaf certificate's key signed the COSE structure                                                                            | `cose-signature`     |
| 6   | PCR0 is not all zero                                                                                                            | `debug-mode`         |
| 7   | PCR0 is my own PCR0                                                                                                             | `image-not-approved` |
| 8   | Person's document only: PCR16 = `PCR(assignment)`                                                                               | `user-binding`       |
| 9   | PCR17 = `PCR("user")` in `docS`, `PCR("front")` in `docF`                                                                       | `wrong-role`         |
| 10  | `nonce` is `t1` or `t2`                                                                                                         | `nonce`              |
| 11  | `user_data` is the text above                                                                                                   | `wrong-purpose`      |
| 12  | `public_key` is there and 32 bytes long                                                                                         | `no-pk`              |

Role comes before nonce, so a document with both wrong says `wrong-role`.

## 5. Records

```
record = u64 counter | AES-256-GCM(key, nonce = 4 zero bytes | u64 counter, plaintext, no AAD)
```

Each of the four keys has its own counter, starting at 0 and going up by one per
record. The receiver knows the next counter. Another number is `sequence`; a
failed decryption is `authentication-failed`. Either ends the session for good.

| Key                   | Counter 0 | Counter 1                | From then on             |
| --------------------- | --------- | ------------------------ | ------------------------ |
| `requests`, `sb->fd`  | `confirm` | `ready` or `refused:…`   | bytes from person's Node |
| `requests`, `fd->sb`  | secret    | bytes from front's Node  |                          |
| `callbacks`, `fd->sb` | `link`    | bytes from front's Node  |                          |
| `callbacks`, `sb->fd` | `link-ok` | bytes from person's Node |                          |

After the handoff each connection is a plain two-way byte stream, 1 to 65536
bytes per record; record limits mean nothing to Node. If either connection ends,
both do. A connection is never opened again for the same assignment, because that
would use counters twice.

The host can cut a stream at any record, and the receiver cannot tell that from a
normal close. The protocol on top has to mark its own ends, as HTTP/2 does. A
record the host holds back is noticed at the next one (`sequence`), or by HTTP/2
pings.

## 6. How a session ends

| Reason        | Cause                                                            |
| ------------- | ---------------------------------------------------------------- |
| `released`    | `release`, `refuse`, or the local Node closed one of its sockets |
| `peer-closed` | A connection ended, or an `ERR` arrived                          |
| `tampered`    | A bad record, or a frame that may not come now                   |
| `clock`       | The clock is wrong and cannot be corrected                       |

## 7. The seed (front door only)

1. Make a new RSA-2048 key for this one request. Put the public key (SPKI, DER) in
   an attestation document with `user_data = "keeper-seed-v1"`.
2. `POST /v1/kms/decrypt` to the host:
   `{"blob":"seed","attestationDocument":"<base64>"}`. The answer is
   `{"ciphertextForRecipient":"<base64>"}`, status 200, with `Content-Length`.
3. Open the CMS, derive the commitment (`../vectors/README.md`), compare it with
   the one in the image.

No answer, or status 5xx: try again every 2 s with a new key. Any other status:
`no-seed`, and stop. No code creates a seed.

**Opening has one refusal, `seed-commitment-mismatch`, whatever went wrong.** KMS
encrypts the seed with AES-256-CBC, which has no integrity check, and the host
passes the bytes on. If a host could tell "bad padding" from "wrong seed", it
could change the bytes, watch which one comes back, and read the seed out piece
by piece: the seed is the same every time, so new keys and restarts do not stop
that. The keeper therefore does the same work and gives the same answer in both
cases. Anything else that opens a KMS answer holding a long-lived secret needs
the same rule.

The host chooses the KMS encryption context, and the KMS answer does not carry
it. Only the key policy can check it. What the keeper checks is the commitment,
and each network's image has its own.

## 8. Other documents

| `user_data`                              | Public key | Use                                              |
| ---------------------------------------- | ---------- | ------------------------------------------------ |
| `enc("vana-fd/identity/v1", reportData)` | none       | `info(reportData)`, the quote in the evidence    |
| `keeper-clock-v1`                        | none       | Reading the signed time. Never leaves the keeper |

Node chooses only `reportData`, exactly 32 bytes. The text in front of it, and
the missing nonce and key, keep such a document from ever passing as one of the
others, and the others from passing as identity evidence. So a front door cannot
be used as a signing machine. `/dev/nsm` is world-writable by default (mode 0666 in Linux);
the keeper makes it root-only before it starts Node, or does not boot.
