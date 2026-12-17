# Key derivation vectors

Read by `src/testing/vectors.test.ts` and by the keeper's Rust tests. All values
in `derivation.json` are lowercase hex without `0x`, except the paths and
`purpose`. `networks` holds one set per chain, from the same seed. The handoff's
vectors belong to `keeper/PROTOCOL.md`.

**The derivation strings can never change once someone is enrolled.**

## Encoding

```
enc(p1, p2, ...) = u32be(len(p1)) || p1 || u32be(len(p2)) || p2 || ...
KDF(ikm, p1, ...) = HKDF-SHA256(ikm, salt = empty, info = enc(p1, ...), length = 32)
```

`len` counts bytes. A part in quotes is its UTF-8 bytes, with no terminator. A
path is its UTF-8 bytes too. An empty HKDF salt equals 32 zero bytes
(RFC 5869).

Two lists of parts never give the same bytes, so a key path cannot reach another
key: a path is always the fourth part, after `"key"`.

## Keys

`seed` is 32 bytes. `chain` is the chain ID as decimal ASCII: `1480` for mainnet,
`14800` for Moksha. It comes from the image, never from a caller. Each network
still gets its own seed; this keeps a reused seed from giving the same keys.

| Value                   | Derivation                                    |
| ----------------------- | --------------------------------------------- |
| Key for a path          | `KDF(seed, "vana-fd/v1", chain, "key", path)` |
| App root (signs link 0) | `KDF(seed, "vana-fd/v1", chain, "app-root")`  |
| KMS root (signs link 1) | `KDF(seed, "vana-fd/v1", chain, "kms-root")`  |
| Seed commitment         | `KDF(seed, "vana-fd/v1", chain, "commit")`    |
| `composeHash`           | `SHA-256(PCR0)`, PCR0 as its 48 raw bytes     |

The roots, and any key used for a signature chain, are secp256k1 private keys,
big endian. A value of zero or not below the group order is an error, not a
retry.

The signature chain is what the Gateway and the SDK already verify, so it keeps
their encoding and not `enc`:

```
link0 = sign(appRoot, keccak256(purpose || ":" || hex(publicKey)))
link1 = sign(kmsRoot, keccak256("dstack-kms-issued:" || appId || appRootPublicKey))
```

`hex(publicKey)` is the 66 lowercase characters of the compressed key;
`appId` (20 bytes) and `appRootPublicKey` (33 bytes, compressed) are raw. A link
is `r(32) || s(32) || recid(1)`, low `s`, `recid` 0 or 1, with the RFC 6979
nonce (HMAC-SHA-256, no extra data). A signer with random nonces makes links that
verify but differ from these: compare the recovered key then.

`refusedPaths` must not derive a key. The allowed paths are the `KeyPath` type in
`src/contracts/keeper.ts`: a userPsId is `0x` and 64 lowercase hex characters, a
user key's version is `[1-9][0-9]{0,8}`, and the name in `front/tls/<name>/v1`
is 1 to 253 of `a-z 0-9 . -`, starting and ending with a letter or digit.

## Purposes

The keeper picks the purpose from the path. Only `link0` depends on it.

| Path                                        | Purpose                           |
| ------------------------------------------- | --------------------------------- |
| `users/<id>/wallet/ethereum/secp256k1/v<n>` | `vana.ps-enclave.wallet.v1`       |
| `users/<id>/secrets/master-signature/v<n>`  | `vana.ps-enclave.sealing.v1`      |
| `users/<id>/secrets/drk/v<n>`               | `vana.ps-enclave.sealing.v1`      |
| `mcp/ingress/state/v1`                      | `vana.mcp.ingress.state.v1`       |
| `front/state-lookup/v1`                     | `vana.front-door.state-lookup.v1` |
| `front/tokens/v1`                           | `vana.front-door.tokens.v1`       |
| `front/tls/<name>/v1`                       | `vana.front-door.tls.v1`          |

## Identity attestation

```
reportData = keccak256(userPsId(32) || wallet address(20))
user_data  = enc("vana-fd/identity/v1", reportData)
```

`reportData` is exactly 32 bytes. `identityUserData` in `derivation.json` is one
example.

`evidence.json` is one complete identity evidence, with the trust anchors that
accept it and the values a verifier expects. It is made from the fake seed in
`src/testing/fake-keys.ts`, and its `quote` holds only the `user_data` above, not
a real document. Any verifier of this evidence can use it as a fixture.
