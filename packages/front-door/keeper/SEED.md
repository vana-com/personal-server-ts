# Create a seed

**Greenfield deployments only.** Run this ceremony once, before the first
deployment. It generates a new seed and attests its `dynamoPublicKey` together
with the seed commitment and ciphertext. It cannot recover the public key
for an existing seed. If a prior ceremony lacks that field, stop. Generating
a replacement changes the keys for existing state, identities and TLS.
For IAM key rotation, reuse the saved public key and skip this ceremony.

Build the tools with `cargo build --locked --release --features seed-maker --bin seed-maker --bin seed-verify`.
The normal keeper build leaves that feature off.

## Image and policy

Provision a dedicated key with admin access only. Build a separate image
with `seed-maker` as PID 1 and no arguments. Use the usual keeper settings
with `seedCommitment` set to 64 zeroes **only in the new maker image**.
The maker refuses a nonzero commitment before asking for a KMS signature.
Never clear a commitment in existing settings. Release images require
the nonzero commitment from the verified output.
Bake in the key ARN at `/etc/seed-key-arn` and [Amazon Root CA 1–4](https://www.amazontrust.com/repository/)
alone at `/etc/amazon-roots.pem`. The ARN fixes the region. The image's
`chainId` fixes the decimal network string. The purpose is always `seed`.

To grant creation access, run
`python3 scripts/seed_policy.py create < create.json`. Both policies take
separate `admin` and `host` role ARNs, `network`, and the [PCR](PROTOCOL.md)
values `pcr3` for the host ARN and `pcr17` for `front`. Use lowercase hex.

Creation also takes a separate signing role ARN `maker` and its image PCR0
`makerImage`. Only that role and image can generate. Nobody can decrypt.

## Run and verify

On the isolated host with botocore and the temporary signing role, start
the relay before Firecracker. Give it a JSON file containing exactly
`keyId`, `region` and `encryptionContext` matching the image. The relay
refuses a prior seed blob. Protect the output from accidental overwrite.

```sh
(set -C && python3 scripts/seed_relay.py seed.json "$VSOCK_PATH" "$GUEST" "$HOST" "$PORT" > output.json)
```

The relay sends `net <guest>/30 <host> front` on the boot socket. It signs
one request there and forwards one TCP connection on `hostPort` to KMS.
The maker checks TLS using Nitro time and binds all seven output values to
a Nitro document. Its user data is SHA-256 of `keeper-seed-output-v1:`
followed by compact JSON of `values` with sorted keys.

On your own machine, use the maker PCR0 from the trusted build. Verify
promptly while the document's certificate is valid. A valid proof can be
replayed, so keep the verified result and retire the maker policy after use.
The maker cannot detect an earlier run from fresh inputs alone.

```sh
target/release/seed-verify "$MAKER_PCR0" < output.json
```

Use only the verified output. Stop the signer and bake the commitment into
the keeper image. Replace the key policy with the result of
`python3 scripts/seed_policy.py read < read.json`. Replace the maker fields
with `images`, the approved reader PCR0 list. Only the host role with those
images can decrypt. Nobody can generate. Supply the verified seed blob
to the launcher for each approved image.

Save the verified `dynamoPublicKey` with the commitment for
[offline sealing and rotation](../README.md). It is bound by the same
document as the encrypted seed. The verifier rejects older authenticated
outputs without this field. An attested way to publish the key again for
an existing seed remains future work.

## First deployment

After sealing the IAM key, follow the [new table runbook](../README.md#initialize-a-new-table-once)
before starting the serving fleet. For a new empty table only, build a
separate reader image with `--initialize-era` appended to `frontCommand`.
Use the serving seed commitment, sealed table settings and `minimumEra`.
Temporarily include that PCR0 in `images` under the same front role conditions.
Point the launcher at it and run `node launcher.mjs CONFIG --initialize-era`
once without automatic restarts. The guest seals the initial era with the
seed-derived state key and writes only if absent. Verify the row, stop the
guest and remove that PCR0. Start the approved serving image without either
flag and check HTTPS readiness. Never repeat this step to repair missing
state or rotate credentials.
