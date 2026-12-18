# Create a seed

Build the tools with `cargo build --locked --release --features seed-maker --bin seed-maker --bin seed-verify`.
The normal keeper build leaves that feature off.

## Image and policy

Provision a dedicated key with admin access only. Build a separate image
with `seed-maker` as PID 1, no arguments and the usual keeper settings.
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
the relay before Firecracker. Give it a JSON file with `keyId`, `region`
and `encryptionContext` matching the image.

```sh
python3 scripts/seed_relay.py seed.json "$VSOCK_PATH" "$GUEST" "$HOST" "$PORT" > output.json
```

The relay sends `net <guest>/30 <host> front` on the boot socket. It signs
one request there and forwards one TCP connection on `hostPort` to KMS.
The maker checks TLS using Nitro time and binds all seven output values to
a Nitro document. Its user data is SHA-256 of `keeper-seed-output-v1:`
followed by compact JSON of `values` with sorted keys.

On your own machine, use the maker PCR0 from the trusted build. Verify
promptly while the document's certificate is valid. A valid proof can be
replayed, so keep the verified result and retire the maker policy after use.

```sh
target/release/seed-verify "$MAKER_PCR0" < output.json
```

Use only the verified output. Stop the signer and bake the commitment into
the keeper image. Replace the key policy with the result of
`python3 scripts/seed_policy.py read < read.json`. Replace the maker fields
with `images`, the approved reader PCR0 list. Only the host role with those
images can decrypt. Nobody can generate. Start the keeper with the verified
blob and check that its seed status is ready.

Save the verified `dynamoPublicKey` with the commitment for
[offline sealing and rotation](../README.md). It is bound by the same
document as the encrypted seed. Older maker outputs without this field
cannot be used for this procedure. Never regenerate a live seed to recover
a missing field.
