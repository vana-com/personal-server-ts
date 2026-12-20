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

Run the policy commands from `keeper/`. Each prints a complete replacement
policy. Review and install the output on the seed key as the same admin
before proceeding. The commands do not change the key themselves.

For creation and reading, use separate `admin` and `host` role ARNs,
`network`, and the [PCR](PROTOCOL.md) values `pcr3` for the host ARN and
`pcr17` for `front`. Use lowercase hex. In `create.json`, also supply a
separate signing role ARN `maker` and its image PCR0 `makerImage`. Install
the output of `python3 scripts/seed_policy.py create < create.json`.
Only that role and image can generate. Nobody can decrypt.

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

Save the verified output, including `dynamoPublicKey` and the commitment.
The same document binds the public key and the encrypted seed. The verifier
rejects older authenticated outputs without this field. An attested way to
publish the key again for an existing seed remains future work.

## First deployment

1. **Retire the maker.** Stop the signer. Immediately replace the creation
   policy with the admin-only policy below. It grants only `kms:PutKeyPolicy`
   to the original admin. No role can generate or decrypt. The `admin` mode
   takes only the `admin` field. The `read` mode rejects an empty image list.

   ```sh
   jq '{admin}' create.json | python3 scripts/seed_policy.py admin
   ```

2. **Seal the DynamoDB credentials.** Use the verified `dynamoPublicKey`
   and the [offline sealer](../README.md#seal-the-state-table-keys).
   Put the sealed blob, region and table name in the measured settings.
   Leave the admin-only policy in place through the builds.
3. **Build and verify both images.** Follow the [new table runbook](../README.md#initialize-a-new-table-once).
   Use the same verified seed commitment, sealed settings and `minimumEra`
   in both. Only the initializer appends `--initialize-era` to `frontCommand`.
   Record the two distinct, independently verified PCR0 values as
   `INITIALIZER_PCR0` and `SERVING_PCR0`.
4. **Approve only the initializer.** Install the following reader policy.
   The host role can relay seed decrypt only for the approved front image.
   The policy grants no generation access.

   ```sh
   jq --arg image "$INITIALIZER_PCR0" 'del(.maker, .makerImage) | .images = [$image]' create.json |
     python3 scripts/seed_policy.py read
   ```

5. **Initialize and verify the new table.** Supply the verified seed blob
   and matching `dynamoRegion` to the launcher. Point it at the initializer
   and run `node launcher.mjs CONFIG --initialize-era` once outside automatic
   restarts. Verify the encrypted era row with a consistent read and confirm
   the initializer has stopped. Investigate an uncertain result before
   proceeding. Never delete an existing row to retry.
6. **Replace the initializer approval.** Install the following policy with
   only the serving PCR0. Confirm the initializer PCR0 is absent. Switch to
   the serving image, run without the flag and check HTTPS readiness.

   ```sh
   jq --arg image "$SERVING_PCR0" 'del(.maker, .makerImage) | .images = [$image]' create.json |
     python3 scripts/seed_policy.py read
   ```
