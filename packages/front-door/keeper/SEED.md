# Create and check a seed

Build separate images with `seed-maker` or `seed-check` as PID 1, no arguments.
Use the keeper's measured settings and the boot line `net <guest>/30 <host> front`.
For the checker, bake in `seedCommitment` and put the compressed hex `kmsRootPubkey` in `/etc/kms-root`.

## Key policy

Run `python3 scripts/seed_policy.py < settings.json`. Give it the following inputs.

- `admin` and `host` are separate IAM role ARNs. Only the admin can replace the policy.
- `images` lists approved reader PCR0s, including the checker while in use.
- `pcr3` and `pcr17` must equal the [PCR](PROTOCOL.md) of the host role ARN and
  of `front`, respectively. Use lowercase hex for all measurements.
- `network` is the decimal chain ID as a string.
- Only during creation, add `makerImage` (the maker's PCR0) and `maker` (a
  separate role ARN for the one-time relay). The instance role stays the same.
  Keep the maker out of the reader list. Remove both temporary fields and
  replace the policy immediately after creation.

Use a dedicated key with no other grants. The policy cannot limit generation
to a single call. Keep control of the temporary role separate from the host.

## One boot

On an isolated host with Python 3 and boto3, start the relay before Firecracker.
Use a private socket directory and the host address on the guest's link.

```sh
python3 scripts/seed_relay.py make seed.json "$VSOCK_PATH" "$GUEST" "$HOST" "$PORT"
```

Use the launcher's seed object as `seed.json` with `keyId`, `region` and
`encryptionContext` containing exactly `network` and `purpose` (`seed`).
Omit `ciphertext` during creation. The port is the image's `hostPort`.
The relay handles the boot socket at `$VSOCK_PATH` with suffix `_5000`.
The guest returns its one result there instead of starting Node.

The maker posts the [seed request](PROTOCOL.md#7-the-seed-front-door-only) to
`/v1/kms/generate-data-key`. The answer adds the base64 `ciphertext` to
`ciphertextForRecipient`. Check the returned `chainId`. Treat all four
values as provisional. A changed envelope can produce plausible public values.

Add `ciphertext` to the seed object. Run the same command with `check` and the
host role, then boot the checker. It makes one ordinary Decrypt request and
checks both the commitment and the root. Expect `ok` (exit 0) or `refused`
(exit 1). Start a fresh boot for a retry. The ordinary keeper checks only
the commitment. Only use the checked values after independently verifying
the image and execution. The host can forge an unsigned console result.
