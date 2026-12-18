# Front-door image

Build on Linux with Docker and network access, from the repository root.

```sh
packages/front-door/image/build.sh out
```

The default is **experimental only**. Never grant its measurement access to
a real seed. CI compares the manifests, PCRs and EIF bytes from two builds.
The artifact contains `experimental-not-deployable.eif`, `pcr.json`, hashes,
the package and file lists, and the public test chain and root.

## Check the dev profile

Run `packages/front-door/image/build.sh out experimental-dev` to reproduce
the two builds on the `hosted/live-dev` pull request. This uses the Moksha
[settings](dev/settings.json), the guest's built-in Account dev endpoint and
public TLS roots. It omits the example chain and root. The named DynamoDB
table requires a provisioned era and guest credentials.

**Never deploy this image or issue a public certificate for its CSR.**
It retains the public test seed commitment, placeholder agent digest,
experimental instrumentation and non-deployable label. Its derived keys
are public. A lasting deployment requires separate reviewed release inputs.

## Start an isolated test

Use the [launcher](../src/host/README.md) and its example configuration.
Point `image` at the experimental EIF and `tlsChainFile` at `chain.pem`.
Use the same image for the front and each person. The keeper is PID 1. It
reads one vsock line on port 5000, configures the guest, locks its role,
starts Node as uid 1000 and answers `ok`. The launcher probes TCP 7000
for a person. Front readiness requires a successful TLS connection.

- The front needs the launcher on 10.9.1.1 port 8080, including a test
  decryption relay. Supply a blob for the public test value (32 bytes of
  0x42) on chain 14800 with context network `14800`, purpose `seed`.
  Alternatively, a test relay can wrap the same value to the fresh recipient
  in the request. The Linux check uses software documents only.
- Point the test names in [settings](test/settings.json) at the test
  systems. Both guests use the VPC resolver and HTTPS on port 443.
  The front serves `mcp.example.org`. The Gateway and storage names are
  `gateway.example` and `storage.example`. The test root is the only
  authority for these names. The test chain covers all three. The Linux
  check derives its matching key from the public test value with
  `openTlsKey(createFakeKeyDeriver(), "mcp.example.org")`.
- Trust `root.pem` only in the isolated test client. The test token digest
  is a placeholder. Use the OAuth path, as in the Linux check. All sign-ins
  disappear on restart. Send SIGTERM to the launcher to drain.

## Optional test measurements

Only the experimental keeper includes the `measure` feature. After `ok` the
test host can write 32 random bytes on the boot socket. The keeper returns
`proof HEX`, a Nitro document with that nonce and purpose
`experimental-sample-v1`. It reports `memory AVAILABLE_KIB OOM_KILLS` every
20 ms, `waiting` when Node requests an assignment, `handoff IP MICROSECONDS`
after a successful keeper handoff and `clock-lost` on refusal. No other
commands are read. Normal launchers can ignore this channel.

## What goes in

The kernel, initial filesystem and command line determine PCR0. There is no
disk. The build pins the container, RPMs, Node and Rust in `inputs.env` and
lock files. It builds both native modules from source with that Node's
headers. The person runs with `--max-old-space-size=160`. Both programs use
the same measured settings. The keeper supplies only the Unix socket and
launcher URL. The public chain is verified against the derived key, name,
time and trusted roots on each load.

For the one-time [maker](../keeper/SEED.md), put `keeper.json` (including
`hostPort`), `seed-key-arn` and `amazon-roots.pem` under the ignored `maker/`
directory. Run `build.sh OUT maker` from this directory. This produces
`seed-maker.eif` with the maker alone as PID 1. Use the maker relay instead
of the launcher.

A release requires separate `release/keeper.json`, `release/settings.json`
and a reviewed `release.files` list. None are supplied. The release gate
rejects the experimental commitment, test authority, marker and Bash.
The stand-in Node script is used only for the launcher's network checks.
