# Front-door image

Build on Linux with Docker and network access, from the repository root.

```sh
packages/front-door/image/build.sh out
```

The default is **experimental only**. Never grant its measurement access to
a real seed. CI compares the manifests, PCRs and EIF bytes from two builds.
The artifact contains `experimental-not-deployable.eif`, `pcr.json`, hashes,
the package and file lists, and the public test chain and root.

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

Release builds require [DynamoDB](../README.md) settings with `region`,
`tableName`, a sealed `current` and an optional sealed `next`. The gate
checks the blob format before building and again in the staged image.
The keeper authenticates the selected blob at startup.
The pinned Node binary carries the CA roots used by the DynamoDB client.
The test root and launcher certificate chain cannot override them. Leave
`dynamoRegion` out of the launcher for the experimental memory image.

For a new seed only, build the [maker](../keeper/SEED.md). Put `keeper.json`
(with `hostPort` and a 64-zero `seedCommitment`), `seed-key-arn` and
`amazon-roots.pem` under the ignored `maker/` directory. Run `build.sh OUT maker` from this directory. This produces
`seed-maker.eif` with the maker alone as PID 1. Use the maker relay instead
of the launcher.

## Cut a reader image

The [release workflow](../../../.github/workflows/front-door-release.yml)
runs only when a new image tag is pushed. Before the first release, the
repository owner must protect both `front-door-v*` and `front-door-dev-v*` with tag rulesets. Restrict
creation to release operators and make the tags immutable by prohibiting
updates and deletion, including bypasses. The workflow checks the remote
tag and rejects an existing release before attestation and again before
publication. The ruleset covers the interval between those checks and use.

Keep the workflow, build inputs and guest changes under review. Image tags
are separate from package and Docker releases.

1. To get a candidate file list, push a unique check tag on the commit to test.
   This works on a PR branch before the workflow lands on main.

   ```sh
   git push origin HEAD:refs/tags/front-door-check-$(git rev-parse --short HEAD)
   ```

   This builds the normal keeper twice with **test settings**, the test
   authority and an experimental marker. It never attests or publishes.
   Inspect `manifest.txt` and `candidate.files` in the `build-a` artifact
   after comparison succeeds. The candidate omits only the marker path.
   Never approve `experimental-not-deployable.eif` or its PCR0.

2. For production, submit three files in this directory for review. For dev, use the [dev inputs](#dev-reader-image) below. All contents are public.
   Keep credentials, the seed, encrypted seed material and private configuration out.

   - `release.files` lists every approved guest path, including directories and
     symlinks, relative to the guest root, one per line without a leading slash.
     Check each candidate path against the staging scripts before accepting it.
   - `release/keeper.json` follows the [keeper settings layout](test/keeper.json).
     Supply the network, application ID and **verified** commitment from the
     [seed ceremony](../keeper/SEED.md). Retain the Node user and both commands.
     Staging sets the control port.
   - `release/settings.json` follows the [guest layout](test/settings.json).
     Supply the [front settings](../src/front/README.md#inputs) with the
     matching network, contracts and URL under `gateway`. Replace all test
     endpoints and the placeholder token digest. Production requires
     `https://mcp.vana.org` and chain 1480 in the keeper and gateway.
     Omit `testRoot` and the dev-only `hostedMcpAccess` setting.

3. Review the pins in `inputs.env`, RPM checksums, Cargo locks, npm lock
   and the tagged code together. After merge, tag the exact reviewed commit
   on main. Use a fresh version each time.

   ```sh
   git push origin "${REVIEWED_SHA:?}:refs/tags/front-door-v1.0.0"
   ```

   Two clean runners execute `build.sh OUT release` with the pinned amd64
   builder. They parse the staged JSON with the keeper and guest runtime
   schemas, check the keeper against test and maker binaries, enforce the
   approved tree and recalculate the measurements. Publication requires
   identical manifests, PCR files and EIF bytes. The separate GitHub Release
   contains `front-door.eif`, `pcr.json`, `manifest.txt` and the GitHub
   build provenance bundle `provenance.json`. The host is still built separately.

### Dev reader image

Wait for hosted MCP access (#1057) and sealed DynamoDB credentials (#1060)
on main. The dev build checks that the guest supports both fields. Confirm the
dev Account service enforces access before tagging. Keep the measured origin
`https://mcp-dev.vana.org`, `hostedMcpAccess: true` and chain 14800 in both
network settings. Check the gateway contracts, upstream URLs, redirect allowlist
and spare capacity against the intended dev deployment.

Replace every `REPLACE_` entry under [release/dev](release/dev) in a reviewed PR.
These files are public. Never commit the seed, its encrypted blob, the bearer
or plaintext credentials.

| File            | Field                               | Source                                                                                                                                                                                                       |
| --------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `keeper.json`   | `appId`                             | The approved dev application identity used for key derivation, 40 hex digits without `0x`.                                                                                                                   |
| `keeper.json`   | `seedCommitment`                    | The 64 hex digits verified by `seed-verify` at the [dev seed ceremony](../keeper/SEED.md).                                                                                                                   |
| `settings.json` | `approvalUrl`                       | The exact deployed HTTPS approval page from dev Account.                                                                                                                                                     |
| `settings.json` | `tokenSha256`                       | Lowercase SHA-256 hex of the dev Gateway agent bearer, without a trailing newline in the input.                                                                                                              |
| `settings.json` | `dynamo.region`, `dynamo.tableName` | Region and name of the provisioned dev state table. Set the launcher's `dynamoRegion` to the same region.                                                                                                    |
| `settings.json` | `dynamo.current`                    | Only the sealed output of `seal-dynamo PUBLIC_KEY REGION TABLE` for the table-only credentials. Use the verified maker's `dynamoPublicKey` and the exact region and table above. Omit `next` until rotation. |
| `settings.json` | `minimumEra`                        | Positive integer from the approved sign-in state record. Use 1 for a newly initialized table. After state loss, initialize above every previously issued era.                                                |
| `release.files` | All lines                           | Review the check build's `candidate.files` as in step 1. Commit every approved path.                                                                                                                         |

A serving image requires an initialized era. Keep the one-time initializer
and its approval separate. After review, push a fresh tag such as
`front-door-dev-v1.0.0` on the reviewed main commit. The same two runners
use `build.sh OUT release-dev` and the same comparison and attestation steps.
Use that tag in the verification command below. Keep the downloaded names
`front-door-dev.eif`, `pcr-dev.json`, `manifest-dev.txt` and
`provenance-dev.json` until verification succeeds. Install the verified EIF
under the launcher's usual local filename.

## Verify before approving PCR0

**First release and every subsequent release** — run the real verifier on
the downloaded assets before approving PCR0. The offline tests simulate
subject digests and cannot validate a GitHub signature.

From a trusted checkout at the reviewed commit, use Python 3 and a current
GitHub CLI with [attestation verification](https://cli.github.com/manual/gh_attestation_verify).
Obtain the expected tag and full commit SHA from the review record, independently
of the download. From the repository root run the following in a clean directory.

```sh
tag=front-door-v1.0.0
verifier="$PWD/packages/front-door/image/verify_release.py"
download=$(mktemp -d)
gh release download "$tag" -R vana-com/personal-server-ts -D "$download" &&
  (cd "$download" && python3 "$verifier" "$tag" "${REVIEWED_SHA:?}")
```

The command checks the repository, workflow, hosted runner, tag and commit.
It requires one verified statement listing exactly the EIF, PCR file and
manifest, each with its expected filename and SHA-256 digest. It recomputes
PCR0–PCR2 and PCR6 for the pinned single-ramdisk layout, including the PCIe
flags in PCR0. Only a successful check prints the lowercase PCR0 to stdout.

In the separate infrastructure repository, submit that PCR0 for the network's
reader list in `infra-draft/keys/approved-images.json` with the commit, CI run
ID, date and two independent approvers. Review the rendered KMS policy through
the protected deployment process. Publication alone grants no access.
