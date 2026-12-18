# Host launcher

A Node program, without packages, that turns one image into one front door and
the person sandboxes it asks for. It implements `HostControl` of
`src/contracts/host.ts` over HTTP on `10.9.1.1:8080`.

The host is not trusted. The launcher needs no secret, and its structured event log takes only
fixed event names, numbers and words from fixed lists (`log.ts`).

| File           | What it does                                                       |
| -------------- | ------------------------------------------------------------------ |
| `launcher.ts`  | Places, slots, the front door's life, drain                        |
| `sandbox.ts`   | One Firecracker process and the boot line                          |
| `network.ts`   | Devices and firewall                                               |
| `control.ts`   | The HTTP side                                                      |
| `kms.ts`       | Passes a seed request to KMS and the answer back                   |
| `rounds.ts`    | Starts and stops 50 times and looks for anything left behind       |
| `linux-check/` | The same, plus who can reach whom, with a fake Firecracker, for CI |

## What the front door has to know

- A start that fails answers `{"error": CODE}`; the codes are in `errors.ts`.
  `full` and `draining` are 503, `launch-failed` is 502.
- If the connection of a start closes before its answer, that sandbox is
  stopped.
- `deadlineMs` of `drain` is the time left, not a clock time. The front door
  finishes, stops its sandboxes, acknowledges completion with `POST /v1/drained` and then **ends its own process**. The host
  accepts the acknowledgement only once the last place is clear. A graceful
  drain also waits for places an earlier front door left behind, and requires Firecracker to exit with status zero before the deadline.
- When the front door dies, all person sandboxes are killed and it is started
  again, at once at first and then at most every 15 s.
- A connection to a dead person sandbox is reset **when the front door next
  sends something on it**. A call that only waits sees nothing, so act on the
  `dead` event and keep the 5 s PING.
- Port 7000 gets an empty connection from the launcher, which closes it at
  once. That must not use up the sandbox's one assignment.

KMS responds with 403 for permanent refusals and 503 for temporary failures
or saturation (two requests in flight). Host utilities have an eight-second
deadline and a 256 KiB limit on each output stream.

## Guest diagnostics

Confidential Nitro sandboxes have no serial console. The keeper opens a
separate nonblocking vsock to host port 5001 for its fixed messages and the
guest program's formatted events. Boot stays on port 5000. Keep debug mode
off so the boot measurements remain valid. The launcher sends the event
stream and Firecracker's own stdout and stderr to the journal via launcher stderr.
Inspect them with
`journalctl -u front-door-launcher -o cat --grep='^guest '`.
Each line starts with `guest ROLE PLACE STREAM:` and retains up to 1,024
printable ASCII characters. Look for `guest front 1 events:` for the front's
`serving` event. The guest may drop events before connection or under load.
The launcher drops lines on backpressure independently for structured stdout
and diagnostic stderr. A failed reader disables its stream until restart.
The launcher continues draining guest output.
Treat these lines as untrusted, potentially sensitive diagnostics. Keep them
out of event parsers and restrict journal access. Set finite `SystemMaxUse`
and `RuntimeMaxUse` in journald for the host's disk and memory budgets and
keep journal rate limits enabled.

## DynamoDB

For [shared state](../../README.md), set `dynamoRegion` to the measured
region. Omit it for memory. The launcher binds 10.9.1.1 port 443 before
the front boots. Only the front tap and address may connect. The destination
is fixed to `dynamodb.<region>.amazonaws.com` port 443. Allow outbound DNS
and HTTPS on the host. There is no state API, signing or TLS key on the
host. The forward drops connections when the front dies. Never grant the
machine role any table permissions.

For a [new table](../../README.md#initialize-a-new-table-once), run
`node launcher.mjs CONFIG --initialize-era` outside systemd with the
separate initializer image. This suppresses restarts and waits for the
guest's creation acknowledgement. It cannot enable initialization in a
serving image.

## Recovery

Only `/run/front-door` is accepted. A kernel-held abstract socket excludes a
second launcher. Recovery requires a private directory owned by the service
with its marker and the prior executable path. Linux PID handles bind cleanup
to that executable and the exact per-place config arguments. The launcher
only deletes taps marked with its interface alias, replaces filtering in one
transaction and clears old connections before reuse. A failed cleanup keeps
the place reserved. Cleanup retries after 100 ms, doubling up to 5 s. The launcher
exits for a supervised restart only after the front door's place, or every
person place together, has been in quarantine for a full minute.
An unmarked directory or a conflicting interface requires manual inspection.

## Setting up a host

These instructions require a future approved release. The CI experimental
image uses public test inputs. Never deploy it or grant it a real seed.

Nothing but the launcher may run on the host: sandboxes and everything else
share its memory.

1. **Machine.** An EC2 type with Nitro Sandboxes, with enclaves enabled at
   launch, instance metadata version 2 and a **hop limit of 1**, so that a
   sandbox cannot reach the role's credentials even without the firewall. The
   VPC must not use 10.9.0.0/16.
2. **System.** Amazon Linux 2023 with kernel 6.18.51-120.162 or newer
   (`kernel6.18`). The guest's kernel comes with the image and may differ.
3. **Packages.** `dnf install nodejs22 nftables conntrack-tools iproute awscli-2 python3 openssl`
4. **Firecracker 1.18.0**, the release file with SHA-256
   `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`, as
   `/usr/local/bin/firecracker`. Its jailer is not used: it was never tried
   with Nitro Sandboxes.
5. **Memory pool**, then a reboot:
   `grubby --update-kernel=ALL --args="nitro_enclaves.mempool=SIZE@0"`.

   | Type        | SIZE   | `capacity` |
   | ----------- | ------ | ---------- |
   | c6a.xlarge  | 6912M  | 10         |
   | c6a.2xlarge | 14720M | 22         |

   A sandbox takes its own memory, 2 MiB, and 16 MiB for each of its two
   devices. The driver also keeps a one-time 128 MiB reservation on first use.
   Both capacities above still fit. The rounds check compares free memory
   after shutdown to the post-open baseline and the last round to the first,
   allowing 4 MiB in either direction for each comparison. The rest of the machine keeps about 1 GB, so a larger pool makes
   the host itself run out.

6. **Files.** Install `launcher.mjs` and `certificates.cjs` from the same
   `bundle.sh` build or `front-door-host` CI artifact in `/opt/front-door`
   alongside the approved `front-door.eif`. Fill in `launcher.example.json`
   as `/etc/front-door/launcher.json`. Set `tlsChainFile` to
   `/etc/front-door/chain.pem` and leave the file absent until the
   [first install](#certificate-issuance-and-renewal).
   Expect `chain-missing` while the file is absent. If it persists after
   installation, check the configured path and file permissions.
7. **Service.** `front-door-launcher.service` in `/etc/systemd/system`, then
   `systemctl enable --now front-door-launcher`.
8. **Rights of the machine's role.** `kms:Decrypt` on the seed key, which the
   key's policy ties to the approved image. For certificate exchange, add
   only the [two S3 object permissions](#automated-certificate-exchange) below.

The number of sandbox slots (`pcie_slots`) is set by the launcher and only a
reboot lowers it. A new image means a new host, not a restart.

The rounds harness requires the stand-in front program for its connection
counters. CI uses it only for the network check. For the real programs, use
the [image instructions](../../image/README.md).

## Automated certificate exchange

Make OpenSSL available on PATH. The Node 22 bundle includes the S3 SDK.
Use the instance role and set `AWS_REGION` to the bucket region. Give the
role `s3:PutObject` only on its request object and `s3:GetObject` only on
its chain object. Use a separate prefix per deployment. Keep the chain
writer and DNS permissions with the issuer. No bucket listing is required.

Run these as separate systemd oneshot services with timers, for example
every two minutes with `TimeoutStartSec=60`. Use the launcher service owner
and a private directory writable by that owner for the absolute
`tlsChainFile`. Substitute the exact S3 object URIs and measured hostname.

```sh
node-22 /opt/front-door/certificates.cjs publish /etc/front-door/launcher.json s3://example-bucket/dev/request.json
node-22 /opt/front-door/certificates.cjs install /etc/front-door/launcher.json s3://example-bucket/dev/chain.pem mcp-dev.vana.org
```

`publish` reads the current pair over `csr.sock` and writes JSON with the
exact PEM `csr` and hex `attestationDocument`. Treat the object as untrusted.
The external issuer must perform steps 2 and 3 below on a trusted worker,
including fresh Nitro verification against the independently approved PCR0
and a single expected DNS name. Renew only when needed. Write the public
PEM leaf followed by its intermediates in order, without the root, to the
chain object. The private key stays in the guest.

`install` limits the response to 64 KiB, verifies the current CSR signature
and checks the leaf key, dates, purpose and path to a Node root. The CSR
and leaf must each have exactly one DNS SAN equal to the supplied hostname.
The installer stages the validated chain beside `tlsChainFile` and sends
the exact CSR and random staging ID to `PUT /v1/tls-chain` over `csr.sock`.
Only the private socket accepts this operation. The launcher compares the
current CSR and renames the staged file in one event-loop turn. A changed
or missing CSR returns 409 and leaves the previous file in place. A new
proof for the same CSR is fine. Deploy the matching launcher and installer
together. The guest independently checks the chain on its normal reload
schedule without a restart.

Missing requests or objects, S3 errors and failed checks exit nonzero
and leave the previous file in place. Retry on the next timer tick.
Investigate persistent failures and monitor the served certificate's expiry.

## Certificate issuance and renewal

1. Start the launcher with the approved image and seed access. After the
   seed is ready the front posts its public request and Nitro proof to
   `POST /v1/tls-csr`. The launcher keeps one pair in memory and clears it
   when the front exits. The host firewall still reserves TCP control for
   the front. As the service owner, read the pair over the private
   HTTP socket inside the mode 0700 runtime directory.

   ```sh
   curl --fail --silent --show-error --unix-socket /run/front-door/csr.sock \
     http://localhost/v1/tls-csr > bundle.json
   ```

   HTTP 404 means no publication yet. The front retries a failed publication
   after 30 seconds and refreshes the proof every five minutes. Investigate
   persistent `csr-unavailable` events before continuing.

2. Transfer the JSON unchanged to a trusted workstation with a correct clock.
   Build the verifier from reviewed source in `packages/front-door/keeper`
   with Rust and OpenSSL. Set `EXPECTED_PCR0` to the approved image's 96 hex
   digits from an independently verified release manifest. Never take this
   value or the verifier from the launcher.

   ```sh
   set -eu
   cargo build --locked --release --bin csr-verify
   target/release/csr-verify "$EXPECTED_PCR0" < bundle.json > verified.csr
   openssl req -in verified.csr -noout -text -verify
   ```

   The verifier checks the pinned Nitro root and signature, nonzero PCR0,
   front role in PCR17, signed time within ten minutes, the purpose and
   SHA-256 of the exact PEM, and the PKCS#10 signature. It emits the PEM
   only on success. This proves recent origin from the approved front image.
   A host can replay a matching proof within that window. Fetch again if
   verification fails and stop issuance until all checks pass.

3. Check that the only requested DNS name is the intended hostname. Submit
   only `verified.csr` to the CA using DNS validation. The private key stays
   in the guest. Have the issuer write the public PEM leaf followed by
   its intermediates to the configured S3 chain object.

4. Wait for the install timer or run the [`certificates.cjs install` command](#automated-certificate-exchange)
   as the launcher service owner. Never write or rename a file over
   `tlsChainFile` directly. That bypasses the launcher's check for a
   replacement CSR. The front checks the chain every 30 seconds until
   the first successful load and hourly thereafter. Confirm HTTPS serves
   the expected leaf and name. Repeat before expiry for renewal.
