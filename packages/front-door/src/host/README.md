# Host launcher

A Node program, without packages, that turns one image into one front door and
the person sandboxes it asks for. It implements `HostControl` of
`src/contracts/host.ts` over HTTP on `10.9.1.1:8080`.

The host is not trusted. The launcher needs no secret, and its log takes only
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
deadline and a 256 KiB limit on each output stream. Firecracker runs for the
sandbox lifetime with output discarded.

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
image has stand-ins and must never be deployed or granted access to a seed.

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

6. **Files.** `launcher.mjs` (from `bundle.sh`, or the CI artifact
   `front-door-host`) and `front-door.eif` from an approved release in
   `/opt/front-door`; `launcher.example.json`, filled in, as
   `/etc/front-door/launcher.json`; the public certificate chain as
   `/etc/front-door/chain.pem`.
7. **Service.** `front-door-launcher.service` in `/etc/systemd/system`, then
   `systemctl enable --now front-door-launcher`.
8. **Rights of the machine's role.** `kms:Decrypt` on the seed key, which the
   key's policy ties to the approved image. Nothing else.

The number of sandbox slots (`pcie_slots`) is set by the launcher and only a
reboot lowers it. A new image means a new host, not a restart.

On an isolated experimental machine, run `node rounds.mjs /etc/front-door/launcher.json 50
PCR0` as root with the matching experimental build. The check verifies the signed nonce, the Nitro chain and the measured PCR0. CI exercises networking without requesting a hardware proof. It prints one
JSON object and exits with 1 if anything was left behind or PCR0 differs.
