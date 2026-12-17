# Front-door image

**Experimental only. Do not deploy.** CI produces
`experimental-not-deployable.eif` for isolated testing. The release command
`build.sh out release` rejects the current stand-ins and zero identifiers.
A release also requires a shell-free init and an exact reviewed path list
(`release.files`, deliberately absent). The build checks the whole guest tree,
including symlinks, and forbids Bash even if listed.

One image for both roles. Kernel, keeper, Node and our code are all in the
initial file system, so PCR0 covers them. There is no disk, and the kernel's
disk drivers are never started: the content of a disk is not measured.

```sh
packages/front-door/image/build.sh out   # docker and network needed
```

`inputs.env` is the only list of inputs. **Three of them are stand-ins**, marked
there: the keeper and its settings (S2), and the Node program (S4 and S5). To
replace one, point its line at the real thing.

- The keeper is a Cargo package with a lock file that builds `keeper`. It is
  linked against this Amazon Linux release; the build copies the libraries.
  It becomes process 1 after `init`, gets its role over vsock, and runs Node as
  user 1000.
- The settings become `/etc/keeper.json`, one file per network. The build adds
  `hostPort` from `CONTROL_PORT` in `src/host/network.ts`, so the launcher and
  the measured image cannot disagree.
- The program is a directory that becomes `/app`. The settings hold its command
  for each role, and it finds the launcher in `HOST_CONTROL_URL`.

## The same bytes each time

CI builds the image on two machines with different systems and folders and
fails if the files differ. `manifest.txt` lists every file with its hash, so a
difference is easy to find. `build-in-container.sh` says what made builds
differ and where each cause is removed.

The container digest pins the base system. `rpms.lock` records SHA-256
and versioned names for the base, installation transaction and guest kernel.
Review the complete diff when updating the repository snapshot. Regenerate
Cargo locks separately for source changes. Builds never generate missing locks.
