# Front-door image

One image for both roles. Kernel, keeper, Node and our code are all in the
initial file system, so PCR0 covers them. There is no disk, and the kernel's
disk drivers are never started: the content of a disk is not measured.

```sh
packages/front-door/image/build.sh out   # docker and network needed
```

`inputs.env` is the only list of inputs. **Two of them are stand-ins**, marked
there: the keeper (S2) and the Node program (S4 and S5). To replace one, point
its line at the real thing.

- The keeper is a Cargo package with a lock file that builds `keeper`. It is
  linked against this Amazon Linux release; the build copies the libraries.
  It becomes process 1 after `init`, gets its role over vsock, and runs Node as
  user 1000.
- The program is a directory that becomes `/app`, started as
  `node /app/main.mjs ROLE`.

## The same bytes each time

CI builds the image on two machines with different systems and folders and
fails if the files differ. `manifest.txt` lists every file with its hash, so a
difference is easy to find. `build-in-container.sh` says what made builds
differ and where each cause is removed.

To raise a version, change its line in `inputs.env`. After a change of
`EIF_BUILD_REV`, delete `eif_build.Cargo.lock`, build once, and commit the one
that the build writes.
