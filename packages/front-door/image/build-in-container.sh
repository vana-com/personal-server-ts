#!/bin/bash
# Runs as root in the container of inputs.env; see build.sh.
#
# What made two builds differ, and where it is removed:
#   versions of packages, kernel, compiler, tools   inputs.env and lock files
#   the build machine's own kernel and initrd tool  no dracut; a listed set of files
#   file times, owners, order, inode numbers        pack()
#   number of compressor threads                    pack()
#   build paths in compiled programs                fixed mount points
#   the build time that eif_build records           --build-time (PCR6 and file only)
set -euo pipefail
export LC_ALL=C TZ=UTC HOME=/root
umask 022
# shellcheck source=inputs.env
. /src/image/inputs.env
case "$MODE" in
  experimental|review) image=experimental-not-deployable.eif; inputs=image/test ;;
  maker) image=seed-maker.eif ;;
  release|release-dev)
    select_release "$MODE"
    MODE=release
    python3 /src/image/release.py "${gate[@]}" "/src/image/$settings/keeper.json"
    image=front-door.eif; inputs=image/$settings ;;
  *) exit 2 ;;
esac
W=/work R=/work/root
mkdir -p $W $R
cd $W

step() { echo "== $*" >&2; }

step "packages of $AL2023_RELEASE"
rpmkeys --import /etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023
KEEPER="$KEEPER" python3 /src/image/rpms.py "$AL2023_RELEASE" "$KERNEL"
cp resolved.txt /out/rpms.lock
step "kernel $KERNEL"
rpmkeys --checksig --verbose ./kernel*.rpm | tee /dev/stderr |
  grep 'Signature, key ID [0-9a-f]*: OK' >/dev/null
mkdir kernel
rpm2cpio ./kernel*.rpm | (cd kernel && cpio -idm --quiet)
echo "$KERNEL_SHA256  kernel/lib/modules/$KERNEL/vmlinuz" | sha256sum --check
depmod -b $W/kernel "$KERNEL"

# The kernel ignores a name it does not know, so a renamed driver would start.
blacklist_names=${CMDLINE#*initcall_blacklist=}
IFS=, read -ra blacklist <<<"${blacklist_names%% *}"
for name in "${blacklist[@]}"; do
  grep -q " $name\$" "kernel/lib/modules/$KERNEL/System.map" ||
    { echo "the kernel has no $name" >&2; exit 1; }
done

install_rust_component() {
  local dist="$1-$RUST_VERSION-x86_64-unknown-linux-gnu"
  curl -fsSLO "$RUST_DIST/$dist.tar.xz"
  echo "$2  $dist.tar.xz" | sha256sum --check
  tar -xJf "$dist.tar.xz"
  "$dist/install.sh" --prefix=/opt/rust --disable-ldconfig
}
install_rust_component rustc "$RUSTC_SHA256"
install_rust_component rust-std "$STD_SHA256"
install_rust_component cargo "$CARGO_SHA256"
export PATH=/opt/rust/bin:$PATH
for tool in rustc cargo; do
  test "$("$tool" --version | cut -d' ' -f2)" = "$RUST_VERSION"
done

build_tool() {
  step "eif_build $EIF_BUILD_REV"
  git init -q eif
  git -C eif fetch -q --depth 1 \
    https://github.com/aws/aws-nitro-enclaves-image-format "$EIF_BUILD_REV"
  git -C eif checkout -q FETCH_HEAD
  # Without the part that signs with AWS KMS, which brings the whole AWS SDK.
  sed -i 's/version = "0.9", path = ".."/&, default-features = false/' \
    eif/eif_build/Cargo.toml
  cp /src/image/eif_build.Cargo.lock eif/Cargo.lock
  # It only hashes and copies, so a quick compile is enough.
  (cd eif && CARGO_PROFILE_RELEASE_OPT_LEVEL=1 cargo build -q --release --locked -p eif_build)
}

build_keeper() {
  step "keeper from $KEEPER"
  cp -R "/src/image/$KEEPER" keeper
  rm -rf keeper/target
  if [ "$MODE" = maker ]; then
    (cd keeper && cargo build -q --release --locked --features seed-maker --bin seed-maker)
    install -m755 keeper/target/release/seed-maker /init
  else
    flags=()
    if [ "$MODE" = experimental ]; then flags+=(--features measure); fi
    (cd keeper && cargo build -q --release --locked --bin keeper "${flags[@]}")
    case "$MODE" in
      experimental) grep -aq 'experimental-sample-v1' keeper/target/release/keeper ;;
      release|review)
        if grep -aq 'experimental-sample-v1' keeper/target/release/keeper; then exit 1; fi
        # Positive controls stay outside the guest. Check the exact binary staged below.
        (cd keeper
          cargo build -q --locked --release --features seed-maker --bin seed-maker
          cargo build -q --locked --features fake-nsm --bin keeper
          scripts/check-release-binary.sh target/release/keeper target/debug/keeper
        ) ;;
    esac
    install -m755 keeper/target/release/keeper /init
  fi
}

fetch_node() {
  step "node $NODE_VERSION"
  node=node-v$NODE_VERSION-linux-x64
  curl -sSfLO "https://nodejs.org/dist/v$NODE_VERSION/$node.tar.xz"
  echo "$NODE_SHA256  $node.tar.xz" | sha256sum --check --quiet
  tar -xJf "$node.tar.xz"
  # The image lives in the guest's memory, so symbols cost every person space.
  strip -o /usr/bin/node "$node/bin/node"
}

# Side by side, because the tool takes minutes. A failure of one ends the build.
pids=()
for job in build_tool build_keeper fetch_node; do
  (set -e; $job) &
  pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid"; done

# program PATH...: copies it and every library it loads.
program() {
  local file libraries library
  for file in "$@"; do
    install -Dm755 "$file" "$R$file"
    # Fails for a script, whose interpreter would be missing.
    libraries=$(ldd "$file")
    while read -r library; do
      [ -e "$R$library" ] || install -Dm755 "$library" "$R$library"
    done < <(grep -o '/[^ ]*' <<<"$libraries")
  done
}

# pack DIR FILE: the same bytes for the same files, whoever packs them.
pack() {
  find "$1" -exec touch --no-dereference --date=@0 {} +
  (cd "$1" && find . -mindepth 1 -print0 | sort --zero-terminated |
    cpio --null --create --format=newc --reproducible --owner=0:0 --quiet) |
    zstd -q -19 --single-thread >"$2"
}

step "files"
mkdir -p $R/{app,dev,etc,proc,run,sys,tmp,usr/{bin,sbin,lib,lib64}}
for dir in bin sbin lib lib64; do ln -s usr/$dir $R/$dir; done
program /init /usr/sbin/{ip,modprobe}
if [ "$MODE" = maker ]; then
  cp /src/image/maker/{seed-key-arn,amazon-roots.pem,keeper.json} "$R/etc/"
else
  program /usr/bin/node
  bash /src/image/build-app.sh "$R" "$inputs" "$W/node-v$NODE_VERSION-linux-x64"
  if [ "$MODE" != release ]; then
    cp /src/image/test/{chain,root}.pem /out/
    touch "$R/etc/experimental-only"
  fi
fi
modules=$(for module in virtio_pci virtio_net vmw_vsock_virtio_transport nsm; do
  modprobe --dirname $W/kernel --set-version "$KERNEL" --show-depends $module
done | awk '$1 == "insmod" { print $2 }' | sort -u)
for module in $modules; do install -Dm644 "$module" "$R/usr${module#"$W/kernel"}"; done
for list in order builtin builtin.modinfo; do
  install -m644 "kernel/lib/modules/$KERNEL/modules.$list" "$R/usr/lib/modules/$KERNEL/"
done
depmod -b $R "$KERNEL"
echo 'nameserver 169.254.169.253' >$R/etc/resolv.conf
echo '127.0.0.1 localhost' >$R/etc/hosts
printf '%s\n' root:x:0:0::/:/bin/false node:x:1000:1000::/app:/bin/false >$R/etc/passwd
printf '%s\n' root:x:0: node:x:1000: >$R/etc/group
chmod -R u=rwX,go=rX $R

if [ "$MODE" = release ] || [ "$MODE" = review ]; then
  step "validate staged settings with the guest parsers"
  (cd keeper && cargo run -q --locked --example check-settings -- "$R/etc/keeper.json")
  (cd "$W/repo/packages/front-door" && node --input-type=module - "$R/app/settings.json" <<'JS'
import { readFileSync } from "node:fs";
import { parseFrontSettings } from "./dist/front/settings.js";
parseFrontSettings(JSON.parse(readFileSync(process.argv[2], "utf8")));
JS
  )
fi

if [ "$MODE" = release ]; then
  python3 /src/image/release.py "${gate[@]}" "$R/etc/keeper.json" "$R" "/src/image/$approved"
elif [ "$MODE" = review ]; then
  # Suggest paths only. A release must get its list from the reviewed checkout.
  (cd "$R" && find . -mindepth 1 ! -path ./etc/experimental-only -printf '%P\n' | sort) >/out/candidate.files
fi
step "image"
pack $R initrd
eif/target/release/eif_build \
  --kernel "kernel/lib/modules/$KERNEL/vmlinuz" --cmdline "$CMDLINE" \
  --ramdisk initrd --pcie --pcie-virtio --cpu-overcommit \
  --name front-door --version 1 --build-time 1970-01-01T00:00:00+00:00 \
  --img-os al2023 --img-kernel "$KERNEL" --output /out/$image |
  sed -n '/^{/,$p' >/out/pcr.json

# Check our independent measurement code against the pinned tool on every image.
PYTHONPATH=/src/image python3 -B - "/out/$image" <<'PYTHON'
import sys
from verify_release import check_measurements
check_measurements(sys.argv[1], "/out/pcr.json")
PYTHON

(cd $R && find . -mindepth 1 | sort | while read -r file; do
  if [ -L "$file" ]; then sum="-> $(readlink "$file")"
  elif [ -f "$file" ]; then sum=$(sha256sum <"$file" | cut -d' ' -f1)
  else sum=-; fi
  echo "$(stat -c '%a %s' "$file") $file $sum"
done) >/out/manifest.txt
rpm -qa | sort >/out/packages.txt
{
  echo "vmlinuz $(sha256sum <"kernel/lib/modules/$KERNEL/vmlinuz")"
  echo "initrd $(sha256sum <initrd)"
  echo "$image $(sha256sum </out/$image)"
} | tee /out/sha256.txt
du -sh --apparent-size $R initrd /out/$image
cat /out/pcr.json
chown -R "$OWNER" /out
