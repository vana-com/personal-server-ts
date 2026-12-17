"""Resolve once. Verify RPM metadata and downloaded bytes before installation."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import dnf
import hawkey

release, kernel = sys.argv[1:]
base = dnf.Base()
base.conf.substitutions["releasever"] = release
base.read_all_repos()
base.fill_sack()
for name in ("bash binutils cargo cpio findutils gcc git iproute jq kmod "
             "openssl-devel perl rust tar util-linux-core xz zstd").split():
    base.install(name)
base.resolve()
query = base.sack.query()
available = {}
for pkg in query.available():
    available[str(pkg)] = pkg
kernels = list(query.available().filter(name="kernel6.18", arch="x86_64"))
guest = next(p for p in kernels if f"{p.version}-{p.release}.{p.arch}" == kernel)
transaction = list(base.transaction.install_set)
downloads = transaction + [guest]
# The container digest pins the preinstalled bytes. Record the matching RPMs
# too, including any package replaced during the transaction.
initial = [p for p in query.installed() if p.name != "gpg-pubkey"]
lines = []
for pkg in initial + downloads:
    source = available[str(pkg)]
    algorithm, digest = source.chksum
    if algorithm != hawkey.CHKSUM_SHA256 or len(digest) != 32:
        sys.exit(f"missing SHA-256 for {pkg}")
    lines.append(f"{digest.hex()} {pkg}\n")
actual = Path("resolved.txt")
actual.write_text("".join(sorted(lines)))
subprocess.run(["bash", "/src/image/check-inputs.sh", "/src/image/rpms.lock",
                str(actual), "/src/image/eif_build.Cargo.lock",
                "/src/image/" + os.environ["KEEPER"] + "/Cargo.lock"], check=True)
base.download_packages(downloads)
for pkg in downloads:
    with open(pkg.localPkg(), "rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.digest() != available[str(pkg)].chksum[1]:
        sys.exit(f"wrong SHA-256 for {pkg}")
    subprocess.run(["rpmkeys", "--checksig", pkg.localPkg()], check=True,
                   stdout=subprocess.DEVNULL)
Path("kernel.rpm").write_bytes(Path(guest.localPkg()).read_bytes())
base.do_transaction()
