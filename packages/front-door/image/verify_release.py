"""From the download directory, verify_release.py TAG REVIEWED_COMMIT prints PCR0."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

REPO = "vana-com/personal-server-ts"
WORKFLOW = f"{REPO}/.github/workflows/front-door-release.yml"


def check_measurements(image, published):
    # Only the v4 layout emitted by our pinned eif_build. See EifBuilder::measure
    # and pcr0_flag_fold_bytes in aws-nitro-enclaves-image-format at EIF_BUILD_REV.
    data = memoryview(Path(image).read_bytes())
    magic, version, flags, count = struct.unpack_from(">4sHH18xH", data)
    # x86_64 with PCIe, virtio and CPU overcommit enabled.
    if (magic, version, flags, count) != (b".eif", 4, 0x0a40, 4):
        sys.exit("unexpected EIF header")
    offsets = struct.unpack_from(">32Q", data, 28)
    sizes = struct.unpack_from(">32Q", data, 284)
    cursor = 548
    bootstrap = hashlib.sha384()
    for i, expected in enumerate((1, 2, 5, 3)):  # kernel, cmdline, metadata, initrd
        kind, reserved, size = struct.unpack_from(">HHQ", data, cursor)
        if (kind, reserved, size, cursor) != (expected, 0, sizes[i], offsets[i]):
            sys.exit("unexpected EIF section")
        cursor += 12
        if kind != 5:
            bootstrap.update(data[cursor:cursor + size])
        cursor += size
    if cursor != len(data):
        sys.exit("wrong EIF length")

    # The only ramdisk goes into PCR1. PCR2 has no additional ramdisks.
    full = bootstrap.copy()
    full.update(flags.to_bytes(2, "big"))
    values = json.loads(Path(published).read_text())
    if not isinstance(values, dict):
        sys.exit("invalid PCR document")
    for name, digest in (("PCR0", full), ("PCR1", bootstrap), ("PCR2", hashlib.sha384()),
                         ("PCR6", hashlib.sha384(data))):
        measured = hashlib.sha384(bytes(48) + digest.digest()).hexdigest()
        if values.get(name) != measured:
            sys.exit(f"{name} does not match the EIF")
    return values["PCR0"]


def verify(tag, commit):
    for asset in ("front-door.eif", "pcr.json", "manifest.txt"):
        subprocess.run([
            "gh", "attestation", "verify", asset, "--repo", REPO,
            "--bundle", "provenance.json", "--signer-workflow", WORKFLOW,
            "--source-ref", f"refs/tags/{tag}", "--source-digest", commit,
            "--deny-self-hosted-runners",
        ], check=True, stdout=sys.stderr)
    return check_measurements("front-door.eif", "pcr.json")


if __name__ == "__main__":
    if (len(sys.argv) != 3 or not re.fullmatch(r"front-door-v[0-9]+\.[0-9]+\.[0-9]+", sys.argv[1])
            or not re.fullmatch("[0-9a-f]{40}", sys.argv[2])):
        sys.exit("usage: verify_release.py front-door-vX.Y.Z REVIEWED_COMMIT_SHA")
    try:
        print(verify(*sys.argv[1:]))
    except (OSError, subprocess.CalledProcessError, ValueError, struct.error) as error:
        sys.exit(str(error))
