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
    return measure(Path(image).read_bytes(), Path(published).read_bytes())


def measure(image, published):
    # Only the v4 layout emitted by our pinned eif_build. See EifBuilder::measure
    # and pcr0_flag_fold_bytes in aws-nitro-enclaves-image-format at EIF_BUILD_REV.
    data = memoryview(image)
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
    values = json.loads(published)
    if not isinstance(values, dict):
        sys.exit("invalid PCR document")
    for name, digest in (("PCR0", full), ("PCR1", bootstrap), ("PCR2", hashlib.sha384()),
                         ("PCR6", hashlib.sha384(data))):
        measured = hashlib.sha384(bytes(48) + digest.digest()).hexdigest()
        if values.get(name) != measured:
            sys.exit(f"{name} does not match the EIF")
    return values["PCR0"]


def verify(tag, commit):
    # gh matches the requested file's digest against ANY subject. Bind all three
    # names to the bytes we use below, in the same verified statement.
    suffix = "-dev" if tag.startswith("front-door-dev-v") else ""
    image, pcr, manifest = f"front-door{suffix}.eif", f"pcr{suffix}.json", f"manifest{suffix}.txt"
    output = subprocess.check_output([
        "gh", "attestation", "verify", image, "--repo", REPO,
        "--bundle", f"provenance{suffix}.json", "--signer-workflow", WORKFLOW,
        "--source-ref", f"refs/tags/{tag}", "--source-digest", commit,
        "--deny-self-hosted-runners", "--format", "json",
    ])
    results = json.loads(output)
    if not isinstance(results, list) or len(results) != 1:
        sys.exit("expected one verified release statement")
    try:
        subjects = results[0]["verificationResult"]["statement"]["subject"]
    except (KeyError, TypeError):
        sys.exit("missing verified release subjects")
    names = (image, pcr, manifest)
    assets = {name: Path(name).read_bytes() for name in names}
    if not isinstance(subjects, list) or len(subjects) != len(assets):
        sys.exit("expected exactly three release subjects")
    for name, data in assets.items():
        expected = {"name": name, "digest": {"sha256": hashlib.sha256(data).hexdigest()}}
        if expected not in subjects:
            sys.exit(f"no matching signed name and SHA-256 for {name}")
    return measure(assets[image], assets[pcr])


if __name__ == "__main__":
    if (len(sys.argv) != 3 or not re.fullmatch(r"front-door(?:-dev)?-v[0-9]+\.[0-9]+\.[0-9]+", sys.argv[1])
            or not re.fullmatch("[0-9a-f]{40}", sys.argv[2])):
        sys.exit("usage: verify_release.py front-door[-dev]-vX.Y.Z REVIEWED_COMMIT_SHA")
    try:
        print(verify(*sys.argv[1:]))
    except (OSError, subprocess.CalledProcessError, ValueError, struct.error) as error:
        sys.exit(str(error))
