"""Exercise the operator command offline. Only the GitHub CLI is a test double."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("verify_release.py").resolve()
TAG = "front-door-v1.2.3"
COMMIT = "a" * 40


def fixture():
    # EIF v4, kernel, command line, metadata, one ramdisk.
    header = bytearray(548)
    struct.pack_into(">4sHH18xH", header, 0, b".eif", 4, 0x0a40, 4)
    sections = bytearray()
    for i, (kind, data) in enumerate([(1, b"k"), (2, b"c"), (5, b"{}"), (3, b"rd")]):
        struct.pack_into(">Q", header, 28 + i * 8, len(header) + len(sections))
        struct.pack_into(">Q", header, 284 + i * 8, len(data))
        sections.extend(struct.pack(">HHQ", kind, 0, len(data)) + data)
    return header + sections


def extend(data):
    return hashlib.sha384(bytes(48) + hashlib.sha384(data).digest()).hexdigest()


class Verify(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.image = self.root / "front-door.eif"
        self.image.write_bytes(fixture())
        self.pcr = self.root / "pcr.json"
        self.pcr.write_text(json.dumps(dict(PCR0=extend(b"kcrd\x0a\x40"), PCR1=extend(b"kcrd"),
                                            PCR2=extend(b""), PCR6=extend(fixture()))))
        (self.root / "provenance.json").write_text("{}")
        gh = self.root / "gh"
        gh.write_text('#!/bin/sh\necho "$@" >> calls\n')
        gh.chmod(0o755)

    def verify(self, tag=TAG, commit=COMMIT):
        return subprocess.run(["python3", SCRIPT, tag, commit], cwd=self.root,
                              env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
                              text=True, capture_output=True)

    def test_verified(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), json.loads(self.pcr.read_text())["PCR0"])
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(len(calls), 2)
        for asset in ("front-door.eif", "pcr.json"):
            call = next(line for line in calls if f"attestation verify {asset} " in line)
            self.assertIn("--repo vana-com/personal-server-ts ", call)
            self.assertIn("--bundle provenance.json ", call)
            workflow = "vana-com/personal-server-ts/.github/workflows/front-door-release.yml"
            self.assertIn(f"--signer-workflow {workflow}", call)
            self.assertIn(f"--source-ref refs/tags/{TAG}", call)
            self.assertIn(f"--source-digest {COMMIT}", call)
            self.assertIn("--deny-self-hosted-runners", call)

    def test_requires_release_tag_and_reviewed_commit(self):
        for args in [("front-door-check-1", COMMIT), (TAG, ""), (TAG, "main")]:
            self.assertNotEqual(self.verify(*args).returncode, 0)

    def refused(self):
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_rejected_attestation(self):
        for asset in ("front-door.eif", "pcr.json"):
            (self.root / "gh").write_text(f'#!/bin/sh\n[ "$3" != "{asset}" ]\n')
            self.refused()

    def test_wrong_or_missing_measurement(self):
        values = json.loads(self.pcr.read_text())
        for name in values:
            self.pcr.write_text(json.dumps({**values, name: "1" * 96}))
            self.refused()
        self.pcr.write_text("{}")
        self.refused()

    def test_damaged_or_experimental_image(self):
        for index in (6, 29, 548, -1):
            data = fixture()
            data[index] ^= 1
            self.image.write_bytes(data)
            self.refused()
        self.image.write_bytes(fixture()[:-1])
        self.refused()
        self.image.rename(self.root / "experimental-not-deployable.eif")
        self.refused()


if __name__ == "__main__":
    unittest.main()
