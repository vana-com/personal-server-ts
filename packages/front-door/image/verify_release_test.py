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
ASSETS = ("front-door.eif", "pcr.json", "manifest.txt")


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
        (self.root / "manifest.txt").write_text("fixture manifest")
        self.bundle = self.root / "provenance.json"
        self.record_digests()
        gh = self.root / "gh"
        gh.write_text("""#!/usr/bin/env python3
import hashlib, json, sys
from pathlib import Path

asset = sys.argv[3]
dev = asset == "front-door-dev.eif"
bundle = "provenance-dev.json" if dev else "provenance.json"
tag = "front-door-dev-v1.2.3" if dev else "front-door-v1.2.3"
repo = "vana-com/personal-server-ts"
assert sys.argv[1:] == [
    "attestation", "verify", asset, "--repo", repo,
    "--bundle", bundle,
    "--signer-workflow", repo + "/.github/workflows/front-door-release.yml",
    "--source-ref", "refs/tags/" + tag, "--source-digest", "a" * 40,
    "--deny-self-hosted-runners", "--format", "json",
]
# Like gh, accept a matching digest under any subject name in the statement.
digest = hashlib.sha256(Path(asset).read_bytes()).hexdigest()
verified = [
    {"verificationResult": {"statement": {"subject": subjects}}}
    for subjects in json.loads(Path(bundle).read_text())
    if any(subject["digest"].get("sha256") == digest for subject in subjects)
]
if not verified:
    sys.exit(1)
print(json.dumps(verified))
with Path("calls").open("a") as log:
    print(asset, file=log)
""")
        gh.chmod(0o755)

    def record_digests(self):
        subjects = []
        for name in ASSETS:
            digest = hashlib.sha256((self.root / name).read_bytes()).hexdigest()
            subjects.append({"name": name, "digest": {"sha256": digest}})
        self.bundle.write_text(json.dumps([subjects]))

    def verify(self, tag=TAG, commit=COMMIT):
        return subprocess.run(["python3", SCRIPT, tag, commit], cwd=self.root,
                              env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
                              text=True, capture_output=True)

    def test_verified(self):
        subjects, = json.loads(self.bundle.read_text())
        self.bundle.write_text(json.dumps([subjects[::-1]]))
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), json.loads(self.pcr.read_text())["PCR0"])
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(calls, ["front-door.eif"])

    def test_dev_requires_dev_assets_and_signed_names(self):
        tag = "front-door-dev-v1.2.3"
        self.assertNotEqual(self.verify(tag).returncode, 0)
        subjects, = json.loads(self.bundle.read_text())
        for item in subjects:
            file = self.root / item["name"]
            item["name"] = file.stem + "-dev" + file.suffix
            file.rename(self.root / item["name"])
        bundle = self.root / "provenance-dev.json"
        self.bundle.rename(bundle)
        self.assertNotEqual(self.verify(tag).returncode, 0)
        bundle.write_text(json.dumps([subjects]))
        result = self.verify(tag)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), extend(b"kcrd\x0a\x40"))
        self.refused()

    def test_requires_release_tag_and_reviewed_commit(self):
        for args in [("front-door-check-1", COMMIT), (TAG, ""), (TAG, "main")]:
            self.assertNotEqual(self.verify(*args).returncode, 0)

    def refused(self):
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_rejected_attestation(self):
        self.bundle.write_text("[]")
        self.refused()
        for i in range(len(ASSETS)):
            self.record_digests()
            subjects, = json.loads(self.bundle.read_text())
            subjects[i]["digest"]["sha256"] = "0" * 64
            self.bundle.write_text(json.dumps([subjects]))
            self.refused()

    def test_substituted_manifest(self):
        (self.root / "manifest.txt").write_bytes(self.pcr.read_bytes())
        self.refused()

    def test_gh_accepts_the_eif_digest_under_another_name(self):
        subjects, = json.loads(self.bundle.read_text())
        subjects[0]["name"] = "other.eif"
        self.bundle.write_text(json.dumps([subjects]))
        self.refused()
        self.assertEqual((self.root / "calls").read_text().strip(), "front-door.eif")

    def test_requires_one_complete_statement(self):
        subjects, = json.loads(self.bundle.read_text())
        image, pcr, manifest = subjects
        for statements in (
            [[image, pcr], [image, manifest]],
            [[image, pcr, pcr]],
            [[*subjects, manifest]],
            [[image, pcr, {**manifest, "name": "different.txt"}]],
        ):
            with self.subTest(statements=statements):
                self.bundle.write_text(json.dumps(statements))
                self.refused()

    def test_wrong_or_missing_measurement(self):
        values = json.loads(self.pcr.read_text())
        for name in values:
            self.pcr.write_text(json.dumps({**values, name: "1" * 96}))
            self.record_digests()
            self.refused()
        self.pcr.write_text("{}")
        self.record_digests()
        self.refused()

    def test_damaged_or_experimental_image(self):
        for index in (6, 29, 548, -1):
            data = fixture()
            data[index] ^= 1
            self.image.write_bytes(data)
            self.record_digests()
            self.refused()
        self.image.write_bytes(fixture()[:-1])
        self.record_digests()
        self.refused()
        self.image.rename(self.root / "experimental-not-deployable.eif")
        self.refused()


if __name__ == "__main__":
    unittest.main()
