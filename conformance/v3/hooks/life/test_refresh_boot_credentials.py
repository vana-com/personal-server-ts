# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest


class RefreshBootCredentialsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "env.json"
        self.original = {
            key: secrets.token_hex(32)
            for key in ("OWNER_TOKEN", "OPERATOR_TOKEN", "ACCOUNT_SESSION")
        }
        self.path.write_text(json.dumps(self.original), encoding="utf-8")
        self.script = Path(__file__).with_name("refresh-boot-credentials.py")

    def run_refresh(self, fresh):
        return subprocess.run(
            [sys.executable, "-I", str(self.script), str(self.path)],
            env=fresh, capture_output=True, check=False,
        )

    def test_rotates_both_credentials_and_preserves_other_names(self):
        for _ in range(2):
            fresh = {key: secrets.token_hex(32) for key in ("OWNER_TOKEN", "OPERATOR_TOKEN")}
            reply = self.run_refresh(fresh)
            self.assertEqual(reply.returncode, 0)
            self.assertEqual(reply.stdout, b"")
            self.assertEqual(reply.stderr, b"")
            self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), self.original | fresh)
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_missing_credential_keeps_the_previous_file_and_does_not_echo(self):
        fresh = {"OWNER_TOKEN": secrets.token_hex(32)}
        before = self.path.read_bytes()
        reply = self.run_refresh(fresh)
        self.assertNotEqual(reply.returncode, 0)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertNotIn(fresh["OWNER_TOKEN"].encode(), reply.stdout + reply.stderr)


if __name__ == "__main__":
    unittest.main()
