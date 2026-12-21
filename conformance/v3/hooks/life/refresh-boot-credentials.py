# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
"""Publish the new disposable boot credentials before its launcher verb returns."""

import json
import os
from pathlib import Path
import sys
import tempfile


def refresh(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("the suite environment must be a regular file")
    names = ("OWNER_TOKEN", "OPERATOR_TOKEN")
    fresh = {name: os.environ.get(name, "") for name in names}
    if any(not value for value in fresh.values()):
        raise ValueError("the restarted server did not publish both boot credentials")
    stored = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(stored, dict):
        raise ValueError("the suite environment must contain an object")
    stored.update(fresh)
    fd, name = tempfile.mkstemp(prefix=".boot-env-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(stored, out)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        refresh(Path(sys.argv[1]))
    except (OSError, ValueError):
        # The environment is private; a decoder or path error must not echo its values.
        sys.exit("could not refresh the suite environment for the restarted server")
