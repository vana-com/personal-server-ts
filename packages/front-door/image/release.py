"""Release inputs and the complete staged tree must be approved separately."""
import json
from pathlib import Path
import re
import sys

keeper, app, config, *tree = sys.argv[1:]
for source in (keeper, app, config):
    if {"stand-ins", "test"}.intersection(Path(source).resolve().parts):
        sys.exit("release refuses test inputs")
settings = json.loads(Path(config).read_text())
for field, size in (("appId", 40), ("seedCommitment", 64)):
    value = settings.get(field, "")
    if not re.fullmatch("[a-fA-F0-9]{%d}" % size, value) or not int(value, 16):
        sys.exit(f"release requires a nonzero {field}")
test = json.loads((Path(__file__).parent / "test/keeper.json").read_text())
if settings["seedCommitment"].lower() == test["seedCommitment"]:
    sys.exit("release refuses the public test seed")
if tree:
    root, approved = map(Path, tree)
    app_settings = root / "app/settings.json"
    if app_settings.exists() and "testRoot" in json.loads(app_settings.read_text()):
        sys.exit("release refuses a test authority")
    files = set()
    for path in root.rglob("*"):
        if path.name == "experimental-only":
            sys.exit("release refuses test settings")
        if path.name == "bash" or (path.is_symlink() and path.readlink().name == "bash"):
            sys.exit("release refuses Bash")
        files.add(str(path.relative_to(root)))
    if files != set(approved.read_text().splitlines()):
        sys.exit("release tree differs from approved files")
