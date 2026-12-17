"""Offline checks for the release gate, without a container."""
import json
import subprocess
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    settings = root / "settings"
    settings.write_text(json.dumps(dict(chainId=1, appId="1"*40, seedCommitment="2"*64)))
    tree = root / "guest"
    tree.mkdir()
    manifest = root / "approved"
    manifest.write_text("")

    def gate(keeper="keeper", app="app"):
        return subprocess.run(["python3", "release.py", keeper, app, settings, tree, manifest],
                              capture_output=True, text=True).returncode

    assert gate() == 0
    assert gate(keeper="stand-ins/keeper")
    assert gate(app="stand-ins/app")
    for field in ["appId", "seedCommitment"]:
        original = json.loads(settings.read_text())
        settings.write_text(json.dumps({**original, field: "0"*len(original[field])}))
        assert gate()
        settings.write_text(json.dumps(original))
    settings.write_text(Path("test/keeper.json").read_text())
    assert gate()
    settings.write_text(json.dumps(original))
    # createFakeKeyDeriver({ chainId: 1 }).seedCommitment
    other = "545d05bccbd4f16f4d9c537c08c555cd9c0b89550c6ecc25157caf04cde36879"
    settings.write_text(json.dumps({**original, "seedCommitment": other}))
    assert gate()
    settings.write_text(json.dumps(original))
    (tree / "unexpected").touch()
    assert gate()
    (tree / "unexpected").rename(tree / "bash")
    manifest.write_text("bash\n")
    assert gate()
    (tree / "bash").unlink()
    manifest.write_text("init\n")
    (tree / "init").write_bytes(b"program")
    assert gate() == 0
    for content in (
        b"\x7fELF experimental-sample-v1 ",
        Path("stand-ins/app/main.mjs").read_bytes(),
        Path("test/root.pem").read_bytes(),
    ):
        (tree / "init").write_bytes(content)
        assert gate()
