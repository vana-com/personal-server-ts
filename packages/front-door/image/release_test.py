"""Offline checks for the release gate, without a container."""
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

os.chdir(Path(__file__).resolve().parent)

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    settings = root / "settings"
    original = json.loads(Path("test/keeper.json").read_text())
    original.update(chainId=1480, appId="1"*40, seedCommitment="2"*64)
    settings.write_text(json.dumps(original))
    tree = root / "guest"
    tree.mkdir()
    manifest = root / "approved"
    manifest.write_text("")

    def gate(keeper="keeper", app="app"):
        return subprocess.run(["python3", "release.py", keeper, app, settings, tree, manifest],
                              capture_output=True, text=True).returncode

    assert gate()  # no staged application settings
    application = json.loads(Path("test/settings.json").read_text())
    application["origin"] = "https://mcp.vana.org"
    application["gateway"]["chainId"] = 1480
    (tree / "app").mkdir()
    app_settings = tree / "app/settings.json"
    approved = "app\napp/settings.json\n"
    manifest.write_text(approved)

    def preflight():
        return subprocess.run(["python3", "release.py", "keeper", "app", settings],
                              capture_output=True, text=True).returncode

    source = root / "settings.json"
    source.write_text(json.dumps(application))
    assert preflight(), "release inputs must specify DynamoDB"
    sealed = "v1." + "A"*196
    dynamo = dict(region="us-east-1", tableName="state", current=sealed)
    app_settings.write_text(source.read_text())
    assert gate(), "staged settings must not fall back to memory"
    application["dynamo"] = dynamo
    source.write_text(json.dumps(application))
    assert preflight() == 0
    app_settings.write_text(source.read_text())
    assert gate() == 0
    for change in (dict(region=""), dict(tableName=None), dict(current=None),
                   dict(current="plaintext"), dict(next="v1.truncated"), dict(next=None),
                   dict(secretAccessKey="plaintext")):
        app_settings.write_text(json.dumps(dict(application, dynamo={**dynamo, **change})))
        assert gate(), change
    app_settings.write_text(json.dumps(dict(application, dynamo={**dynamo, "next": sealed})))
    assert gate() == 0
    assert gate(keeper="stand-ins/keeper")
    assert gate(app="stand-ins/app")
    for field in ["appId", "seedCommitment"]:
        settings.write_text(json.dumps({**original, field: "0"*len(original[field])}))
        assert gate()
        settings.write_text(json.dumps(original))
    settings.write_text(Path("test/keeper.json").read_text())
    assert gate()
    settings.write_text(json.dumps(original))
    # createFakeKeyDeriver({ chainId: 1480 }).seedCommitment
    other = "ee7092b0264b0bf57403dd4a3781825bbfb75b0749ac071c0182550de1ecf175"
    settings.write_text(json.dumps({**original, "seedCommitment": other}))
    assert gate()
    settings.write_text(json.dumps(original))
    (tree / "unexpected").touch()
    assert gate()
    (tree / "unexpected").rename(tree / "bash")
    manifest.write_text(approved + "bash\n")
    assert gate()
    (tree / "bash").unlink()
    manifest.write_text(approved + "init\n")
    (tree / "init").write_bytes(b"program")
    assert gate() == 0
    for content in (
        b"\x7fELF experimental-sample-v1 ",
        Path("stand-ins/app/main.mjs").read_bytes(),
        Path("test/root.pem").read_bytes(),
    ):
        (tree / "init").write_bytes(content)
        assert gate()

    # A review build uses the normal keeper with test settings. It can
    # propose paths for review but must never produce a release artifact.
    docker = root / "docker"
    docker.write_text('#!/bin/sh\necho "$@"\n')
    docker.chmod(0o755)
    for source in ("build.sh", "inputs.env", "release.py"):
        shutil.copy(source, root)

    def build(mode):
        return subprocess.run([root / "build.sh", root / "out", mode], text=True, capture_output=True,
                              env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"})

    review = build("review")
    assert review.returncode == 0 and "MODE=review" in review.stdout

    release = root / "release"
    release.mkdir()
    (release / "keeper.json").write_text(json.dumps(original))
    (release / "settings.json").write_text(json.dumps(application))
    assert build("release").returncode != 0  # no file list
    (root / "release.files").write_text("init\n")
    assert "MODE=release" in build("release").stdout
    (release / "settings.json").write_text(json.dumps(dict(application, testRoot="fixture")))
    assert build("release").returncode != 0

    # Dev must never fall back to the reviewed production inputs.
    (release / "settings.json").write_text(json.dumps(application))
    assert build("release-dev").returncode != 0
    dev = release / "dev"
    dev.mkdir()
    for name in ("keeper.json", "settings.json", "release.files"):
        shutil.copy(Path("release/dev") / name, dev)
    keeper = json.loads((dev / "keeper.json").read_text())
    guest = json.loads((dev / "settings.json").read_text())
    keeper.update(appId="1"*40, seedCommitment="2"*64)
    guest.update(tokenSha256="3"*64, minimumEra=1, approvalUrl="https://approval.example/mcp",
                 dynamo=dict(region="us-east-1", tableName="example", current="v1." + "A"*196))
    (dev / "keeper.json").write_text(json.dumps(keeper))
    (dev / "settings.json").write_text(json.dumps(guest))
    (dev / "release.files").write_text("REPLACE_WITH_REVIEWED_CANDIDATE_PATHS\n")
    assert build("release-dev").returncode != 0
    (dev / "release.files").write_text(approved)
    assert "MODE=release-dev" in build("release-dev").stdout

    def staged_dev():
        return subprocess.run(["python3", "release.py", "keeper", "app", "--dev",
                               dev / "keeper.json", tree, dev / "release.files"],
                              capture_output=True, text=True).returncode

    (tree / "init").unlink()
    app_settings.write_text(json.dumps(guest))
    assert staged_dev() == 0
    for change in (dict(hostedMcpAccess=False), dict(origin="https://other.example"),
                   dict(minimumEra="REPLACE_MINIMUM_ERA"), dict(minimumEra=True),
                   dict(tokenSha256="REPLACE_AGENT_TOKEN_SHA256"),
                   dict(approvalUrl="REPLACE_DEV_APPROVAL_URL"), dict(dynamo=None),
                   *(dict(dynamo={**guest["dynamo"], field: "REPLACE_ME"})
                     for field in ("region", "tableName", "current"))):
        (dev / "settings.json").write_text(json.dumps({**guest, **change}))
        assert build("release-dev").returncode != 0, change
        app_settings.write_text((dev / "settings.json").read_text())
        assert staged_dev(), change

    (dev / "settings.json").write_text(json.dumps(guest))
    for field in ("seedCommitment", "appId"):
        (dev / "keeper.json").write_text(json.dumps({**keeper, field: "REPLACE_ME"}))
        assert build("release-dev").returncode != 0

    # Change one axis at a time, as well as crossing complete profiles.
    def check_profile(mode, profile, accepted, **changes):
        flags = ["--dev"] if mode == "dev" else []
        config = {**profile, **changes}
        chain = config["gateway"]["chainId"]
        settings.write_text(json.dumps(dict(keeper, chainId=chain)))
        (root / "settings.json").write_text(json.dumps(config))
        app_settings.write_text(json.dumps(config))
        for stage in ([], [tree, dev / "release.files"]):
            result = subprocess.run(["python3", "release.py", "keeper", "app", *flags,
                                     settings, *stage], capture_output=True, text=True)
            assert (result.returncode == 0) == accepted, (mode, config["origin"], chain, stage, result.stderr)

    for mode, profile in (("dev", guest), ("prod", application)):
        check_profile(mode, profile, True)
        check_profile("dev" if mode == "prod" else "prod", profile, False)
        check_profile(mode, profile, False, origin="https://other.example")
        check_profile(mode, profile, False, gateway=dict(profile["gateway"], chainId=1))
    check_profile("prod", application, False, hostedMcpAccess=True)
