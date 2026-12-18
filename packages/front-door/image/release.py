"""Release inputs and the complete staged tree must be approved separately."""
import hmac
import json
from pathlib import Path
import re
import sys

keeper, app, *args = sys.argv[1:]
dev = args[0] == "--dev"
config, *tree = args[1:] if dev else args
for source in (keeper, app, config):
    if {"stand-ins", "test"}.intersection(Path(source).resolve().parts):
        sys.exit("release refuses test inputs")
settings = json.loads(Path(config).read_text())
for field, size in (("appId", 40), ("seedCommitment", 64)):
    value = settings.get(field, "")
    if not re.fullmatch("[a-fA-F0-9]{%d}" % size, value) or not int(value, 16):
        sys.exit(f"release requires a nonzero {field}")
chain = settings.get("chainId")
if type(chain) is not int or not 1 <= chain < 2**64:
    sys.exit("release requires a chain ID")
# The keeper commits to a seed with HKDF-SHA256 on this network.
parts = (b"vana-fd/v1", str(chain).encode(), b"commit")
info = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
prk = hmac.digest(b"", bytes([0x42]) * 32, "sha256")
if settings["seedCommitment"].lower() == hmac.digest(prk, info + b"\x01", "sha256").hex():
    sys.exit("release refuses the public test seed")
# The container also runs the guest and keeper parsers on the staged files.
# These release-only checks apply both before building and after staging.
document = Path(tree[0]) / "app/settings.json" if tree else Path(config).with_name("settings.json")
if not document.is_file():
    sys.exit("release requires app/settings.json")
application = json.loads(document.read_text())
if not isinstance(application, dict) or not isinstance(application.get("dynamo"), dict):
    sys.exit("release requires DynamoDB settings")
dynamo = application["dynamo"]
if dynamo.keys() - {"region", "tableName", "current", "next"}:
    sys.exit("unexpected DynamoDB setting")
# V1 encodes 32 bytes of encapsulation, 99 of compact IAM JSON and a 16-byte tag.
# Only the keeper can authenticate the blob at startup.
sealed = r"v1\.[A-Za-z0-9+/]{196}"
fields = {"region": r"[a-z]{2}(-[a-z]+)+-[0-9]+", "tableName": r"[a-zA-Z0-9_.-]{3,255}",
          "current": sealed}
if "next" in dynamo:
    fields["next"] = sealed
for name, pattern in fields.items():
    value = dynamo.get(name)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        sys.exit(f"release requires valid dynamo.{name}")
if "testRoot" in application or application.get("gateway", {}).get("chainId") != chain:
    sys.exit("release refuses a test authority or mismatched network")
expected = (14800, "https://mcp-dev.vana.org") if dev else (1480, "https://mcp.vana.org")
if type(application["gateway"]["chainId"]) is not int or (chain, application.get("origin")) != expected:
    sys.exit(f"release requires chain {expected[0]} and origin {expected[1]}")
if not dev and "hostedMcpAccess" in application:
    sys.exit("hosted MCP access is dev only")
if dev:
    if application.get("hostedMcpAccess") is not True:
        sys.exit("dev requires hosted MCP access")
    era = application.get("minimumEra")
    if type(era) is not int or not 1 <= era < 2**53:
        sys.exit("dev requires a positive minimumEra")
    token, approval = application.get("tokenSha256"), application.get("approvalUrl")
    if (not isinstance(token, str) or not re.fullmatch("[0-9a-f]{64}", token)
            or not isinstance(approval, str) or not approval.startswith("https://")):
        sys.exit("dev requires the agent token digest and HTTPS approval URL")
    dynamo = application.get("dynamo")
    if not isinstance(dynamo, dict) or dynamo.keys() - {"region", "tableName", "current", "next"}:
        sys.exit("dev requires sealed DynamoDB settings")
    sealed = r"v1\.[A-Za-z0-9+/]{196}"
    fields = {"region": r"[a-z]{2}(-[a-z]+)+-[0-9]+",
              "tableName": r"[a-zA-Z0-9_.-]{3,255}", "current": sealed}
    if "next" in dynamo:
        fields["next"] = sealed
    for name, pattern in fields.items():
        value = dynamo.get(name)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            sys.exit(f"dev requires valid dynamo.{name}")
    if "REPLACE_" in json.dumps(application):
        sys.exit("dev refuses placeholder settings")
if tree:
    root, approved = map(Path, tree)
    here = Path(__file__).resolve().parent
    known = {
        source.read_bytes()
        for inputs in ("stand-ins", "test")
        for source in (here / inputs).rglob("*")
        if source.is_file()
    }
    files = set()
    for path in root.rglob("*"):
        if path.name == "experimental-only":
            sys.exit("release refuses test settings")
        if path.name == "bash" or (path.is_symlink() and path.readlink().name == "bash"):
            sys.exit("release refuses Bash")
        if path.is_file() and not path.is_symlink():
            content = path.read_bytes()
            if content in known or b"experimental-sample-v1" in content:
                sys.exit("release refuses test content")
        files.add(str(path.relative_to(root)))
    if files != set(approved.read_text().splitlines()):
        sys.exit("release tree differs from approved files")
