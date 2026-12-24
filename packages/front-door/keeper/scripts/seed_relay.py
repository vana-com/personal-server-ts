"""One maker boot. Sign one body, forward one TCP connection, copy the result."""
import base64
import json
from pathlib import Path
import select
import socket
import sys


def validate(config, body):
    try:
        doc = json.loads(body)["Recipient"]["AttestationDocument"]
        if not base64.b64decode(doc, validate=True):
            raise ValueError()
    except (TypeError, KeyError) as error:
        raise ValueError() from error
    expected = dict(KeyId=config["keyId"], NumberOfBytes=32,
                    EncryptionContext=config["encryptionContext"],
                    Recipient=dict(KeyEncryptionAlgorithm="RSAES_OAEP_SHA_256",
                                   AttestationDocument=doc))
    if body != json.dumps(expected, separators=(",", ":"), sort_keys=True).encode():
        raise ValueError()


def sign(config, domain, body):
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.session import get_session

    validate(config, body)
    request = AWSRequest(method="POST", url=f"https://{domain}/", data=body,
                         headers={"Content-Type": "application/x-amz-json-1.1",
                                  "X-Amz-Target": "TrentService.GenerateDataKey"})
    role = get_session().get_credentials().get_frozen_credentials()
    SigV4Auth(role, "kms", config["region"]).add_auth(request)
    fields = ("Authorization", "X-Amz-Date", "X-Amz-Security-Token")
    return json.dumps({name: request.headers[name] for name in fields}).encode() + b"\n"


def forward(guest, kms):
    while True:
        ready, _, _ = select.select([guest, kms], [], [], 30)
        if not ready:
            raise TimeoutError()
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            (kms if source is guest else guest).sendall(data)


def run(settings, vsock, guest, host, port):
    config = json.loads(Path(settings).read_text())
    if set(config) != {"keyId", "region", "encryptionContext"}:
        sys.exit("Supply only keyId, region and encryptionContext. The maker refuses an existing seed.")
    domain = f"kms.{config['region']}.amazonaws.com"
    socket.setdefaulttimeout(30)
    path = Path(vsock + "_5000")
    with socket.create_server((host, int(port)), backlog=1) as tcp, socket.socket(socket.AF_UNIX) as boot:
        boot.bind(str(path))
        try:
            boot.listen(1)
            with boot.accept()[0] as conn, conn.makefile("rb") as lines:
                if lines.readline(16) != b"init\n":
                    raise ValueError()
                conn.sendall(f"net {guest}/30 {host} front\n".encode())
                line = lines.readline(32768)
                if line == b"seed-already-set\n":
                    sys.exit("Maker found an existing seed commitment. Do not replace the seed.")
                if not line.endswith(b"\n"):
                    raise ValueError()
                conn.sendall(sign(config, domain, line[:-1]))
                with tcp.accept()[0] as peer:
                    if peer.getpeername()[0] != guest:
                        raise ValueError()
                    tcp.close()
                    with socket.create_connection((domain, 443)) as kms:
                        forward(peer, kms)
                sys.stdout.buffer.write(lines.readline(65536))
        finally:
            path.unlink()


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except Exception:
        sys.exit("relay failed")
