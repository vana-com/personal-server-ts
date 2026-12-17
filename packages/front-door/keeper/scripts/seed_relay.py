"""One Firecracker boot, one KMS request, one result on the boot socket."""
import json
import socket
import sys
from base64 import b64decode, b64encode
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def relay(kms, seed, mode, path, request):
    if request["blob"] != "seed":
        raise ValueError()
    args = dict(KeyId=seed["keyId"], EncryptionContext=seed["encryptionContext"],
                Recipient=dict(KeyEncryptionAlgorithm="RSAES_OAEP_SHA_256",
                               AttestationDocument=b64decode(request["attestationDocument"], validate=True)))
    if mode == "make" and path == "/v1/kms/generate-data-key":
        result = kms.generate_data_key(NumberOfBytes=32, **args)
    elif mode == "check" and path == "/v1/kms/decrypt":
        result = kms.decrypt(CiphertextBlob=b64decode(seed["ciphertext"], validate=True), **args)
    else:
        raise ValueError()
    if result.get("Plaintext") or not result["CiphertextForRecipient"]:
        raise ValueError()
    answer = {"ciphertextForRecipient": b64encode(result["CiphertextForRecipient"]).decode()}
    if mode == "make":
        answer["ciphertext"] = b64encode(result["CiphertextBlob"]).decode()
    return answer


def run(mode, config, vsock, guest, host, port):
    import boto3
    from botocore.config import Config

    seed = json.loads(Path(config).read_text())
    if mode not in ("make", "check") or (mode == "check") != ("ciphertext" in seed):
        raise ValueError()
    kms = boto3.client("kms", region_name=seed["region"],
                       config=Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=6))

    class Server(HTTPServer):
        def handle_error(self, request, client_address):
            # A disconnected guest must not trigger a traceback.
            pass

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            self.close_connection = True
            try:
                size = int(self.headers["Content-Length"])
                if self.client_address[0] != guest or not 0 < size <= 65536:
                    raise ValueError()
                request = json.loads(self.rfile.read(size))
                body = json.dumps(relay(kms, seed, mode, self.path, request)).encode()
                self.send_response(200)
            except Exception:
                body = b""
                self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    socket.setdefaulttimeout(30)
    path = Path(vsock + "_5000")
    with Server((host, int(port)), Handler) as http, socket.socket(socket.AF_UNIX) as boot:
        http.timeout = 30
        boot.bind(str(path))
        try:
            boot.listen(1)
            with boot.accept()[0] as conn, conn.makefile("rb") as lines:
                if lines.readline(16) != b"init\n":
                    raise ValueError()
                conn.sendall(f"net {guest}/30 {host} front\n".encode())
                http.handle_request()
                result = lines.readline(16384)
        finally:
            path.unlink()
    if mode == "check" and result == b"ok\n":
        return "ok"
    if mode == "make":
        data = json.loads(result)
        if set(data) == {"chainId", "seedCommitment", "kmsRootPubkey", "ciphertext"}:
            return json.dumps(data)
    raise ValueError()


if __name__ == "__main__":
    try:
        print(run(*sys.argv[1:]))
    except Exception:
        print("refused")
        sys.exit(1)
