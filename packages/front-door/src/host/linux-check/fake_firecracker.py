#!/usr/bin/env python3
"""A stand-in for Firecracker whose "guest" has a real network, for check.sh.

It joins the tap device that the launcher made to a network namespace of its
own, speaks the boot line there, and runs the stand-in Node program of the
image. Everything in it ends with the process, as with a real sandbox. Needs
Linux, root and Python 3.12.
"""

import ctypes, fcntl, hashlib, json, os, select, signal, socket, struct, subprocess, sys, threading

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../image/stand-ins/app/main.mjs")

config = json.load(open(sys.argv[sys.argv.index("--config-file") + 1]))
interface = config["network-interfaces"][0]
image = open(config["boot-source"]["kernel_image_path"], "rb").read()


def open_tap(name):
    TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454CA, 0x0002, 0x1000
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI))
    return fd


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def die_with_parent():
    PR_SET_PDEATHSIG = 1
    ctypes.CDLL(None).prctl(PR_SET_PDEATHSIG, signal.SIGKILL)


def answer(connection):
    """The first frame of a handoff gets a document with this image's hash."""
    pcr0 = hashlib.sha384(image).digest()
    document = b"\x64pcrs\xb0\x00\x58\x30" + pcr0
    try:
        while head := connection.recv(5, socket.MSG_WAITALL):
            connection.recv(struct.unpack(">I", head[:4])[0] - 1, socket.MSG_WAITALL)
            connection.sendall(struct.pack(">IB", 33 + len(document), 12) + bytes(32) + document)
    except OSError:
        pass


def serve():
    server = socket.create_server(("0.0.0.0", 7000))
    while True:
        connection, _ = server.accept()
        threading.Thread(target=answer, args=(connection,), daemon=True).start()


def boot():
    host = socket.socket(socket.AF_UNIX)
    host.connect(config["vsock"]["uds_path"] + "_5000")
    host.sendall(b"init\n")
    _, address, gateway, role = host.makefile().readline().split()
    ip("link", "set", "lo", "up")
    ip("address", "add", address, "dev", "eth0")
    ip("link", "set", "eth0", "address", interface["guest_mac"], "up")
    ip("route", "add", "default", "via", gateway)
    if role == "user":
        threading.Thread(target=serve, daemon=True).start()
    env = {**os.environ, "HOST_CONTROL_URL": f"http://{gateway}:8080"}
    node = subprocess.Popen(["node", APP, role], env=env, preexec_fn=die_with_parent)
    host.sendall(b"ok\n")
    node.wait()
    os._exit(0)


outside = open_tap(interface["host_dev_name"])
os.unshare(os.CLONE_NEWNET)
inside = open_tap("eth0")
threading.Thread(target=boot, daemon=True).start()
while True:
    for fd in select.select([outside, inside], [], [])[0]:
        try:
            os.write(inside if fd == outside else outside, os.read(fd, 65536))
        except OSError:
            pass  # the other side is not up yet
