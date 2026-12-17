"""listen.py PORT...: accepts on every address, IPv4 and IPv6, and says one line."""

import socket, socketserver, sys, threading


class Hello(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"hello\n")


class Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True


servers = [Server(("::", int(port)), Hello) for port in sys.argv[1:]]
for server in servers:
    threading.Thread(target=server.serve_forever).start()
