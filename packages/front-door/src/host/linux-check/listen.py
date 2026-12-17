"""listen.py PORT...: accepts on every address and says one line."""

import socketserver, sys, threading


class Hello(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"hello\n")


socketserver.ThreadingTCPServer.allow_reuse_address = True
servers = [
    socketserver.ThreadingTCPServer(("0.0.0.0", int(port)), Hello) for port in sys.argv[1:]
]
for server in servers:
    threading.Thread(target=server.serve_forever).start()
