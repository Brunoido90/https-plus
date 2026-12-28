#!/usr/bin/env python3
"""Local-only test backend; intentionally not suitable for production."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys

class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.respond(b"")

    def do_HEAD(self):
        self.respond(b"", head=True)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 1024 * 1024:
            self.send_error(413)
            return
        self.respond(self.rfile.read(size))

    def respond(self, data, head=False):
        if self.path == "/oversize":
            body = b"x" * 8192
        else:
            body = json.dumps({
                "path": self.path,
                "method": self.command,
                "body": data.decode("utf-8", "replace"),
                "forwarded_proto": self.headers.get("X-Forwarded-Proto"),
                "forwarded_host": self.headers.get("X-Forwarded-Host"),
                "forwarded_for": self.headers.get("X-Forwarded-For"),
                "injected_identity": self.headers.get("X-HTTPS-Plus-Identity"),
                "hop": self.headers.get("X-Private-Hop"),
            }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close, x-upstream-hop")
        self.send_header("X-Upstream-Hop", "must not be forwarded")
        self.end_headers()
        if not head:
            self.wfile.write(body)
        self.close_connection = True

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), Echo).serve_forever()
