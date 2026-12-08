"""An HTTPS logger. Runs inside the detonation network, never on the host."""

from __future__ import annotations

import base64
import json
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SERVED = Path("/served")
CERT = Path("/ca/cert.pem")
KEY = Path("/ca/key.pem")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        pass

    def _host(self) -> str:
        return self.headers.get("Host", "").split(":", 1)[0]

    def _record(self, body: bytes) -> None:
        print(
            json.dumps(
                {
                    "host": self._host(),
                    "method": self.command,
                    "path": self.path.split("?", 1)[0],
                    "body_b64": base64.b64encode(body).decode(),
                }
            ),
            flush=True,
        )

    def _reply(self, body: bytes = b"ok") -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._record(b"")
        path = urllib.parse.unquote(self.path.split("?", 1)[0]).lstrip("/")
        target = SERVED / self._host() / path
        if path and ".." not in Path(path).parts and target.is_file():
            self._reply(target.read_bytes())
        else:
            self._reply()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        self._record(body)
        self._reply()

    def _other(self) -> None:
        self._record(b"")
        self._reply()

    do_HEAD = do_PUT = do_PATCH = do_DELETE = _other


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, KEY)
    server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("ready", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
