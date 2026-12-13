"""Loopback-only prototype relay. Accepts binary MLS packets without decoding."""

from collections import deque
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
import argparse
import os

DEVICES = {"alice", "bob"}
KINDS = {"key-package", "welcome", "message", "commit"}
MAX_PACKET = 64 * 1024
INBOXES = {device: deque() for device in DEVICES}
LOCK = Lock()


class Relay(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith("/relay/"):
            return super().do_GET()
        parts = path.split("/")
        if len(parts) != 4 or parts[2] not in DEVICES or parts[3] not in KINDS:
            return self.send_error(404)
        _, _, device, kind = parts
        with LOCK:
            inbox = INBOXES[device]
            packet = None
            if inbox and inbox[0][0] == kind:
                packet = inbox.popleft()[1]
        if packet is None:
            self.send_response(204)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(packet)))
        self.end_headers()
        self.wfile.write(packet)

    def do_POST(self):
        parts = urlsplit(self.path).path.split("/")
        if (
            len(parts) != 4
            or parts[1] != "relay"
            or parts[2] not in DEVICES
            or parts[3] not in KINDS
        ):
            return self.send_error(404)
        if self.headers.get("Content-Type") != "application/octet-stream":
            return self.send_error(415)
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.send_error(400)
        if not 0 < length <= MAX_PACKET:
            return self.send_error(413)
        packet = self.rfile.read(length)
        if len(packet) != length:
            return self.send_error(400)
        _, _, device, kind = parts
        with LOCK:
            inbox = INBOXES[device]
            if len(inbox) >= 64:
                return self.send_error(429)
            inbox.append((kind, packet))
        self.send_response(204)
        self.end_headers()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    os.chdir(Path(__file__).resolve().parent / "web")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Relay)
    print(server.server_port, flush=True)
    server.serve_forever()
