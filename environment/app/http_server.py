"""Threading HTTP transport for the gateway route callback.

The server owns sockets and JSON framing only. Route semantics stay in
the injected callback, so alternate route implementations are served
through the same TCP front end without transport changes.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import metrics, serialization

SUPPORTED_METHODS = ("GET", "POST", "DELETE", "PUT", "PATCH")


def describe_server(host, port):
    return {"host": host, "port": int(port), "methods": list(SUPPORTED_METHODS),
            "transport": "ThreadingHTTPServer"}


def make_handler(store, callback):
    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "KybGateway/3.0"

        def _dispatch(self, method):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            length = max(0, min(length, 1048576))
            body = self.rfile.read(length) if length else b""
            headers = {str(key): str(value) for key, value in self.headers.items()}
            try:
                status, payload = callback(store, method, self.path, headers, body)
            except Exception as exc:
                status = 500
                payload = {"error": "internal_error", "message": str(exc)[:160]}
            raw = serialization.encode_json(payload)
            metrics.increment("http_responses")
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(raw)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_DELETE(self):
            self._dispatch("DELETE")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def log_message(self, fmt, *args):
            return None

    return GatewayHandler


def make_server(host, port, store, callback):
    handler = make_handler(store, callback)
    server = ThreadingHTTPServer((host, int(port)), handler)
    server.daemon_threads = True
    return server


def serve_forever(host, port, store, callback):
    server = make_server(host, port, store, callback)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return True


def server_address(server):
    host, port = server.server_address[:2]
    return {"host": host, "port": int(port)}
