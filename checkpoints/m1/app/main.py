"""HTTP routing layer over the gateway modules, standard library only.

handle() is transport independent so tests exercise the exact route
semantics without sockets. Running the module starts a small
http.server front end on port 8000 for container use.
"""
import json
import os
import time
from urllib.parse import parse_qs, urlparse

from . import bureau_hooks, dossier_api, partner_auth, pii_vault, sar_chain
from .store import Store

WEBHOOK_SECRET_ENV = "KYB_WEBHOOK_SECRET"


def _partner(store, headers):
    auth = headers.get("authorization") or headers.get("Authorization") or ""
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    return partner_auth.authenticate(store, token)


def handle(store, method, path, headers=None, body=b""):
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    parsed = urlparse(path)
    route = parsed.path.rstrip("/") or "/"
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}

    if method == "GET" and route == "/api/v1/dossiers/search":
        partner = _partner(store, headers)
        if partner is None:
            return 401, {"error": "unauthenticated"}
        return dossier_api.search_dossiers(
            store, partner, query.get("q", ""), query.get("tier"))

    if method == "GET" and route.startswith("/api/v1/dossiers/"):
        partner = _partner(store, headers)
        if partner is None:
            return 401, {"error": "unauthenticated"}
        return dossier_api.get_dossier(store, partner, route.rsplit("/", 1)[1])

    if method == "DELETE" and route.startswith("/api/v1/subjects/") and route.endswith("/erase"):
        partner = _partner(store, headers)
        if partner is None:
            return 401, {"error": "unauthenticated"}
        subject_id = route.split("/")[4]
        return pii_vault.erase_subject(store, partner, subject_id)

    if method == "GET" and route == "/api/v1/aml/rollup":
        partner = _partner(store, headers)
        if partner is None:
            return 401, {"error": "unauthenticated"}
        return 200, {"partner_id": partner, "rollup": store.aml_rollup(partner)}

    if method == "POST" and route == "/api/v1/webhooks/bureau":
        secret = os.environ.get(WEBHOOK_SECRET_ENV, "synthetic-webhook-secret")
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            payload = {}
        return bureau_hooks.verify_and_accept(
            store, secret, body, headers.get("x-signature", ""),
            headers.get("x-nonce", ""), int(headers.get("x-timestamp", "0")),
            int(time.time()), callback_url=payload.get("callback_url"),
            redirect_chain=payload.get("redirect_chain"),
        )

    if method == "POST" and route == "/api/v1/sar/events":
        partner = _partner(store, headers)
        if partner is None:
            return 401, {"error": "unauthenticated"}
        payload = json.loads(body.decode("utf-8")) if body else {}
        digest = sar_chain.append_event(
            store, payload.get("event_type", "note"), int(payload.get("dossier_id", 0)),
            partner, payload.get("payload", {}))
        return 201, {"hash": digest}

    if method == "GET" and route == "/api/v1/sar/verify":
        ok = sar_chain.verify_chain(store)
        return (200 if ok else 409), {"chain_ok": ok}

    return 404, {"error": "no_route"}


def serve():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    store = Store(os.environ.get("KYB_DB", "kyb.db")).seed()

    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            status, payload = handle(store, method, self.path, dict(self.headers), body)
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_DELETE(self):
            self._dispatch("DELETE")

        def log_message(self, *args):
            pass

    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()


if __name__ == "__main__":
    serve()
