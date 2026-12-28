"""Bureau webhook intake and callback URL handling.

Fix: HMAC-SHA256 is verified over the exact raw body with a constant
time comparison, timestamps must fall inside a 300 second window,
each nonce is stored once so replays return 409, and callback URLs
must be public https endpoints. Loopback, RFC1918, link local cloud
metadata, reserved ranges, credentialed URLs, non-https schemes,
hostnames resolving to private addresses, and redirect chains that
land on private addresses are all rejected with 400.
"""
import hashlib
import hmac
import ipaddress
import json
import sqlite3
from urllib.parse import urlparse

REPLAY_WINDOW_SECONDS = 300
BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
]


def sign_payload(secret, raw_body):
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def _ip_blocked(text):
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(addr in net for net in BLOCKED_NETWORKS if addr.version == net.version)


def validate_callback_url(url, resolved_ips=None):
    if not url:
        return False, "empty_url"
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return False, "scheme_not_https"
    if parsed.username or parsed.password:
        return False, "credentials_in_url"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing_host"
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        return False, "local_hostname"
    if _ip_blocked(host):
        return False, "private_address"
    for resolved in (resolved_ips or []):
        if _ip_blocked(resolved):
            return False, "resolves_to_private"
    return True, "ok"


def check_callback(url, redirect_chain=None, resolved_ips=None):
    ok, reason = validate_callback_url(url, resolved_ips=resolved_ips)
    if not ok:
        return 400, {"error": reason}
    for hop in (redirect_chain or []):
        ok, reason = validate_callback_url(hop)
        if not ok:
            return 400, {"error": "redirect_" + reason}
    return 200, {"callback": "accepted", "url": url}


def verify_and_accept(store, secret, raw_body, signature, nonce, timestamp, now,
                      callback_url=None, redirect_chain=None, resolved_ips=None):
    expected = sign_payload(secret, raw_body)
    if not signature or not hmac.compare_digest(expected, signature):
        return 401, {"error": "bad_signature"}
    if abs(int(now) - int(timestamp)) > REPLAY_WINDOW_SECONDS:
        return 400, {"error": "stale_timestamp"}
    if not nonce:
        return 400, {"error": "missing_nonce"}
    if callback_url:
        status, body = check_callback(callback_url, redirect_chain, resolved_ips)
        if status != 200:
            return status, body
    try:
        store.conn.execute(
            "INSERT INTO webhook_nonces (nonce, seen_at) VALUES (?, ?)", (nonce, int(now))
        )
        store.conn.commit()
    except sqlite3.IntegrityError:
        store.conn.rollback()
        return 409, {"error": "replay"}
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return 400, {"error": "invalid_json"}
    store.conn.execute(
        "INSERT INTO callback_log (url, status) VALUES (?, ?)",
        (callback_url or "", "accepted"),
    )
    store.conn.commit()
    return 200, {"accepted": True, "event": parsed.get("event")}
