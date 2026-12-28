"""Bureau webhook intake and callback URL handling.

Baseline flaws: the signature is checked over re-serialized JSON
instead of the raw body, nonces and timestamps are never checked so
captured webhooks replay, and callback URLs are accepted without any
SSRF validation, including cloud metadata addresses and redirects.
"""
import hashlib
import hmac
import json


def sign_payload(secret, raw_body):
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def validate_callback_url(url, resolved_ips=None):
    if not url:
        return False, "empty_url"
    return True, "ok"


def check_callback(url, redirect_chain=None, resolved_ips=None):
    ok, reason = validate_callback_url(url, resolved_ips=resolved_ips)
    if not ok:
        return 400, {"error": reason}
    return 200, {"callback": "accepted", "url": url}


def verify_and_accept(store, secret, raw_body, signature, nonce, timestamp, now,
                      callback_url=None, redirect_chain=None, resolved_ips=None):
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return 400, {"error": "invalid_json"}
    canonical = json.dumps(parsed, sort_keys=True).encode("utf-8")
    expected = sign_payload(secret, canonical)
    if signature != expected:
        return 401, {"error": "bad_signature"}
    if callback_url:
        status, body = check_callback(callback_url, redirect_chain, resolved_ips)
        if status != 200:
            return status, body
    store.conn.execute(
        "INSERT INTO callback_log (url, status) VALUES (?, ?)",
        (callback_url or "", "accepted"),
    )
    store.conn.commit()
    return 200, {"accepted": True, "event": parsed.get("event")}
