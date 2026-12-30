"""Request fingerprint registry for webhook and SAR submissions."""
import hashlib
import threading
import time

from . import serialization

_LOCK = threading.Lock()
_SEEN = {}


def fingerprint(method, path, body, extra=""):
    material = serialization.stable_fingerprint_material(
        [str(method).upper(), str(path), serialization.decode_body(body).hex(), str(extra)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def remember(key, value=None, now=None):
    stamp = time.time() if now is None else float(now)
    with _LOCK:
        existed = key in _SEEN
        _SEEN[key] = {"value": value, "seen_at": stamp, "count": _SEEN.get(key, {}).get("count", 0) + 1}
    return not existed


def seen(key):
    with _LOCK:
        return key in _SEEN


def lookup(key):
    with _LOCK:
        item = _SEEN.get(key)
        return dict(item) if item else None


def check_and_remember(method, path, body, extra=""):
    key = fingerprint(method, path, body, extra)
    first = remember(key, {"method": method, "path": path})
    return {"fingerprint": key, "first_seen": first, "record": lookup(key)}


def forget(key):
    with _LOCK:
        return _SEEN.pop(key, None) is not None


def prune(max_age_seconds=86400, now=None):
    moment = time.time() if now is None else float(now)
    cutoff = moment - int(max_age_seconds)
    with _LOCK:
        stale = [key for key, item in _SEEN.items() if item["seen_at"] <= cutoff]
        for key in stale:
            del _SEEN[key]
    return len(stale)


def snapshot():
    with _LOCK:
        return {"entries": len(_SEEN), "keys": sorted(_SEEN)[:20]}


def reset():
    with _LOCK:
        _SEEN.clear()
    return True

RETENTION_POLICY = {
    "webhook_nonce_days": 30,
    "sar_fingerprint_hours": 24,
    "registry_prune_hours": 24,
    "fingerprint_algorithm": "sha256",
    "fingerprint_fields": ["method", "path", "body", "extra"],
}


def retention_policy():
    return dict(RETENTION_POLICY)


def fingerprint_preview(method, path, body, extra=""):
    value = fingerprint(method, path, body, extra)
    return {"prefix": value[:16], "length": len(value), "algorithm": "sha256"}
