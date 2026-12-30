"""Sliding window partner rate limiter for the local service.

The default ceiling is high enough for seeded verification traffic.
It exists to bound accidental loops and to make partner call volume
visible in one tested component.
"""
import threading
import time

_LOCK = threading.Lock()
_WINDOWS = {}


def _prune(key, now, window_seconds):
    cutoff = now - window_seconds
    kept = [stamp for stamp in _WINDOWS.get(key, []) if stamp > cutoff]
    _WINDOWS[key] = kept
    return kept


def allow(key, limit=10000, window_seconds=60, now=None):
    moment = time.time() if now is None else float(now)
    bucket = str(key or "anonymous")
    with _LOCK:
        kept = _prune(bucket, moment, window_seconds)
        if len(kept) >= int(limit):
            return False
        kept.append(moment)
        return True


def remaining(key, limit=10000, window_seconds=60, now=None):
    moment = time.time() if now is None else float(now)
    bucket = str(key or "anonymous")
    with _LOCK:
        kept = _prune(bucket, moment, window_seconds)
        return max(0, int(limit) - len(kept))


def current_count(key, window_seconds=60, now=None):
    moment = time.time() if now is None else float(now)
    bucket = str(key or "anonymous")
    with _LOCK:
        return len(_prune(bucket, moment, window_seconds))


def reset_key(key):
    with _LOCK:
        _WINDOWS.pop(str(key or "anonymous"), None)
    return True


def reset_all():
    with _LOCK:
        _WINDOWS.clear()
    return True


def decision(key, limit=10000, window_seconds=60, now=None):
    accepted = allow(key, limit, window_seconds, now)
    return {
        "allowed": accepted,
        "limit": int(limit),
        "window_seconds": int(window_seconds),
        "remaining": remaining(key, limit, window_seconds, now),
        "count": current_count(key, window_seconds, now),
    }


def bucket_names():
    with _LOCK:
        return sorted(_WINDOWS)


def prune_all(window_seconds=60, now=None):
    moment = time.time() if now is None else float(now)
    removed = 0
    with _LOCK:
        for key in list(_WINDOWS):
            before = len(_WINDOWS[key])
            kept = _prune(key, moment, window_seconds)
            removed += before - len(kept)
            if not kept:
                del _WINDOWS[key]
    return removed
