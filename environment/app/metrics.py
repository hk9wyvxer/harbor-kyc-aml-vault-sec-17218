"""In-process counters for route and infrastructure activity.

Counters are intentionally small and lock protected. They support the
health payload and local diagnostics without adding a metrics service.
"""
import threading
import time

_LOCK = threading.Lock()
_COUNTERS = {}
_STARTED_AT = time.time()
_LAST_ROUTE = ""
_LAST_STATUS = 0


def increment(name, amount=1):
    key = str(name)
    with _LOCK:
        _COUNTERS[key] = _COUNTERS.get(key, 0) + int(amount)
        return _COUNTERS[key]


def record_route(method, route, status):
    global _LAST_ROUTE, _LAST_STATUS
    increment("route_calls")
    increment("method_" + str(method).lower())
    increment("status_" + str(int(status)))
    if int(status) >= 400:
        increment("route_errors")
    else:
        increment("route_success")
    with _LOCK:
        _LAST_ROUTE = str(route)
        _LAST_STATUS = int(status)
    return snapshot()


def record_infra(component, ok):
    increment(component + "_checks")
    increment(component + ("_ok" if ok else "_failed"))
    return ok


def record_cache(operation, hit=None):
    increment("cache_" + str(operation))
    if hit is True:
        increment("cache_hits")
    elif hit is False:
        increment("cache_misses")


def record_sync(table, rows):
    increment("sync_calls")
    increment("sync_rows", int(rows))
    increment("sync_table_" + str(table))
    return int(rows)


def counter_value(name):
    with _LOCK:
        return _COUNTERS.get(str(name), 0)


def snapshot():
    with _LOCK:
        counters = dict(sorted(_COUNTERS.items()))
        last_route = _LAST_ROUTE
        last_status = _LAST_STATUS
    return {
        "uptime_seconds": round(max(0.0, time.time() - _STARTED_AT), 3),
        "counters": counters,
        "last_route": last_route,
        "last_status": last_status,
    }


def reset_for_tests():
    global _LAST_ROUTE, _LAST_STATUS
    with _LOCK:
        _COUNTERS.clear()
        _LAST_ROUTE = ""
        _LAST_STATUS = 0
    return snapshot()


def error_rate():
    total = counter_value("route_calls")
    if total == 0:
        return 0.0
    return round(counter_value("route_errors") / total, 6)


def summary_line():
    snap = snapshot()
    return "routes=%d errors=%d uptime=%.3f" % (
        snap["counters"].get("route_calls", 0),
        snap["counters"].get("route_errors", 0),
        snap["uptime_seconds"],
    )

METRIC_DESCRIPTIONS = {
    "route_calls": "completed route dispatches",
    "route_errors": "route dispatches with error status",
    "cache_hits": "cache reads that found a value",
    "cache_misses": "cache reads without a value",
    "sync_rows": "rows mirrored to PostgreSQL",
    "bootstrap_calls": "service bootstrap completions",
    "http_responses": "HTTP responses written by the transport",
}


def metric_catalog():
    return dict(sorted(METRIC_DESCRIPTIONS.items()))


def counter_table():
    snap = snapshot()
    return [
        {"name": name, "value": value,
         "description": METRIC_DESCRIPTIONS.get(name, "runtime counter")}
        for name, value in sorted(snap["counters"].items())
    ]
