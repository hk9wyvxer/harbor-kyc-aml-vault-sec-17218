"""Health aggregation over sqlite, PostgreSQL and Redis.

Configured live services must answer real probes. Unconfigured local
services report their offline mode explicitly instead of pretending a
remote check happened.
"""
from . import cache_client, metrics, pg_store, timeutil


def sqlite_status(store):
    try:
        row = store.conn.execute("SELECT COUNT(*) AS c FROM dossiers").fetchone()
        count = int(row["c"]) if row is not None else 0
        return {"status": "ok", "dossiers": count}
    except Exception as exc:
        return {"status": "failed", "message": str(exc)[:160]}


def postgres_status(config):
    client = pg_store.pg_for(config)
    if not client.live:
        return {"status": "not_configured", "probe": "SELECT 1"}
    try:
        ok = client.ping()
        return {"status": "ok" if ok else "failed", "probe": "SELECT 1", "host": config.pg_host}
    except Exception as exc:
        metrics.record_infra("postgres", False)
        return {"status": "failed", "probe": "SELECT 1", "message": str(exc)[:160]}


def redis_status(config):
    client = cache_client.cache_for(config)
    if not client.live:
        return {"status": "memory_fallback", "probe": "PING"}
    try:
        ok = client.ping()
        return {"status": "ok" if ok else "failed", "probe": "PING", "host": config.redis_host}
    except Exception as exc:
        metrics.record_infra("redis", False)
        return {"status": "failed", "probe": "PING", "message": str(exc)[:160]}


def health_payload(store, config):
    components = {
        "sqlite": sqlite_status(store),
        "postgres": postgres_status(config),
        "redis": redis_status(config),
    }
    failed = [name for name, item in components.items() if item["status"] == "failed"]
    required_failed = []
    if config.require_live_infra:
        for name in ("postgres", "redis"):
            if components[name]["status"] != "ok":
                required_failed.append(name)
    ok = not failed and not required_failed and components["sqlite"]["status"] == "ok"
    return {
        "status": "ok" if ok else "unavailable",
        "version": "3.0.0",
        "checked_at": timeutil.now_iso(),
        "components": components,
        "config": config.public_summary(),
        "metrics": metrics.snapshot(),
    }


def health_tuple(store, config):
    payload = health_payload(store, config)
    return (200 if payload["status"] == "ok" else 503), payload


def component_names():
    return ["sqlite", "postgres", "redis"]
