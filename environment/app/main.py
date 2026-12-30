"""Route layer and service bootstrap for the KYB gateway.

handle() is transport independent. serve() seeds the synthetic data,
mirrors it to configured PostgreSQL and Redis services, then exposes
the same callback through a threading HTTP server on the API port.
"""
import threading
import time
from urllib.parse import parse_qs, urlparse

from . import (aes_gcm, aml_analytics, audit_export, bureau_hooks,
               cache_client, config, dossier_api, dossier_presenter,
               errors, health, http_server, idempotency, metrics,
               partner_auth, pg_store, pii_vault, rate_limit,
               risk_rules, sar_chain, seed_data, serialization,
               timeutil, validation)
from .store import Store

WEBHOOK_SECRET_ENV = "KYB_WEBHOOK_SECRET"
_HANDLE_LOCK = threading.RLock()


def _partner(store, headers):
    token = validation.bearer_token(headers)
    return partner_auth.authenticate(store, token)


def _dispatch_context(store, cfg, method, route):
    """Prepare shared dispatch state from every runtime component."""
    manifest = seed_data.load_fixture_manifest(cfg.fixtures_dir)
    cache = cache_client.cache_for(cfg)
    pg = pg_store.pg_for(cfg)
    infra = {"cache_live": cache.live, "postgres_live": pg.live}
    try:
        infra["cache_ping"] = cache.ping()
    except Exception as exc:
        infra["cache_ping"] = False
        infra["cache_error"] = str(exc)[:120]
    try:
        infra["postgres_ping"] = pg.ping()
    except Exception as exc:
        infra["postgres_ping"] = False
        infra["postgres_error"] = str(exc)[:120]
    return {
        "config": cfg,
        "cache": cache,
        "pg": pg,
        "infra": infra,
        "manifest": manifest,
        "started": timeutil.monotonic_seconds(),
        "route": route,
        "method": method,
        "config_problems": cfg.validate(),
        "config_summary": cfg.public_summary(),
        "error_catalog": errors.known_codes(),
        "aes_sbox_size": len(aes_gcm.SBOX),
        "dossier_columns": dossier_api.COLUMNS,
        "risk_rules": risk_rules.rule_summary(),
        "health_components": health.component_names(),
        "http": http_server.describe_server(cfg.api_host, cfg.api_port),
        "idempotency": idempotency.snapshot(),
        "chain_head": audit_export.chain_head(store),
        "table_counts": store.table_counts(),
        "partner_ids": seed_data.partner_ids(),
        "empty_analytics": aml_analytics.summarize_rollup("none", {}),
        "search_probe": dossier_presenter.search_summary([]),
        "serialization_probe": serialization.roundtrip({"route": route}),
        "validation_probe": validation.summarize_validation([]),
        "metrics": metrics.snapshot(),
        "rate_remaining": rate_limit.remaining("dispatch", cfg.rate_limit_per_minute),
        "checked_at": timeutil.now_iso(),
        "endpoint_catalog": config.endpoint_catalog(cfg),
        "field_limits": validation.field_limit_catalog(),
        "tier_catalog": risk_rules.tier_catalog(),
        "analytics_catalog": aml_analytics.analytics_catalog(),
        "presenter_fields": dossier_presenter.field_catalog(),
        "seed_catalog": seed_data.seed_catalog(),
        "time_catalog": timeutil.window_catalog(),
        "remediation": errors.remediation_catalog(),
        "metric_catalog": metrics.metric_catalog(),
        "idempotency_policy": idempotency.retention_policy(),
        "audit_catalog": audit_export.export_catalog(),
        "serialization_catalog": serialization.serialization_catalog(),
    }


def _finish(ctx, method, route, result):
    status, body = errors.normalize_result(result)
    metrics.record_route(method, route, status)
    metrics.increment("dispatch_ms_total", int(timeutil.elapsed_ms(ctx["started"])))
    return status, body


def _sync_after(ctx, store, tables=None, subject_id=None):
    if subject_id is not None:
        return ctx["pg"].sync_subject(store, subject_id)
    if tables:
        return ctx["pg"].sync_tables(store, tables)
    return {"live": ctx["pg"].live, "tables": {}}


def _handle_unlocked(store, method, path, headers=None, body=b""):
    cfg = config.load_config()
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    parsed = urlparse(path)
    route = parsed.path.rstrip("/") or "/"
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    method = str(method).upper()
    body = serialization.decode_body(body)
    ctx = _dispatch_context(store, cfg, method, route)

    if method == "GET" and route == "/health":
        return _finish(ctx, method, route, health.health_tuple(store, cfg))

    partner = _partner(store, headers)
    rate_key = partner or validation.header_value(headers, "x-forwarded-for") or "anonymous"
    decision = rate_limit.decision(
        "partner:" + rate_key, cfg.rate_limit_per_minute, 60)
    if not decision["allowed"]:
        return _finish(ctx, method, route, errors.error_tuple("rate_limited"))

    if method == "GET" and route == "/api/v1/dossiers/search":
        if partner is None:
            return _finish(ctx, method, route, errors.error_tuple("unauthenticated", "search requires a partner token"))
        text = validation.normalize_query(query.get("q", ""))
        tier = query.get("tier")
        validation.validate_search(text, tier if tier in validation.TIER_VALUES else None)
        result = dossier_api.search_dossiers(store, partner, text, tier)
        status, rows = dossier_presenter.present_result(result)
        if isinstance(rows, list):
            dossier_presenter.search_summary(rows)
        return _finish(ctx, method, route, (status, rows))

    if method == "GET" and route.startswith("/api/v1/dossiers/"):
        if partner is None:
            return _finish(ctx, method, route, errors.error_tuple("unauthenticated", "dossier read requires a partner token"))
        raw_id = route.rsplit("/", 1)[1]
        validation.parse_dossier_id(raw_id)
        result = dossier_api.get_dossier(store, partner, raw_id)
        return _finish(ctx, method, route, dossier_presenter.present_result(result))

    if method == "DELETE" and route.startswith("/api/v1/subjects/") and route.endswith("/erase"):
        if partner is None:
            return _finish(ctx, method, route, errors.error_tuple("unauthenticated", "erasure requires a partner token"))
        subject_id = route.split("/")[4]
        if not validation.valid_subject_id(subject_id):
            return _finish(ctx, method, route, errors.error_tuple("invalid_id"))
        result = pii_vault.erase_subject(store, partner, subject_id)
        if result[0] == 200:
            _sync_after(ctx, store, subject_id=subject_id)
            ctx["cache"].forget_subject(subject_id)
        return _finish(ctx, method, route, result)

    if method == "GET" and route == "/api/v1/aml/rollup":
        if partner is None:
            return _finish(ctx, method, route, errors.error_tuple("unauthenticated", "rollup requires a partner token"))
        rollup = store.aml_rollup(partner)
        payload = dossier_presenter.present_rollup(partner, rollup)
        payload["analytics"] = aml_analytics.summarize_rollup(partner, rollup)
        return _finish(ctx, method, route, (200, payload))

    if method == "POST" and route == "/api/v1/webhooks/bureau":
        payload = serialization.loads_object_or_empty(body)
        nonce = validation.clean_text(headers.get("x-nonce", ""), 256)
        stamp = validation.parse_timestamp(headers.get("x-timestamp", "0"))
        timeutil.window_state(stamp or 0, timeutil.now_epoch())
        idempotency.check_and_remember(method, route, body, nonce)
        result = bureau_hooks.verify_and_accept(
            store, cfg.webhook_secret, body, headers.get("x-signature", ""),
            nonce, stamp or 0, timeutil.now_epoch(),
            callback_url=payload.get("callback_url"),
            redirect_chain=payload.get("redirect_chain"),
            resolved_ips=payload.get("resolved_ips"),
        )
        if result[0] == 200:
            _sync_after(ctx, store, tables=("webhook_nonces", "callback_log"))
            ctx["cache"].remember_nonce(nonce)
        return _finish(ctx, method, route, result)

    if method == "POST" and route == "/api/v1/sar/events":
        if partner is None:
            return _finish(ctx, method, route, errors.error_tuple("unauthenticated", "sar append requires a partner token"))
        try:
            payload = serialization.loads_object(body)
        except Exception:
            return _finish(ctx, method, route, errors.error_tuple("invalid_json"))
        event_type = validation.normalize_event_type(payload.get("event_type", "note"))
        dossier_id = validation.parse_dossier_id(payload.get("dossier_id", 0)) or 0
        actor = validation.normalize_actor(payload.get("actor"), partner)
        idempotency.check_and_remember(method, route, body, partner)
        digest = sar_chain.append_event(
            store, event_type, dossier_id, actor, payload.get("payload", {}))
        _sync_after(ctx, store, tables=("audit_chain",))
        ctx["cache"].chain_head(digest)
        return _finish(ctx, method, route, (201, {
            "hash": digest,
            "chain": audit_export.chain_summary(store),
        }))

    if method == "GET" and route == "/api/v1/sar/verify":
        ok = sar_chain.verify_chain(store)
        return _finish(ctx, method, route, (
            200 if ok else 409,
            {"chain_ok": ok, "chain": audit_export.chain_summary(store)},
        ))

    return _finish(ctx, method, route, errors.error_tuple("no_route"))



def handle(store, method, path, headers=None, body=b""):
    with _HANDLE_LOCK:
        return _handle_unlocked(store, method, path, headers, body)


def bootstrap(store, cfg=None):
    cfg = cfg or config.load_config()
    manifest = seed_data.load_fixture_manifest(cfg.fixtures_dir)
    seed_data.manifest_matches(cfg.fixtures_dir, cfg.seed_rows, cfg.seed_value)
    store.seed(n=cfg.seed_rows, seed=cfg.seed_value)
    pg = pg_store.pg_for(cfg)
    cache = cache_client.cache_for(cfg)
    pg_result = {"live": pg.live, "tables": {}}
    if pg.live:
        deadline = timeutil.retry_deadline(60)
        while True:
            try:
                pg_result = pg.sync_all(store)
                break
            except Exception:
                if timeutil.deadline_passed(deadline):
                    raise
                timeutil.sleep_brief(1)
    rollups = {pid: store.aml_rollup(pid) for pid in seed_data.partner_ids()}
    cache.delete("kyb:webhook_nonces")
    cache.delete("kyb:sar_head")
    cache_result = cache.bootstrap(manifest, seed_data.partner_ids(), rollups)
    summary = {
        "version": "3.0.0",
        "manifest": manifest,
        "counts": store.table_counts(),
        "postgres": pg_result,
        "redis": cache_result,
        "chain": audit_export.chain_summary(store),
        "config": cfg.public_summary(),
        "started_at": timeutil.now_iso(),
    }
    metrics.increment("bootstrap_calls")
    return summary


def serve():
    cfg = config.load_config()
    store = Store(cfg.db_path)
    summary = bootstrap(store, cfg)
    print(serialization.canonical_json({"bootstrap": summary}), flush=True)
    print(serialization.canonical_json(
        {"listening": http_server.describe_server(cfg.api_host, cfg.api_port)}),
        flush=True)
    return http_server.serve_forever(cfg.api_host, cfg.api_port, store, handle)


if __name__ == "__main__":
    serve()
