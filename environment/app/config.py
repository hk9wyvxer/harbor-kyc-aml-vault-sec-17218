"""Runtime configuration for the KYB gateway service.

Configuration is read from environment variables at process start and
at each route dispatch for test isolation. Secret values are never
included in summaries. Synthetic defaults keep the offline path usable
while Compose supplies explicit service names and credentials.
"""
import os

DEFAULT_WEBHOOK_SECRET = "synthetic-webhook-secret-417218"
DEFAULT_DATABASE_NAME = "kyb"
DEFAULT_DATABASE_USER = "kyb"
DEFAULT_DATABASE_PASSWORD = "kyb-synthetic-password"
DEFAULT_API_PORT = 8080
DEFAULT_SEED_ROWS = 2400
DEFAULT_SEED_VALUE = 417218


def _int_value(raw, fallback, minimum, maximum):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return fallback
    if value < minimum:
        return minimum
    if value > maximum:
        return maximum
    return value


def _bool_value(raw):
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


class RuntimeConfig:
    """Immutable view of service settings for one dispatch."""

    def __init__(self, environ=None):
        env = dict(os.environ if environ is None else environ)
        self.db_path = env.get("KYB_DB", "kyb.db")
        self.webhook_secret = env.get("KYB_WEBHOOK_SECRET", DEFAULT_WEBHOOK_SECRET)
        self.pg_host = env.get("PGHOST", "").strip()
        self.pg_port = _int_value(env.get("PGPORT"), 5432, 1, 65535)
        self.pg_database = env.get("PGDATABASE", DEFAULT_DATABASE_NAME)
        self.pg_user = env.get("PGUSER", DEFAULT_DATABASE_USER)
        self.pg_password = env.get("PGPASSWORD", DEFAULT_DATABASE_PASSWORD)
        self.redis_host = env.get("REDIS_HOST", "").strip()
        self.redis_port = _int_value(env.get("REDIS_PORT"), 6379, 1, 65535)
        self.redis_password = env.get("REDIS_PASSWORD", "")
        self.api_host = env.get("API_HOST", "0.0.0.0")
        self.api_port = _int_value(env.get("API_PORT"), DEFAULT_API_PORT, 1, 65535)
        self.seed_rows = _int_value(env.get("KYB_SEED_ROWS"), DEFAULT_SEED_ROWS, 1, 100000)
        self.seed_value = _int_value(env.get("KYB_SEED"), DEFAULT_SEED_VALUE, 0, 2147483647)
        self.require_live_infra = _bool_value(env.get("REQUIRE_LIVE_INFRA"))
        self.fixtures_dir = env.get("FIXTURES_DIR", "")
        self.cache_ttl_seconds = _int_value(env.get("KYB_CACHE_TTL"), 3600, 30, 86400)
        self.rate_limit_per_minute = _int_value(env.get("KYB_RATE_LIMIT"), 10000, 10, 1000000)

    @property
    def pg_enabled(self):
        return bool(self.pg_host)

    @property
    def redis_enabled(self):
        return bool(self.redis_host)

    @property
    def live_required(self):
        return self.require_live_infra or self.pg_enabled or self.redis_enabled

    def pg_connect_kwargs(self):
        return {
            "host": self.pg_host,
            "port": self.pg_port,
            "database": self.pg_database,
            "user": self.pg_user,
            "password": self.pg_password,
            "timeout": 5,
        }

    def redis_connect_kwargs(self):
        kwargs = {
            "host": self.redis_host,
            "port": self.redis_port,
            "socket_connect_timeout": 5,
            "socket_timeout": 5,
            "decode_responses": True,
        }
        if self.redis_password:
            kwargs["password"] = self.redis_password
        return kwargs

    def public_summary(self):
        return {
            "api_port": self.api_port,
            "seed_rows": self.seed_rows,
            "seed": self.seed_value,
            "postgres_configured": self.pg_enabled,
            "redis_configured": self.redis_enabled,
            "require_live_infra": self.require_live_infra,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "rate_limit_per_minute": self.rate_limit_per_minute,
        }

    def validate(self):
        problems = []
        if self.require_live_infra and not self.pg_enabled:
            problems.append("postgres host is required")
        if self.require_live_infra and not self.redis_enabled:
            problems.append("redis host is required")
        if not self.webhook_secret:
            problems.append("webhook secret is required")
        if self.seed_rows < 1:
            problems.append("seed rows must be positive")
        return problems


def load_config(environ=None):
    return RuntimeConfig(environ)


def config_is_usable(config):
    return not config.validate()

SERVICE_ENDPOINTS = {
    "postgres": "db:5432",
    "redis": "cache:6379",
    "api": "api:8080",
    "health": "/health",
    "dossiers": "/api/v1/dossiers",
    "rollup": "/api/v1/aml/rollup",
    "webhook": "/api/v1/webhooks/bureau",
    "sar_verify": "/api/v1/sar/verify",
}


def endpoint_catalog(config):
    return {
        "postgres_host": config.pg_host or "not-configured",
        "postgres_port": config.pg_port,
        "redis_host": config.redis_host or "memory-fallback",
        "redis_port": config.redis_port,
        "api_bind": "%s:%d" % (config.api_host, config.api_port),
        "health_path": SERVICE_ENDPOINTS["health"],
        "dossier_path": SERVICE_ENDPOINTS["dossiers"],
        "rollup_path": SERVICE_ENDPOINTS["rollup"],
        "webhook_path": SERVICE_ENDPOINTS["webhook"],
        "sar_verify_path": SERVICE_ENDPOINTS["sar_verify"],
    }


def environment_names():
    return [
        "KYB_DB", "KYB_WEBHOOK_SECRET", "KYB_SEED_ROWS", "KYB_SEED",
        "PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD",
        "REDIS_HOST", "REDIS_PORT", "REDIS_PASSWORD",
        "API_HOST", "API_PORT", "REQUIRE_LIVE_INFRA", "FIXTURES_DIR",
    ]
