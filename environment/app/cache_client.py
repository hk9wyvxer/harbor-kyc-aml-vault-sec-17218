"""Redis cache client with a process local fallback for offline runs.

When REDIS_HOST is configured every operation opens a real TCP client
through redis.Redis, executes the command, and closes the client in a
finally block. The memory path exists only when no host is configured,
which keeps unit tests hermetic without hiding live behavior.
"""
import threading
import time

from . import metrics, serialization

_MEMORY_LOCK = threading.Lock()
_MEMORY_VALUES = {}
_MEMORY_SETS = {}
_MEMORY_EXPIRY = {}


def _memory_prune(now=None):
    moment = time.time() if now is None else now
    expired = [key for key, stamp in _MEMORY_EXPIRY.items() if stamp <= moment]
    for key in expired:
        _MEMORY_VALUES.pop(key, None)
        _MEMORY_SETS.pop(key, None)
        _MEMORY_EXPIRY.pop(key, None)
    return len(expired)


class CacheClient:
    """Small command surface used by bootstrap, routes and health."""

    def __init__(self, config):
        self.config = config

    @property
    def live(self):
        return bool(self.config and self.config.redis_enabled)

    def _open(self):
        import redis
        return redis.Redis(**self.config.redis_connect_kwargs())

    def _live_call(self, operation):
        client = self._open()
        try:
            return operation(client)
        finally:
            client.close()

    def ping(self):
        metrics.record_infra("redis", True) if not self.live else None
        if not self.live:
            _memory_prune()
            return True
        ok = bool(self._live_call(lambda client: client.ping()))
        metrics.record_infra("redis", ok)
        return ok

    def setex(self, key, ttl_seconds, value):
        text = value if isinstance(value, str) else serialization.canonical_json(value)
        metrics.record_cache("setex")
        if not self.live:
            with _MEMORY_LOCK:
                _MEMORY_VALUES[str(key)] = text
                _MEMORY_EXPIRY[str(key)] = time.time() + int(ttl_seconds)
            return True
        return bool(self._live_call(
            lambda client: client.setex(str(key), int(ttl_seconds), text)))

    def get(self, key):
        if not self.live:
            _memory_prune()
            with _MEMORY_LOCK:
                value = _MEMORY_VALUES.get(str(key))
            metrics.record_cache("get", value is not None)
            return value
        value = self._live_call(lambda client: client.get(str(key)))
        metrics.record_cache("get", value is not None)
        return value

    def delete(self, key):
        metrics.record_cache("delete")
        if not self.live:
            with _MEMORY_LOCK:
                existed = str(key) in _MEMORY_VALUES or str(key) in _MEMORY_SETS
                _MEMORY_VALUES.pop(str(key), None)
                _MEMORY_SETS.pop(str(key), None)
                _MEMORY_EXPIRY.pop(str(key), None)
            return 1 if existed else 0
        return int(self._live_call(lambda client: client.delete(str(key))))

    def sadd(self, key, member):
        metrics.record_cache("sadd")
        if not self.live:
            with _MEMORY_LOCK:
                bucket = _MEMORY_SETS.setdefault(str(key), set())
                before = len(bucket)
                bucket.add(str(member))
            return 1 if len(bucket) > before else 0
        return int(self._live_call(
            lambda client: client.sadd(str(key), str(member))))

    def smembers(self, key):
        if not self.live:
            with _MEMORY_LOCK:
                return sorted(_MEMORY_SETS.get(str(key), set()))
        return sorted(self._live_call(lambda client: client.smembers(str(key))))

    def ttl(self, key):
        if not self.live:
            _memory_prune()
            with _MEMORY_LOCK:
                stamp = _MEMORY_EXPIRY.get(str(key))
            if stamp is None:
                return -2
            return max(0, int(stamp - time.time()))
        return int(self._live_call(lambda client: client.ttl(str(key))))

    def info_stats(self):
        if not self.live:
            with _MEMORY_LOCK:
                return {"total_commands_processed": len(_MEMORY_VALUES) + len(_MEMORY_SETS)}
        return dict(self._live_call(lambda client: client.info("stats")))

    def bootstrap(self, seed_manifest, partner_ids, rollups_by_partner):
        ttl = self.config.cache_ttl_seconds if self.config else 3600
        self.setex("kyb:seed", ttl, seed_manifest)
        for partner_id in partner_ids:
            self.sadd("kyb:partners", partner_id)
            rollup = rollups_by_partner.get(partner_id, {})
            self.setex("kyb:rollup:" + partner_id, ttl, rollup)
        self.setex("kyb:bootstrap", ttl, {"partners": len(partner_ids), "live": self.live})
        return {"live": self.live, "partners": self.smembers("kyb:partners"),
                "seed_ttl": self.ttl("kyb:seed")}

    def remember_nonce(self, nonce):
        return self.sadd("kyb:webhook_nonces", nonce)

    def forget_subject(self, subject_id):
        return self.delete("kyb:subject:" + str(subject_id))

    def chain_head(self, digest):
        ttl = self.config.cache_ttl_seconds if self.config else 3600
        return self.setex("kyb:sar_head", ttl, {"hash": digest})


def cache_for(config):
    return CacheClient(config)


def memory_snapshot():
    _memory_prune()
    with _MEMORY_LOCK:
        return {"values": sorted(_MEMORY_VALUES), "sets": {k: sorted(v) for k, v in _MEMORY_SETS.items()}}


def clear_memory():
    with _MEMORY_LOCK:
        _MEMORY_VALUES.clear()
        _MEMORY_SETS.clear()
        _MEMORY_EXPIRY.clear()
    return True
