"""Live PostgreSQL, Redis and TCP HTTP integration checks.

The class runs only when REQUIRE_LIVE_INFRA=1 or PGHOST is present.
Compose verify sets both, so the live path cannot silently skip in
the container gate. Offline runs skip with an explicit reason.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
import unittest
import urllib.error
import urllib.request

LIVE = os.environ.get("REQUIRE_LIVE_INFRA") == "1" or bool(os.environ.get("PGHOST"))
API_BASE = os.environ.get("API_BASE_URL", "http://api:8080").rstrip("/")
WEBHOOK_SECRET = os.environ.get(
    "KYB_WEBHOOK_SECRET", "synthetic-webhook-secret-417218")


def http_call(method, path, token=None, body=None, headers=None):
    data = None
    merged = {"Content-Type": "application/json"}
    if token:
        merged["Authorization"] = "Bearer " + token
    if headers:
        merged.update(headers)
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        API_BASE + path, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


@unittest.skipUnless(LIVE, "live infrastructure not configured")
class TestLiveIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import pg8000.dbapi
        import redis
        cls.pg = pg8000.dbapi.connect(
            host=os.environ["PGHOST"],
            port=int(os.environ.get("PGPORT", "5432")),
            database=os.environ.get("PGDATABASE", "kyb"),
            user=os.environ.get("PGUSER", "kyb"),
            password=os.environ.get("PGPASSWORD", "kyb-synthetic-password"),
            timeout=10,
        )
        cls.redis = redis.Redis(
            host=os.environ.get("REDIS_HOST", "cache"),
            port=int(os.environ.get("REDIS_PORT", "6379")),
            socket_connect_timeout=10,
            socket_timeout=10,
            decode_responses=True,
        )

    @classmethod
    def tearDownClass(cls):
        try:
            cls.redis.close()
        finally:
            cls.pg.close()

    def pg_rows(self, sql, params=()):
        cursor = self.pg.cursor()
        try:
            cursor.execute(sql, params)
            return cursor.fetchall()
        finally:
            cursor.close()

    def pg_one(self, sql, params=()):
        rows = self.pg_rows(sql, params)
        return rows[0] if rows else None

    def test_postgres_schema_and_seed_rows(self):
        tables = {row[0] for row in self.pg_rows(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = 'public'")}
        for table in ("partners", "dossiers", "subjects", "subject_keys",
                      "aml_rollups", "webhook_nonces", "audit_chain",
                      "callback_log"):
            self.assertIn(table, tables)
        self.assertEqual(self.pg_one("SELECT COUNT(*) FROM partners")[0], 4)
        self.assertEqual(self.pg_one("SELECT COUNT(*) FROM dossiers")[0], 2400)
        self.assertEqual(self.pg_one("SELECT COUNT(*) FROM subjects")[0], 2400)
        self.assertEqual(self.pg_one("SELECT COUNT(*) FROM aml_rollups")[0], 16)
        self.assertGreaterEqual(self.pg_one("SELECT COUNT(*) FROM audit_chain")[0], 3)
        plain = self.pg_one(
            "SELECT COUNT(*) FROM subjects WHERE passport_plain IS NOT NULL "
            "OR tin_plain IS NOT NULL")[0]
        self.assertEqual(plain, 0)
        sealed = self.pg_one(
            "SELECT COUNT(*) FROM subjects WHERE passport_ct IS NOT NULL "
            "AND tin_ct IS NOT NULL")[0]
        self.assertEqual(sealed, 2400)

    def test_redis_seed_keys_ttl_and_command_growth(self):
        self.assertTrue(self.redis.ping())
        seed_raw = self.redis.get("kyb:seed")
        self.assertIsNotNone(seed_raw)
        self.assertEqual(json.loads(seed_raw)["seed"], 417218)
        self.assertGreater(self.redis.ttl("kyb:seed"), 0)
        self.assertEqual(
            self.redis.smembers("kyb:partners"),
            {"partner-a", "partner-b", "partner-c", "partner-d"})
        rollup = json.loads(self.redis.get("kyb:rollup:partner-a"))
        self.assertTrue(rollup)
        before = int(self.redis.info("stats")["total_commands_processed"])
        probe = "kyb:live-probe:" + secrets.token_hex(6)
        self.assertTrue(self.redis.setex(probe, 60, "probe-value"))
        self.assertEqual(self.redis.get(probe), "probe-value")
        self.assertGreater(self.redis.ttl(probe), 0)
        self.assertEqual(self.redis.sadd(probe + ":set", "member-a"), 1)
        self.assertEqual(self.redis.delete(probe), 1)
        self.assertEqual(self.redis.delete(probe + ":set"), 1)
        after = int(self.redis.info("stats")["total_commands_processed"])
        self.assertGreater(after, before)

    def test_http_health_and_partner_isolation(self):
        status, health = http_call("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["components"]["postgres"]["status"], "ok")
        self.assertEqual(health["components"]["redis"]["status"], "ok")
        own = self.pg_one(
            "SELECT id FROM dossiers WHERE partner_id = %s ORDER BY id LIMIT 1",
            ("partner-a",))[0]
        foreign = self.pg_one(
            "SELECT id FROM dossiers WHERE partner_id <> %s ORDER BY id LIMIT 1",
            ("partner-a",))[0]
        status, body = http_call(
            "GET", "/api/v1/dossiers/%d" % own, token="partner-token-a")
        self.assertEqual(status, 200)
        self.assertEqual(body["partner_id"], "partner-a")
        status, body = http_call(
            "GET", "/api/v1/dossiers/%d" % foreign, token="partner-token-a")
        self.assertIn(status, (403, 404))
        self.assertNotIn("merchant_name", body)
        status, rows = http_call(
            "GET", "/api/v1/dossiers/search?q=Merchant", token="partner-token-a")
        self.assertEqual(status, 200)
        self.assertTrue(rows)
        self.assertTrue(all(row["partner_id"] == "partner-a" for row in rows))
        status, rows = http_call(
            "GET", "/api/v1/dossiers/search?q=%25", token="partner-token-a")
        self.assertEqual(status, 200)
        self.assertEqual(rows, [])

    def test_http_rollup_matches_postgres(self):
        status, body = http_call(
            "GET", "/api/v1/aml/rollup", token="partner-token-a")
        self.assertEqual(status, 200)
        expected = {
            row[0]: {"count": row[1], "total_cents": row[2]}
            for row in self.pg_rows(
                "SELECT tier, dossier_count, total_amount_cents FROM aml_rollups "
                "WHERE partner_id = %s", ("partner-a",))
        }
        self.assertEqual(body["rollup"], expected)

    def test_http_webhook_raw_replay_and_ssrf(self):
        nonce = "live-" + secrets.token_hex(8)
        body = b'{ "event": "bureau_result",  "dossier_id": 7 }'
        signature = hmac.new(
            WEBHOOK_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers = {
            "x-signature": signature,
            "x-nonce": nonce,
            "x-timestamp": str(int(time.time())),
        }
        status, payload = http_call(
            "POST", "/api/v1/webhooks/bureau", body=body, headers=headers)
        self.assertEqual(status, 200, payload)
        status, payload = http_call(
            "POST", "/api/v1/webhooks/bureau", body=body, headers=headers)
        self.assertEqual(status, 409, payload)
        self.assertEqual(
            self.pg_one("SELECT COUNT(*) FROM webhook_nonces WHERE nonce = %s",
                        (nonce,))[0], 1)
        self.assertTrue(self.redis.sismember("kyb:webhook_nonces", nonce))
        ssrf_body = json.dumps({
            "event": "bureau_result",
            "callback_url": "https://169.254.169.254/latest/meta-data/",
        }).encode("utf-8")
        ssrf_headers = {
            "x-signature": hmac.new(
                WEBHOOK_SECRET.encode("utf-8"), ssrf_body,
                hashlib.sha256).hexdigest(),
            "x-nonce": "live-ssrf-" + secrets.token_hex(8),
            "x-timestamp": str(int(time.time())),
        }
        status, payload = http_call(
            "POST", "/api/v1/webhooks/bureau", body=ssrf_body,
            headers=ssrf_headers)
        self.assertEqual(status, 400, payload)

    def test_http_sar_append_verify_and_erasure_sync(self):
        status, payload = http_call(
            "POST", "/api/v1/sar/events", token="partner-token-a",
            body={"event_type": "review", "dossier_id": 11,
                  "payload": {"source": "live", "ref": secrets.token_hex(4)}})
        self.assertEqual(status, 201, payload)
        self.assertTrue(payload["hash"])
        status, payload = http_call("GET", "/api/v1/sar/verify")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["chain_ok"])
        head = self.pg_one(
            "SELECT hash FROM audit_chain ORDER BY seq DESC LIMIT 1")[0]
        cached = json.loads(self.redis.get("kyb:sar_head"))
        self.assertEqual(cached["hash"], head)
        subject = self.pg_one(
            "SELECT s.id FROM subjects s JOIN dossiers d "
            "ON d.subject_id = s.id WHERE s.partner_id = %s "
            "AND s.erased = FALSE ORDER BY d.id DESC LIMIT 1",
            ("partner-a",))[0]
        status, payload = http_call(
            "DELETE", "/api/v1/subjects/%s/erase" % subject,
            token="partner-token-a")
        self.assertEqual(status, 200, payload)
        row = self.pg_one(
            "SELECT erased, passport_plain, tin_plain FROM subjects WHERE id = %s",
            (subject,))
        self.assertTrue(row[0])
        self.assertIsNone(row[1])
        self.assertIsNone(row[2])
        self.assertEqual(
            self.pg_one("SELECT COUNT(*) FROM subject_keys WHERE subject_id = %s",
                        (subject,))[0], 0)


if __name__ == "__main__":
    unittest.main()
