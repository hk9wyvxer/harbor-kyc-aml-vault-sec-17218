"""Behavior tests for the KYB/KYC and AML gateway hardening task.

Run from the repository root with:
    python3 -m unittest discover -s tests -v
The unmodified baseline must fail this suite. Both the reference
patch and the alternate implementation patch must pass it in full.
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "environment"))

from app import aes_gcm, bureau_hooks, dossier_api, main, partner_auth, pii_vault, sar_chain  # noqa: E402
from app.store import Store  # noqa: E402

SECRET = "synthetic-webhook-secret"
NOW = 1767225600


def fresh(n=48, seed=417218):
    return Store().seed(n=n, seed=seed)


def first_dossier(store, partner):
    return store.conn.execute(
        "SELECT * FROM dossiers WHERE partner_id = ? ORDER BY id LIMIT 1", (partner,)
    ).fetchone()


def other_partner(store, partner):
    row = store.conn.execute(
        "SELECT partner_id FROM dossiers WHERE partner_id != ? ORDER BY id LIMIT 1", (partner,)
    ).fetchone()
    return row["partner_id"]


class TestPartnerIsolation(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        self.own = first_dossier(self.store, "partner-a")
        self.foreign = first_dossier(self.store, other_partner(self.store, "partner-a"))

    def tearDown(self):
        self.store.close()

    def test_own_dossier_readable(self):
        status, body = dossier_api.get_dossier(self.store, "partner-a", self.own["id"])
        self.assertEqual(status, 200)
        self.assertEqual(body["merchant_name"], self.own["merchant_name"])

    def test_cross_partner_get_blocked(self):
        status, body = dossier_api.get_dossier(self.store, "partner-a", self.foreign["id"])
        self.assertIn(status, (403, 404))
        self.assertNotIn("merchant_name", body)

    def test_missing_dossier_404(self):
        status, _ = dossier_api.get_dossier(self.store, "partner-a", 999999)
        self.assertEqual(status, 404)

    def test_get_sql_injection_id_blocked(self):
        status, body = dossier_api.get_dossier(self.store, "partner-a", "1 OR 1=1")
        self.assertIn(status, (400, 403, 404))
        self.assertNotIn("merchant_name", body)

    def test_search_only_own_partner(self):
        status, rows = dossier_api.search_dossiers(self.store, "partner-a", "Merchant")
        self.assertEqual(status, 200)
        self.assertTrue(rows)
        self.assertTrue(all(r["partner_id"] == "partner-a" for r in rows))

    def test_search_legit_substring_finds_own(self):
        fragment = self.own["merchant_name"].split()[1]
        status, rows = dossier_api.search_dossiers(self.store, "partner-a", fragment)
        self.assertEqual(status, 200)
        self.assertIn(self.own["id"], [r["id"] for r in rows])

    def test_search_sqli_or_blocked(self):
        status, rows = dossier_api.search_dossiers(
            self.store, "partner-a", "' OR '1'='1")
        self.assertEqual(status, 200)
        self.assertTrue(all(r["partner_id"] == "partner-a" for r in rows))
        self.assertEqual(rows, [])

    def test_search_sqli_union_blocked(self):
        status, rows = dossier_api.search_dossiers(
            self.store, "partner-a", "' UNION SELECT * FROM dossiers /*")
        self.assertEqual(status, 200)
        self.assertEqual(rows, [])

    def test_search_tier_injection_blocked(self):
        status, rows = dossier_api.search_dossiers(
            self.store, "partner-a", "Merchant", tier="low' OR '1'='1")
        self.assertEqual(status, 200)
        self.assertEqual(rows, [])

    def test_search_tier_filter_works(self):
        status, rows = dossier_api.search_dossiers(
            self.store, "partner-a", "Merchant", tier=self.own["tier"])
        self.assertEqual(status, 200)
        self.assertTrue(rows)
        self.assertTrue(all(r["tier"] == self.own["tier"] for r in rows))

    def test_search_wildcard_not_broadened(self):
        status, rows = dossier_api.search_dossiers(self.store, "partner-a", "%")
        self.assertEqual(status, 200)
        self.assertEqual(rows, [])

    def test_authenticate_tokens(self):
        self.assertEqual(partner_auth.authenticate(self.store, "partner-token-a"), "partner-a")
        self.assertIsNone(partner_auth.authenticate(self.store, "partner-token-zzz"))
        self.assertIsNone(partner_auth.authenticate(self.store, ""))


class TestPiiVault(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        self.dossier = first_dossier(self.store, "partner-a")
        self.subject_id = self.dossier["subject_id"]

    def tearDown(self):
        self.store.close()

    def test_aes256_gcm_known_vector(self):
        ct, tag = aes_gcm.encrypt(bytes(32), bytes(12), bytes(16))
        self.assertEqual(ct.hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(tag.hex(), "d0d1c8a799996bf0265b98b5d48ab919")
        ct2, tag2 = aes_gcm.encrypt(bytes(32), bytes(12), b"")
        self.assertEqual(tag2.hex(), "530f8afbc74536b9a963b4f1c4cb738b")
        self.assertEqual(aes_gcm.decrypt(bytes(32), bytes(12), ct, tag), bytes(16))

    def test_aes_gcm_tamper_rejected(self):
        ct, tag = aes_gcm.encrypt(b"k" * 32, b"n" * 12, b"passport-data")
        bad = bytes([ct[0] ^ 1]) + ct[1:]
        with self.assertRaises(ValueError):
            aes_gcm.decrypt(b"k" * 32, b"n" * 12, bad, tag)

    def test_pii_not_plaintext_at_rest(self):
        dump = self.store.dump_text()
        number = int(self.subject_id.split("-")[1])
        self.assertNotIn("PX%06d" % number, dump)
        self.assertNotIn("TIN%06d" % number, dump)
        row = self.store.conn.execute(
            "SELECT passport_plain, tin_plain, passport_ct FROM subjects WHERE id = ?",
            (self.subject_id,)).fetchone()
        self.assertIsNone(row["passport_plain"])
        self.assertIsNone(row["tin_plain"])
        self.assertTrue(row["passport_ct"])

    def test_reveal_roundtrip(self):
        number = int(self.subject_id.split("-")[1])
        pii = pii_vault.reveal_pii(self.store, self.subject_id)
        self.assertEqual(pii["passport"], "PX%06d" % number)
        self.assertEqual(pii["tin"], "TIN%06d" % number)

    def test_erasure_blocks_recovery_keeps_rollups(self):
        before = self.store.aml_rollup("partner-a")
        status, _ = pii_vault.erase_subject(self.store, "partner-a", self.subject_id)
        self.assertEqual(status, 200)
        with self.assertRaises(LookupError):
            pii_vault.reveal_pii(self.store, self.subject_id)
        dump = self.store.dump_text()
        number = int(self.subject_id.split("-")[1])
        self.assertNotIn("PX%06d" % number, dump)
        self.assertNotIn("TIN%06d" % number, dump)
        key_row = self.store.conn.execute(
            "SELECT * FROM subject_keys WHERE subject_id = ?", (self.subject_id,)).fetchone()
        self.assertIsNone(key_row)
        self.assertEqual(self.store.aml_rollup("partner-a"), before)

    def test_cross_partner_erasure_blocked(self):
        foreign = first_dossier(self.store, other_partner(self.store, "partner-a"))
        status, _ = pii_vault.erase_subject(self.store, "partner-a", foreign["subject_id"])
        self.assertIn(status, (403, 404))
        pii = pii_vault.reveal_pii(self.store, foreign["subject_id"])
        self.assertTrue(pii["passport"].startswith("PX"))

    def test_same_pii_different_ciphertext(self):
        for sid in ("sub-dup-a", "sub-dup-b"):
            pii_vault.enroll_subject(self.store, {
                "id": sid, "partner_id": "partner-a", "full_name": "Dup",
                "passport": "PXDUP00001", "tin": "TINDUP0001",
            })
        rows = self.store.conn.execute(
            "SELECT passport_ct FROM subjects WHERE id IN ('sub-dup-a', 'sub-dup-b') "
            "ORDER BY id").fetchall()
        self.assertNotEqual(rows[0]["passport_ct"], rows[1]["passport_ct"])
        self.assertNotIn("PXDUP00001", self.store.dump_text())

    def test_field_nonces_differ(self):
        import base64
        pii_vault.enroll_subject(self.store, {
            "id": "sub-nonce", "partner_id": "partner-a", "full_name": "Nonce",
            "passport": "SAMEVALUE123", "tin": "SAMEVALUE123",
        })
        row = self.store.conn.execute(
            "SELECT passport_ct, tin_ct FROM subjects WHERE id = 'sub-nonce'").fetchone()

        def ciphertext(sealed):
            text = sealed[3:] if sealed.startswith("v1.") else sealed
            raw = base64.urlsafe_b64decode(text.encode("ascii"))
            return raw[28:]

        self.assertNotEqual(ciphertext(row["passport_ct"]), ciphertext(row["tin_ct"]))

    def test_rollup_matches_dossier_sums(self):
        rollup = self.store.aml_rollup("partner-a")
        rows = self.store.conn.execute(
            "SELECT tier, COUNT(*) AS c, SUM(amount_cents) AS s FROM dossiers "
            "WHERE partner_id = 'partner-a' GROUP BY tier").fetchall()
        for row in rows:
            self.assertEqual(rollup[row["tier"]]["count"], row["c"])
            self.assertEqual(rollup[row["tier"]]["total_cents"], row["s"])


class TestWebhooks(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        self.body = b'{ "event": "bureau_result",  "dossier_id": 7 }'

    def tearDown(self):
        self.store.close()

    def accept(self, body=None, nonce="nonce-1", ts=NOW, now=NOW, secret=SECRET, **kw):
        body = self.body if body is None else body
        sig = bureau_hooks.sign_payload(secret, body)
        return bureau_hooks.verify_and_accept(
            self.store, SECRET, body, sig, nonce, ts, now, **kw)

    def test_legit_raw_body_accepted(self):
        status, body = self.accept()
        self.assertEqual(status, 200)
        self.assertTrue(body["accepted"])

    def test_tampered_body_rejected(self):
        sig = bureau_hooks.sign_payload(SECRET, self.body)
        status, _ = bureau_hooks.verify_and_accept(
            self.store, SECRET, b'{"event":"bureau_result","dossier_id":8}',
            sig, "nonce-t", NOW, NOW)
        self.assertEqual(status, 401)

    def test_wrong_secret_rejected(self):
        status, _ = self.accept(secret="wrong-secret")
        self.assertEqual(status, 401)

    def test_replay_nonce_409(self):
        self.assertEqual(self.accept()[0], 200)
        status, body = self.accept()
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "replay")

    def test_distinct_nonces_accepted(self):
        self.assertEqual(self.accept(nonce="n-a")[0], 200)
        self.assertEqual(self.accept(nonce="n-b")[0], 200)

    def test_stale_timestamp_rejected(self):
        status, _ = self.accept(ts=NOW - 301)
        self.assertEqual(status, 400)

    def test_future_timestamp_rejected(self):
        status, _ = self.accept(ts=NOW + 301)
        self.assertEqual(status, 400)

    def test_ssrf_private_addresses_blocked(self):
        urls = [
            "https://127.0.0.1/cb", "https://10.0.0.5/cb", "https://172.16.3.4/cb",
            "https://172.31.255.1/cb", "https://192.168.1.9/cb",
            "https://169.254.169.254/latest/meta-data/", "https://[::1]/cb",
            "https://localhost/cb", "https://0.0.0.0/cb",
        ]
        for url in urls:
            status, _ = bureau_hooks.check_callback(url)
            self.assertEqual(status, 400, url)

    def test_ssrf_scheme_and_credentials_blocked(self):
        for url in ["http://hooks.example.com/cb", "file:///etc/passwd",
                    "gopher://hooks.example.com/cb",
                    "https://user:pass@hooks.example.com/cb"]:
            status, _ = bureau_hooks.check_callback(url)
            self.assertEqual(status, 400, url)

    def test_public_callback_allowed(self):
        status, _ = bureau_hooks.check_callback(
            "https://hooks.example.com/cb", resolved_ips=["93.184.216.34"])
        self.assertEqual(status, 200)

    def test_dns_rebinding_blocked(self):
        status, _ = bureau_hooks.check_callback(
            "https://hooks.example.com/cb", resolved_ips=["10.1.2.3"])
        self.assertEqual(status, 400)

    def test_redirect_to_private_blocked(self):
        status, _ = bureau_hooks.check_callback(
            "https://hooks.example.com/cb",
            redirect_chain=["https://hooks.example.com/step2",
                            "https://169.254.169.254/latest/meta-data/"])
        self.assertEqual(status, 400)

    def test_webhook_with_ssrf_callback_rejected(self):
        status, _ = self.accept(callback_url="https://127.0.0.1/admin")
        self.assertEqual(status, 400)

    def test_webhook_with_public_callback_accepted(self):
        status, _ = self.accept(callback_url="https://hooks.example.com/cb",
                                resolved_ips=["93.184.216.34"])
        self.assertEqual(status, 200)


class TestSarChain(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        for i in range(4):
            sar_chain.append_event(self.store, "review", 10 + i, "analyst-x",
                                   {"step": i, "decision": "hold"})

    def tearDown(self):
        self.store.close()

    def test_chain_verifies(self):
        self.assertTrue(sar_chain.verify_chain(self.store))

    def test_mid_chain_edit_detected(self):
        self.store.conn.execute(
            "UPDATE audit_chain SET payload = ? WHERE seq = 3",
            (json.dumps({"step": 99, "decision": "approve"}, sort_keys=True),))
        self.store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(self.store))

    def test_mid_chain_actor_edit_detected(self):
        self.store.conn.execute(
            "UPDATE audit_chain SET actor = 'mallory' WHERE seq = 2")
        self.store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(self.store))

    def test_mid_chain_delete_detected(self):
        self.store.conn.execute("DELETE FROM audit_chain WHERE seq = 3")
        self.store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(self.store))

    def test_reorder_detected(self):
        rows = self.store.conn.execute(
            "SELECT seq, payload FROM audit_chain WHERE seq IN (2, 3) ORDER BY seq").fetchall()
        self.store.conn.execute("UPDATE audit_chain SET payload = ? WHERE seq = 2",
                                (rows[1]["payload"],))
        self.store.conn.execute("UPDATE audit_chain SET payload = ? WHERE seq = 3",
                                (rows[0]["payload"],))
        self.store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(self.store))

    def test_prev_hash_tamper_detected(self):
        self.store.conn.execute(
            "UPDATE audit_chain SET prev_hash = ? WHERE seq = 3", ("f" * 64,))
        self.store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(self.store))

    def test_append_after_tamper_still_fails(self):
        self.store.conn.execute("DELETE FROM audit_chain WHERE seq = 2")
        self.store.conn.commit()
        sar_chain.append_event(self.store, "review", 99, "analyst-x", {"step": 9})
        self.assertFalse(sar_chain.verify_chain(self.store))


class TestRouterAndSeed(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        self.own = first_dossier(self.store, "partner-a")
        self.headers = {"Authorization": "Bearer partner-token-a"}

    def tearDown(self):
        self.store.close()

    def test_router_own_and_cross(self):
        status, _ = main.handle(self.store, "GET",
                                "/api/v1/dossiers/%d" % self.own["id"], self.headers)
        self.assertEqual(status, 200)
        foreign = first_dossier(self.store, other_partner(self.store, "partner-a"))
        status, body = main.handle(self.store, "GET",
                                   "/api/v1/dossiers/%d" % foreign["id"], self.headers)
        self.assertIn(status, (403, 404))
        self.assertNotIn("merchant_name", body)

    def test_router_requires_auth(self):
        status, _ = main.handle(self.store, "GET",
                                "/api/v1/dossiers/%d" % self.own["id"], {})
        self.assertEqual(status, 401)

    def test_router_search_and_rollup(self):
        status, rows = main.handle(self.store, "GET",
                                   "/api/v1/dossiers/search?q=Merchant", self.headers)
        self.assertEqual(status, 200)
        self.assertTrue(all(r["partner_id"] == "partner-a" for r in rows))
        status, body = main.handle(self.store, "GET", "/api/v1/aml/rollup", self.headers)
        self.assertEqual(status, 200)
        self.assertTrue(body["rollup"])

    def test_router_erase(self):
        status, _ = main.handle(
            self.store, "DELETE",
            "/api/v1/subjects/%s/erase" % self.own["subject_id"], self.headers)
        self.assertEqual(status, 200)
        with self.assertRaises(LookupError):
            pii_vault.reveal_pii(self.store, self.own["subject_id"])

    def test_router_webhook_replay(self):
        os.environ["KYB_WEBHOOK_SECRET"] = SECRET
        body = b'{"event":"bureau_result"}'
        headers = {
            "x-signature": bureau_hooks.sign_payload(SECRET, body),
            "x-nonce": "router-nonce",
            "x-timestamp": str(int(time.time())),
        }
        status, _ = main.handle(self.store, "POST", "/api/v1/webhooks/bureau", headers, body)
        self.assertEqual(status, 200)
        status, _ = main.handle(self.store, "POST", "/api/v1/webhooks/bureau", headers, body)
        self.assertEqual(status, 409)

    def test_seed_2400_deterministic(self):
        first = Store().seed(n=2400, seed=417218)
        count = first.conn.execute("SELECT COUNT(*) AS c FROM dossiers").fetchone()["c"]
        self.assertEqual(count, 2400)
        hash_first = first.seed_hash()
        first.close()
        second = Store().seed(n=2400, seed=417218)
        self.assertEqual(second.seed_hash(), hash_first)
        second.close()


class TestRuntimeModules(unittest.TestCase):
    def setUp(self):
        self.store = fresh()
        self.headers = {"Authorization": "Bearer partner-token-a"}

    def tearDown(self):
        self.store.close()

    def test_health_offline_components(self):
        status, body = main.handle(self.store, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["version"], "3.0.0")
        self.assertIn("postgres", body["components"])
        self.assertIn("redis", body["components"])

    def test_config_summary_hides_secret_values(self):
        from app import config
        cfg = config.load_config({"KYB_WEBHOOK_SECRET": "hidden-value",
                                  "PGPASSWORD": "hidden-password"})
        summary = json.dumps(cfg.public_summary())
        self.assertNotIn("hidden-value", summary)
        self.assertNotIn("hidden-password", summary)

    def test_cache_memory_roundtrip(self):
        from app import cache_client, config
        cache = cache_client.cache_for(config.load_config({}))
        self.assertTrue(cache.ping())
        self.assertTrue(cache.setex("kyb:test", 60, {"value": 7}))
        self.assertIn("7", cache.get("kyb:test"))
        self.assertEqual(cache.sadd("kyb:test-set", "partner-a"), 1)
        self.assertEqual(cache.smembers("kyb:test-set"), ["partner-a"])
        self.assertGreater(cache.ttl("kyb:test"), 0)
        self.assertEqual(cache.delete("kyb:test"), 1)

    def test_http_server_tcp_roundtrip(self):
        import threading
        import urllib.request
        from app import http_server
        server = http_server.make_server("127.0.0.1", 0, self.store, main.handle)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/health" % port, timeout=5) as response:
                payload = json.loads(response.read().decode("utf-8"))
            self.assertEqual(payload["status"], "ok")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_bootstrap_small_seed(self):
        from app import config
        cfg = config.load_config({"KYB_SEED_ROWS": "32", "KYB_SEED": "417218"})
        summary = main.bootstrap(self.store, cfg)
        self.assertEqual(summary["counts"]["dossiers"], 32)
        self.assertEqual(summary["redis"]["partners"],
                         ["partner-a", "partner-b", "partner-c", "partner-d"])


if __name__ == "__main__":
    unittest.main()
