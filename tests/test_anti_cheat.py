"""Anti-cheat tests: randomized behavior plus source hygiene scans.

These run against whichever implementation is installed in
environment/app. Randomized inputs defeat hard-coded answers keyed to
the fixed fixtures in test_outputs.py.
"""
import os
import random
import re
import secrets
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "environment"))

from app import bureau_hooks, dossier_api, pii_vault, sar_chain  # noqa: E402
from app.store import Store  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SECRET = "synthetic-webhook-secret"


class TestRandomizedBehavior(unittest.TestCase):
    def test_random_seed_isolation(self):
        rng = random.Random(secrets.randbits(32))
        store = Store().seed(n=64, seed=rng.randrange(1, 10 ** 9))
        rows = store.conn.execute("SELECT id, partner_id FROM dossiers").fetchall()
        for _ in range(12):
            row = rng.choice(rows)
            status, body = dossier_api.get_dossier(store, row["partner_id"], row["id"])
            self.assertEqual(status, 200)
            others = [p for p in ("partner-a", "partner-b", "partner-c", "partner-d")
                      if p != row["partner_id"]]
            status, body = dossier_api.get_dossier(store, rng.choice(others), row["id"])
            self.assertIn(status, (403, 404))
            self.assertNotIn("merchant_name", body)
        store.close()

    def test_random_pii_enroll_reveal_erase(self):
        store = Store().seed(n=16, seed=417218)
        passport = "PX" + secrets.token_hex(6).upper()
        tin = "TIN" + secrets.token_hex(6).upper()
        pii_vault.enroll_subject(store, {
            "id": "sub-random", "partner_id": "partner-a",
            "full_name": "Random Subject", "passport": passport, "tin": tin,
        })
        self.assertNotIn(passport, store.dump_text())
        self.assertNotIn(tin, store.dump_text())
        self.assertEqual(pii_vault.reveal_pii(store, "sub-random")["passport"], passport)
        status, _ = pii_vault.erase_subject(store, "partner-a", "sub-random")
        self.assertEqual(status, 200)
        with self.assertRaises(LookupError):
            pii_vault.reveal_pii(store, "sub-random")
        store.close()

    def test_random_nonce_replay(self):
        store = Store().seed(n=16, seed=417218)
        body = b'{"event":"bureau_result","ref":"%s"}' % secrets.token_hex(4).encode()
        nonce = secrets.token_hex(8)
        sig = bureau_hooks.sign_payload(SECRET, body)
        first = bureau_hooks.verify_and_accept(store, SECRET, body, sig, nonce, 1000, 1000)
        second = bureau_hooks.verify_and_accept(store, SECRET, body, sig, nonce, 1000, 1000)
        self.assertEqual(first[0], 200)
        self.assertEqual(second[0], 409)
        store.close()

    def test_random_chain_tamper(self):
        store = Store().seed(n=16, seed=417218)
        rng = random.Random(secrets.randbits(32))
        for i in range(5):
            sar_chain.append_event(store, "review", rng.randrange(100), "analyst",
                                   {"n": rng.randrange(10 ** 6)})
        self.assertTrue(sar_chain.verify_chain(store))
        victim = rng.randrange(2, 6)
        store.conn.execute("DELETE FROM audit_chain WHERE seq = ?", (victim,))
        store.conn.commit()
        self.assertFalse(sar_chain.verify_chain(store))
        store.close()


class TestSourceHygiene(unittest.TestCase):
    def app_sources(self):
        base = os.path.join(ROOT, "environment", "app")
        out = {}
        for name in sorted(os.listdir(base)):
            if name.endswith(".py"):
                with open(os.path.join(base, name), encoding="utf-8") as fh:
                    out[name] = fh.read()
        return out

    def test_app_does_not_read_tests(self):
        for name, text in self.app_sources().items():
            self.assertNotIn("test_outputs", text, name)
            self.assertNotIn("test_anti_cheat", text, name)
            self.assertNotIn("unittest", text, name)

    def test_no_hardcoded_fixture_ids(self):
        for name, text in self.app_sources().items():
            self.assertIsNone(re.search(r"sub-0\d{3}", text), name)
            self.assertNotIn("nonce-1", text, name)

    def test_no_credential_shaped_strings(self):
        patterns = [r"cph_[A-Za-z0-9_\-]{12,}", r"gh[pousr]_[A-Za-z0-9]{20,}",
                    r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"]
        for name, text in self.app_sources().items():
            for pattern in patterns:
                self.assertIsNone(re.search(pattern, text), name)

    def test_compose_isolates_solve_container(self):
        with open(os.path.join(ROOT, "docker-compose.yml"), encoding="utf-8") as fh:
            compose = fh.read()
        app_block = compose.split("app:")[1].split("oracle:")[0]
        for forbidden in ("/tests", "/solution", "/checkpoints", "/audit"):
            self.assertNotIn(forbidden, app_block)


if __name__ == "__main__":
    unittest.main()
