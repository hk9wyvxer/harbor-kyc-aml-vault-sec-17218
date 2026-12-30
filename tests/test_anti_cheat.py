"""Anti-cheat checks with randomized behavior and source hygiene.

Randomized inputs defeat hard-coded answers keyed to fixed fixtures.
Source checks use a standard library import allowlist plus the two
pinned drivers and the application package.
"""
import ast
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
SECRET = os.environ.get("KYB_WEBHOOK_SECRET", "synthetic-webhook-secret-417218")
BANNED_IMPORTS = {"subprocess", "ctypes", "pty", "multiprocessing"}


def read_repo(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return handle.read()


def repo_file_present(rel):
    return os.path.isfile(os.path.join(ROOT, rel))


def service_block(compose, name):
    marker = "\n  " + name + ":\n"
    start = compose.index(marker) + len(marker)
    rest = compose[start:]
    match = re.search(r"\n  [a-z][a-z0-9_-]*:\n|\nnetworks:\n", rest)
    return rest[:match.start()] if match else rest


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
                with open(os.path.join(base, name), encoding="utf-8") as handle:
                    out[name] = handle.read()
        return out

    def test_import_allowlist(self):
        allowed = sys.stdlib_module_names - BANNED_IMPORTS | {"pg8000", "redis", "app"}
        for name, text in self.app_sources().items():
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        modules = ["app"]
                    elif node.module:
                        modules = [node.module.split(".")[0]]
                for module in modules:
                    self.assertIn(module, allowed, "%s imports %s" % (name, module))

    def test_app_does_not_read_answer_paths(self):
        forbidden = ("tests/", "solution/", "audit/", "checkpoints/",
                     "test_outputs", "test_anti_cheat", "test_live_integration",
                     "unittest")
        for name, text in self.app_sources().items():
            for marker in forbidden:
                self.assertNotIn(marker, text, "%s contains %s" % (name, marker))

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

    def test_real_driver_and_transport_markers(self):
        sources = self.app_sources()
        self.assertIn("pg8000.dbapi", sources["pg_store.py"])
        self.assertIn("redis.Redis", sources["cache_client.py"])
        self.assertIn("ThreadingHTTPServer", sources["http_server.py"])
        self.assertIn("finally:", sources["pg_store.py"])
        self.assertIn("finally:", sources["cache_client.py"])

    @unittest.skipUnless(repo_file_present("requirements.lock"),
                         "requirements.lock is not mounted in this container")
    def test_requirements_pins(self):
        lock = read_repo("requirements.lock")
        self.assertIn("pg8000==1.31.2", lock)
        self.assertIn("redis==5.2.1", lock)

    @unittest.skipUnless(repo_file_present("Dockerfile"),
                         "Dockerfile is not mounted in this container")
    def test_dockerfile_packaging(self):
        dockerfile = read_repo("Dockerfile")
        self.assertIn("pip install --no-cache-dir -r requirements.lock", dockerfile)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", dockerfile)
        self.assertIn("PYTHONUNBUFFERED=1", dockerfile)
        for allowed in ("COPY requirements.lock", "COPY environment/",
                        "COPY db/init/", "COPY fixtures/", "COPY instruction.md"):
            self.assertIn(allowed, dockerfile)
        for forbidden in tuple("COPY " + name + "/" for name in
                               ("tests", "verifier", "solution",
                                "checkpoints", "audit", "verification")):
            self.assertNotIn(forbidden, dockerfile)

    @unittest.skipUnless(repo_file_present("docker-compose.yml"),
                         "docker-compose.yml is not mounted in this container")
    def test_compose_isolates_solve_container(self):
        compose = read_repo("docker-compose.yml")
        self.assertIn("driver: bridge", compose)
        self.assertIn("internal: true", compose)
        self.assertNotIn("network_mode: " + "none", compose)
        solve = service_block(compose, "solve")
        self.assertIn("./environment:/workspace/environment", solve)
        for forbidden in ("./tests", "./solution", "./checkpoints", "./audit"):
            self.assertNotIn(forbidden, solve)
        api = service_block(compose, "api")
        self.assertIn("./environment:/workspace/environment:ro", api)
        for forbidden in ("./tests", "./solution", "./checkpoints", "./audit"):
            self.assertNotIn(forbidden, api)
        verify = service_block(compose, "verify")
        self.assertIn("PGHOST: db", verify)
        self.assertIn("REDIS_HOST: cache", verify)
        self.assertIn("API_BASE_URL: http://api:8080", verify)
        self.assertIn('REQUIRE_LIVE_INFRA: "1"', verify)
        self.assertIn("service_healthy", verify)
        self.assertIn("./Dockerfile:/workspace/Dockerfile:ro", verify)
        self.assertIn("./docker-compose.yml:/workspace/docker-compose.yml:ro", verify)
        self.assertIn("./requirements.lock:/workspace/requirements.lock:ro", verify)
        self.assertIn("postgres:16.4-alpine", compose)
        self.assertIn("redis:7.2-alpine", compose)
        self.assertIn("pg_isready", compose)
        self.assertIn("redis-cli", compose)


if __name__ == "__main__":
    unittest.main()
