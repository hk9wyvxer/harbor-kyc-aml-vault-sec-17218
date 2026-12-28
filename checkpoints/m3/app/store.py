"""SQLite store and deterministic synthetic seed.

Local offline runs use the Python standard library sqlite3 module.
The PostgreSQL schema in environment/db/schema.sql mirrors these tables
for the container deployment. All seeded values are synthetic.
"""
import hashlib
import json
import random
import sqlite3

from . import partner_auth, pii_vault, sar_chain

PARTNERS = [
    ("partner-a", "AlphaPay", "partner-token-a"),
    ("partner-b", "BetaSettle", "partner-token-b"),
    ("partner-c", "GammaRails", "partner-token-c"),
    ("partner-d", "DeltaClear", "partner-token-d"),
]
TIERS = ["low", "medium", "high", "critical"]
SUFFIXES = ["Trading", "Logistics", "Retail", "Foods", "Labs", "Travel", "Media", "Works"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS partners (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dossiers (
    id INTEGER PRIMARY KEY, partner_id TEXT NOT NULL, merchant_name TEXT NOT NULL,
    tier TEXT NOT NULL, risk_score INTEGER NOT NULL, amount_cents INTEGER NOT NULL,
    subject_id TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS subjects (
    id TEXT PRIMARY KEY, partner_id TEXT NOT NULL, full_name TEXT NOT NULL,
    passport_plain TEXT, tin_plain TEXT, passport_ct TEXT, tin_ct TEXT,
    erased INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS subject_keys (
    subject_id TEXT PRIMARY KEY, key_hex TEXT, salt_hex TEXT);
CREATE TABLE IF NOT EXISTS aml_rollups (
    partner_id TEXT NOT NULL, tier TEXT NOT NULL,
    dossier_count INTEGER NOT NULL, total_amount_cents INTEGER NOT NULL,
    PRIMARY KEY (partner_id, tier));
CREATE TABLE IF NOT EXISTS webhook_nonces (
    nonce TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY, event_type TEXT NOT NULL, dossier_id INTEGER NOT NULL,
    actor TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS callback_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, status TEXT NOT NULL);
"""


class Store:
    def __init__(self, path=":memory:"):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    def seed(self, n=2400, seed=417218):
        rng = random.Random(seed)
        cur = self.conn.cursor()
        for pid, name, token in PARTNERS:
            cur.execute(
                "INSERT OR REPLACE INTO partners (id, name, token_hash) VALUES (?, ?, ?)",
                (pid, name, partner_auth.hash_token(token)),
            )
        self.conn.commit()
        for i in range(1, n + 1):
            partner_id = PARTNERS[rng.randrange(len(PARTNERS))][0]
            tier = rng.choices(TIERS, weights=[55, 28, 12, 5])[0]
            merchant = "Merchant %04d %s" % (i, rng.choice(SUFFIXES))
            subject_id = "sub-%04d" % i
            cur.execute(
                "INSERT OR REPLACE INTO dossiers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (i, partner_id, merchant, tier, rng.randrange(1, 100),
                 rng.randrange(1000, 900000), subject_id, "open"),
            )
            pii_vault.enroll_subject(self, {
                "id": subject_id,
                "partner_id": partner_id,
                "full_name": "Subject %04d" % i,
                "passport": "PX%06d" % i,
                "tin": "TIN%06d" % i,
            })
        self.conn.commit()
        self.rebuild_rollups()
        sar_chain.append_event(self, "seed_loaded", 1, "system", {"rows": n, "seed": seed})
        sar_chain.append_event(self, "dossier_approved", 1, "analyst-1", {"decision": "approve"})
        sar_chain.append_event(self, "dossier_escalated", 2, "analyst-2", {"decision": "escalate"})
        self.conn.commit()
        return self

    def rebuild_rollups(self):
        cur = self.conn.cursor()
        cur.execute("DELETE FROM aml_rollups")
        cur.execute(
            "INSERT INTO aml_rollups SELECT partner_id, tier, COUNT(*), SUM(amount_cents) "
            "FROM dossiers GROUP BY partner_id, tier"
        )
        self.conn.commit()

    def aml_rollup(self, partner_id):
        rows = self.conn.execute(
            "SELECT tier, dossier_count, total_amount_cents FROM aml_rollups "
            "WHERE partner_id = ? ORDER BY tier", (partner_id,)
        ).fetchall()
        return {r["tier"]: {"count": r["dossier_count"], "total_cents": r["total_amount_cents"]}
                for r in rows}

    def dump_text(self):
        return "\n".join(self.conn.iterdump())

    def seed_hash(self):
        dossiers = [tuple(r) for r in self.conn.execute(
            "SELECT id, partner_id, merchant_name, tier, risk_score, amount_cents, subject_id, status "
            "FROM dossiers ORDER BY id")]
        rollups = [tuple(r) for r in self.conn.execute(
            "SELECT partner_id, tier, dossier_count, total_amount_cents FROM aml_rollups "
            "ORDER BY partner_id, tier")]
        blob = json.dumps({"dossiers": dossiers, "rollups": rollups},
                          sort_keys=True).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()
