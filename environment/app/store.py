"""SQLite store and deterministic synthetic seed.

Route transactions use sqlite. Configured deployments mirror the
same tables into PostgreSQL through the pg_store module. Seeded
values are synthetic and generated from the seed catalog.
"""
import hashlib
import json
import random
import sqlite3

from . import partner_auth, pii_vault, sar_chain, seed_data, serialization, validation

PARTNERS = seed_data.PARTNERS
TIERS = seed_data.TIERS
TIER_WEIGHTS = seed_data.TIER_WEIGHTS
SUFFIXES = seed_data.SUFFIXES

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
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    def reset_tables(self):
        for table in ("callback_log", "audit_chain", "webhook_nonces",
                      "aml_rollups", "subject_keys", "subjects",
                      "dossiers", "partners"):
            self.conn.execute("DELETE FROM " + table)
        self.conn.commit()
        return self

    def table_counts(self):
        counts = {}
        for table in ("partners", "dossiers", "subjects", "subject_keys",
                      "aml_rollups", "webhook_nonces", "audit_chain",
                      "callback_log"):
            row = self.conn.execute(
                "SELECT COUNT(*) AS c FROM " + table).fetchone()
            counts[table] = int(row["c"])
        return counts

    def seed(self, n=2400, seed=417218):
        self.reset_tables()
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
            tier = rng.choices(TIERS, weights=TIER_WEIGHTS)[0]
            merchant = seed_data.merchant_name(i, rng.choice(SUFFIXES))
            subject_id = seed_data.subject_id(i)
            cur.execute(
                "INSERT OR REPLACE INTO dossiers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (i, partner_id, merchant, tier, rng.randrange(1, 100),
                 rng.randrange(1000, 900000), subject_id, "open"),
            )
            payload = seed_data.subject_payload(i, partner_id)
            problems = validation.validate_subject_payload(payload)
            if problems:
                raise ValueError(serialization.canonical_json(problems))
            pii_vault.enroll_subject(self, payload)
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
        blob = serialization.encode_json({"dossiers": dossiers, "rollups": rollups})
        return hashlib.sha256(blob).hexdigest()
