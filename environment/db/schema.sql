-- PostgreSQL 16 mirror of the sqlite store schema.
-- Local offline runs use sqlite; this file keeps container parity.
CREATE TABLE IF NOT EXISTS partners (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dossiers (
    id INTEGER PRIMARY KEY,
    partner_id TEXT NOT NULL REFERENCES partners(id),
    merchant_name TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('low', 'medium', 'high', 'critical')),
    risk_score INTEGER NOT NULL,
    amount_cents BIGINT NOT NULL,
    subject_id TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dossiers_partner_idx ON dossiers (partner_id, tier);
CREATE TABLE IF NOT EXISTS subjects (
    id TEXT PRIMARY KEY,
    partner_id TEXT NOT NULL REFERENCES partners(id),
    full_name TEXT NOT NULL,
    passport_plain TEXT,
    tin_plain TEXT,
    passport_ct TEXT,
    tin_ct TEXT,
    erased BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS subject_keys (
    subject_id TEXT PRIMARY KEY REFERENCES subjects(id),
    key_hex TEXT,
    salt_hex TEXT
);
CREATE TABLE IF NOT EXISTS aml_rollups (
    partner_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    dossier_count INTEGER NOT NULL,
    total_amount_cents BIGINT NOT NULL,
    PRIMARY KEY (partner_id, tier)
);
CREATE TABLE IF NOT EXISTS webhook_nonces (
    nonce TEXT PRIMARY KEY,
    seen_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    dossier_id INTEGER NOT NULL,
    actor TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS callback_log (
    id BIGSERIAL PRIMARY KEY,
    url TEXT NOT NULL,
    status TEXT NOT NULL
);
