"""Subject PII storage and GDPR erasure.

Baseline flaws: passport and TIN are stored in plaintext columns and
erasure only flips a flag, leaving the plaintext recoverable from a
raw database dump.
"""


def enroll_subject(store, subject):
    store.conn.execute(
        "INSERT OR REPLACE INTO subjects "
        "(id, partner_id, full_name, passport_plain, tin_plain, passport_ct, tin_ct, erased) "
        "VALUES (?, ?, ?, ?, ?, NULL, NULL, 0)",
        (subject["id"], subject["partner_id"], subject["full_name"],
         subject["passport"], subject["tin"]),
    )
    store.conn.execute(
        "INSERT OR REPLACE INTO subject_keys (subject_id, key_hex, salt_hex) VALUES (?, NULL, NULL)",
        (subject["id"],),
    )
    store.conn.commit()


def reveal_pii(store, subject_id):
    row = store.conn.execute(
        "SELECT passport_plain, tin_plain FROM subjects WHERE id = ?", (subject_id,)
    ).fetchone()
    if row is None:
        raise LookupError("subject not found")
    return {"passport": row["passport_plain"], "tin": row["tin_plain"]}


def erase_subject(store, partner_id, subject_id):
    row = store.conn.execute(
        "SELECT partner_id FROM subjects WHERE id = ?", (subject_id,)
    ).fetchone()
    if row is None:
        return 404, {"error": "not_found"}
    store.conn.execute("UPDATE subjects SET erased = 1 WHERE id = ?", (subject_id,))
    store.conn.commit()
    return 200, {"erased": subject_id}
