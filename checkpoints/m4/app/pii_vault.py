"""Subject PII vault: per-subject AES-256-GCM with crypto-shredding.

Each subject gets a random 256-bit key held in the subject_keys table,
which stands in for a KMS key store. Passport and TIN are stored only
as base64 nonce, tag and ciphertext. GDPR erasure deletes the subject
key and salt rows, so the remaining ciphertext cannot be decrypted
from a raw database dump. AML rollup rows are untouched by erasure.
"""
import base64
import secrets

from . import aes_gcm


def _seal(key, subject_id, field, value):
    nonce = secrets.token_bytes(12)
    aad = ("%s:%s" % (subject_id, field)).encode("utf-8")
    ciphertext, tag = aes_gcm.encrypt(key, nonce, value.encode("utf-8"), aad)
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def _open(key, subject_id, field, sealed):
    raw = base64.b64decode(sealed.encode("ascii"))
    nonce, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
    aad = ("%s:%s" % (subject_id, field)).encode("utf-8")
    return aes_gcm.decrypt(key, nonce, ciphertext, tag, aad).decode("utf-8")


def enroll_subject(store, subject):
    key = secrets.token_bytes(32)
    salt = secrets.token_bytes(16)
    store.conn.execute(
        "INSERT OR REPLACE INTO subjects "
        "(id, partner_id, full_name, passport_plain, tin_plain, passport_ct, tin_ct, erased) "
        "VALUES (?, ?, ?, NULL, NULL, ?, ?, 0)",
        (subject["id"], subject["partner_id"], subject["full_name"],
         _seal(key, subject["id"], "passport", subject["passport"]),
         _seal(key, subject["id"], "tin", subject["tin"])),
    )
    store.conn.execute(
        "INSERT OR REPLACE INTO subject_keys (subject_id, key_hex, salt_hex) VALUES (?, ?, ?)",
        (subject["id"], key.hex(), salt.hex()),
    )
    store.conn.commit()


def reveal_pii(store, subject_id):
    row = store.conn.execute(
        "SELECT passport_ct, tin_ct, erased FROM subjects WHERE id = ?", (subject_id,)
    ).fetchone()
    if row is None or row["erased"]:
        raise LookupError("subject not found or erased")
    key_row = store.conn.execute(
        "SELECT key_hex FROM subject_keys WHERE subject_id = ?", (subject_id,)
    ).fetchone()
    if key_row is None or not key_row["key_hex"]:
        raise LookupError("subject key shredded")
    key = bytes.fromhex(key_row["key_hex"])
    return {
        "passport": _open(key, subject_id, "passport", row["passport_ct"]),
        "tin": _open(key, subject_id, "tin", row["tin_ct"]),
    }


def erase_subject(store, partner_id, subject_id):
    row = store.conn.execute(
        "SELECT partner_id FROM subjects WHERE id = ?", (subject_id,)
    ).fetchone()
    if row is None:
        return 404, {"error": "not_found"}
    if partner_id != row["partner_id"]:
        return 403, {"error": "forbidden"}
    store.conn.execute("DELETE FROM subject_keys WHERE subject_id = ?", (subject_id,))
    store.conn.execute(
        "UPDATE subjects SET erased = 1, passport_plain = NULL, tin_plain = NULL WHERE id = ?",
        (subject_id,),
    )
    store.conn.commit()
    return 200, {"erased": subject_id}
