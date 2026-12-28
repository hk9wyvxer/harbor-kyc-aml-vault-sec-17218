"""Partner token authentication.

Baseline flaw: authorize_partner accepts every authenticated partner,
so any partner token can reach any other partner dossier.
"""
import hashlib


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticate(store, token):
    if not token:
        return None
    digest = hash_token(token)
    row = store.conn.execute(
        "SELECT id, token_hash FROM partners WHERE token_hash = ?", (digest,)
    ).fetchone()
    if row is None or row["token_hash"] != digest:
        return None
    return row["id"]


def authorize_partner(request_partner, owner_partner):
    return request_partner is not None
