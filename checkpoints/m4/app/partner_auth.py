"""Partner token authentication with strict partner isolation."""
import hashlib
import hmac


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticate(store, token):
    if not token:
        return None
    digest = hash_token(token)
    for row in store.conn.execute("SELECT id, token_hash FROM partners").fetchall():
        if hmac.compare_digest(row["token_hash"], digest):
            return row["id"]
    return None


def authorize_partner(request_partner, owner_partner):
    if request_partner is None or owner_partner is None:
        return False
    return hmac.compare_digest(str(request_partner), str(owner_partner))
