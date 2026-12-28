"""Dossier read and search.

Fix: every query binds parameters, search is scoped to the calling
partner, LIKE wildcards in user input are escaped, and a dossier owned
by another partner returns 403 while a missing dossier returns 404.
"""
from . import partner_auth

COLUMNS = "id, partner_id, merchant_name, tier, risk_score, amount_cents, subject_id, status"


def _row_dict(row):
    return {key: row[key] for key in row.keys()}


def _valid_id(dossier_id):
    if isinstance(dossier_id, int):
        return dossier_id
    if isinstance(dossier_id, str) and dossier_id.isdigit():
        return int(dossier_id)
    return None


def get_dossier(store, partner_id, dossier_id):
    if partner_id is None:
        return 401, {"error": "unauthenticated"}
    ident = _valid_id(dossier_id)
    if ident is None:
        return 400, {"error": "invalid_id"}
    row = store.conn.execute(
        "SELECT %s FROM dossiers WHERE id = ?" % COLUMNS, (ident,)
    ).fetchone()
    if row is None:
        return 404, {"error": "not_found"}
    if not partner_auth.authorize_partner(partner_id, row["partner_id"]):
        return 403, {"error": "forbidden"}
    return 200, _row_dict(row)


def _escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_dossiers(store, partner_id, query="", tier=None):
    if partner_id is None:
        return 401, {"error": "unauthenticated"}
    pattern = "%" + _escape_like(query or "") + "%"
    sql = ("SELECT %s FROM dossiers WHERE partner_id = ? "
           "AND merchant_name LIKE ? ESCAPE '\\'" % COLUMNS)
    params = [partner_id, pattern]
    if tier:
        sql += " AND tier = ?"
        params.append(tier)
    sql += " ORDER BY id LIMIT 200"
    rows = store.conn.execute(sql, params).fetchall()
    return 200, [_row_dict(r) for r in rows]
