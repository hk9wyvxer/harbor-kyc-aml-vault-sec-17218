"""Dossier read and search.

Baseline flaws: no partner isolation (BOLA) and SQL built by string
interpolation, so filter values can change the query structure.
"""
from . import partner_auth

COLUMNS = "id, partner_id, merchant_name, tier, risk_score, amount_cents, subject_id, status"


def _row_dict(row):
    return {key: row[key] for key in row.keys()}


def get_dossier(store, partner_id, dossier_id):
    if not partner_auth.authorize_partner(partner_id, None):
        return 401, {"error": "unauthenticated"}
    sql = "SELECT %s FROM dossiers WHERE id = %s" % (COLUMNS, dossier_id)
    row = store.conn.execute(sql).fetchone()
    if row is None:
        return 404, {"error": "not_found"}
    return 200, _row_dict(row)


def search_dossiers(store, partner_id, query="", tier=None):
    if not partner_auth.authorize_partner(partner_id, None):
        return 401, {"error": "unauthenticated"}
    sql = "SELECT %s FROM dossiers WHERE merchant_name LIKE '%%%s%%'" % (COLUMNS, query)
    if tier:
        sql += " AND tier = '%s'" % tier
    sql += " ORDER BY id LIMIT 200"
    rows = store.conn.execute(sql).fetchall()
    return 200, [_row_dict(r) for r in rows]
