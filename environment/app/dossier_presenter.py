"""Presentation normalization for dossier and rollup payloads.

The presenter keeps wire field names stable and coerces numeric fields
to integers. It does not add subject identity fields to dossier reads.
"""
from . import risk_rules, serialization

DOSSIER_FIELDS = ("id", "partner_id", "merchant_name", "tier", "risk_score",
                  "amount_cents", "subject_id", "status")


def present_dossier(dossier):
    if not isinstance(dossier, dict):
        return dossier
    out = {}
    for field in DOSSIER_FIELDS:
        if field in dossier:
            out[field] = dossier[field]
    for field, value in dossier.items():
        if field not in out:
            out[field] = value
    if "id" in out:
        out["id"] = serialization.coerce_int(out["id"])
    if "risk_score" in out:
        out["risk_score"] = serialization.coerce_int(out["risk_score"])
    if "amount_cents" in out:
        out["amount_cents"] = serialization.coerce_int(out["amount_cents"])
    return out


def present_search(rows):
    return [present_dossier(row) for row in rows]


def present_result(result):
    status, body = result
    if isinstance(body, list):
        return int(status), present_search(body)
    if isinstance(body, dict) and "merchant_name" in body:
        return int(status), present_dossier(body)
    return int(status), body


def present_rollup(partner_id, rollup):
    normalized = {}
    for tier, values in sorted((rollup or {}).items()):
        normalized[tier] = {
            "count": serialization.coerce_int(values.get("count", 0)),
            "total_cents": serialization.coerce_int(values.get("total_cents", 0)),
        }
    return {"partner_id": partner_id, "rollup": normalized}


def dossier_annotation(dossier):
    return {
        "flags": risk_rules.dossier_flags(dossier),
        "action": risk_rules.recommended_action(dossier),
        "amount_major": serialization.money_major(dossier.get("amount_cents", 0)),
        "score_band": risk_rules.score_band(dossier.get("risk_score", 0)),
    }


def search_summary(rows):
    tiers = {}
    partners = set()
    for row in rows:
        tiers[row.get("tier")] = tiers.get(row.get("tier"), 0) + 1
        partners.add(row.get("partner_id"))
    return {"rows": len(rows), "tiers": tiers, "partners": sorted(partners)}


def subject_reference(dossier):
    return {"subject_id": dossier.get("subject_id"), "partner_id": dossier.get("partner_id")}

FIELD_LABELS = {
    "id": "Dossier ID",
    "partner_id": "Partner",
    "merchant_name": "Merchant",
    "tier": "AML tier",
    "risk_score": "Risk score",
    "amount_cents": "Amount in cents",
    "subject_id": "Subject reference",
    "status": "Status",
}


def field_catalog():
    return [
        {"field": field, "label": FIELD_LABELS[field]}
        for field in DOSSIER_FIELDS
    ]


def present_dossier_brief(dossier):
    presented = present_dossier(dossier)
    return {
        "id": presented.get("id"),
        "merchant_name": presented.get("merchant_name"),
        "tier": presented.get("tier"),
        "status": presented.get("status"),
        "amount_major": serialization.money_major(presented.get("amount_cents", 0)),
    }
