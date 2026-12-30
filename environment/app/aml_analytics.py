"""AML rollup analytics derived from exact tier aggregates."""
from . import risk_rules


def rollup_totals(rollup):
    count = 0
    cents = 0
    for values in (rollup or {}).values():
        count += int(values.get("count", 0))
        cents += int(values.get("total_cents", 0))
    return {"dossier_count": count, "total_cents": cents}


def tier_shares(rollup):
    totals = rollup_totals(rollup)
    denominator = totals["dossier_count"] or 1
    return {
        tier: round(int(values.get("count", 0)) / denominator, 6)
        for tier, values in sorted((rollup or {}).items())
    }


def average_amounts(rollup):
    out = {}
    for tier, values in sorted((rollup or {}).items()):
        count = int(values.get("count", 0))
        out[tier] = int(values.get("total_cents", 0)) // count if count else 0
    return out


def concentration(rollup):
    shares = tier_shares(rollup)
    if not shares:
        return {"tier": None, "share": 0.0}
    tier = max(shares, key=lambda name: shares[name])
    return {"tier": tier, "share": shares[tier]}


def elevated_share(rollup):
    totals = rollup_totals(rollup)
    elevated = 0
    for tier in ("high", "critical"):
        elevated += int((rollup or {}).get(tier, {}).get("count", 0))
    denominator = totals["dossier_count"] or 1
    return round(elevated / denominator, 6)


def summarize_rollup(partner_id, rollup):
    return {
        "partner_id": partner_id,
        "totals": rollup_totals(rollup),
        "tier_shares": tier_shares(rollup),
        "average_amount_cents": average_amounts(rollup),
        "concentration": concentration(rollup),
        "elevated_share": elevated_share(rollup),
        "weighted_exposure": risk_rules.weighted_exposure(rollup),
        "highest_tier": risk_rules.highest_tier(rollup),
    }


def compare_rollups(left, right):
    left_totals = rollup_totals(left)
    right_totals = rollup_totals(right)
    return {
        "count_delta": left_totals["dossier_count"] - right_totals["dossier_count"],
        "cents_delta": left_totals["total_cents"] - right_totals["total_cents"],
        "same_totals": left_totals == right_totals,
    }


def empty_rollup():
    return {tier: {"count": 0, "total_cents": 0}
            for tier in ("low", "medium", "high", "critical")}

def tier_order():
    return ["low", "medium", "high", "critical"]


def ordered_rollup(rollup):
    return [
        {"tier": tier,
         "count": int((rollup or {}).get(tier, {}).get("count", 0)),
         "total_cents": int((rollup or {}).get(tier, {}).get("total_cents", 0))}
        for tier in tier_order()
    ]


def exposure_band(rollup):
    elevated = elevated_share(rollup)
    if elevated >= 0.25:
        return "concentrated-elevated"
    if elevated >= 0.15:
        return "material-elevated"
    if elevated >= 0.05:
        return "moderate-elevated"
    return "limited-elevated"


def analytics_catalog():
    return {
        "measures": ["totals", "tier_shares", "average_amount_cents",
                     "concentration", "elevated_share", "weighted_exposure"],
        "tier_order": tier_order(),
        "currency_unit": "cents",
        "rounding": "six decimal places for shares",
    }
