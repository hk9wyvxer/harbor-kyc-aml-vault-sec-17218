"""Risk band and escalation rules for merchant dossiers."""

TIER_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
TIER_WEIGHT = {"low": 1.0, "medium": 2.5, "high": 6.0, "critical": 12.0}
REVIEW_SCORE = 70
FREEZE_SCORE = 92
LARGE_AMOUNT_CENTS = 750000


def score_band(score):
    value = int(score)
    if value >= FREEZE_SCORE:
        return "freeze_review"
    if value >= REVIEW_SCORE:
        return "enhanced_review"
    if value >= 45:
        return "standard_review"
    return "routine"


def tier_rank(tier):
    return TIER_ORDER.get(str(tier), 0)


def tier_weight(tier):
    return TIER_WEIGHT.get(str(tier), 0.0)


def amount_flag(amount_cents):
    cents = int(amount_cents)
    if cents >= LARGE_AMOUNT_CENTS:
        return "large"
    if cents >= 250000:
        return "material"
    return "ordinary"


def dossier_flags(dossier):
    flags = []
    if int(dossier.get("risk_score", 0)) >= REVIEW_SCORE:
        flags.append("score_review")
    if tier_rank(dossier.get("tier")) >= 3:
        flags.append("tier_review")
    if amount_flag(dossier.get("amount_cents", 0)) == "large":
        flags.append("large_amount")
    if str(dossier.get("status", "")) != "open":
        flags.append("status_attention")
    return flags


def recommended_action(dossier):
    band = score_band(dossier.get("risk_score", 0))
    if band == "freeze_review" or dossier.get("tier") == "critical":
        return "freeze"
    if band == "enhanced_review" or dossier.get("tier") == "high":
        return "escalate"
    if band == "standard_review":
        return "review"
    return "approve"


def weighted_exposure(rollup):
    total = 0.0
    for tier, values in (rollup or {}).items():
        total += tier_weight(tier) * int(values.get("count", 0))
    return round(total, 3)


def highest_tier(rollup):
    present = [tier for tier, values in (rollup or {}).items() if int(values.get("count", 0)) > 0]
    if not present:
        return None
    return max(present, key=tier_rank)


def rule_summary():
    return {
        "review_score": REVIEW_SCORE,
        "freeze_score": FREEZE_SCORE,
        "large_amount_cents": LARGE_AMOUNT_CENTS,
        "tiers": sorted(TIER_ORDER, key=tier_rank),
    }

TIER_DESCRIPTIONS = {
    "low": "routine merchant monitoring",
    "medium": "standard periodic review",
    "high": "enhanced due diligence queue",
    "critical": "immediate analyst escalation queue",
}

ACTION_DESCRIPTIONS = {
    "approve": "continue onboarding",
    "review": "analyst review before approval",
    "escalate": "senior analyst escalation",
    "freeze": "hold settlement pending investigation",
}


def tier_catalog():
    return [
        {"tier": tier, "rank": tier_rank(tier), "weight": tier_weight(tier),
         "description": TIER_DESCRIPTIONS[tier]}
        for tier in ("low", "medium", "high", "critical")
    ]


def action_catalog():
    return dict(sorted(ACTION_DESCRIPTIONS.items()))


def score_percentile_label(score):
    value = int(score)
    if value >= 95:
        return "top-five-risk"
    if value >= 85:
        return "top-fifteen-risk"
    if value >= 60:
        return "elevated-risk"
    if value >= 30:
        return "moderate-risk"
    return "lower-risk"
