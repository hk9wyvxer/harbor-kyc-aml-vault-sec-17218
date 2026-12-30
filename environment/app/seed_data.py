"""Deterministic synthetic seed catalog and fixture manifest loading.

The catalog is the single source for partner names, tier weights and
merchant suffixes. Fixture JSON in the repository mirrors the manifest
for container packaging. No real customer values appear here.
"""
import json
import os

PARTNERS = [
    ("partner-a", "AlphaPay", "partner-token-a"),
    ("partner-b", "BetaSettle", "partner-token-b"),
    ("partner-c", "GammaRails", "partner-token-c"),
    ("partner-d", "DeltaClear", "partner-token-d"),
]
TIERS = ["low", "medium", "high", "critical"]
TIER_WEIGHTS = [55, 28, 12, 5]
SUFFIXES = ["Trading", "Logistics", "Retail", "Foods", "Labs", "Travel", "Media", "Works"]
DEFAULT_ROWS = 2400
DEFAULT_SEED = 417218


def partner_ids():
    return [item[0] for item in PARTNERS]


def partner_names():
    return {item[0]: item[1] for item in PARTNERS}


def partner_token(partner_id):
    for pid, _name, token in PARTNERS:
        if pid == partner_id:
            return token
    return ""


def merchant_name(index, suffix):
    return "Merchant %04d %s" % (int(index), suffix)


def subject_id(index):
    return "sub-%04d" % int(index)


def subject_name(index):
    return "Subject %04d" % int(index)


def passport_value(index):
    return "PX%06d" % int(index)


def tin_value(index):
    return "TIN%06d" % int(index)


def subject_payload(index, partner_id):
    return {
        "id": subject_id(index),
        "partner_id": partner_id,
        "full_name": subject_name(index),
        "passport": passport_value(index),
        "tin": tin_value(index),
    }


def manifest(rows=DEFAULT_ROWS, seed=DEFAULT_SEED):
    return {
        "seed": int(seed),
        "rows": int(rows),
        "partners": partner_ids(),
        "tiers": list(TIERS),
        "tier_weights": list(TIER_WEIGHTS),
        "suffixes": list(SUFFIXES),
        "synthetic": True,
    }


def fixture_candidates(configured_dir=""):
    candidates = []
    if configured_dir:
        candidates.append(os.path.join(configured_dir, "seed_manifest.json"))
    candidates.append("/workspace/fixtures/seed_manifest.json")
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "..", "..", "fixtures", "seed_manifest.json"))
    candidates.append(os.path.join(os.getcwd(), "fixtures", "seed_manifest.json"))
    return candidates


def load_fixture_manifest(configured_dir=""):
    for path in fixture_candidates(configured_dir):
        try:
            with open(path, encoding="utf-8") as handle:
                parsed = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(parsed, dict) and parsed.get("seed") == DEFAULT_SEED:
            return parsed
    return manifest()


def manifest_matches(configured_dir="", rows=DEFAULT_ROWS, seed=DEFAULT_SEED):
    loaded = load_fixture_manifest(configured_dir)
    return loaded.get("seed") == int(seed) and loaded.get("rows") == int(rows)


def expected_tier_share():
    total = float(sum(TIER_WEIGHTS))
    return {tier: round(weight / total, 6) for tier, weight in zip(TIERS, TIER_WEIGHTS)}

PARTNER_PROFILES = {
    "partner-a": {"name": "AlphaPay", "segment": "card acquiring"},
    "partner-b": {"name": "BetaSettle", "segment": "settlement services"},
    "partner-c": {"name": "GammaRails", "segment": "payment rails"},
    "partner-d": {"name": "DeltaClear", "segment": "clearing services"},
}


def partner_profiles():
    return {pid: dict(profile) for pid, profile in sorted(PARTNER_PROFILES.items())}


def seed_catalog():
    return {
        "partners": partner_profiles(),
        "tiers": list(TIERS),
        "tier_weights": list(TIER_WEIGHTS),
        "merchant_suffixes": list(SUFFIXES),
        "default_rows": DEFAULT_ROWS,
        "default_seed": DEFAULT_SEED,
        "synthetic_subject_pattern": "sub- plus zero padded index",
        "synthetic_passport_pattern": "PX plus zero padded index",
        "synthetic_tin_pattern": "TIN plus zero padded index",
    }
