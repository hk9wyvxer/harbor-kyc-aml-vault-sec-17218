"""Input validation helpers for identifiers and route fields.

Validation is deliberately narrow and deterministic. It checks shape
and bounds only. Ownership, signature and address policy live in the
domain modules that own those decisions.
"""
import re

PARTNER_PATTERN = re.compile(r"^partner-[a-z0-9][a-z0-9-]{0,31}$")
SUBJECT_PATTERN = re.compile(r"^sub-[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
TIER_VALUES = ("low", "medium", "high", "critical")
EVENT_VALUES = ("seed_loaded", "dossier_approved", "dossier_escalated",
                "approve", "escalate", "freeze", "review", "note")
MAX_QUERY_LENGTH = 160
MAX_NONCE_LENGTH = 128
MAX_ACTOR_LENGTH = 80


def clean_text(value, maximum=MAX_QUERY_LENGTH):
    text = "" if value is None else str(value)
    text = text.replace("\x00", "").strip()
    return text[:maximum]


def valid_partner_id(value):
    return isinstance(value, str) and bool(PARTNER_PATTERN.match(value))


def valid_subject_id(value):
    return isinstance(value, str) and bool(SUBJECT_PATTERN.match(value))


def parse_dossier_id(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = clean_text(value, 32)
    if text.isdigit():
        number = int(text)
        return number if number > 0 else None
    return None


def valid_tier(value):
    return value is None or value in TIER_VALUES


def normalize_tier(value):
    text = clean_text(value, 24).lower()
    return text if text in TIER_VALUES else None


def normalize_query(value):
    return clean_text(value, MAX_QUERY_LENGTH)


def valid_nonce(value):
    text = clean_text(value, MAX_NONCE_LENGTH + 1)
    return 8 <= len(text) <= MAX_NONCE_LENGTH and "\n" not in text and "\r" not in text


def parse_timestamp(value):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number < 0 or number > 4102444800:
        return None
    return number


def valid_event_type(value):
    return clean_text(value, 48) in EVENT_VALUES


def normalize_event_type(value):
    text = clean_text(value, 48)
    return text if text in EVENT_VALUES else "note"


def normalize_actor(value, fallback):
    text = clean_text(value, MAX_ACTOR_LENGTH)
    return text or fallback


def validate_search(query, tier):
    problems = []
    if query is not None and len(str(query)) > MAX_QUERY_LENGTH:
        problems.append("query is too long")
    if tier is not None and tier not in TIER_VALUES:
        problems.append("tier is not recognized")
    return problems


def validate_subject_payload(subject):
    problems = []
    if not isinstance(subject, dict):
        return ["subject must be an object"]
    if not valid_subject_id(str(subject.get("id", ""))):
        problems.append("subject id shape is unsupported")
    if not valid_partner_id(str(subject.get("partner_id", ""))):
        problems.append("partner id shape is unsupported")
    for field in ("full_name", "passport", "tin"):
        if not clean_text(subject.get(field), 200):
            problems.append(field + " is required")
    return problems


def header_value(headers, name):
    wanted = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == wanted:
            return clean_text(value, 4096)
    return ""


def bearer_token(headers):
    raw = header_value(headers, "authorization")
    parts = raw.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def summarize_validation(problems):
    return {"valid": not problems, "problems": list(problems), "count": len(problems)}

FIELD_LIMITS = {
    "merchant_query": 160,
    "partner_id": 40,
    "subject_id": 68,
    "nonce": 128,
    "actor": 80,
    "event_type": 48,
    "tier": 24,
    "authorization": 4096,
}


def field_limit_catalog():
    return dict(sorted(FIELD_LIMITS.items()))


def validate_route_parts(method, route):
    problems = []
    if method not in ("GET", "POST", "DELETE", "PUT", "PATCH"):
        problems.append("method is not supported")
    if not str(route).startswith("/"):
        problems.append("route must start with a slash")
    if len(str(route)) > 512:
        problems.append("route is too long")
    if "\x00" in str(route):
        problems.append("route contains a null byte")
    return problems


def validate_rollup_request(partner_id):
    if not valid_partner_id(str(partner_id or "")):
        return ["partner id is required for rollup"]
    return []
