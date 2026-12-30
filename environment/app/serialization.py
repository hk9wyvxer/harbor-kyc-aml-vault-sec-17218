"""JSON and row serialization helpers with stable ordering.

Canonical output keeps hashes, cache values and HTTP responses aligned
across the sqlite store, PostgreSQL mirror and Redis cache.
"""
import json


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def pretty_json(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True)


def encode_json(value):
    return canonical_json(value).encode("utf-8")


def decode_body(raw):
    if raw is None:
        return b""
    if isinstance(raw, bytes):
        return raw
    return str(raw).encode("utf-8")


def loads_object(raw):
    body = decode_body(raw)
    if not body:
        return {}
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


def loads_object_or_empty(raw):
    try:
        return loads_object(raw)
    except Exception:
        return {}


def row_to_dict(row):
    if row is None:
        return None
    keys = row.keys() if hasattr(row, "keys") else []
    return {key: row[key] for key in keys}


def rows_to_dicts(rows):
    return [row_to_dict(row) for row in rows]


def coerce_int(value, fallback=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def coerce_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def money_major(amount_cents):
    cents = coerce_int(amount_cents)
    sign = "-" if cents < 0 else ""
    cents = abs(cents)
    return "%s%d.%02d" % (sign, cents // 100, cents % 100)


def redact_mapping(value, secret_keys=("password", "secret", "token", "authorization")):
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in secret_keys):
            out[key] = "redacted"
        elif isinstance(item, dict):
            out[key] = redact_mapping(item, secret_keys)
        else:
            out[key] = item
    return out


def stable_fingerprint_material(parts):
    return "\n".join(str(part) for part in parts)


def json_size(value):
    return len(encode_json(value))


def roundtrip(value):
    return json.loads(canonical_json(value))

def serialization_catalog():
    return {
        "json_sort_keys": True,
        "json_separators": "compact",
        "text_encoding": "utf-8",
        "money_unit": "cents",
        "redacted_markers": ["password", "secret", "token", "authorization"],
    }


def mapping_keys(value):
    if not isinstance(value, dict):
        return []
    return sorted(str(key) for key in value)


def truncate_text(value, maximum=160):
    text = str(value)
    if len(text) <= int(maximum):
        return text
    return text[:int(maximum) - 3] + "..."
