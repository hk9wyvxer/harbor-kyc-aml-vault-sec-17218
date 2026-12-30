"""SAR chain export summaries without exposing subject identity data."""
from . import sar_chain, serialization


def chain_rows(store):
    rows = store.conn.execute(
        "SELECT seq, event_type, dossier_id, actor, payload, prev_hash, hash "
        "FROM audit_chain ORDER BY seq").fetchall()
    return [serialization.row_to_dict(row) for row in rows]


def event_counts(store):
    counts = {}
    for row in chain_rows(store):
        counts[row["event_type"]] = counts.get(row["event_type"], 0) + 1
    return dict(sorted(counts.items()))


def chain_head(store):
    row = store.conn.execute(
        "SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
    if row is None:
        return {"seq": 0, "hash": None}
    return {"seq": int(row["seq"]), "hash": row["hash"]}


def chain_summary(store):
    rows = chain_rows(store)
    actors = sorted({row["actor"] for row in rows})
    dossiers = sorted({int(row["dossier_id"]) for row in rows})
    return {
        "events": len(rows),
        "event_counts": event_counts(store),
        "actors": actors,
        "dossier_ids": dossiers,
        "head": chain_head(store),
        "chain_ok": sar_chain.verify_chain(store),
    }


def export_events(store, limit=100):
    rows = chain_rows(store)[:max(0, int(limit))]
    return [
        {
            "seq": row["seq"],
            "event_type": row["event_type"],
            "dossier_id": row["dossier_id"],
            "actor": row["actor"],
            "hash": row["hash"],
            "prev_hash": row["prev_hash"],
        }
        for row in rows
    ]


def sequence_gaps(store):
    seqs = [int(row["seq"]) for row in chain_rows(store)]
    if not seqs:
        return []
    expected = set(range(1, max(seqs) + 1))
    return sorted(expected.difference(seqs))


def export_json(store):
    return serialization.canonical_json({"summary": chain_summary(store),
                                         "events": export_events(store)})

def actor_summary(store):
    summary = {}
    for row in chain_rows(store):
        actor = row["actor"]
        item = summary.setdefault(actor, {"events": 0, "event_types": {}})
        item["events"] += 1
        item["event_types"][row["event_type"]] = (
            item["event_types"].get(row["event_type"], 0) + 1)
    return dict(sorted(summary.items()))


def export_catalog():
    return {
        "fields": ["seq", "event_type", "dossier_id", "actor", "hash", "prev_hash"],
        "payload_included": False,
        "subject_identity_included": False,
        "ordering": "sequence ascending",
    }
