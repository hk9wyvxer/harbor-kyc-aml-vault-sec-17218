"""SAR audit chain: SHA-256 hash chain over every event field.

Each row hash covers the previous hash, sequence number, event type,
dossier id, actor and canonical payload. The verifier replays the
chain and fails on any mid-chain edit, deletion, insertion or reorder.
"""
import hashlib
import json
import sys

GENESIS = "0" * 64


def _payload_text(payload):
    return json.dumps(payload, sort_keys=True)


def _digest(prev_hash, seq, event_type, dossier_id, actor, payload_text):
    material = "|".join([prev_hash, str(seq), event_type, str(dossier_id), actor, payload_text])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_event(store, event_type, dossier_id, actor, payload):
    row = store.conn.execute(
        "SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    seq = (row["seq"] + 1) if row else 1
    prev_hash = row["hash"] if row else GENESIS
    payload_text = _payload_text(payload)
    digest = _digest(prev_hash, seq, event_type, dossier_id, actor, payload_text)
    store.conn.execute(
        "INSERT INTO audit_chain VALUES (?, ?, ?, ?, ?, ?, ?)",
        (seq, event_type, dossier_id, actor, payload_text, prev_hash, digest),
    )
    store.conn.commit()
    return digest


def verify_chain(store):
    rows = store.conn.execute(
        "SELECT seq, event_type, dossier_id, actor, payload, prev_hash, hash "
        "FROM audit_chain ORDER BY seq"
    ).fetchall()
    prev_hash = GENESIS
    for expected_seq, row in enumerate(rows, start=1):
        if row["seq"] != expected_seq:
            return False
        if row["prev_hash"] != prev_hash:
            return False
        digest = _digest(row["prev_hash"], row["seq"], row["event_type"],
                         row["dossier_id"], row["actor"], row["payload"])
        if digest != row["hash"]:
            return False
        prev_hash = row["hash"]
    return True


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] != "verify":
        print("usage: python3 -m app.sar_chain verify <db-path>")
        return 2
    from .store import Store
    store = Store(argv[1])
    ok = verify_chain(store)
    print("chain_ok=%s" % ok)
    store.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
