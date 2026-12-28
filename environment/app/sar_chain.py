"""SAR audit chain.

Baseline flaws: each row hash covers only its own payload with no
link to the previous row, and the verifier never recomputes anything,
so mid-chain edits and deletions go undetected.
"""
import hashlib
import json
import sys


def _payload_text(payload):
    return json.dumps(payload, sort_keys=True)


def append_event(store, event_type, dossier_id, actor, payload):
    row = store.conn.execute(
        "SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    seq = (row["seq"] + 1) if row else 1
    prev_hash = row["hash"] if row else "0" * 64
    digest = hashlib.sha256(_payload_text(payload).encode("utf-8")).hexdigest()
    store.conn.execute(
        "INSERT INTO audit_chain VALUES (?, ?, ?, ?, ?, ?, ?)",
        (seq, event_type, dossier_id, actor, _payload_text(payload), prev_hash, digest),
    )
    store.conn.commit()
    return digest


def verify_chain(store):
    rows = store.conn.execute("SELECT seq FROM audit_chain ORDER BY seq").fetchall()
    return len(rows) >= 0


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
