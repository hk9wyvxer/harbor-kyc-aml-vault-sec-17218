"""PostgreSQL mirror writer using the pg8000 DB-API driver.

The sqlite store remains the route facing transactional store for the
seeded task. When PGHOST is configured this module connects through
pg8000.dbapi over TCP and mirrors every table into PostgreSQL 16 so
live verification can inspect real rows, constraints and ciphertext.
Connections and cursors are closed in finally blocks on every path.
"""
from . import metrics

TABLE_COLUMNS = {
    "partners": ["id", "name", "token_hash"],
    "dossiers": ["id", "partner_id", "merchant_name", "tier", "risk_score",
                 "amount_cents", "subject_id", "status"],
    "subjects": ["id", "partner_id", "full_name", "passport_plain", "tin_plain",
                 "passport_ct", "tin_ct", "erased"],
    "subject_keys": ["subject_id", "key_hex", "salt_hex"],
    "aml_rollups": ["partner_id", "tier", "dossier_count", "total_amount_cents"],
    "webhook_nonces": ["nonce", "seen_at"],
    "audit_chain": ["seq", "event_type", "dossier_id", "actor", "payload",
                    "prev_hash", "hash"],
    "callback_log": ["id", "url", "status"],
}
DELETE_ORDER = ["callback_log", "audit_chain", "webhook_nonces", "aml_rollups",
                "subject_keys", "subjects", "dossiers", "partners"]
INSERT_ORDER = ["partners", "dossiers", "subjects", "subject_keys", "aml_rollups",
                "webhook_nonces", "audit_chain", "callback_log"]


class PgStore:
    """Mirror operations for one runtime configuration."""

    def __init__(self, config):
        self.config = config

    @property
    def live(self):
        return bool(self.config and self.config.pg_enabled)

    def _connect(self):
        import pg8000.dbapi
        return pg8000.dbapi.connect(**self.config.pg_connect_kwargs())

    def ping(self):
        if not self.live:
            metrics.record_infra("postgres", True)
            return True
        conn = self._connect()
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT 1")
            row = cursor.fetchone()
            ok = bool(row and int(row[0]) == 1)
            metrics.record_infra("postgres", ok)
            return ok
        finally:
            if cursor is not None:
                cursor.close()
            conn.close()

    def table_counts(self):
        if not self.live:
            return {}
        conn = self._connect()
        cursor = None
        try:
            cursor = conn.cursor()
            counts = {}
            for table in INSERT_ORDER:
                cursor.execute("SELECT COUNT(*) FROM " + table)
                counts[table] = int(cursor.fetchone()[0])
            return counts
        finally:
            if cursor is not None:
                cursor.close()
            conn.close()

    def _rows(self, store, table):
        columns = TABLE_COLUMNS[table]
        sql = "SELECT %s FROM %s" % (", ".join(columns), table)
        order = columns[0]
        if table == "aml_rollups":
            order = "partner_id, tier"
        rows = store.conn.execute(sql + " ORDER BY " + order).fetchall()
        converted = []
        for row in rows:
            values = []
            for column in columns:
                value = row[column]
                if table == "subjects" and column == "erased":
                    value = bool(value)
                values.append(value)
            converted.append(tuple(values))
        return converted

    def _replace_table(self, cursor, store, table):
        columns = TABLE_COLUMNS[table]
        rows = self._rows(store, table)
        placeholders = ", ".join(["%s"] * len(columns))
        sql = "INSERT INTO %s (%s) VALUES (%s)" % (table, ", ".join(columns), placeholders)
        for row in rows:
            cursor.execute(sql, row)
        metrics.record_sync(table, len(rows))
        return len(rows)

    def sync_all(self, store):
        if not self.live:
            return {"live": False, "tables": {}}
        conn = self._connect()
        cursor = None
        try:
            cursor = conn.cursor()
            for table in DELETE_ORDER:
                cursor.execute("DELETE FROM " + table)
            counts = {}
            for table in INSERT_ORDER:
                counts[table] = self._replace_table(cursor, store, table)
            conn.commit()
            return {"live": True, "tables": counts}
        except Exception:
            conn.rollback()
            raise
        finally:
            if cursor is not None:
                cursor.close()
            conn.close()

    def sync_tables(self, store, tables):
        wanted = [table for table in INSERT_ORDER if table in set(tables)]
        if not self.live or not wanted:
            return {"live": self.live, "tables": {}}
        conn = self._connect()
        cursor = None
        try:
            cursor = conn.cursor()
            for table in reversed(wanted):
                cursor.execute("DELETE FROM " + table)
            counts = {}
            for table in wanted:
                counts[table] = self._replace_table(cursor, store, table)
            conn.commit()
            return {"live": True, "tables": counts}
        except Exception:
            conn.rollback()
            raise
        finally:
            if cursor is not None:
                cursor.close()
            conn.close()

    def sync_subject(self, store, subject_id):
        if not self.live:
            return {"live": False, "subject_id": subject_id}
        subject = store.conn.execute(
            "SELECT id, partner_id, full_name, passport_plain, tin_plain, "
            "passport_ct, tin_ct, erased FROM subjects WHERE id = ?",
            (subject_id,)).fetchone()
        key_row = store.conn.execute(
            "SELECT subject_id, key_hex, salt_hex FROM subject_keys WHERE subject_id = ?",
            (subject_id,)).fetchone()
        conn = self._connect()
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM subject_keys WHERE subject_id = %s", (subject_id,))
            if subject is not None:
                cursor.execute(
                    "INSERT INTO subjects (id, partner_id, full_name, passport_plain, "
                    "tin_plain, passport_ct, tin_ct, erased) VALUES "
                    "(%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET "
                    "partner_id = EXCLUDED.partner_id, full_name = EXCLUDED.full_name, "
                    "passport_plain = EXCLUDED.passport_plain, tin_plain = EXCLUDED.tin_plain, "
                    "passport_ct = EXCLUDED.passport_ct, tin_ct = EXCLUDED.tin_ct, "
                    "erased = EXCLUDED.erased",
                    (subject["id"], subject["partner_id"], subject["full_name"],
                     subject["passport_plain"], subject["tin_plain"],
                     subject["passport_ct"], subject["tin_ct"], bool(subject["erased"])))
            if key_row is not None:
                cursor.execute(
                    "INSERT INTO subject_keys (subject_id, key_hex, salt_hex) "
                    "VALUES (%s, %s, %s)",
                    (key_row["subject_id"], key_row["key_hex"], key_row["salt_hex"]))
            conn.commit()
            metrics.record_sync("subjects", 1 if subject is not None else 0)
            return {"live": True, "subject_id": subject_id, "key_present": key_row is not None}
        except Exception:
            conn.rollback()
            raise
        finally:
            if cursor is not None:
                cursor.close()
            conn.close()


def pg_for(config):
    return PgStore(config)


def known_tables():
    return list(INSERT_ORDER)
