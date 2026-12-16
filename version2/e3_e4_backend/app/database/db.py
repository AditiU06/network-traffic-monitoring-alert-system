"""Opens the SQLite database. Only Engine 3 (E3) should import this."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA_FILE = Path(__file__).with_name("schema.sql")


def get_connection(db_path: str, busy_timeout: float = 5.0) -> sqlite3.Connection:
    # isolation_level=None -> we control transactions ourselves (see transaction()).
    conn = sqlite3.connect(db_path, timeout=busy_timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row            # rows behave like dicts
    conn.execute("PRAGMA foreign_keys = ON")  # SQLite ignores foreign keys unless this is on
    conn.execute("PRAGMA journal_mode = WAL") # readers don't block the writer
    return conn


def _migrate_network_event(conn: sqlite3.Connection) -> None:
    """Idempotent migration for the network_event table.

    1. ADD any missing columns (simple ALTER TABLE).
    2. If source_ip or destination_ip still carry NOT NULL, recreate the table
       so they become nullable.  All existing data, foreign keys, and indexes
       are preserved.
    """
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(network_event)").fetchall()}
    if not cols:
        return

    # Phase 1 — add columns that may be absent in older databases
    addable = [
        ("uid",                "TEXT"),
        ("history",            "TEXT"),
        ("total_bytes",        "INTEGER"),
        ("total_packets",      "INTEGER"),
        ("bytes_per_packet",   "REAL"),
        ("orig_to_resp_ratio", "REAL"),
        ("log_source",         "TEXT"),
        ("weird_name",         "TEXT"),
        ("notice_type",        "TEXT"),
        ("percent_lost",       "REAL"),
        ("acks",               "INTEGER"),
        # Canonical-contract columns (no DEFAULT so historical rows keep NULL)
        ("record_ordinal",     "INTEGER"),
        ("source_format",      "TEXT"),
        ("record_type",        "TEXT"),
        ("schema_version",     "TEXT"),
        ("attributes_json",    "TEXT"),
    ]
    for col_name, col_def in addable:
        if col_name not in cols:
            conn.execute(f"ALTER TABLE network_event ADD COLUMN {col_name} {col_def}")

    # Phase 2 — make source_ip / destination_ip nullable if they are NOT NULL.
    # SQLite does not support ALTER COLUMN, so we must recreate the table.
    col_info = {r["name"]: dict(r) for r in conn.execute("PRAGMA table_info(network_event)").fetchall()}
    src_notnull = col_info.get("source_ip", {}).get("notnull", 0)
    dst_notnull = col_info.get("destination_ip", {}).get("notnull", 0)

    if src_notnull or dst_notnull:
        if conn.in_transaction:
            raise RuntimeError("cannot migrate network_event inside an active transaction")
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            current_cols = [r["name"] for r in conn.execute("PRAGMA table_info(network_event)").fetchall()]

            conn.execute("""
                CREATE TABLE network_event_new (
                    event_id           TEXT PRIMARY KEY,
                    run_id             TEXT NOT NULL REFERENCES processing_run(run_id) ON DELETE CASCADE,
                    record_ordinal     INTEGER,
                    event_timestamp    TEXT NOT NULL,
                    source_ip          TEXT,
                    source_port        INTEGER CHECK (source_port BETWEEN 0 AND 65535),
                    destination_ip     TEXT,
                    destination_port   INTEGER CHECK (destination_port BETWEEN 0 AND 65535),
                    protocol_id        INTEGER REFERENCES protocol(protocol_id) ON DELETE RESTRICT,
                    conn_state_code    TEXT REFERENCES connection_state(conn_state_code) ON DELETE RESTRICT,
                    service            TEXT,
                    duration           REAL    CHECK (duration  >= 0),
                    orig_bytes         INTEGER CHECK (orig_bytes >= 0),
                    resp_bytes         INTEGER CHECK (resp_bytes >= 0),
                    orig_pkts          INTEGER CHECK (orig_pkts  >= 0),
                    resp_pkts          INTEGER CHECK (resp_pkts  >= 0),
                    uid                TEXT,
                    history            TEXT,
                    total_bytes        INTEGER CHECK (total_bytes >= 0),
                    total_packets      INTEGER CHECK (total_packets >= 0),
                    bytes_per_packet   REAL    CHECK (bytes_per_packet >= 0),
                    orig_to_resp_ratio REAL    CHECK (orig_to_resp_ratio >= 0),
                    log_source         TEXT,
                    weird_name         TEXT,
                    notice_type        TEXT,
                    percent_lost       REAL,
                    acks               INTEGER,
                    source_format      TEXT DEFAULT 'zeek',
                    record_type        TEXT,
                    schema_version     TEXT DEFAULT '2.0.0',
                    attributes_json    TEXT,
                    is_evaluated       INTEGER NOT NULL DEFAULT 0 CHECK (is_evaluated IN (0, 1))
                )
            """)

            # Copy existing rows — only the columns that exist in BOTH old and new tables
            new_col_set = {r["name"] for r in conn.execute("PRAGMA table_info(network_event_new)").fetchall()}
            shared = [c for c in current_cols if c in new_col_set]
            shared_list = ", ".join(shared)
            conn.execute(f"INSERT INTO network_event_new ({shared_list}) SELECT {shared_list} FROM network_event")
            conn.execute("DROP TABLE network_event")
            conn.execute("ALTER TABLE network_event_new RENAME TO network_event")

            # Recreate indexes
            conn.execute("CREATE INDEX IF NOT EXISTS idx_event_timestamp_src_ip ON network_event (event_timestamp, source_ip)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_event_run ON network_event (run_id)")

            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise sqlite3.IntegrityError(
                    f"foreign key check failed after network_event migration ({len(violations)} violation(s))"
                )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

    # Phase 3 — partial unique index on (run_id, record_ordinal)
    existing_indexes = {r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='network_event'"
    ).fetchall()}
    if "idx_event_run_ordinal" not in existing_indexes:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_event_run_ordinal "
            "ON network_event (run_id, record_ordinal) WHERE record_ordinal IS NOT NULL"
        )


def _migrate_alert(conn: sqlite3.Connection) -> None:
    """Idempotent migration for the alert table: add network/priority columns,
    make affected_ip nullable, and replace legacy affected_ip-only UNIQUE constraint
    with source/destination-aware deduplication index."""
    col_info = {r["name"]: dict(r) for r in conn.execute("PRAGMA table_info(alert)").fetchall()}
    if not col_info:
        return

    # Phase 1 — add columns that may be absent in older databases (no DEFAULT so historical rows keep NULL)
    addable = [
        ("source_ip",        "TEXT"),
        ("destination_ip",   "TEXT"),
        ("source_port",      "INTEGER"),
        ("destination_port", "INTEGER"),
        ("priority",         "INTEGER"),
    ]
    for col_name, col_def in addable:
        if col_name not in col_info:
            conn.execute(f"ALTER TABLE alert ADD COLUMN {col_name} {col_def}")

    # Phase 2 — rebuild alert table if affected_ip is NOT NULL or legacy table-level UNIQUE exists
    affected_notnull = col_info.get("affected_ip", {}).get("notnull", 0)
    has_legacy_unique = False
    for idx in conn.execute("PRAGMA index_list(alert)").fetchall():
        if idx["origin"] == "u":
            idx_cols = [r["name"] for r in conn.execute(f"PRAGMA index_info(\"{idx['name']}\")").fetchall()]
            if idx_cols == ["run_id", "rule_code", "affected_ip", "window_start"]:
                has_legacy_unique = True
                break

    if affected_notnull or has_legacy_unique:
        if conn.in_transaction:
            raise RuntimeError("cannot migrate alert inside an active transaction")
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("BEGIN IMMEDIATE")
            current_cols = [r["name"] for r in conn.execute("PRAGMA table_info(alert)").fetchall()]
            conn.execute("""
                CREATE TABLE alert_new (
                    alert_id          TEXT PRIMARY KEY,
                    run_id            TEXT NOT NULL REFERENCES processing_run(run_id) ON DELETE CASCADE,
                    severity_id       INTEGER NOT NULL REFERENCES severity_level(severity_id) ON DELETE RESTRICT,
                    updated_by        INTEGER REFERENCES user_account(user_id) ON DELETE SET NULL,
                    rule_code         TEXT NOT NULL,
                    affected_ip       TEXT,
                    source_ip         TEXT,
                    destination_ip    TEXT,
                    source_port       INTEGER CHECK (source_port BETWEEN 0 AND 65535),
                    destination_port  INTEGER CHECK (destination_port BETWEEN 0 AND 65535),
                    priority          INTEGER,
                    window_start      TEXT NOT NULL,
                    detected_at       TEXT NOT NULL,
                    alert_status      TEXT NOT NULL DEFAULT 'OPEN' CHECK (alert_status IN ('OPEN','ACKNOWLEDGED','RESOLVED')),
                    status_updated_at TEXT,
                    suppression_count INTEGER NOT NULL DEFAULT 0 CHECK (suppression_count >= 0),
                    alert_description TEXT
                )
            """)
            new_col_set = {r["name"] for r in conn.execute("PRAGMA table_info(alert_new)").fetchall()}
            shared = [c for c in current_cols if c in new_col_set]
            shared_list = ", ".join(shared)
            conn.execute(f"INSERT INTO alert_new ({shared_list}) SELECT {shared_list} FROM alert")
            conn.execute("DROP TABLE alert")
            conn.execute("ALTER TABLE alert_new RENAME TO alert")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_severity_status ON alert (severity_id, alert_status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_run ON alert (run_id)")

            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise sqlite3.IntegrityError(
                    f"foreign key check failed after alert migration ({len(violations)} violation(s))"
                )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

    # Phase 3 — ensure NULL-safe composite deduplication index exists
    existing_indexes = {
        r["name"]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='alert'").fetchall()
    }
    if "idx_alert_dedup" not in existing_indexes:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_dedup "
            "ON alert (run_id, rule_code, COALESCE(source_ip, ''), COALESCE(destination_ip, ''), COALESCE(affected_ip, ''), window_start)"
        )


def init_db(conn: sqlite3.Connection) -> None:
    """Create all tables once. Does nothing if they already exist, and migrates missing columns."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='processing_run'"
    ).fetchone()
    if not exists:
        conn.executescript(SCHEMA_FILE.read_text())
    else:
        _migrate_network_event(conn)
        _migrate_alert(conn)


@contextmanager
def transaction(conn: sqlite3.Connection):
    """All-or-nothing block: commit if the block finishes, roll back if it raises."""
    conn.execute("BEGIN IMMEDIATE")           # take the write lock up front
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")
