"""Database connection helpers — supports SQLite and PostgreSQL."""

import hashlib
import os
import re
import sqlite3
import threading
import uuid
from typing import Any

import structlog

logger = structlog.get_logger("agentguard.db")

# ═══════════════════════════════════════════════════════════════
# POSTGRES CONNECTION POOL
# ═══════════════════════════════════════════════════════════════

_PG_POOL = None
_PG_POOL_LOCK = threading.Lock()


def _get_pg_pool():
    global _PG_POOL
    if _PG_POOL is None:
        with _PG_POOL_LOCK:
            if _PG_POOL is None:
                from psycopg_pool import ConnectionPool

                _, database_url = _get_db_config()
                if not database_url:
                    raise RuntimeError("DATABASE_URL not configured for PostgreSQL")

                logger.info("initializing_resilient_pg_pool")
                _PG_POOL = ConnectionPool(
                    database_url,
                    min_size=1,
                    max_size=int(os.environ.get("AGENTGUARD_DB_POOL_MAX", "5")),
                    timeout=15,
                    max_lifetime=1800,
                    max_idle=300,
                    reconnect_timeout=30,
                    check=ConnectionPool.check_connection,
                    open=True,
                )
                logger.info(
                    "pg_pool_initialized",
                    max_size=int(os.environ.get("AGENTGUARD_DB_POOL_MAX", "5")),
                )
    return _PG_POOL


class _PooledConnProxy:
    __slots__ = ("_conn", "_pool", "_returned")

    def __init__(self, conn, pool):
        object.__setattr__(self, "_conn", conn)
        object.__setattr__(self, "_pool", pool)
        object.__setattr__(self, "_returned", False)

    def close(self):
        if self._returned:
            return
        try:
            if not self._conn.closed:
                try:
                    self._conn.rollback()
                except Exception:
                    logger.warning("pg_connection_rollback_failed", exc_info=True)
            self._pool.putconn(self._conn)
        except Exception:
            logger.warning("pg_pool_putconn_failed", exc_info=True)
            try:
                if not self._conn.closed:
                    self._conn.close()
            except Exception:
                logger.warning("pg_connection_close_failed", exc_info=True)
        finally:
            object.__setattr__(self, "_returned", True)

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                logger.warning("pg_connection_context_rollback_failed", exc_info=True)
        self.close()
        return False


# ═══════════════════════════════════════════════════════════════
# CONFIG + CONNECTION HELPERS
# ═══════════════════════════════════════════════════════════════


def _get_db_config() -> tuple[str, str]:
    db_type = os.environ.get("AGENTGUARD_DB_TYPE", "sqlite")
    database_url = os.environ.get("DATABASE_URL", "")
    return db_type, database_url


def _get_db_path() -> str:
    return os.environ.get("AGENTGUARD_DB_PATH", "/tmp/agentguard.db")


def is_postgres() -> bool:
    db_type, _ = _get_db_config()
    return db_type == "postgres"


def get_pg_conn():
    global _PG_POOL
    pool = _get_pg_pool()
    try:
        conn = pool.getconn(timeout=15)
    except Exception as e:
        logger.warning("pg_pool_getconn_failed_attempting_reset", error=str(e))
        try:
            if _PG_POOL:
                _PG_POOL.close()
        except Exception:
            pass
        _PG_POOL = None
        pool = _get_pg_pool()
        conn = pool.getconn(timeout=15)

    try:
        conn.rollback()
    except Exception as e:
        logger.warning("pg_connection_rollback_failed_closing", error=str(e))
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn = pool.getconn(timeout=15)
            conn.rollback()
        except Exception as e2:
            logger.error("pg_connection_fully_failed", error=str(e2))
            raise

    return _PooledConnProxy(conn, pool)


def get_sqlite_conn():
    conn = sqlite3.connect(_get_db_path())
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_conn():
    if is_postgres():
        return get_pg_conn()
    return get_sqlite_conn()


def get_db():
    return get_conn()


DB_SQLITE_PATH = "/tmp/agentguard.db"


# ═══════════════════════════════════════════════════════════════
# SQL HELPERS
# ═══════════════════════════════════════════════════════════════


def sql_true() -> str:
    return "TRUE" if is_postgres() else "1"


def sql_false() -> str:
    return "FALSE" if is_postgres() else "0"


def sql_placeholder() -> str:
    return "%s" if is_postgres() else "?"


# ═══════════════════════════════════════════════════════════════
# PII + SECRETS REDACTION
# ═══════════════════════════════════════════════════════════════

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.IGNORECASE
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b|\b\d{16}\b")
_PHONE_RE = re.compile(
    r"\b(?:\+?1[-.\s]?)?(?:\(?[0-9]{3}\)?[-.\s]?)[0-9]{3}[-.\s]?[0-9]{4}\b"
)
_API_KEY_RE = re.compile(r"\bag_[a-zA-Z0-9_]{20,}\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)

_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_AWS_SECRET_RE = re.compile(
    r"(?:aws_secret_access_key|secret_access_key|aws_secret)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
    re.IGNORECASE,
)
_GITHUB_PAT_RE = re.compile(r"\bghp_[A-Za-z0-9]{36}\b")
_GITHUB_PAT_FG_RE = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}_[A-Za-z0-9]{59}\b")
_GITHUB_OAUTH_RE = re.compile(r"\bgho_[A-Za-z0-9]{36}\b")
_GITHUB_TOKEN_RE = re.compile(r"\bgh[us]_[A-Za-z0-9]{36}\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
_SLACK_TOKEN_RE = re.compile(
    r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,34}\b"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
)
_STRIPE_SECRET_RE = re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{24,}\b")
_STRIPE_PUB_RE = re.compile(r"\bpk_(?:live|test)_[0-9A-Za-z]{24,}\b")
_STRIPE_WEBHOOK_RE = re.compile(r"\bwhsec_[A-Za-z0-9]{32,}\b")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,200}\.[A-Za-z0-9_-]{10,200}\.[A-Za-z0-9_-]{10,200}\b"
)
_BEARER_RE = re.compile(r"(?<=Bearer\s)[A-Za-z0-9._\-+/=]{32,}")
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_DB_URL_RE = re.compile(
    r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s'\"<>]+"
)
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-[A-Za-z0-9\-]{40,}\b")
_GENERIC_SECRET_RE = re.compile(
    r"\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|pwd|credentials?)\s*[=:]\s*['\"]?([A-Za-z0-9_\-+/=]{20,})['\"]?",
    re.IGNORECASE,
)


def _redact_string(text: str) -> str:
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _SSN_RE.sub("[REDACTED_SSN]", text)
    text = _CC_RE.sub("[REDACTED_CC]", text)
    text = _PHONE_RE.sub("[REDACTED_PHONE]", text)
    text = _API_KEY_RE.sub("[REDACTED_KEY]", text)
    text = _IPV4_RE.sub("[REDACTED_IP]", text)
    text = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
    text = _AWS_SECRET_RE.sub("[REDACTED_AWS_SECRET]", text)
    text = _GITHUB_PAT_RE.sub("[REDACTED_GITHUB_PAT]", text)
    text = _GITHUB_PAT_FG_RE.sub("[REDACTED_GITHUB_PAT]", text)
    text = _GITHUB_OAUTH_RE.sub("[REDACTED_GITHUB_OAUTH]", text)
    text = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", text)
    text = _GOOGLE_KEY_RE.sub("[REDACTED_GOOGLE_KEY]", text)
    text = _SLACK_TOKEN_RE.sub("[REDACTED_SLACK_TOKEN]", text)
    text = _SLACK_WEBHOOK_RE.sub("[REDACTED_SLACK_WEBHOOK]", text)
    text = _STRIPE_SECRET_RE.sub("[REDACTED_STRIPE_SECRET]", text)
    text = _STRIPE_PUB_RE.sub("[REDACTED_STRIPE_KEY]", text)
    text = _STRIPE_WEBHOOK_RE.sub("[REDACTED_STRIPE_WEBHOOK]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _BEARER_RE.sub("[REDACTED_BEARER]", text)
    text = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _DB_URL_RE.sub("[REDACTED_DB_URL]", text)
    text = _OPENAI_KEY_RE.sub("[REDACTED_OPENAI_KEY]", text)
    text = _ANTHROPIC_KEY_RE.sub("[REDACTED_ANTHROPIC_KEY]", text)
    text = _GENERIC_SECRET_RE.sub("[REDACTED_GENERIC_SECRET]", text)
    return text


def redact_pii(data: Any) -> Any:
    if data is None:
        return None
    if isinstance(data, str):
        return _redact_string(data)
    if isinstance(data, dict):
        return {key: redact_pii(value) for key, value in data.items()}
    if isinstance(data, (list, tuple)):
        redacted = [redact_pii(item) for item in data]
        return tuple(redacted) if isinstance(data, tuple) else redacted
    return data


# ═══════════════════════════════════════════════════════════════
# API KEYS MIGRATION & INITIALIZATION
# ═══════════════════════════════════════════════════════════════


def _migrate_api_keys_table():
    if is_postgres():
        conn = get_pg_conn()
        cur = conn.cursor()
        try:
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_name = 'api_keys'"
            )
            table_exists = cur.fetchone() is not None

            if not table_exists:
                cur.execute("""
                    CREATE TABLE api_keys (
                        id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        key_hash TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        active BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                """)
            else:
                cur.execute("""
                    SELECT column_name FROM information_schema.columns 
                    WHERE table_name = 'api_keys' AND column_name IN ('org_name', 'plan', 'name')
                """)
                cols = [row[0] for row in cur.fetchall()]

                if "org_name" in cols or "plan" in cols:
                    logger.info("migrating_legacy_api_keys_to_canonical_schema")
                    cur.execute(
                        "SELECT id, key_hash, org_id, org_name, active, created_at FROM api_keys"
                    )
                    legacy_rows = cur.fetchall()
                    cur.execute("ALTER TABLE api_keys RENAME TO api_keys_legacy")
                    cur.execute("""
                        CREATE TABLE api_keys (
                            id TEXT PRIMARY KEY,
                            org_id TEXT NOT NULL,
                            key_hash TEXT NOT NULL UNIQUE,
                            name TEXT NOT NULL,
                            active BOOLEAN NOT NULL DEFAULT TRUE,
                            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                        )
                    """)
                    for row in legacy_rows:
                        old_id, key_hash, org_id, org_name, active, created_at = row
                        new_id = str(old_id) if old_id else str(uuid.uuid4())
                        name = (org_name or "").strip() or "Legacy API Key"
                        cur.execute(
                            """
                            INSERT INTO api_keys (id, org_id, key_hash, name, active, created_at)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                            (new_id, org_id, key_hash, name, active, created_at),
                        )
                    cur.execute("DROP TABLE api_keys_legacy")
                    logger.info("api_keys_migration_completed_successfully")

            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_keys_org_id ON api_keys(org_id)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash)"
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error("api_keys_migration_failed", error=str(e))
            raise
        finally:
            conn.close()
    else:
        db_path = _get_db_path()
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        c = conn.cursor()
        try:
            c.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='api_keys'"
            )
            table_exists = c.fetchone() is not None

            if not table_exists:
                c.execute("""
                    CREATE TABLE api_keys (
                        id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        key_hash TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                """)
            else:
                c.execute("PRAGMA table_info(api_keys)")
                cols = [row[1] for row in c.fetchall()]

                if "org_name" in cols or "plan" in cols:
                    logger.info("migrating_legacy_api_keys_to_canonical_schema_sqlite")
                    c.execute(
                        "SELECT id, key_hash, org_id, org_name, active, created_at FROM api_keys"
                    )
                    legacy_rows = c.fetchall()
                    c.execute("ALTER TABLE api_keys RENAME TO api_keys_legacy")
                    c.execute("""
                        CREATE TABLE api_keys (
                            id TEXT PRIMARY KEY,
                            org_id TEXT NOT NULL,
                            key_hash TEXT NOT NULL UNIQUE,
                            name TEXT NOT NULL,
                            active INTEGER NOT NULL DEFAULT 1,
                            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                        )
                    """)
                    for row in legacy_rows:
                        old_id, key_hash, org_id, org_name, active, created_at = row
                        new_id = str(old_id) if old_id else str(uuid.uuid4())
                        name = (org_name or "").strip() or "Legacy API Key"
                        active_int = 1 if active else 0
                        c.execute(
                            """
                            INSERT INTO api_keys (id, org_id, key_hash, name, active, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                        """,
                            (new_id, org_id, key_hash, name, active_int, created_at),
                        )
                    c.execute("DROP TABLE api_keys_legacy")
                    logger.info("api_keys_migration_completed_successfully_sqlite")

            try:
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_api_keys_org_id ON api_keys(org_id)"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash)"
                )
            except sqlite3.OperationalError:
                pass
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(
                "api_keys_migration_failed_sqlite", error=str(e), db_path=db_path
            )
            raise
        finally:
            conn.close()


# ═══════════════════════════════════════════════════════════════
# DB INITIALIZATION
# ═══════════════════════════════════════════════════════════════



def _repair_legacy_approval_table(cur, conn, postgres):
    from collector.db_schema import _repair_legacy_approval_table as repair

    return repair(cur, conn, postgres)


def init_db():
    """Initialize the database schema (implementation lives in db_schema)."""
    from collector.db_schema import init_db as initialize

    return initialize()


def init_identity_tables():
    """Initialize identity tables (implementation lives in db_schema)."""
    from collector.db_schema import init_identity_tables as initialize

    return initialize()


def resolve_agent_identity(api_key: str) -> dict | None:
    if not api_key or not api_key.startswith("ag_"):
        return None

    parts = api_key.split("_")
    if len(parts) != 5:
        return None

    key_hash = _hash_key(api_key)
    row = None

    try:
        if is_postgres():
            conn = get_pg_conn()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT agent_id, org_id, tenant_id, name
                    FROM agents
                    WHERE key_hash = %s AND active = TRUE
                    """,
                    (key_hash,),
                )
                row = cur.fetchone()
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(_get_db_path())
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT agent_id, org_id, tenant_id, name
                    FROM agents
                    WHERE key_hash = ? AND active = 1
                    """,
                    (key_hash,),
                )
                row = cur.fetchone()
            finally:
                conn.close()

        if not row:
            logger.warning(
                "agent_key_lookup_failed",
                key_prefix="_".join(parts[:4]),
                db_path=_get_db_path() if not is_postgres() else "postgres",
            )
            return None

        return {
            "agent_id": row[0],
            "org_id": row[1],
            "tenant_id": row[2],
            "agent_name": row[3],
        }

    except Exception as e:
        logger.warning(
            "agent_key_resolution_failed",
            error=str(e),
        )
        return None


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


# ═══════════════════════════════════════════════════════════════
# DATABASE ROW UTILITIES
# ═══════════════════════════════════════════════════════════════


def dict_from_row(row, cursor=None) -> dict:
    if row is None:
        return None
    if hasattr(row, "_asdict"):
        return row._asdict()
    if hasattr(row, "_fields"):
        return dict(zip(row._fields, row))
    if hasattr(row, "keys"):
        return {key: row[key] for key in row}
    if cursor is not None and hasattr(cursor, "description"):
        return {col[0]: value for col, value in zip(cursor.description, row)}
    if isinstance(row, dict):
        return row
    return row


# ═══════════════════════════════════════════════════════════════
# POSTGRES / PSYCOPG COMPATIBILITY
# ═══════════════════════════════════════════════════════════════

try:
    import psycopg2
except ImportError:
    try:
        import psycopg as psycopg2  # type: ignore
    except ImportError:
        psycopg2 = None  # type: ignore


# ═══════════════════════════════════════════════════════════════
# EXPORTS
# ═══════════════════════════════════════════════════════════════

__all__ = [
    "DB_SQLITE_PATH",
    "_get_db_config",
    "_get_db_path",
    "_hash_key",
    "_migrate_api_keys_table",
    "dict_from_row",
    "get_conn",
    "get_db",
    "get_pg_conn",
    "get_sqlite_conn",
    "init_db",
    "init_identity_tables",
    "is_postgres",
    "psycopg2",
    "redact_pii",
    "resolve_agent_identity",
    "sql_false",
    "sql_placeholder",
    "sql_true",
]
